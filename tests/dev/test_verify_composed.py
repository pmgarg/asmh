"""S1.9.1 end to end on A's composed control plane: ControlPlane.verification() (D's VerificationController over the real
VerifierService and isolated Docker executor, B's signing service, producer and project-scoped evidence store) is the T12
producer; the composed T12 guards (B's evidence_current_signed, D's obligation guards over resolved_observations) decide;
a failing candidate goes T13 through D's composed DefectReportDesk; a stopped job lets T19 cancel the task.

The versions in force for B's guard are those of the verifier's own run (candidate commit and digest, executor
environment digest, suite, policy), as the scheduler would supply them."""
from __future__ import annotations

import pytest

from asmh.core.api import InMemoryStateStore, PreconditionFailed, ValidationError, new_id, record_digest, thaw
from asmh.thread.api import CurrentVersions
from asmh.verify.api import EvidencePublisher
from asmh.verify.service import DockerExecutor, VerifierService
from tests.dev import test_integration_flow as IF
from tests.dev import test_verify_isolation as TVI
from tests.dev import test_verify_service as TVS
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_service import needs_grader

POLICY = {"version": "1.0.0-phase1.1", "digest": "sha256:" + "5" * 64}
SUITE = {"suite_id": "protected", "digest": "sha256:" + "3" * 64}


class Composed:
    def __init__(self, producer, verifier, tmp_path):  # noqa: F811
        self.cur = {}
        self.evidence = IF.Evidence(producer, verifier, tmp_path)
        self.evidence.versions = lambda pid, task_data: self.cur.get(pid) or CurrentVersions()
        self.p = IF.Platform(InMemoryStateStore(), evidence=self.evidence)
        _, self.task = IF.to_implementation(self.p)
        self.p.tick()
        tok = IF.run_task(self.p, self.task)
        self.p.fire("task", self.task, "T06", IF.RUNTIME, token=tok)
        assert self.p.state("task", self.task) == "VERIFYING"
        pub = EvidencePublisher(producer, self.evidence.store(self.p.prj), self.p.prj, self.p.clock.iso, POLICY, "0.1.0")
        (tmp_path / "work").mkdir(exist_ok=True)
        # black-box protected test: the candidate's service driven over its test interface (CONTROLLER_OBSERVED)
        bb = TVI._store([(TVS.C1, TVI.BB_TEST, "TO-ADD", "BLACK_BOX")])
        self.vc = self.p.cp.verification(VerifierService(DockerExecutor(), bb, tmp_path / "work"), pub)
        self.root = tmp_path

    def verify(self, skew=0):
        d = self.root / new_id("evt")
        d.mkdir()
        repo, sha = TVS.make_repo(d, TVS.GOOD, {"server.py": TVI.SERVER % {"probes": [], "skew": skew}})
        exp = [{"id": "TO-ADD", "kind": "CRITERION", "ref": TVS.C1, "mandatory": True,
                "requires_controller_observation": True}]
        plan = TVS.plan(task_id=self.task, criteria=(TVS.C1,), service_command=("python", "-I", "/ws/server.py"),
                        service_port=8080, timeout_s=60)
        run = self.vc.verify_task(self.task, candidate=sha, repo=repo, plan=plan,
                                  builder=TVS.BUILDER, candidate_run="run_a", verifying_run="run_v", expected=exp,
                                  requirement_versions={TVS.REQ: 1}, suite=SUITE)
        ref = thaw(self.p.proj("task", self.task).data["requirement_refs"])[0]
        self.cur[self.p.prj] = CurrentVersions(
            requirements={TVS.REQ: 1, ref["id"]: ref["version"]}, source_commit=run.candidate.commit,
            artifact_digests=frozenset([run.candidate.digest]), suites={SUITE["suite_id"]: SUITE["digest"]},
            environment_digest=record_digest(dict(run.executor)), policy_bundle_digest=POLICY["digest"])
        return run


@pytest.fixture
def c(producer, verifier, tmp_path):  # noqa: F811
    x = Composed(producer, verifier, tmp_path)
    yield x
    x.evidence.close()


@needs_grader
def test_s1_9_1_composed_verification_produces_t12_from_signed_current_evidence(c):
    run = c.verify()
    assert run.outcome == "PASS"
    obs = thaw(c.p.proj("task", c.task).data["obligation_set"])
    assert obs["by"] == IF.VERIFIER["id"] and all(o["current"] for o in obs["observed"])
    assert {o["channel"] for o in obs["observed"]} == {"CONTROLLER_OBSERVED"}
    store = c.evidence.store(c.p.prj)
    assert all(store.get(o["evidence_id"])["created_by"]["id"] == IF.VERIFIER["id"] for o in obs["observed"])
    assert c.vc.pending(c.p.prj) == []                      # this run has its obligation set: no open request
    c.p.fire("task", c.task, "T12", IF.VERIFIER)
    assert c.p.state("task", c.task) == "SUCCEEDED"


@needs_grader
def test_s1_9_1_composed_failing_candidate_is_refused_t12_and_goes_t13_with_a_defect_report(c):
    run = c.verify(skew=1)
    assert run.outcome == "FAIL"
    with pytest.raises(PreconditionFailed) as exc:
        c.p.fire("task", c.task, "T12", IF.VERIFIER)
    assert "mandatory_obligations_pass" in str(exc.value.extensions["failed"])
    with pytest.raises(PreconditionFailed):                 # no defect report delivered yet: D's composed guard
        c.p.fire("task", c.task, "T13", IF.VERIFIER, guard_inputs={"failure_class": "TEST_ASSERTION"})
    c.p.report_defect(c.task)                                # cp.defects (D's DefectReportDesk)
    c.p.fire("task", c.task, "T13", IF.VERIFIER, guard_inputs={"failure_class": "TEST_ASSERTION"})
    assert c.p.state("task", c.task) == "FAILED_RETRYABLE"


@needs_grader
def test_s1_9_1_composed_revoked_evidence_never_satisfies_t12(c):
    c.verify()
    obs = thaw(c.p.proj("task", c.task).data["obligation_set"])
    store = c.evidence.store(c.p.prj)
    store.append_revocation(c.evidence.producer.revoke(obs["observed"][0]["evidence_id"], "VERIFIER_DEFECT",
                                                       dict(IF.VERIFIER)))
    with pytest.raises(PreconditionFailed) as exc:
        c.p.fire("task", c.task, "T12", IF.VERIFIER)
    assert "evidence_current_signed" in str(exc.value.extensions["failed"])


def test_s1_9_1_composed_stop_lets_t19_cancel_and_refuses_later_results(c):
    run = c.p.proj("task", c.task).data["current_run_id"]
    with pytest.raises(PreconditionFailed):
        c.p.fire("task", c.task, "T19", IF.SVC)              # A's run_cancelled: nothing stopped yet
    rec = c.vc.stop(c.task)
    assert rec["by"] == IF.VERIFIER["id"] and rec["run_id"] == run
    with pytest.raises(Exception, match="stopped"):
        c.verify()                                           # the stopped job's run never records a result
    c.p.fire("task", c.task, "T19", IF.SVC)
    assert c.p.state("task", c.task) == "CANCELLED"


def requests(c):
    with c.p.store.read() as u:
        return [thaw(r.data) for r in u.projections.list("record:verification_request")]


def test_verification_enqueue_is_owned_by_the_controller_and_queues_the_run_once(c):
    """K2 outbox effect verification.enqueue (owner C13.controller) from T06: drained on A's dispatcher, it records one
    request for the task's current run as the controller; redelivery changes nothing; pending() is the work queue."""
    from types import SimpleNamespace
    from asmh.core.api import Conflict
    from asmh.verify.api import ENQUEUE_EFFECT
    assert ENQUEUE_EFFECT == "verification.enqueue"
    d = c.p.cp.dispatcher
    if ENQUEUE_EFFECT not in d.owners():                     # main before checkpoint 8: A composes it there
        c.vc.register(d)
    assert d.owners()[ENQUEUE_EFFECT] == "C13.controller"
    with pytest.raises(Conflict):
        c.vc.register(d)                                     # one owner per effect
    c.p.clock.advance(days=30)                               # outbox rows are stamped with wall time
    c.p.cp.dispatcher.drain()
    run = c.p.proj("task", c.task).data["current_run_id"]
    (req,) = requests(c)
    assert req["subject"] == {"machine": "task", "id": c.task} and req["transition_id"] == "T06"
    assert req["run_id"] == run and req["by"] == IF.VERIFIER["id"]
    (open_,) = c.vc.pending(c.p.prj)
    assert open_["run_id"] == run and c.vc.pending("prj_01J00000000000000000000009") == []
    again = c.vc.enqueue(SimpleNamespace(event_id=req["event_id"], args={"machine": "task", "entity_id": c.task,
                                                                          "transition_id": "T06", "arg": None}))
    assert again["enqueued_at"] == req["enqueued_at"] and len(requests(c)) == 1     # redelivery: same request
    with c.p.store.read() as u:
        ev = [e for e in u.events.since(0) if e.envelope["subject"]["type"] == "record:verification_request"]
    assert len(ev) == 1 and dict(ev[0].envelope["actor"]) == IF.VERIFIER
    with pytest.raises(ValidationError):
        c.vc.enqueue(SimpleNamespace(event_id="evt_01J00000000000000000000009", args={"machine": "task"}))
    c.vc.stop(c.task)
    assert c.vc.pending(c.p.prj) == []                       # a stopped run is no longer open work


def test_verification_enqueue_for_a_subject_that_already_left_verification_queues_nothing(c):
    from types import SimpleNamespace
    c.vc.stop(c.task)
    c.p.fire("task", c.task, "T19", IF.SVC)                  # CANCELLED before the effect was delivered
    assert c.vc.enqueue(SimpleNamespace(event_id="evt_01J00000000000000000000008",
                                        args={"machine": "task", "entity_id": c.task, "transition_id": "T06",
                                              "arg": None})) is None
    assert requests(c) == []


# ------------------------------------------------------------------ guard predicates offered to A (S1.16.1)
def _ctx(c, state=None, **data):
    from types import SimpleNamespace
    proj = c.p.proj("task", c.task)
    d = {**thaw(proj.data), **data}
    return SimpleNamespace(entity=SimpleNamespace(state=state or proj.state, data=d, entity_id=c.task),
                           command=SimpleNamespace(project_id=c.p.prj))


def _guards(c, store_of=None):
    from asmh.thread.api import evidence_status
    from asmh.verify.api import task_verification_guards
    return task_verification_guards(evidence_store_of=store_of or c.evidence.store,
                                    current_versions_of=lambda pid, d: c.cur.get(pid) or CurrentVersions(),
                                    evidence_status=evidence_status)


@needs_grader
def test_no_unresolved_gap_reads_the_controllers_obligation_set_and_current_signed_evidence(c):
    g = _guards(c)["no_unresolved_gap"]
    assert not g(_ctx(c))[0]                                         # nothing recorded yet: fail closed
    c.verify()
    assert g(_ctx(c)) == (True, "no unresolved gap")
    obs = thaw(c.p.proj("task", c.task).data["obligation_set"])
    assert not g(_ctx(c, obligation_set={**obs, "gaps": ["claim without evidence"]}))[0]
    assert not g(_ctx(c, obligation_set={**obs, "by": "builder"}))[0]

    class GapStore:                                                  # a CURRENT record of the candidate with gaps
        def __init__(self, real):
            self.real = real

        def revoked_ids(self):
            return self.real.revoked_ids()

        def get(self, eid):
            r = thaw(self.real.get(eid))
            r["result"]["gaps"] = ["unsupported claim"]
            return r
    assert not _guards(c, lambda pid: GapStore(c.evidence.store(pid)))["no_unresolved_gap"](_ctx(c))[0]
    assert not _guards(c, lambda pid: None)["no_unresolved_gap"](_ctx(c))[0]          # no store: fail closed


@needs_grader
def test_candidate_current_for_t22_reads_the_controllers_frozen_candidate(c):
    g = _guards(c)["candidate_current"]
    run = c.verify()
    job = thaw(c.p.proj("task", c.task).data["verification_job"])
    assert job["candidate"] == run.candidate.commit and job["by"] == IF.VERIFIER["id"]
    assert g(_ctx(c, "SUSPENDED", suspended_from="VERIFYING"))[0]
    assert not g(_ctx(c, "SUSPENDED", suspended_from="RUNNING"))[0]
    assert not g(_ctx(c, "VERIFYING"))[0]
    assert not g(_ctx(c, "SUSPENDED", suspended_from="VERIFYING", current_run_id="run_01J00000000000000000000009"))[0]
    assert not g(_ctx(c, "SUSPENDED", suspended_from="VERIFYING", verification_job={**job, "by": "builder"}))[0]
    from dataclasses import replace
    c.cur[c.p.prj] = replace(c.cur[c.p.prj], source_commit="f" * 40)        # a newer candidate is in force
    ok, why = g(_ctx(c, "SUSPENDED", suspended_from="VERIFYING"))
    assert not ok and "superseded" in why
