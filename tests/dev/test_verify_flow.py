"""Verification controller in the task flow: review jobs for C's JobPort and the T12 producer (verifier run -> signed
evidence appended to B's store -> obligation set on the task, as B's evidence_current_signed guard re-reads it).

Real components: A's TransitionEngine, B's signing service, evidence producer, verifier and store, D's VerifierService
on the isolated Docker executor."""
from __future__ import annotations

import pytest

from types import SimpleNamespace

from asmh.core.api import (Conflict, InMemoryStateStore, PreconditionFailed, TransitionEngine, Unavailable,
                           ValidationError, new_id, record_digest, thaw)
from asmh.security.api import SignerKeyRegister, SigningService
from asmh.thread.api import CurrentVersions, EvidenceProducer, EvidenceVerifier, evidence_status
from asmh.verify.api import (EvidencePublisher, ReviewJobService, VerificationController, VerificationStopped,
                             verification_outcome)
from asmh.verify.jobs import CONTROLLER
from asmh.verify.service import DockerExecutor, VerifierService
from tests.dev import test_verify_service as TVS
from tests.dev.test_evidence import APPROVER, TRUST
from tests.dev.test_verify_service import needs_grader
from tests.dev import test_integration_flow as IF
from tests.dev.k5_fixtures import k5_requirement

PRJ = new_id("prj")
POLICY = {"version": "1.0.0-phase1.1", "digest": "sha256:" + "5" * 64}
SUITE = {"suite_id": "protected", "digest": "sha256:" + "3" * 64}
BUDGET = {"cost_usd": 1, "tokens": 100000, "wall_seconds": 900}
NOW = lambda: "2026-12-12T12:00:00.000Z"  # noqa: E731


def engine():
    return TransitionEngine(InMemoryStateStore(), guards={}, effects={})


# ------------------------------------------------------------------ review jobs (C's JobPort)
def test_review_job_is_a_controller_ordered_verification_job_once_per_subject_and_family():
    e = engine()
    jobs = ReviewJobService(e, NOW, BUDGET)
    rid = new_id("req")
    tid = jobs.order_review({"type": "requirement", "id": rid}, rubric_family="derivation_scope", project_id=PRJ)
    with e.store.read() as u:
        t = u.projections.get("task", tid)
    assert t.state == "PENDING" and t.data["kind"] == "VERIFICATION_JOB" and t.data["role"] == "verifier"
    assert t.data["assurance_type"] == "REQUIREMENT_REVIEW" and thaw(t.data["created_by"]) == CONTROLLER
    assert t.data["authorization_basis"]["kind"] == "ASSURANCE_ORDER" and thaw(t.data["requirement_refs"]) == [
        {"id": rid, "version": 1}]
    assert jobs.order_review({"type": "requirement", "id": rid}, rubric_family="derivation_scope",
                             project_id=PRJ) == tid
    assert jobs.order_review({"type": "requirement", "id": rid}, rubric_family="requirement_quality",
                             project_id=PRJ) != tid


def test_review_job_project_from_the_subject_or_refused():
    e = engine()
    jobs = ReviewJobService(e, NOW, BUDGET)
    rid = new_id("req")
    with pytest.raises(Unavailable):                      # subject not stored yet and no project given
        jobs.order_review({"type": "requirement", "id": rid}, rubric_family="derivation_scope")
    e.create("requirement", rid, project_id=PRJ, actor=dict(CONTROLLER), idempotency_key="c", data=k5_requirement())
    tid = jobs.order_review({"type": "requirement", "id": rid}, rubric_family="derivation_scope")
    with e.store.read() as u:
        assert u.projections.get("task", tid).data["project_id"] == PRJ
    with pytest.raises(ValidationError):
        jobs.order_review({"type": "requirement", "id": rid}, rubric_family="anything_goes", project_id=PRJ)


# ------------------------------------------------------------------ T12 producer (B owns the evidence_current_signed guard)
@pytest.fixture(scope="module")
def signing(identity_keys):
    signer = SigningService({k: v for k, v in identity_keys.items() if k != "run-identity"}, trust_policy=TRUST)
    return EvidenceProducer(signer), EvidenceVerifier(TRUST, SignerKeyRegister.from_records(signer.public_keys()),
                                                      security_approvers=[APPROVER])


class Flow:
    """A real implementation task in VERIFYING on the checkpoint control plane (A's engine and scheduler, B's approvals and
    evidence store, C's requirements), verified by D's controller over the isolated executor."""

    def __init__(self, tmp_path, signing, verifier=None):
        producer, bverifier = signing
        self.evidence = IF.Evidence(producer, bverifier, tmp_path)
        self.p = IF.Platform(InMemoryStateStore(), evidence=self.evidence)
        rid, self.task = IF.to_implementation(self.p)
        from tests.dev.test_verify_build_jobs import commit_design
        commit_design(self.p, rid, ("TO-ADD", "TO-MUL"))     # Fverify-02 setup: the committed expected set
        self.p.tick()
        tok = IF.run_task(self.p, self.task)
        self.p.fire("task", self.task, "T06", IF.RUNTIME, token=tok)                 # run completed -> VERIFYING
        self.e, self.prj = self.p.eng, self.p.prj
        self.store = self.evidence.store(self.prj)
        pub = EvidencePublisher(producer, self.store, self.prj, NOW, POLICY, "0.1.0")
        (tmp_path / "work").mkdir(exist_ok=True)
        self.vc = VerificationController(self.e, verifier or VerifierService(DockerExecutor(), TVS.store(),
                                                                             tmp_path / "work"), pub, NOW)

    def verify(self, tmp_path, calc=TVS.GOOD):
        tmp_path = tmp_path / new_id("evt")                       # a fresh repository per attempt
        tmp_path.mkdir()
        repo, sha = TVS.make_repo(tmp_path, calc)
        exp = [{"id": o, "kind": "CRITERION", "ref": c, "mandatory": True, "requires_controller_observation": False}
               for o, c in (("TO-ADD", TVS.C1), ("TO-MUL", TVS.C2))]
        return self.vc.verify_task(self.task, candidate=sha, repo=repo, plan=TVS.plan(task_id=self.task),
                                   builder=TVS.BUILDER, candidate_run="run_a", verifying_run="run_v", expected=exp,
                                   requirement_versions={TVS.REQ: 1}, suite=SUITE)

    def obligation_set(self):
        with self.e.store.read() as u:
            p = u.projections.get("task", self.task)
        return thaw(p.data["obligation_set"]), p


def current(run):
    return CurrentVersions(requirements={TVS.REQ: 1}, source_commit=run.candidate.commit,
                           artifact_digests=frozenset([run.candidate.digest]), suites={SUITE["suite_id"]: SUITE["digest"]},
                           environment_digest=record_digest(dict(run.executor)), policy_bundle_digest=POLICY["digest"])


@needs_grader
@pytest.mark.parametrize("calc,outcome", [(TVS.GOOD, "PASS"), (TVS.GOOD.replace("a * b", "a + b"), "FAIL")])
def test_t12_producer_records_what_b_guard_rechecks(tmp_path, signing, calc, outcome):
    f = Flow(tmp_path, signing)
    run = f.verify(tmp_path, calc)
    obs, proj = f.obligation_set()
    assert obs["by"] == CONTROLLER["id"] and obs["candidate"] == run.candidate.commit and run.outcome == outcome
    with f.e.store.read() as u:          # the record was written by the controller identity
        ev = [x for x in u.events.since(0) if x.subject_id == f.task][-1]
    assert dict(ev.envelope["actor"]) == CONTROLLER
    assert {o["obligation_id"] for o in obs["observed"]} == {"TO-ADD", "TO-MUL"}
    for o in obs["observed"]:            # B's contract: appended first, same outcome, same candidate, CURRENT now
        rec = f.store.get(o["evidence_id"])
        assert rec["result"]["outcome"] == o["outcome"] and rec["subject"]["source_commit"] == obs["candidate"]
        assert rec["observation"]["channel"] == o["channel"] and o["current"] is True
        assert evidence_status(rec, current(run), f.store.revoked_ids()) == "CURRENT"
    v = verification_outcome(obs["expected"], obs["observed"], "IMPLEMENTATION", {"source_commit": obs["candidate"]})
    assert v.outcome == outcome


def test_plan_for_another_task_is_refused(tmp_path, signing):
    f = Flow(tmp_path, signing)
    with pytest.raises(ValidationError):
        f.vc.verify_task(f.task, candidate="a" * 40, repo=tmp_path, plan=TVS.plan(), builder=TVS.BUILDER,
                         candidate_run="r", verifying_run="v", expected=[], requirement_versions={}, suite=SUITE)


# ------------------------------------------------------------------ review A02: stopping a verification job
class BlockingVerifier:
    """Verifier double for the stop protocol only: it runs until the controller's stop signal is set (the real
    verifier's stop checks are tested below with the real VerifierService)."""

    def __init__(self):
        import threading
        self.started = threading.Event()

    def verify(self, *, stop, **_kw):
        import time
        self.started.set()
        while not stop():
            time.sleep(0.01)
        return SimpleNamespace(candidate=SimpleNamespace(commit="a" * 40), gaps=(), outcome="PASS",
                               observations=lambda ids: [])


class NoPublisher:
    def publish(self, *a, **kw):
        raise AssertionError("a stopped job must not publish evidence")


def test_stop_waits_for_the_job_refuses_its_late_result_and_lets_t19_cancel(tmp_path, signing):
    import threading
    bv = BlockingVerifier()
    f = Flow(tmp_path, signing, verifier=bv)
    f.vc.publisher = NoPublisher()
    out = {}

    def job():
        try:
            f.verify(tmp_path)
        except Exception as e:  # noqa: BLE001 - the test inspects what the job raised
            out["exc"] = e
    t = threading.Thread(target=job)
    t.start()
    assert bv.started.wait(10)
    with pytest.raises(PreconditionFailed):
        f.p.fire("task", f.task, "T19", IF.SVC)                                # nothing stopped yet: T19 refused
    rec = f.vc.stop(f.task, wait_s=10)                                         # signal, observe the end, record
    t.join(10)
    assert isinstance(out.get("exc"), Conflict) and "discarded" in str(out["exc"])
    run = f.p.proj("task", f.task).data["current_run_id"]
    assert rec["by"] == CONTROLLER["id"] and rec["run_id"] == run
    p = f.p.proj("task", f.task)
    assert "obligation_set" not in p.data and thaw(p.data["verification_stop"]) == rec
    with f.e.store.read() as u:
        ev = [x for x in u.events.since(0) if x.subject_id == f.task][-1]
    assert dict(ev.envelope["actor"]) == CONTROLLER
    assert f.vc.stop(f.task) == rec                                            # idempotent for the same run
    with pytest.raises(Conflict, match="stopped"):                             # a new attempt for that run: refused
        f.verify(tmp_path)
    f.p.fire("task", f.task, "T19", IF.SVC)                                    # A's run_cancelled accepts D's record
    assert f.p.state("task", f.task) == "CANCELLED" and f.p.state("execution_run", run) == "COMPLETED"
    with pytest.raises(Conflict, match="CANCELLED"):
        f.verify(tmp_path)


def test_a_job_that_does_not_end_is_not_recorded_as_stopped(tmp_path, signing):
    import threading
    gate = threading.Event()

    class Stuck(BlockingVerifier):
        def verify(self, *, stop, **_kw):
            self.started.set()
            gate.wait(10)                                                     # ignores the signal until released
            return super().verify(stop=stop)
    sv = Stuck()
    f = Flow(tmp_path, signing, verifier=sv)
    f.vc.publisher = NoPublisher()
    t = threading.Thread(target=lambda: pytest.raises(Conflict, f.verify, tmp_path))
    t.start()
    assert sv.started.wait(10)
    with pytest.raises(Unavailable):
        f.vc.stop(f.task, wait_s=0.2)
    assert "verification_stop" not in f.p.proj("task", f.task).data
    gate.set()
    t.join(10)
    assert f.vc.stop(f.task, wait_s=10)["run_id"] == f.p.proj("task", f.task).data["current_run_id"]


def test_the_real_verifier_checks_the_stop_signal_before_every_isolated_step(tmp_path):
    from tests.dev.test_verify_service import RecordingExecutor
    repo, sha = TVS.make_repo(tmp_path, TVS.GOOD)
    (tmp_path / "work").mkdir()
    ex = RecordingExecutor()
    svc = VerifierService(ex, TVS.store(), tmp_path / "work")
    with pytest.raises(VerificationStopped):
        svc.verify(repo=repo, commit=sha, plan=TVS.plan(), builder=TVS.BUILDER, candidate_run="a", verifying_run="v",
                   stop=lambda: True)
    assert ex.runs == []
    calls = {"n": 0}

    def after_two():
        calls["n"] += 1
        return calls["n"] > 3                                          # build + first test pass, then stop
    with pytest.raises(VerificationStopped):
        svc.verify(repo=repo, commit=sha, plan=TVS.plan(), builder=TVS.BUILDER, candidate_run="a", verifying_run="v",
                   stop=after_two)
    assert 1 <= len(ex.runs) <= 2
