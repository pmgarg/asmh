"""build_jobs: the build_job port of VerificationController.work (C13.2, K2 T12) on A's composed control plane.

An IMPLEMENTATION task in VERIFYING is verified end to end by one worker turn: the candidate is the commit of the task's
current run result, expected obligations are the CURRENT design compilation's obligations covering the task's criteria, the
plan's build and test interface come from the controller's product configuration, the protected black-box test runs against
the candidate in the isolated Docker executor, evidence is signed into B's store, the obligation set recorded and T12 fired
as the controller; the composed guards let it succeed. Missing inputs leave the request WAITING with nothing recorded."""
from __future__ import annotations

import pytest

from asmh.core.api import InMemoryStateStore, new_id, thaw
from asmh.verify.api import EvidencePublisher, ProtectedTestStore, build_jobs, verification_versions
from asmh.verify.build_jobs import claims_of
from asmh.verify.protected_store import CONTROLLER
from asmh.verify.service import DockerExecutor, VerifierService
from tests.dev import test_integration_flow as IF
from tests.dev import test_verify_isolation as TVI
from tests.dev import test_verify_service as TVS
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_service import needs_grader
from tests.dev.test_verify_test_jobs import compilation

POLICY = {"version": "1.0.0-phase1.1", "digest": "sha256:" + "5" * 64}
PRODUCT = {"build_command": ("python", "-m", "compileall", "-q", "."), "service_command": ("python", "-I", "/ws/server.py"),
           "service_port": 8080, "timeout_s": 60}


class Build:
    def __init__(self, producer, verifier, tmp_path):  # noqa: F811
        self.evidence = IF.Evidence(producer, verifier, tmp_path)
        self.evidence.versions = lambda pid, task_data: self.versions(pid, task_data)   # composed below
        self.p = IF.Platform(InMemoryStateStore(), evidence=self.evidence)
        self.rid, self.task = IF.to_implementation(self.p)
        self.crit = f"{self.rid}.AC1"
        self.p.tick()
        tok = IF.run_task(self.p, self.task)
        self.p.fire("task", self.task, "T06", IF.RUNTIME, token=tok)
        self.store = ProtectedTestStore(self.p.prj, lambda: "2026-12-13T10:00:00Z")
        rec = TVS.ptest(self.crit, TVI.BB_TEST, "TO-ADD")
        rec.update(project_id=self.p.prj, requirement={"id": self.rid, "version": 1}, mode="BLACK_BOX")
        self.store.admit(CONTROLLER, rec, TVI.BB_TEST, critical=False, approved_criteria=[self.crit],
                         obligation={"id": "TO-ADD", "criteria": [self.crit], "contract": {"polarity": "POSITIVE"}})
        (tmp_path / "work").mkdir(exist_ok=True)
        self.verifier = VerifierService(DockerExecutor(), self.store, tmp_path / "work")
        pub = EvidencePublisher(producer, self.evidence.store(self.p.prj), self.p.prj, self.p.clock.iso, POLICY, "0.1.0")
        self.vc = self.p.cp.verification(self.verifier, pub)
        self.p.clock.advance(days=30)                              # outbox rows are stamped with wall time
        self.p.cp.dispatcher.drain()                               # verification.enqueue -> the controller's request
        self.repo, self.sha = TVS.make_repo(tmp_path, TVS.GOOD, {"server.py": TVI.SERVER % {"probes": [], "skew": 0}})
        self.result = {"commit": self.sha, "claims": [f"{self.crit}: a manager can approve a pending expense"]}

        # B's current_versions_of from committed state: what the controller's job recorded + requirements + store now
        # (checkpoint 23 Fverify-03 setup: the live environment is a required port: this fixture's Docker executor's
        # identity read now, never the job's recorded digest)
        from asmh.core.api import record_digest
        self.versions = verification_versions(self.p.eng, lambda pid: self.store if pid == self.p.prj else None,
                                              policy_digest_of=lambda pid: POLICY["digest"],
                                              environment_digest_of=self.versions_env)

    def versions_env(self):
        from asmh.core.api import record_digest
        return record_digest(self.verifier.executor.identity())

    def design(self, obligations=None):
        obligations = obligations or [("TO-ADD", 2, [self.crit])]
        self.approve_criteria({c for _o, _t, cs in obligations for c in cs})
        c = compilation(self.p.prj, self.rid, obligations)
        # CP23 (CP22-05) setup: a design pins every APPROVED requirement version (as P07's requirement_version_problems
        # requires); task and system verification now refuse an obligation whose criterion is not current under it
        from asmh.core.api import ReadView
        from asmh.sched import design_stage as DS
        with self.p.store.read() as u:
            c["requirement_versions"] = [{"id": k, "version": v} for k, v in
                                         sorted(DS.approved_requirement_versions(ReadView(u), self.p.prj).items())]
        IF.manual_design(self.p, c, review=False)

    def approve_criteria(self, ids):
        """CP23 (CP22-05) setup: a criterion of the task's own requirement that a fixture obligation covers is an
        approved criterion of it, with given/when/then (routing refuses an unknown criterion)."""
        from dataclasses import replace
        own = sorted(c for c in ids if c.startswith(f"{self.rid}."))
        with self.p.store.transaction() as u:
            pr = u.projections.get("requirement", self.rid)
            d = thaw(pr.data)
            have = {a.get("id") for a in d.get("acceptance_criteria") or ()}
            add = [dict(IF.crit(), id=c) for c in own if c not in have]
            if add:
                d["acceptance_criteria"] = [*(d.get("acceptance_criteria") or ()), *add]
                d["criteria"] = sorted({*(d.get("criteria") or ()), *(a["id"] for a in add)})
                u.projections.put(replace(pr, data=d))

    def jobs(self, **over):
        kw = dict(repo_of=lambda d: self.repo, product_of=lambda pid: PRODUCT,
                  protected_store_of=lambda pid: self.store if pid == self.p.prj else None,
                  run_result_of=lambda view, d, run_id: self.result if run_id == d.get("current_run_id") else None)
        kw.update(over)
        return build_jobs(self.p.eng, **kw)


def commit_design(p, rid, obligation_ids):
    """Checkpoint 23 Fverify-02 setup: verify_task verifies the expected obligation set derived from committed state
    (the task's criteria under the CURRENT design), never a caller's list. A fixture that verifies obligations
    ``obligation_ids`` commits the design that expects exactly them (tier 2, covering the task's criterion)."""
    from asmh.core.api import ReadView
    from asmh.sched import design_stage as DS
    c = compilation(p.prj, rid, [(o, 2, [f"{rid}.AC1"]) for o in obligation_ids])
    with p.store.read() as u:
        c["requirement_versions"] = [{"id": k, "version": v} for k, v in
                                     sorted(DS.approved_requirement_versions(ReadView(u), p.prj).items())]
    IF.manual_design(p, c, review=False)


@pytest.fixture
def b(producer, verifier, tmp_path):  # noqa: F811
    x = Build(producer, verifier, tmp_path)
    yield x
    x.evidence.close()


def test_claims_name_the_criterion_they_claim():
    c = "req_01J00000000000000000000001.AC1"
    assert claims_of({"claims": [f"{c} passes", "all tests pass", f"{c} and {c[:-1]}2"]}, (c, c[:-1] + "2")) == (
        {"text": f"{c} passes", "criterion": c}, {"text": "all tests pass", "criterion": None},
        {"text": f"{c} and {c[:-1]}2", "criterion": None})


@needs_grader
def test_one_worker_turn_verifies_the_build_task_end_to_end_and_t12_succeeds(b):
    b.design()
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12" and act["run_outcome"] == "PASS", act
    assert b.p.state("task", b.task) == "SUCCEEDED"
    obs = thaw(b.p.proj("task", b.task).data["obligation_set"])
    assert obs["candidate"] == b.sha and [e["id"] for e in obs["expected"]] == ["TO-ADD"]
    assert obs["expected"][0]["requires_controller_observation"] and not obs["gaps"]
    assert {o["channel"] for o in obs["observed"]} == {"CONTROLLER_OBSERVED"} and all(o["current"] for o in obs["observed"])
    job = thaw(b.p.proj("task", b.task).data["verification_job"])
    assert job["candidate"] == b.sha and job["run_id"] == b.p.proj("task", b.task).data["current_run_id"]
    assert b.vc.pending(b.p.prj) == []
    cur = b.versions(b.p.prj, b.p.proj("task", b.task).data)
    assert cur.source_commit == b.sha and job["candidate_digest"] in cur.artifact_digests
    assert cur.environment_digest == job["environment_digest"] and cur.requirements == {b.rid: 1}
    assert cur.suites == {"protected": b.store.suite_digest()} == {job["suite"]["suite_id"]: job["suite"]["digest"]}


@needs_grader
def test_a_changed_protected_suite_makes_the_recorded_evidence_stale_for_t12(b):
    b.design()
    (req,) = b.vc.pending(b.p.prj)
    b.vc.verify_task(b.task, **b.jobs()(req))
    rec = TVS.ptest(b.crit, b"def test_more():\n    assert True\n", "TO-ADD")
    rec.update(project_id=b.p.prj, requirement={"id": b.rid, "version": 1})
    b.store.admit(CONTROLLER, rec, b"def test_more():\n    assert True\n", critical=False, approved_criteria=[b.crit],
                  obligation={"id": "TO-ADD", "criteria": [b.crit], "contract": {"polarity": "POSITIVE"}})
    act = b.vc.complete(b.task)                                   # the suite in force is not the one the run used
    assert act["action"] == "T12_REFUSED" and b.p.state("task", b.task) == "VERIFYING"


def test_versions_name_no_candidate_for_a_job_of_another_run(b):
    d = dict(thaw(b.p.proj("task", b.task).data))
    d["verification_job"] = {"by": "asmh-verification-controller", "run_id": "run_01J00000000000000000000009",
                             "candidate": "a" * 40, "candidate_digest": "sha256:" + "1" * 64}
    cur = b.versions(b.p.prj, d)
    assert cur.source_commit is None and cur.artifact_digests == frozenset()
    # checkpoint 23 Fverify-03: the environment is the live one (required port), never any job's recorded digest; the
    # old assertion (None for another run's job) tested the removed record fallback
    assert cur.environment_digest == b.versions_env() and "environment_digest" not in d["verification_job"]
    assert cur.policy_bundle_digest == POLICY["digest"]


@needs_grader
def test_an_unsupported_claim_is_a_gap_and_t12_is_refused(b):
    b.design()
    b.result = dict(b.result, claims=["everything works"])
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12_REFUSED" and any("no_unresolved_gap" in f for f in act["failed"]), act
    # run 19 (D cp31): a refusal that is no failure of the candidate escalates by T10, never stays VERIFYING
    assert act["route"]["action"] == "T10" and b.p.state("task", b.task) == "FAILED_TERMINAL"


def test_missing_inputs_leave_the_request_waiting_with_nothing_recorded(b):
    def waiting(**over):
        (act,) = b.vc.work(b.p.prj, build_job=b.jobs(**over))
        assert act["action"] == "WAITING" and b.p.proj("task", b.task).data.get("obligation_set") is None
    bad = compilation(b.p.prj, b.rid, [("TO-ADD", 2, [b.crit])])
    del bad["artifact_type"]                                                       # the current design record is not K5
    IF.manual_design(b.p, bad, review=False)
    waiting()                                                                      # -> no compilation: nothing to verify
    b.design()
    waiting(run_result_of=lambda view, d, run_id: None)                            # no run result
    waiting(run_result_of=lambda view, d, run_id: {"claims": []})                  # a result without a commit
    waiting(repo_of=lambda d: None)
    waiting(product_of=lambda pid: None)
    waiting(product_of=lambda pid: {"service_command": ["x"]})                      # no build command
    waiting(protected_store_of=lambda pid: None)


def test_the_job_is_derived_from_committed_state(b):
    b.design([("TO-ADD", 2, [b.crit]), ("TO-UNIT", 1, [b.crit]), ("TO-OTHER", 2, ["req_01J00000000000000000000077.AC1"])])
    (req,) = b.vc.pending(b.p.prj)
    kw = b.jobs()(req)
    d = thaw(b.p.proj("task", b.task).data)
    assert kw["candidate"] == b.sha and kw["candidate_run"] == d["current_run_id"] != kw["verifying_run"]
    assert kw["verifying_run"].startswith("run_") and kw["builder"] == {"id": "builder", "kind": "agent_role"}
    assert [(e["id"], e["requires_controller_observation"]) for e in kw["expected"]] == [("TO-ADD", True), ("TO-UNIT", False)]
    assert kw["requirement_versions"] == {b.rid: 1} and kw["suite"] == {"suite_id": "protected", "digest": b.store.suite_digest()}
    p = kw["plan"]
    assert p.task_id == b.task and p.criteria == (b.crit,) and p.service_command == PRODUCT["service_command"]
    assert p.claims == ({"text": b.result["claims"][0], "criterion": b.crit},)
    assert b.jobs()({"subject": {"machine": "task", "id": new_id("tsk")}}) is None
