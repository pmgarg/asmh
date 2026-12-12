"""Verification controller in the task flow: review jobs for C's JobPort and the T12 producer (verifier run -> signed
evidence appended to B's store -> obligation set on the task, as B's evidence_current_signed guard re-reads it).

Real components: A's TransitionEngine, B's signing service, evidence producer, verifier and store, D's VerifierService
on the isolated Docker executor."""
from __future__ import annotations

import pytest

from asmh.core.api import InMemoryStateStore, TransitionEngine, Unavailable, ValidationError, new_id, record_digest, thaw
from asmh.security.api import SignerKeyRegister, SigningService
from asmh.thread.api import CurrentVersions, EvidenceProducer, EvidenceStore, EvidenceVerifier, evidence_status
from asmh.verify.api import EvidencePublisher, ReviewJobService, VerificationController, verification_outcome
from asmh.verify.jobs import CONTROLLER
from asmh.verify.service import DockerExecutor, VerifierService
from tests.dev import test_verify_service as TVS
from tests.dev.test_evidence import APPROVER, TRUST
from tests.dev.test_verify_service import needs_grader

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
    e.create("requirement", rid, project_id=PRJ, actor=dict(CONTROLLER), idempotency_key="c")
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
    def __init__(self, tmp_path, signing):
        producer, verifier = signing
        self.e = engine()
        self.store = EvidenceStore(tmp_path / "ev.db", verifier, project_id=PRJ)
        pub = EvidencePublisher(producer, self.store, PRJ, NOW, POLICY, "0.1.0")
        (tmp_path / "work").mkdir()
        self.vc = VerificationController(self.e, VerifierService(DockerExecutor(), TVS.store(), tmp_path / "work"),
                                         pub, NOW)
        self.task = new_id("tsk")
        self.e.create("task", self.task, project_id=PRJ, actor=dict(CONTROLLER), idempotency_key="c",
                      data={"kind": "IMPLEMENTATION"})

    def verify(self, tmp_path, calc=TVS.GOOD):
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
