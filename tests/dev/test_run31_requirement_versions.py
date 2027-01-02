"""Real-model run 31 (actions run 49726783522): the packaging task sat VERIFYING for ~100 rounds. Since batch 58 the level 2
plan also runs the other criteria of every expected obligation, and one of them belonged to a requirement outside the
task's refs; ``requirement_versions`` came only from those refs, so EvidencePublisher refused ("no current version for
requirement ... (fail closed)") and the worker reported WAITING forever.

Now: the build job binds the current APPROVED version of the requirement of every criterion it adds; a criterion of a
requirement that is not APPROVED is not run (fail closed; the obligation is then undecided and re-verified, then the task
ends with the reason); a verification job the controller itself refuses is recorded and, the second time in a run, ends
the task by T10 with the reason; the failure route names a criterion of another requirement by the version the evidence
bound, and a report it cannot build ends the task by T10 instead of a ROUTE_ERROR repeated every round."""
from __future__ import annotations

import pytest

from asmh.core.api import PolicyDenied, ValidationError, thaw
from asmh.verify.failure_route import _requirement_ref
from asmh.verify.flow import MAX_VERIFY_ERRORS
from tests.dev import test_integration_flow as IF
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from asmh.verify.protected_store import CONTROLLER
from tests.dev import test_verify_isolation as TVI
from tests.dev import test_verify_service as TVS
from tests.dev.test_verify_build_jobs import Build
from tests.dev.test_verify_service import needs_grader


@pytest.fixture
def b(producer, verifier, tmp_path):  # noqa: F811
    x = Build(producer, verifier, tmp_path)
    yield x
    x.evidence.close()


def other_requirement(b, *, approve: bool, key="2"):
    elic = b.p.tasks("ELICITATION")[0]
    t = {**thaw(elic.data), "id": elic.entity_id}
    rid = b.p.req.draft(t, {"title": "Health", "statement": "The service answers GET /health with 200.",
                            "kind": "FUNCTIONAL", "priority": "MANDATORY", "acceptance_criteria": [IF.crit()],
                            "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1"}],
                            "assumption_ids": []}, idempotency_key=f"d{key}")
    if approve:
        assert b.p.req.submit_spec(rid, review=b.p.req.current_review(rid), elicitation_report=None, idempotency_key=f"s{key}") == "PROPOSED"
        IF.quality_review(b.p)              # cp22 F-runtime-02: the human REQUIREMENT_REVIEW of the current set
        b.p.grant(b.p.proj("requirement", rid).data["pending_spec_approval"], IF.OWNER)
        b.p.fire("requirement", rid, "Q02")
        assert b.p.state("requirement", rid) == "APPROVED"
    return rid


def admit_under(b, crit, oid, obligation_criteria, *, requirement):
    rec = TVS.ptest(crit, TVI.BB_TEST, oid)
    rec.update(project_id=b.p.prj, requirement=dict(requirement), mode="BLACK_BOX")
    b.store.admit(CONTROLLER, rec, TVI.BB_TEST, critical=False, approved_criteria=[crit],
                  obligation={"id": oid, "criteria": list(obligation_criteria), "contract": {"polarity": "POSITIVE"}})


def shared_obligation(b, rid2):
    """Run 31's shape: TO-HEALTH covers the task's criterion and one of another requirement; its first protected test is
    filed under the other requirement's criterion, a further one (E2E-04) under the task's own."""
    other = f"{rid2}.AC1"
    b.design([("TO-HEALTH", 2, [b.crit, other])])
    rec_req = {"id": rid2, "version": 1}
    admit_under(b, other, "TO-HEALTH", [b.crit, other], requirement=rec_req)
    admit_under(b, b.crit, "TO-HEALTH", [b.crit, other], requirement={"id": b.rid, "version": 1})
    b.result = {"commit": b.sha, "claims": []}
    return other


@needs_grader
def test_an_added_criterion_of_another_approved_requirement_binds_its_current_version(b):
    rid2 = other_requirement(b, approve=True)
    other = shared_obligation(b, rid2)
    (req,) = b.vc.pending(b.p.prj)
    job = b.jobs()(req)
    assert other in job["plan"].criteria and job["requirement_versions"] == {b.rid: 1, rid2: 1}
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12", act
    obs = thaw(b.p.proj("task", b.task).data["obligation_set"])
    assert obs["requirement_versions"] == {b.rid: 1, rid2: 1}


def test_a_criterion_of_a_requirement_that_is_not_approved_is_never_run(b):
    rid2 = other_requirement(b, approve=False)                       # an ELICITATION draft (run 31)
    other = shared_obligation(b, rid2)
    (req,) = b.vc.pending(b.p.prj)
    # CP23 (CP22-05): before checkpoint 23 the job dropped the draft's criterion and verified the rest of the
    # obligation. The obligation maps a criterion that is not a current APPROVED one, so it has no verification route:
    # the job is refused (the controller's bounded refusal route), and the draft's criterion is still never run
    with pytest.raises(PolicyDenied, match=f"CP22-05.*{other}"):
        b.jobs()(req)


@needs_grader
def test_a_verification_job_the_controller_refuses_ends_the_task_with_the_reason(b):
    b.design()

    def unbound(req):                                                # evidence for a requirement the job has no version of
        return dict(b.jobs()(req), requirement_versions={})
    for n in range(1, MAX_VERIFY_ERRORS):
        (act,) = b.vc.work(b.p.prj, build_job=unbound)
        assert act["action"] == "WAITING" and act["verification_error"] == n and "no current version" in act["reason"]
        assert b.p.state("task", b.task) == "VERIFYING"
    (act,) = b.vc.work(b.p.prj, build_job=unbound)
    assert act["action"] == "T10" and "no current version" in act["reason"], act
    d = thaw(b.p.proj("task", b.task).data)
    assert b.p.state("task", b.task) == "FAILED_TERMINAL" and len(d["verification_errors"]) == MAX_VERIFY_ERRORS
    assert "refused 2 times" in d["verification_refusal"]["reason"]


def test_the_defect_report_names_a_foreign_criterion_by_the_bound_version():
    task = {"requirement_refs": [{"id": "req_A", "version": 3}]}
    assert _requirement_ref(task, "req_A.AC1") == {"id": "req_A", "version": 3}
    assert _requirement_ref(task, "req_B.AC2", {"requirement_versions": {"req_B": 2}}) == {"id": "req_B", "version": 2}
    with pytest.raises(ValidationError):
        _requirement_ref(task, "req_C.AC1", {"requirement_versions": {"req_B": 2}})
