"""D's owner committers for A's C02.9 proposal pipeline (asmh.verify.proposals.proposal_committers)."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from asmh.core.api import NotFound, PolicyDenied, ValidationError, bytes_digest
from asmh.verify.api import proposal_committers
from tests.dev import test_verify_protected_store as PS
from tests.dev.test_integration_controller import A, World
from tests.dev.test_verify_service import needs_grader

TA_TASK = {"id": "tsk_01J00000000000000000000005", "project_id": PS.PROJECT, "kind": "VERIFICATION_JOB",
           "assurance_type": "TEST_AUTHORING", "role": "test_author", "state": "RUNNING"}


def ctx(body, task=TA_TASK, outputs=None):
    return SimpleNamespace(proposal={"kind": "x"}, run=SimpleNamespace(outputs=outputs or {}), task=dict(task),
                           body=body, idempotency_key="k")


class Ports:
    def __init__(self, critical=False):
        self.store = PS.store()
        self.reviews = []
        self.critical = critical

    def committers(self, **over):
        kw = dict(protected_store_of=lambda pid: self.store if pid == PS.PROJECT else None,
                  # tier 1: these tests submit IN_PROCESS tests (a tier 2 obligation needs a BLACK_BOX test, run 26)
                  obligation_of=lambda pid, oid: dict(PS.obligation(), tier=1) if oid == "TO-SUBMIT" else None,
                  approved_criteria_of=lambda pid: [PS.CRIT, PS.CRIT2, PS.CRIT_B],
                  critical_of=lambda pid, req: self.critical,
                  test_body_of=lambda c, digest: c.run.outputs.get(digest),
                  request_test_review=lambda pid, h, test, task: self.reviews.append((h, task["id"])) or "apr_x")
        kw.update(over)
        return proposal_committers(**kw)


def submit(ports, test=None, body=PS.BODY, task=TA_TASK, **over):
    c = ports.committers(**over)["protected_test.submit"]
    t = test or PS.ptest()
    return c(ctx({"test": t}, task=task, outputs={bytes_digest(body): body}))


def test_protected_test_submit_admits_into_the_staging_store_through_sr15():
    p = Ports()
    out = submit(p)
    assert out["entity"] == "protected_test" and out["version"] == 1
    h = p.store.handle_of(out["id"])                                # the ack names a K5 id; the store maps it to the handle
    assert p.store.status(h) == "ACCEPTED" and p.store.usable_for_pass(h) and p.reviews == []
    assert [r.action for r in p.store.access_log()][-1] == "admit"


def test_a_critical_test_stays_proposed_and_requests_a_test_review():
    p = Ports(critical=True)
    out = submit(p)
    h = p.store.handle_of(out["id"])
    assert p.store.status(h) == "PROPOSED" and p.reviews == [(h, TA_TASK["id"])]


@pytest.mark.parametrize("case", ["builder", "wrong_assurance", "unknown_obligation", "no_body", "body_mismatch",
                                  "other_project", "no_store", "sr15"])
def test_protected_test_submit_refusals(case):
    p = Ports()
    kw = {}
    test, body, task = PS.ptest(), PS.BODY, TA_TASK
    if case == "builder":
        task = {**TA_TASK, "kind": "IMPLEMENTATION", "role": "builder"}
    elif case == "wrong_assurance":
        task = {**TA_TASK, "assurance_type": "REQUIREMENT_REVIEW"}
    elif case == "unknown_obligation":
        test = PS.ptest(oid="TO-OTHER")
    elif case == "no_body":
        kw["test_body_of"] = lambda c, d: None
    elif case == "body_mismatch":
        kw["test_body_of"] = lambda c, d: b"something else\n"
    elif case == "other_project":
        test = {**PS.ptest(), "project_id": "prj_01J00000000000000000000009"}
    elif case == "no_store":
        kw["protected_store_of"] = lambda pid: None
    elif case == "sr15":
        test = PS.ptest(criterion=PS.CRIT_B)                   # criterion outside the obligation
    with pytest.raises((PolicyDenied, ValidationError, NotFound)):
        submit(p, test=test, body=body, task=task, **kw)
    assert not [r for r in p.store.access_log() if r.action == "admit" and r.allowed] or case == "sr15"


def test_a_test_filed_under_another_criterion_than_the_ordered_one_is_refused_and_named():
    """V-PB-02 (E2E-04): accepted, it left the ordered criterion without a test, and the run stalled."""
    p = Ports()
    ordered = {**TA_TASK, "test_order": {"obligation_id": "TO-SUBMIT", "criteria": [PS.CRIT2]}}
    with pytest.raises(PolicyDenied, match=f"ordered for {PS.CRIT2}, and the test is filed under {PS.CRIT}: set test.criterion"):
        submit(p, task=ordered)
    assert submit(p, test=PS.ptest(criterion=PS.CRIT2), task=ordered)["entity"] == "protected_test"
    assert submit(Ports(), task={**TA_TASK, "test_order": {"criteria": [PS.CRIT, PS.CRIT2]}})["entity"] == "protected_test"


def test_a_kind_with_a_missing_port_has_no_committer():
    assert set(proposal_committers()) == set()
    p = Ports()
    assert set(p.committers()) == {"protected_test.submit"}
    assert "protected_test.submit" not in p.committers(test_body_of=None)


@needs_grader
def test_merge_request_records_awaiting_verification_through_the_integration_controller(tmp_path):
    w = World(tmp_path)
    c = proposal_committers(integration_of=lambda pid: w.ctl if pid == "prj_01J00000000000000000000001" else None)
    ca = w.repo.commit("a", A)
    task = {"id": "tsk_01J00000000000000000000006", "project_id": "prj_01J00000000000000000000001",
            "kind": "IMPLEMENTATION", "role": "builder", "state": "VERIFYING"}
    out = c["merge.request"](ctx({"source_branch": "a", "target_branch": "main", "commit": ca}, task=task))
    assert out["entity"] == "record:merge_request" and w.ctl.requests[out["id"]].status == "AWAITING_VERIFICATION"
    assert w.ctl.requests[out["id"]].task == task["id"] and out["version"] >= 1
    _ack(out)                                                        # a K5 id: the ack validates
    with pytest.raises(ValidationError):
        c["merge.request"](ctx({"source_branch": "a", "target_branch": "nope", "commit": ca}, task=task))
    with pytest.raises(NotFound):
        c["merge.request"](ctx({"source_branch": "a", "target_branch": "main", "commit": ca},
                               task={**task, "project_id": "prj_01J00000000000000000000009"}))


def test_rubric_score_submit_needs_a_verification_job_and_its_judge_job():
    c = proposal_committers(scorer_of=lambda pid: object(), judge_job_of=lambda t: None)
    with pytest.raises(PolicyDenied):
        c["rubric_score.submit"](ctx({"score": {}}, task={**TA_TASK, "kind": "IMPLEMENTATION"}))
    with pytest.raises(NotFound):
        c["rubric_score.submit"](ctx({"score": {}}))


def _ack(committed):
    from asmh.schemas import k5
    ack = {"proposal_id": "prp_01J00000000000000000000001", "status": "ACCEPTED", "committed": dict(committed)}
    k5().validate("runtime/proposal-ack.schema.json", ack)
    return ack


def test_every_committed_reference_is_a_k5_id_so_the_ack_validates(tmp_path):
    """C's sink validates the pipeline's answer as a K5 runtime/proposal-ack: committed.id must be a K5 id."""
    p = Ports(critical=True)
    out = submit(p)
    assert _ack(out)["committed"]["id"].startswith("art_")
    assert submit(Ports(), test=PS.ptest()) == submit(Ports(), test=PS.ptest())          # stable reference per test
