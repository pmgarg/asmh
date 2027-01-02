"""Exit candidate (reviewer's exit-packet decision, FR-SM-07 "shall replan" with a protected test): when the requirement
a protected test is bound to gets a new version (C's new_version is a NEW requirement entity; the old one takes Q04 and
is SUPERSEDED) or is withdrawn, the controller's authoring worker retires that test in the protected store (STALE for
good, never usable or reviewed again) and orders a REPLACEMENT test under the current requirement version (a new order
key), which is admitted and, if critical, human-reviewed like any new test. Before this candidate no production path told
the store about a requirement change: the old test stayed READY against a superseded requirement.

Runs on A's composed Platform (tests/dev/test_verify_test_jobs.Plane) with D's ProtectedTestStore; the requirement
change is the real C new_version / B SPEC approval / Q02 / Q04 path (tests/dev/test_integration_flow.approved_new_version)."""
from __future__ import annotations

import pytest

from asmh.core.api import PolicyDenied, thaw
from asmh.verify.api import protected_test_binds
from asmh.verify.jobs import CONTROLLER
from tests.dev import test_integration_flow as IF
from tests.dev.test_verify_protected_store import ALICE, obligation, ptest, review, store as protected_store
from tests.dev.test_verify_test_jobs import Plane, _jobs, compilation

BODY_V1 = b"def test_approve(client):\n    assert client.post('/expenses/1/approve').status_code == 200\n"
BODY_V2 = b"def test_approve_or_reject(client):\n    assert client.post('/expenses/1/reject').status_code == 200\n"


def _setup(critical: bool):
    pl = Plane()
    c1 = f"{pl.rid}.AC1"
    design = pl.design([("TO-APPROVE", 2, [c1])])
    s = protected_store()
    pl.stores[pl.p.prj] = s
    pl.p.cp.subject_binds["protected_test"] = protected_test_binds(lambda pid: pl.stores.get(pid))
    h = s.admit(CONTROLLER, ptest(criterion=c1, req=pl.rid, body=BODY_V1, oid="TO-APPROVE"), BODY_V1,
                obligation=obligation(criteria=(c1,), oid="TO-APPROVE"), approved_criteria=(c1,), critical=critical)
    if critical:
        s.record_review(CONTROLLER, h, review(h, body=BODY_V1, req=pl.rid))
    assert s.obligation_status(CONTROLLER, purpose="t", obligation_ids=["TO-APPROVE"]) == {"TO-APPROVE": "READY"}
    return pl, s, h, design


def _supersede(pl, design):
    """The owner's change: a new requirement version (new entity), SPEC-approved and APPROVED, the old one SUPERSEDED
    (Q04), and the design record recompiled against the new version's criterion."""
    new = IF.approved_new_version(pl.p, pl.rid)
    pl.p.fire("requirement", pl.rid, "Q04", IF.OWNER)
    assert pl.p.state("requirement", pl.rid) == "SUPERSEDED"
    IF.manual_design(pl.p, compilation(pl.p.prj, new, [("TO-APPROVE", 2, [f"{new}.AC1"])], version=2), rid=design, version=1)
    return new


@pytest.mark.parametrize("critical", [False, True], ids=["non-critical", "critical"])
def test_at_fr_sm_07_a_superseded_requirements_protected_test_is_retired_and_a_replacement_is_ordered(critical):
    """Proves AT-FR-SM-07 for the TEST dependency of a requirement change: the superseded requirement's protected test
    is retired (never usable, never re-reviewed), its obligation reads MISSING and the controller orders exactly one
    replacement authoring job bound to the NEW requirement version; the replacement test is admitted and (critical)
    reviewed against the new version, and only then is the obligation READY again."""
    pl, s, h, design = _setup(critical)
    jobs = _jobs(pl)
    assert [a["action"] for a in jobs.order_missing(pl.p.prj)] == []               # READY: nothing to order
    new = _supersede(pl, design)
    acts = jobs.order_missing(pl.p.prj)
    assert [(a["action"], a.get("handle"), a.get("requirement")) for a in acts if a["action"] == "RETIRED"] == [
        ("RETIRED", h, pl.rid)]  # AT-FR-SM-07: NEGATIVE superseded-requirements-protected-test-is-retired
    assert not s.usable_for_pass(h) and s.status(h) == "STALE"
    (order,) = [a for a in acts if a["action"] == "ORDERED"]
    (t,) = [t for t in pl.authoring_tasks() if t.entity_id == order["task"]]
    d = thaw(t.data)
    assert d["requirement_refs"] == [{"id": new, "version": 2}] and d["test_order"]["criteria"] == [f"{new}.AC1"]  # AT-FR-SM-07: POSITIVE replacement-test-is-ordered-under-the-new-requirement-version
    again = jobs.order_missing(pl.p.prj)                                            # idempotent: no second order
    assert [a["action"] for a in again] == ["JOB_OPEN"] and not [a for a in again if a["action"] == "RETIRED"]
    # the replacement test, authored under the new version, decides the obligation once admitted (and reviewed)
    c2 = f"{new}.AC1"
    t2 = ptest(criterion=c2, req=new, body=BODY_V2, oid="TO-APPROVE")
    t2["requirement"]["version"] = 2
    h2 = s.admit(CONTROLLER, t2, BODY_V2, obligation=obligation(criteria=(c2,), oid="TO-APPROVE"),
                 approved_criteria=(c2,), critical=critical)
    if critical:
        assert s.obligation_status(CONTROLLER, purpose="t", obligation_ids=["TO-APPROVE"]) == {
            "TO-APPROVE": "AWAITING_TEST_REVIEW"}
        assert [i["handle"] for i in s.awaiting_review(CONTROLLER, purpose="t")] == [h2]     # never the retired one
        s.record_review(CONTROLLER, h2, review(h2, body=BODY_V2, req=new, version=2))
    assert s.obligation_status(CONTROLLER, purpose="t", obligation_ids=["TO-APPROVE"]) == {"TO-APPROVE": "READY"}
    assert s.usable_for_pass(h2) and not s.usable_for_pass(h)


def test_a_retired_critical_test_is_never_reviewed_again():
    """AT-FR-SM-07 (TEST dependency): a superseded requirement's critical test is not re-reviewable: bind_reviews never asks for it, and a GRANTED
    review bound to it is refused by the store (its replacement is reviewed instead)."""
    pl, s, h, design = _setup(critical=True)
    _supersede(pl, design)
    jobs = _jobs(pl)
    assert jobs.bind_reviews(pl.p.prj) == []                     # retired first: nothing awaits review
    assert s.awaiting_review(CONTROLLER, purpose="t") == []
    with pytest.raises(PolicyDenied, match="retired"):  # AT-FR-SM-07: NEGATIVE retired-test-review-refused
        s.record_review(CONTROLLER, h, review(h, body=BODY_V1, req=pl.rid, version=1))
    assert not s.usable_for_pass(h)
    with pytest.raises(PolicyDenied):
        s.requirement_superseded(ALICE, pl.rid)                  # controller only


def test_an_unchanged_requirement_keeps_its_test():
    """Only SUPERSEDED or WITHDRAWN requirements retire tests: an approved requirement's test stays READY."""
    pl, s, h, _design = _setup(critical=False)
    jobs = _jobs(pl)
    assert jobs.retire_superseded(pl.p.prj) == [] and s.usable_for_pass(h)
