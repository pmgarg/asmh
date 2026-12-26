"""E2E-07: a denied protected test whose replacement was accepted orders nothing more: no second rework, no spent bound, no
owner's escalation that keeps a finished project from DONE."""
from __future__ import annotations

from tests.dev import test_integration_flow as IF
from tests.dev.test_test_review_rework import MAX_REWORK, World, _projections, _step


def accept(w: World, handle: str) -> None:
    rid = w.review_of(handle)
    w.p.approvals.grant(rid, IF.REVIEWER, w.p.approvals.record(rid)["binds_digest"])
    assert [a["action"] for a in _step(w) if a["handle"] == handle] == ["BOUND"] and w.s.usable_for_pass(handle)


def denied_then_reworked():
    w = World()
    w.first = w.submit()
    w.deny(w.first)
    (a,) = [a for a in _step(w) if a["action"] == "REWORK_ORDERED"]
    w.end(a["task"])
    w.second = w.submit()
    return w


def test_nothing_is_ordered_or_escalated_once_the_replacement_is_accepted():
    w = denied_then_reworked()
    accept(w, w.second)
    for _ in range(3):                                                  # before the fix: a second rework, then the owner
        (a,) = _step(w)
        assert a["handle"] == w.first and a["action"] == "DENIED" and "answers the denial" in a["reason"]
    assert len(w.rework_tasks()) == 1 and len(w.reworks()) == 1
    assert [x for x in _projections(w.p, "approval") if x.state == "REQUESTED"
            and x.data.get("kind") in ("ESCALATION", "TEST_REVIEW")] == []


def test_a_denied_replacement_still_takes_the_next_slot_and_the_bound_still_escalates():
    w = denied_then_reworked()
    h = w.second
    for attempt in range(2, MAX_REWORK + 2):
        w.deny(h)
        acts = [a for a in _step(w) if a["action"].startswith("REWORK")]
        if attempt <= MAX_REWORK:
            assert [(a["action"], a["attempt"]) for a in acts] == [("REWORK_ORDERED", attempt)]
            w.end(acts[0]["task"])
            h = w.submit()
    assert [a["action"] for a in acts] == ["REWORK_ESCALATED"] and len(w.rework_tasks()) == MAX_REWORK
