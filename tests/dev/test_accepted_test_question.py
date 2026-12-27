"""CR-0024 amendment 1, clause 2 (V-QBA-03, V-QBA-04): a question left alone is put to the owner. When the spent rework bound's last test was
denied ONLY because a question about it is open, the owner's yes accepts exactly this test with its question recorded, the no is durable as
before. The yes is trusted from the approval entity (a human owner's GRANT, bound to the digest of the words it was asked with); every test here
takes one part of that away and the test stays refused."""
from __future__ import annotations

import pytest

from asmh.core.api import ReadView, record_digest, thaw
from asmh.evals import operator as O
from asmh.sched.api import wait_question
from asmh.verify.api import ANALYSIS_VERSION, accepted_test
from asmh.verify.jobs import CONTROLLER
from asmh.verify.test_jobs import MAX_REWORK, REWORK_RECORD
from tests.dev import test_integration_flow as IF
from tests.dev.test_cp23_fix3_escalations import _asks, _decide, _denied_keys, _patch, _step
from tests.dev.test_test_review_rework import World, _projections
from tests.dev.test_verify_test_jobs import BUDGET

Q = 'capacity: not read, for the review of the test: the field "nr" is not the same in all of them (give it one value)'


def _operator_denies(w, handle, *, questions=(Q,), checks=None):
    rid = w.deny(handle)
    w.p.eng.put_record("operator_decision", rid, {
        "outcome": "DENY", "decided_by": "asmh-eval-operator", "checks": checks or {"vacuity_verified": Q, "test_admitted": ""},
        **({"questions": list(questions)} if questions else {})}, project_id=w.p.prj, actor=dict(O.OPERATOR), idempotency_key=f"od:{rid}")
    return rid


def _asked(**last):
    """The bound is spent and the last denial left only the question; returns (world, the last test, its denied review, the ask)."""
    w = World()
    w.p.cp.protected_store_of = lambda pid: w.pl.stores.get(pid)
    w.jobs = lambda: w.p.cp.protected_test_jobs(BUDGET)
    w.deny(w.submit())
    for i in range(MAX_REWORK):
        (task,) = [a["task"] for a in w.jobs().bind_reviews(w.p.prj) if a["action"] == "REWORK_ORDERED"]
        w.end(task)
        h = w.submit()
        rid = _operator_denies(w, h, **last) if i == MAX_REWORK - 1 else w.deny(h)
    _step(w)
    (ask,) = _asks(w.p, "REQUESTED")
    return w, h, rid, ask


def _facts(w, h):
    f = w.s.review_facts(CONTROLLER, h, purpose="t")
    return {**f, "vacuity": {"version": ANALYSIS_VERSION, "status": "OK", "body_digest": f["body_digest"], "review": [Q]}}


def _accepted(w, h, **over):
    f = {**_facts(w, h), **over}
    with w.p.store.read() as u:
        return O.EvaluationOperator._owner_accepted(u, w.p.prj, f, O.open_test_questions(f))


def _reviews(w):
    return [x.entity_id for x in _projections(w.p, "approval") if x.data.get("kind") == "TEST_REVIEW"]


def _said_yes():
    w, h, rid, ask = _asked()
    _decide(w.p, ask.entity_id, "GRANTED")
    assert [a["action"] for a in _step(w) if a["handle"] == h] == ["TEST_QUESTION_ACCEPTED"]
    return w, h, rid, ask


def test_the_owner_is_asked_about_the_test_its_question_and_what_a_yes_means():
    w, h, _, ask = _asked()
    with w.p.store.read() as u:
        words = wait_question(ReadView(u), ask.data)
    for part in (h, w.crit, Q, "YES accepts exactly this test", "the question stays in the result", "NO ends the work"):
        assert part in words
    assert ask.data["required_role"] == "owner"


def test_the_yes_accepts_this_test_and_orders_no_more_work():
    w, h, rid, ask = _said_yes()
    n = len(w.rework_tasks())
    yes = _accepted(w, h)
    assert yes == {"approval": ask.entity_id, "person": IF.OWNER["id"], "questions": [Q]}
    before = _reviews(w)
    assert [a["action"] for a in _step(w) if a["handle"] == h] == ["REQUESTED_NEW"]     # the same body, reviewed once more
    (new,) = set(_reviews(w)) - set(before)
    assert [a["action"] for a in _step(w) if a["handle"] == h] == ["REQUESTED"] and len(w.rework_tasks()) == n
    w.p.approvals.grant(new, IF.REVIEWER, w.p.approvals.record(new)["binds_digest"])
    assert [a["action"] for a in _step(w) if a["handle"] == h] == ["BOUND"] and w.s.usable_for_pass(h)
    assert _asks(w.p, "REQUESTED") == []


def test_the_no_is_durable_and_accepts_nothing():
    w, h, _, ask = _asked()
    n = len(_reviews(w))
    _decide(w.p, ask.entity_id, "DENIED")
    for _ in range(3):
        assert "REWORK_DENIED" in [a["action"] for a in _step(w)]
    assert len(_denied_keys(w.p)) == 1 and _accepted(w, h) is None and len(_reviews(w)) == n and _asks(w.p, "REQUESTED") == []


def test_a_review_denied_again_after_the_yes_is_a_new_matter_for_the_owner():
    """No loop: the yes is used for one new review; if that one is denied (another question), the owner is asked again, never the author."""
    w, h, _, ask = _said_yes()
    _step(w)
    n = len(w.rework_tasks())
    _operator_denies(w, h, questions=("another question",), checks={"vacuity_verified": "another question"})
    for _ in range(3):
        _step(w)
    (again,) = _asks(w.p, "REQUESTED")
    assert again.entity_id != ask.entity_id and len(w.rework_tasks()) == n


@pytest.mark.parametrize("last", [{"questions": ()}, {"questions": (), "checks": {"vacuity_verified": "VACUOUS"}}])
def test_a_yes_to_a_test_that_failed_a_check_is_another_round_of_work_and_accepts_nothing(last):
    w, h, _, ask = _asked(**last)
    _decide(w.p, ask.entity_id, "GRANTED")
    assert "REWORK_RELEASED" in [a["action"] for a in _step(w)] and _accepted(w, h) is None


def test_questions_beside_no_failed_check_of_the_operator_are_not_read():
    """A record that is no denial of the operator carries no questions, whatever it says."""
    w, h, _, ask = _asked()
    from asmh.verify.test_jobs import open_questions
    rid = "apr_" + "0" * 26
    w.p.eng.put_record("operator_decision", rid, {"outcome": "DENY", "decided_by": "somebody", "checks": {"x": Q}, "questions": [Q]},
                       project_id=w.p.prj, actor=dict(O.OPERATOR), idempotency_key="other")
    with w.p.store.read() as u:
        assert open_questions(ReadView(u), rid) == []


@pytest.mark.parametrize("over", [{"handle": "pt_other"}, {"body_digest": "sha256:" + "0" * 64}, {"requirement": {"id": "x", "version": 1}}])
def test_the_yes_holds_for_exactly_this_test(over):
    w, h, _, _ = _said_yes()
    assert _accepted(w, h, **over) is None


def test_the_yes_holds_for_exactly_these_questions():
    w, h, _, _ = _said_yes()
    f = _facts(w, h)
    assert _accepted(w, h, vacuity={**f["vacuity"], "review": [Q, "one more"]}) is None
    assert _accepted(w, h, analysis={"ok": True, "review": ["values: not read"]}) is None      # a question of the other check


@pytest.mark.parametrize("change", ["words", "older_copy", "state", "agent", "operator_kind", "role", "kind", "other_project", "no_approval", "absent"])
def test_a_yes_that_the_owner_did_not_give_is_none(change):
    """Absent, altered together with its record, of somebody who is no person, revoked, or of another matter."""
    w, h, _, ask = _said_yes()
    (slot,) = [r for r in _projections(w.p, f"record:{REWORK_RECORD}") if r.data.get("status") == "ACCEPTED"]
    d = thaw(slot.data)
    etype = f"record:{REWORK_RECORD}"
    if change == "words":
        d["asked"]["details"]["questions"] = [Q, "one the owner never saw"]
        _patch(w.p, etype, slot.entity_id, asked=d["asked"])
    elif change == "older_copy":                       # a yes of an earlier round of work, which asked nothing about a test
        d["asked"]["details"].pop("questions")
        _patch(w.p, etype, slot.entity_id, asked=d["asked"])
    elif change == "state":
        _patch(w.p, "approval", ask.entity_id, state="REVOKED")
    elif change == "agent":
        _patch(w.p, "approval", ask.entity_id, approver={"id": IF.OWNER["id"], "kind": "agent"})
    elif change == "operator_kind":
        _patch(w.p, "approval", ask.entity_id, approver=dict(O.OPERATOR))
    elif change == "role":
        _patch(w.p, "approval", ask.entity_id, required_role="reviewer")
    elif change == "kind":
        _patch(w.p, "approval", ask.entity_id, kind="REVIEW")
    elif change == "other_project":
        _patch(w.p, "approval", ask.entity_id, project_id="prj_other")
    elif change == "no_approval":
        _patch(w.p, etype, slot.entity_id, accepted="apr_" + "1" * 26)
    else:
        _patch(w.p, etype, slot.entity_id, asked=None)
    with w.p.store.read() as u:
        f = _facts(w, h)
        assert accepted_test(ReadView(u), w.p.prj, h, f["body_digest"], f["requirement"]) is None


def test_the_ask_binds_the_words_the_owner_saw():
    w, h, _, ask = _asked()
    esc = w.p.cp.waits.record(w.p.prj, _denied_key(w))["escalation"]
    from asmh.verify.test_jobs import owner_answer
    assert ask.data["binds"]["artifact_digests"][0] == record_digest(owner_answer(esc)) and esc["details"]["questions"] == [Q]


def _denied_key(w):
    return "test-rework:" + w.reworks()[0]["key"]


# ------------------------------------------------------------------------------------------------ which checks a yes can answer
VAC = {"version": ANALYSIS_VERSION, "body_digest": "sha256:x"}


@pytest.mark.parametrize("facts,want", [
    ({"vacuity": {**VAC, "status": "OK", "review": [Q]}, "analysis": {"ok": True, "review": []}}, ["vacuity_verified"]),
    ({"vacuity": {**VAC, "status": "OK", "review": [Q]}, "analysis": {"ok": True, "review": ["a"]}}, ["test_analysis_passes", "vacuity_verified"]),
    ({"vacuity": {**VAC, "status": "VACUOUS", "review": [Q]}, "analysis": {"ok": True, "review": []}}, []),
    ({"vacuity": {**VAC, "status": "UNAVAILABLE", "review": [Q]}}, []),
    ({"vacuity": {**VAC, "version": "old", "status": "OK", "review": [Q]}}, []),
    ({"vacuity": {**VAC, "status": "OK", "review": None, "capacities": [{"limit": 20}]}}, []),
    ({"analysis": {"ok": False, "review": ["a"], "checks": {}}}, []),
    ({"analysis": {"ok": True, "review": "a"}}, []),
    (None, []), ({}, [])])
def test_a_yes_answers_questions_and_never_a_failed_check(facts, want):
    assert sorted(O.open_test_questions(facts)) == want
