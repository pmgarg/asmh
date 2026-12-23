"""Checkpoint 30 wave 2, owner decision 10 (approved 2026-12-23; FR-VR-17 phase 1 rubric part; FR-RQ-11; LLD C10.1):
the derivation_scope rubric is four mandatory yes/no items, all must pass:
  RB-FROM-PARENT  comes from the parent requirement;   RB-ADDS-NOTHING adds nothing new;
  RB-KEEPS-VALUES keeps every value and limit;         RB-TESTABLE     can be tested.
(asmh.req.derivation_scope). A derived requirement failing ANY item is refused as a derived requirement: no scope
review is ordered, no review (LLM judge score or human decision) can confirm it within scope, Q06 never approves it;
only the frozen SR-14 path remains (Q01 + the owner's SPEC approval as a requirement in its own right). Deterministic
checks come first and decide; the LLM judgement (the derivation_scope review job's rubric score) is advisory only. No
model is called in these tests. The release-bound part of FR-VR-17 ("fails the gate" of a release) is deferred to
phase 4 (owner decision 2, recorded by worker D1); this file proves the phase 1 rubric part.

TRUST ANCHOR: the four items are recomputed from the COMMITTED child requirement (its criteria and criterion trace,
written by C's RequirementsService at derive) and the COMMITTED parent version, at derive, at record_scope_review and
in Q06's guard `derivation_within_parent_scope` (in the transition's own transaction). No stored verdict is trusted.
Probes: ABSENT (the stored check removed: Q06 recomputes and still refuses), EMPTY (no criteria / no cited parent
criterion: RB-FROM-PARENT fails), OLDER COPY (a stored passing check from before the content changed: recomputed),
ALTERED TOGETHER WITH ITS METADATA (adds_behaviour, scope_review.within_scope and the stored check all rewritten to
pass: Q06 still refuses), ALTERNATE PATH (a human PASS through record_scope_review; a direct engine Q06)."""
from __future__ import annotations

import dataclasses

import pytest

from asmh.core.api import Command, PreconditionFailed, freeze, thaw
from asmh.req import derivation_scope as DS
from asmh.schemas import k5
from tests.dev.test_integration_flow import OWNER, SVC, Platform, crit
from tests.dev.test_integration_flow import store  # noqa: F401 (memory/sqlite store fixture)
from tests.dev.test_requirements_composed import body, design_task

PARENT_CRIT = crit()          # given "a manager with a pending expense of 120 EUR" ... then "APPROVED and an audit entry"


def _derive(p, parent, task, child_crit, key, parent_criteria=None):
    pc = thaw(p.proj("requirement", parent).data["criteria"])
    b = dict(body(parent, [pc[0]] if parent_criteria is None else parent_criteria), title=f"Approve API {key}")
    b["acceptance_criteria"] = [dict(child_crit, parent_criteria=pc[:1] if parent_criteria is None else parent_criteria)]
    return p.req.derive(task, b, idempotency_key=f"derive-{key}")


def _q06(p, rid):
    cur = p.proj("requirement", rid)
    return p.eng.transition(Command("requirement", rid, "Q06", cur.version, SVC, f"q06-{cur.version}", p.prj))


def _plant(p, rid, patch):
    """Write a requirement's data straight into the store, past the engine (ALTERED probe)."""
    cur = p.proj("requirement", rid)
    with p.eng.store.transaction() as u:
        u.projections.put(dataclasses.replace(cur, data=freeze({**thaw(cur.data), **patch})), expected_version=cur.version)


FAILING = {
    "RB-ADDS-NOTHING": dict(PARENT_CRIT, then="the expense status is APPROVED and an audit entry is recorded "
                                              "and an EMAIL is sent within 5 minutes"),
    "RB-KEEPS-VALUES": dict(PARENT_CRIT, given="a manager with a pending expense"),
    "RB-TESTABLE": dict(PARENT_CRIT, then="the expense status is APPROVED and an audit entry is recorded in a "
                                          "user-friendly way"),
}


def test_the_owner_rubric_is_four_mandatory_yes_no_items():
    """Decision 10: exactly the four questions, each mandatory, in the K5 VerificationRubric shape for the advisory
    LLM review (the judge configuration is the composition's)."""
    assert [q for _, q in DS.ITEMS] == ["Does it come from the original requirement?", "Does it add nothing new?",
                                        "Does it keep every value and limit?", "Can it be tested?"]
    r = DS.rubric(project_id="prj_01J00000000000000000000001", rubric_id="rb-derivation-scope",
                  requirement_versions=[{"id": "req_01J00000000000000000000001", "version": 1}],
                  judge={"model": {"provider": "anthropic", "model_id": "claude-opus-5-5", "model_version": "1"},
                         "prompt_digest": "sha256:" + "a" * 64,
                         "calibration_report": {"artifact_id": "art_01J00000000000000000000001",
                                                "digest": "sha256:" + "b" * 64}},
                  created_at="2026-12-23T00:00:00Z", produced_by=OWNER)
    assert not k5().issues("artifacts/verification-rubric.schema.json", r)
    assert [i["id"] for i in r["items"]] == list(DS.ITEM_IDS) and all(i["mandatory"] for i in r["items"])


def test_at_fr_vr_17_a_derived_requirement_passing_all_four_items_goes_to_its_scope_review(store):  # noqa: F811
    """POSITIVE: a split that cites its parent criterion, adds and drops no value and is testable passes all four
    items deterministically; only then is the (advisory) derivation_scope review ordered."""
    p = Platform(store)
    parent, task = design_task(p)
    child = _derive(p, parent, task, PARENT_CRIT, "ok")
    c = thaw(p.proj("requirement", child).data)
    assert c["derivation_scope"]["passed"] is True and [i["passed"] for i in c["derivation_scope"]["items"]] == [True] * 4  # AT-FR-VR-17: POSITIVE derivation-scope-four-items-pass
    assert c["needs_spec_approval"] is False and c.get("scope_job")
    assert p.jobs.ordered[-1] == ({"type": "requirement", "id": child}, "derivation_scope")


@pytest.mark.parametrize("item", sorted(FAILING))
def test_at_fr_vr_17_a_derived_requirement_failing_one_item_is_refused(store, item):  # noqa: F811
    """NEGATIVE, one failing mandatory item each (the other three pass or fail as the text implies): the child is
    refused as a derived requirement: the failing item is recorded with its reason, no scope review is ordered (no LLM
    judgement is asked), it needs Q01 + a SPEC approval, and Q06 is refused. Failing before (decision 10): the child
    got a scope review and Q06 could approve it on a human PASS."""
    p = Platform(store)
    parent, task = design_task(p)
    n = len(p.jobs.ordered)
    child = _derive(p, parent, task, FAILING[item], item.lower())
    c = thaw(p.proj("requirement", child).data)
    assert c["needs_spec_approval"] is True and not c.get("scope_job") and len(p.jobs.ordered) == n  # AT-FR-VR-17: NEGATIVE derivation-scope-failed-item-refused
    failed = {i["id"] for i in c["derivation_scope"]["items"] if not i["passed"]}
    assert item in failed and c["derivation_scope"]["passed"] is False and c["derived_from"]["adds_behaviour"] is True
    with pytest.raises(PreconditionFailed):
        _q06(p, child)
    assert p.state("requirement", child) == "DRAFT"


def test_vr17_a_child_citing_no_parent_criterion_fails_rb_from_parent(store):  # noqa: F811
    """EMPTY: no cited parent criterion (or one of another requirement) fails RB-FROM-PARENT (and so the value items)."""
    p = Platform(store)
    parent, task = design_task(p)
    child = _derive(p, parent, task, PARENT_CRIT, "orphan", parent_criteria=[])
    c = thaw(p.proj("requirement", child).data)
    assert not c["derivation_scope"]["items"][0]["passed"] and c["needs_spec_approval"] is True  # AT-FR-VR-17: NEGATIVE derivation-scope-from-parent-item-refused
    other = _derive(p, parent, task, PARENT_CRIT, "foreign", parent_criteria=["req_01J00000000000000000000099.AC1"])
    assert thaw(p.proj("requirement", other).data)["derivation_scope"]["items"][0]["passed"] is False


def test_at_fr_vr_17_no_review_can_pass_a_failed_item_and_q06_recomputes(store):  # noqa: F811
    """The LLM/human review is advisory: a human PASS recorded through record_scope_review (ALTERNATE PATH) does not
    put a child that fails an item within scope; and Q06's guard recomputes the four items from the committed child and
    parent, so a store rewritten to pass (adds_behaviour False, within_scope True, the stored check passing or absent:
    ALTERED WITH ITS METADATA, ABSENT, OLDER COPY) is still refused. Failing before: the human PASS approved the child
    (Q06 fired in record_scope_review)."""
    p = Platform(store)
    parent, task = design_task(p)
    child = _derive(p, parent, task, FAILING["RB-KEEPS-VALUES"], "advisory")
    state = p.req.record_scope_review(child, verdict="PASS", review_ref="rubric-score-1", calibrated=False,
                                      decided_by=OWNER, idempotency_key="sr-1")
    c = thaw(p.proj("requirement", child).data)
    assert state == "DRAFT" and c["scope_review"]["within_scope"] is False  # AT-FR-VR-17: NEGATIVE human-pass-cannot-override-failed-item
    passing = {"decision": DS.DECISION, "passed": True,
               "items": [{"id": i, "question": q, "passed": True, "reasons": []} for i, q in DS.ITEMS]}
    for stored in (passing, None):
        _plant(p, child, {"derived_from": {**c["derived_from"], "adds_behaviour": False}, "needs_spec_approval": False,
                          "scope_review": {**c["scope_review"], "within_scope": True}, "derivation_scope": stored})
        with pytest.raises(PreconditionFailed):
            _q06(p, child)
    assert p.state("requirement", child) == "DRAFT"


def test_vr17_a_passing_child_is_approved_by_a_human_pass_of_its_review(store):  # noqa: F811
    """The other half: a child passing all four items is confirmed within scope by the (advisory, here human) review and
    Q06 approves it; the recomputation at Q06 passes on the committed records."""
    p = Platform(store)
    parent, task = design_task(p)
    child = _derive(p, parent, task, PARENT_CRIT, "good")
    state = p.req.record_scope_review(child, verdict="PASS", review_ref="rubric-score-2", calibrated=False,
                                      decided_by=OWNER, idempotency_key="sr-2")
    assert state == "APPROVED"  # AT-FR-VR-17: POSITIVE passing-child-approved-after-review


def test_vr17_value_extraction_is_deterministic_and_conservative():
    """The value check: numbers with their comparator and unit, UPPER-CASE constants, quoted literals; a changed limit
    fails both value items, a reworded value fails (refuses, never passes)."""
    parent = {"acceptance_criteria": [{"id": "req_X.AC1", "given": "an expense of at most 50 EUR", "when": "a manager "
                                       "approves it", "then": "the status is 'approved' and HTTP 200 is returned"}]}

    def run(**over):
        c = {**parent["acceptance_criteria"][0], **over, "parent_criteria": ["req_X.AC1"]}
        return {i["id"]: i["passed"] for i in DS.check([c], parent)["items"]}
    assert all(run().values())
    assert run(given="an expense of at most 80 EUR") == {"RB-FROM-PARENT": True, "RB-ADDS-NOTHING": False,
                                                         "RB-KEEPS-VALUES": False, "RB-TESTABLE": True}
    assert run(given="an expense of at least 50 EUR")["RB-KEEPS-VALUES"] is False      # the comparator is the limit
    assert run(then="the status is 'approved' and HTTP 201 is returned")["RB-ADDS-NOTHING"] is False
    assert run(given="an expense of EUR 50 at most")["RB-KEEPS-VALUES"] is False       # conservative: refuses
    assert DS.check([], parent)["passed"] is False
