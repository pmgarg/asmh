"""S1.7.3 (FR-RQ-06) on the composed control plane: derived requirements with B's real approvals.

A's integration Platform (ControlPlane with B, C and D's guards and effects) leases the DESIGN task. That task derives
a child of the approved parent through C's RequirementService:

* a child that adds behaviour (no parent criteria cited) needs its own SPEC approval. Q06 is refused by C's guard.
  Q01 records B's approval request in the same transaction, the product owner cannot grant it (B: required role
  owner), the owner grants it bound to the child's digest, and Q02 approves the child;
* a child whose criteria stay within the parent's needs the independent derivation-scope review. D's review job is
  ordered (A's platform records the order; D's ReviewJobService is composed in its own test), and until the
  review is recorded Q06 is refused.
"""
from __future__ import annotations

import pytest

from asmh.core.api import Command, InMemoryStateStore, PolicyDenied, PreconditionFailed, SqliteStateStore, thaw
from tests.dev import test_integration_flow as F
from tests.dev.test_integration_flow import (OWNER, REVIEW, SVC, Platform, approved_requirement, crit, fire_project,
                                             quality_review,
                                             to_requirements)


@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path):
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    yield s
    s.close()


def body(parent_id, parent_criteria):
    return {"parent": {"id": parent_id, "version": 1}, "title": "Approve API",
            "statement": "POST /expenses/{id}/approve.", "kind": "FUNCTIONAL", "priority": "MANDATORY",
            "rationale": "interface split", "acceptance_criteria": [dict(crit(), parent_criteria=parent_criteria)]}


def design_task(p):
    elic = to_requirements(p)
    rid, apr = approved_requirement(p, elic)
    p.grant(apr, OWNER)
    p.fire("requirement", rid, "Q02")
    if hasattr(F, "to_design"):              # A's helper: P04, or P03 + expert-reviewed research plan + P05
        F.to_design(p)
    else:                                   # branches that predate it
        try:
            fire_project(p.eng, p.prj, "P04", actor=SVC, key="p04")
        except PreconditionFailed:
            fire_project(p.eng, p.prj, "P03", actor=SVC, key="p03")
            fire_project(p.eng, p.prj, "P05", actor=SVC, key="p05")
    p.tick()
    d = p.task_of("DESIGN")
    assert d.state == "LEASED"
    return rid, {**thaw(d.data), "id": d.entity_id}


def test_behaviour_adding_child_is_approved_only_through_bs_spec_approval(store):
    """Proves AT-FR-RQ-11: a derived child with a new criterion stays unapproved until a SPEC approval (composed plane)."""
    p = Platform(store)
    parent, task = design_task(p)
    child = p.req.derive(task, body(parent, []), idempotency_key="derive-1")
    c = p.proj("requirement", child)
    assert c.state == "DRAFT" and c.data["needs_spec_approval"] is True
    with pytest.raises(PreconditionFailed):  # AT-FR-RQ-11: NEGATIVE child-unapproved-before-spec-approval
        p.fire("requirement", child, "Q06")                                     # C's guard: not within scope
    assert p.req.submit_spec(child, review=REVIEW, elicitation_report=None, idempotency_key="cs") == "PROPOSED"
    apr = p.proj("requirement", child).data["pending_spec_approval"]           # B's approval, same transaction
    rec = p.approvals.record(apr)
    with pytest.raises((PolicyDenied, PreconditionFailed)):                    # B: the approver must be the owner
        p.approvals.grant(apr, {"id": "pat", "kind": "human", "role": "product_owner"}, rec["binds_digest"])
    with pytest.raises(PreconditionFailed):
        p.fire("requirement", child, "Q02")                                     # not granted yet
    with pytest.raises(PreconditionFailed):                                    # cp22 F-runtime-02: the set changed
        p.grant(apr, OWNER)                                                    # (a new child): no current review
    quality_review(p)                                                          # human REQUIREMENT_REVIEW of the set
    p.grant(apr, OWNER)
    p.fire("requirement", child, "Q02")
    assert p.state("requirement", child) == "APPROVED"  # AT-FR-RQ-11: POSITIVE child-approved-through-spec-approval


def test_child_within_scope_waits_for_the_independent_scope_review(store):
    """Proves AT-FR-RQ-11: a derived child that appears within scope is approved only after the review job passes (Q06 refused before)."""
    p = Platform(store)
    parent, task = design_task(p)
    pc = thaw(p.proj("requirement", parent).data["criteria"])[0]
    child = p.req.derive(task, body(parent, [pc]), idempotency_key="derive-2")
    c = p.proj("requirement", child)
    assert c.data["needs_spec_approval"] is False and c.data["scope_job"]
    assert p.jobs.ordered[-1] == ({"type": "requirement", "id": child}, "derivation_scope")
    with pytest.raises(PreconditionFailed):  # AT-FR-RQ-11: NEGATIVE in-scope-child-refused-before-review
        p.eng.transition(Command("requirement", child, "Q06", c.version, SVC, "q06-early", p.prj))
    assert p.req.record_scope_review(child, verdict="PASS", review_ref="rev-1", calibrated=True,  # AT-FR-RQ-11: POSITIVE in-scope-child-approved-after-review-job
                                     idempotency_key="q06") == "APPROVED"
