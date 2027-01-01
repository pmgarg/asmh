"""FR-GT-05 / AT-FR-GT-05 (S1.2.5, CP19-07) on the composed plane: when an approved requirement version is superseded
(Q04 after its successor is APPROVED), A's replanner fan-out (invalidation.fan_out) offers A04 to every live approval
of the project in the SAME transaction; B's guard marks STALE the SPEC approval bound to the superseded version (C's
requirement_binds no longer binds a SUPERSEDED version), and leaves every approval whose binding still holds GRANTED."""
from __future__ import annotations

from asmh.core.api import thaw
from tests.dev.test_integration_flow import (OWNER, Platform, approved_new_version, store,  # noqa: F401
                                             to_implementation)


def spec_approvals(p, rid):
    return [a for a in p.listing("approval")
            if a.data.get("kind") == "SPEC" and thaw(a.data).get("subject", {}).get("id") == rid]


def test_superseding_a_requirement_marks_its_spec_approval_stale_in_the_same_transaction(store):
    """Proves AT-FR-GT-05 (requirement versions, composed plane): changing a bound requirement version marks the approval STALE in the same transaction (A04 caused by the Q04 event)."""
    p = Platform(store)
    rid, _ = to_implementation(p)
    (old,) = spec_approvals(p, rid)
    assert old.state == "GRANTED"
    new = approved_new_version(p, rid)
    (fresh,) = spec_approvals(p, new)
    assert p.proj("approval", old.entity_id).state == "GRANTED"         # v2 approved: v1 not superseded yet
    res = p.fire("requirement", rid, "Q04", OWNER)
    assert p.state("requirement", rid) == "SUPERSEDED"
    assert p.proj("approval", old.entity_id).state == "STALE"  # AT-FR-GT-05: NEGATIVE superseded-requirement-marks-spec-approval-stale
    # approvals whose binding still holds stay GRANTED (the discovery approval, the design reviews)
    # checkpoint 23 B2 (C06.7): the human REQUIREMENT_REVIEW approvals bind a requirement SET; every set reviewed here
    # holds the superseded version, so their binding no longer holds and B marks them STALE in the same transaction
    # (each checked below); every other approval keeps its GRANTED state
    def set_review(a):
        return thaw(a.data).get("subject", {}).get("type") == "requirement_review"
    def methods(a):                                                   # how each criterion is verified: signed for these requirement versions
        return thaw(a.data).get("subject", {}).get("type") == "verification_methods"
    (signed,) = [a for a in p.listing("approval") if methods(a)]
    assert signed.state == "STALE", signed.state
    others = [a for a in p.listing("approval") if a.data.get("kind") != "SPEC" and not set_review(a) and not methods(a)]
    assert others and all(a.state == "GRANTED" for a in others), [(a.data.get("kind"), a.state) for a in others]  # AT-FR-GT-05: POSITIVE approvals-not-binding-the-requirement-stay-granted
    reviews = [a for a in p.listing("approval") if set_review(a)]
    assert reviews, "the SPEC approvals were granted without a requirement review"
    for a in reviews:
        bound = p.proj("record:requirement_review", thaw(a.data)["subject"]["id"]).data["set"]
        assert {"id": rid, "version": 1} in [{"id": e["id"], "version": e["version"]} for e in bound], bound
        assert a.state == "STALE", (a.entity_id, a.state)
    # v2's SPEC approval binds a coverage report taken over the spec as it is after Q04 (C: a pending successor
    # replaces its predecessor in the judged set), so the supersession leaves it current: approved once, not twice
    assert p.proj("approval", fresh.entity_id).state == "GRANTED"
    with store.read() as u:
        stale = [e for e in u.events.since(0) if e.envelope["subject"]["id"] == old.entity_id
                 and e.envelope.get("transition_id") == "A04"]
    assert len(stale) == 1 and stale[0].envelope.get("causation_id") in set(res.event_ids)  # AT-FR-GT-05: NEGATIVE stale-in-the-q04-transaction
    with store.read() as u:
        review_stale = [e for e in u.events.since(0) if e.envelope.get("transition_id") == "A04"
                        and e.envelope["subject"]["id"] in {a.entity_id for a in [*reviews, signed]}]
    assert len(review_stale) == len(reviews) + 1
    assert all(e.envelope.get("causation_id") in set(res.event_ids) for e in review_stale)
