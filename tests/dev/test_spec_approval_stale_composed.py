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
    p = Platform(store)
    rid, _ = to_implementation(p)
    (old,) = spec_approvals(p, rid)
    assert old.state == "GRANTED"
    new = approved_new_version(p, rid)
    (fresh,) = spec_approvals(p, new)
    assert p.proj("approval", old.entity_id).state == "GRANTED"         # v2 approved: v1 not superseded yet
    res = p.fire("requirement", rid, "Q04", OWNER)
    assert p.state("requirement", rid) == "SUPERSEDED"
    assert p.proj("approval", old.entity_id).state == "STALE"
    # approvals whose binding still holds stay GRANTED (the discovery approval, the design reviews)
    others = [a for a in p.listing("approval") if a.data.get("kind") != "SPEC"]
    assert others and all(a.state == "GRANTED" for a in others), [(a.data.get("kind"), a.state) for a in others]
    # v2's SPEC approval bound the request coverage report taken while v1 was still APPROVED; v1's supersession
    # changes the requirements that report read (CR-0021 section 10), so it is no longer current either: STALE,
    # and v2 needs a fresh coverage report and approval (before FR-GT-05 it silently stopped counting)
    assert p.proj("approval", fresh.entity_id).state == "STALE"
    with store.read() as u:
        stale = [e for e in u.events.since(0) if e.envelope["subject"]["id"] == old.entity_id
                 and e.envelope.get("transition_id") == "A04"]
    assert len(stale) == 1 and stale[0].envelope.get("causation_id") in set(res.event_ids)
