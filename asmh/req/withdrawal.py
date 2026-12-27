"""RUN-09, owner decision 14 (Dec 27 2026): an agent may PROPOSE the withdrawal of an incorrect draft requirement.

"Only the authorized owner can approve it. Bind the decision to the exact requirement version and preserve the audit history."

The agent sends ``requirement.draft`` whose ``source_refs`` hold {source_id "withdraw", kind "SECTION", value <requirement id>}
and whose ``statement`` is the reason (the address convention of a revision and of a refused constraint: no K5 or K2 change).
The controller records ``record:withdrawal_proposal``; the requirement itself keeps its state. What the proposal is bound to:

* the requirement id, its version AND the digest of its content (a revised DRAFT keeps its version number). When the content
  changes the proposal answers nothing any more (:func:`standing`); its record stays.
* the project's requirement set: proposals are part of the set digest, so the owner's review packet shows them, its signed
  decision answers exactly those shown, and a packet made before a proposal is stale.

Only the signed decision of an OWNER_APPROVER key answers one (signed_review.withdrawal_problem; settlement in service.py): with
the requirement in ``withdraw`` it is ACCEPTED and K2 Q05 is done by the owner; without it is REFUSED and is not raised again
for the same content. An agent can write neither the answer nor the state: it only ever adds an OPEN record."""
from __future__ import annotations

import hashlib
from typing import Any, Iterable, Mapping

from asmh.core.api import ValidationError, new_id, thaw

RECORD = "withdrawal_proposal"
SOURCE_ID = "withdraw"
STATUSES = ("OPEN", "ACCEPTED", "REFUSED", "SUPERSEDED")
BOUND = ("id", "requirement", "version", "spec_binding", "reason", "proposed_by")


def named_withdrawal(body: Any) -> str | None:
    """The requirement a ``requirement.draft`` body proposes to withdraw, or None for an ordinary draft."""
    ids = sorted({str(r.get("value")) for r in dict(thaw(body)).get("source_refs") or ()
                  if isinstance(r, Mapping) and r.get("source_id") == SOURCE_ID})
    if len(ids) > 1:
        raise ValidationError(f"one proposal withdraws one requirement; source_refs names {ids}")
    return ids[0] if ids else None


def proposal_id(requirement: str, version: int, spec_binding: str) -> str:
    """One proposal per requirement, version and content, whoever makes it."""
    h = hashlib.sha256(f"withdrawal-proposal\0{requirement}\0{version}\0{spec_binding}".encode()).digest()
    return new_id("art", ms=int.from_bytes(h[10:16], "big"), rand=h[:10])


def standing(view: Any, project_id: str, entries: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The proposals that speak of a member of the set exactly as it is now (``entries``: review.set_entries), answered or not."""
    out = []
    for e in entries:
        p = view.projection(f"record:{RECORD}", proposal_id(e["id"], e["version"], e["spec_binding"]))
        d = thaw(p.data) if p is not None else {}
        if d.get("project_id") == project_id and (d.get("requirement"), d.get("version"), d.get("spec_binding")) == (
                e["id"], e["version"], e["spec_binding"]) and d.get("status") in ("OPEN", "REFUSED"):
            out.append({**{k: d.get(k) for k in BOUND}, "id": p.entity_id, "status": d["status"]})
    return out


def bound(proposals: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """What the set digest covers of them. Not the status: the answer to a proposal does not change what was reviewed."""
    return [{k: thaw(p.get(k)) for k in BOUND} for p in proposals]


def unanswered(proposals: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    return [thaw(dict(p)) for p in proposals if p.get("status") == "OPEN"]


def answers(proposals: Iterable[Mapping[str, Any]], withdraw: Iterable[str]) -> list[dict[str, Any]]:
    """The owner's answer to each unanswered proposal, as it stands in the signed decision."""
    gone = set(withdraw)
    return [{"id": p["id"], "requirement": p["requirement"], "version": p["version"], "spec_binding": p["spec_binding"],
             "answer": "ACCEPTED" if p["requirement"] in gone else "REFUSED"} for p in unanswered(proposals)]


def awaits_owner(view: Any, project_id: str) -> set[str]:
    """The requirements of the project with an unanswered proposal for their current content."""
    from asmh.req.records import current_review_set
    return {p["requirement"] for p in unanswered(standing(view, project_id, current_review_set(view, project_id)[0]))}


__all__ = ["BOUND", "RECORD", "SOURCE_ID", "STATUSES", "answers", "awaits_owner", "bound", "named_withdrawal", "proposal_id", "standing",
           "unanswered"]
