"""The owner changes an approved requirement (CR-0083, review finding SW3-09; K2 Q01, Q04, P06; FR-SM-07).

The owner signs one operation (REQUIREMENT_CHANGE / ``propose``, asmh.sched.owner_operations) that names the approved requirement, its
version, a reason and the fields that change. It creates the NEXT VERSION as a new entity that names the old one (``supersedes``)
and submits it. It approves nothing: the new version takes the same way as every other requirement:

* the automated review (FR-RQ-07) with the request coverage; findings refuse the operation and nothing of it stays;
* the human requirement review of the changed set (FR-RQ-13). The owner who wrote the change is its author (``created_by``), so
  another authenticated person has to review it;
* the SPEC approval of exactly this content by an owner who is not its author either (FR-POL-06).

Two names are no proof of two people: the reviewer register says who holds each owner's key (``person``). It is asked anew at the review
and at the approval, and whom it does not show then to be another person than the author is refused as the author is (V-ZA-02).

Until then the old version stays APPROVED and the work on it goes on. Once the new one is APPROVED the router fires Q04 (the old
one is SUPERSEDED, and stays readable) and P06, whose fan-out invalidates the tasks, evidence, gates and approvals that rest on it
(asmh.sched.replanner). One change is open at a time in a project: every approved set of requirements was then reviewed, and its request
coverage reported, as exactly that set (V-VC-06). ``withdraw`` drops a change that is not approved yet (Q05); a change withdrawn or refused changed nothing.

Trusts: the caller verified the signature and names the signer; K2's own guards for every transition.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Mapping

from asmh.core.api import AsmhError, Command, NotFound, ReadView, ValidationError, new_id, thaw
from asmh.req import records
from asmh.req.coverage import pending_changes

CHANGEABLE = ("title", "statement", "kind", "priority", "acceptance_criteria", "prohibitions", "quality_characteristic", "target",
              "source_refs", "assumption_ids", "depends_on")
OPEN = ("DRAFT", "PROPOSED")
# the proposer pair FR-RQ-11 lists for a drafted requirement; the author recorded is the owner, never an agent
_AS_ELICITATION = {"role": "planner", "kind": "ELICITATION"}


def draft_body(old: Mapping[str, Any]) -> dict[str, Any]:
    """The draft whose content is exactly the approved requirement's."""
    d = thaw(old)
    body = {k: d[k] for k in CHANGEABLE if d.get(k) not in (None, "")}
    body["acceptance_criteria"] = [{k: c[k] for k in ("given", "when", "then")} for c in d["acceptance_criteria"]]
    if d.get("prohibitions"):
        body["prohibitions"] = [p["rule"] for p in d["prohibitions"]]
    else:
        body.pop("prohibitions", None)
    return body


def _changes(text: Any, body: Mapping[str, Any]) -> dict[str, Any]:
    try:
        change = json.loads(text)
    except (TypeError, ValueError):
        raise ValidationError("the change is not JSON") from None
    if not isinstance(change, dict) or not change or set(change) - set(CHANGEABLE):
        raise ValidationError(f"a change is an object of the new values of {', '.join(CHANGEABLE)}")
    new = {**body, **change}
    if new == dict(body):
        raise ValidationError("the change changes nothing")
    return new


def propose(svc: Any, project_id: str, target: Mapping[str, str], owner: Mapping[str, str], *, authorization: str) -> dict[str, Any]:
    """Create and submit the next version. Safe to repeat for the same ``authorization`` after a crash."""
    old = svc.get("requirement", target["requirement"])
    d = thaw(old.data)
    if d.get("project_id") != project_id:
        raise NotFound(f"requirement {target['requirement']} of project {project_id}")
    # one id per signed file, so a repeat finds it; its time part is the old version's, so both stand side by side in id order
    rid = old.entity_id[:14] + new_id("req", ms=0, rand=hashlib.sha256(f"owner change\0{authorization}".encode()).digest()[:10])[14:]
    with svc.engine.store.read() as u:
        mine = u.projections.get("requirement", rid)
        others = [r.entity_id for r in u.projections.list("requirement") if r.data.get("supersedes") == old.entity_id
                  and r.entity_id != rid and r.state != "WITHDRAWN"]
        elsewhere = sorted(pending_changes(ReadView(u), project_id) - {rid})
    if mine is None:
        if old.state != "APPROVED" or str(d.get("version")) != target["version"]:
            raise ValidationError(f"{old.entity_id} is {old.state} at version {d.get('version')}: only the approved version you name is changed")
        if others:
            raise ValidationError(f"{old.entity_id} already has a next version ({others[0]}): withdraw that one first, or change it "
                                  "once it is approved")
        if elsewhere:       # approved beside it, neither would have been reported with the versions that are then in force
            raise ValidationError(f"another change is open ({elsewhere[0]}): approve or withdraw it first, one change at a time")
        body = _changes(target["change"], draft_body(d))
        link = d.get("elicitation_report")
        report = svc.linked_report(old.entity_id) if link else None
        data = records.new_version(d, old.state, new_id=rid, task={"id": owner["id"], **_AS_ELICITATION}, body=body, created_at=svc.now(),
                                   elicitation_report=report, elicitation_ref=link)
        data["created_by"] = {"id": owner["id"], "kind": "human"}
        svc.engine.create("requirement", rid, project_id=project_id, actor=dict(owner), idempotency_key=f"owner-change:{rid}", data=data)
    if svc.get("requirement", rid).state == "DRAFT":
        try:
            svc.submit_spec(rid, review=svc.current_review(rid, elicitation_report=svc.linked_report(rid)),
                            elicitation_report=svc.linked_report(rid), idempotency_key=f"owner-change-submit:{rid}", submitted_by=dict(owner))
        except ValidationError as why:             # its content fails a check: a draft left behind would hold every other review back
            _withdraw(svc, rid, owner)
            raise ValidationError(f"the new version is refused: {why}") from None
    return {"requirement": rid, "supersedes": old.entity_id, "version": int(d["version"]) + 1, "state": svc.get("requirement", rid).state}


def withdraw(svc: Any, project_id: str, target: Mapping[str, str], owner: Mapping[str, str]) -> dict[str, Any]:
    """The owner drops a change that is not approved yet."""
    p = svc.get("requirement", target["requirement"])
    if p.data.get("project_id") != project_id or not p.data.get("supersedes"):
        raise NotFound(f"no changed version {target['requirement']} in project {project_id}")
    if p.state != "WITHDRAWN":
        if p.state not in OPEN:
            raise ValidationError(f"{p.entity_id} is {p.state}: only a change that is not approved yet is withdrawn")
        _withdraw(svc, p.entity_id, owner)
    return {"requirement": p.entity_id, "state": "WITHDRAWN"}


def _withdraw(svc: Any, rid: str, owner: Mapping[str, str]) -> None:
    p = svc.get("requirement", rid)
    svc.engine.transition(Command("requirement", rid, "Q05", p.version, dict(owner), f"owner-change-withdraw:{rid}:{p.version}",
                                  p.data["project_id"], guard_inputs={"session": True}))


def pending(svc: Any, project_id: str) -> list[dict[str, Any]]:
    """The owner's changes that only an owner can move on: sent back by their review or approval (a DRAFT again), or reviewed by somebody whom
    the register does not show any more to be another person than the author (V-WAA-01)."""
    with svc.engine.store.read() as u:
        return [{"kind": "OWNER_CHANGE_REFUSED", "requirement": r.entity_id, "supersedes": r.data["supersedes"],
                 "defects": list(thaw(r.data).get("quality_defects") or [])[:20],
                 "action": "the owner withdraws it (owner operation REQUIREMENT_CHANGE / withdraw, targets requirement, reason) and may "
                           "propose another change; the approved version stays in force"}
                for r in u.projections.list("requirement") if r.data.get("project_id") == project_id and r.state == "DRAFT"
                and r.data.get("supersedes") and (r.data.get("created_by") or {}).get("kind") == "human"] + _review_lapsed(svc, u, project_id)


def _review_lapsed(svc: Any, u: Any, project_id: str) -> list[dict[str, Any]]:
    from asmh.req import review as RV
    out = []
    for r in u.projections.list("requirement"):
        d = thaw(r.data)
        author, ref = RV.human_author(d), (d.get("quality_review") or {}).get("review_id")
        if d.get("project_id") != project_id or r.state != "PROPOSED" or not d.get("supersedes") or not author or not ref:
            continue
        review = u.projections.get(f"record:{RV.QUALITY_RECORD}", ref)
        who = ((thaw(review.data).get("reviewer") or {}).get("id")) if review is not None else None
        if not who:
            continue
        try:
            why, action = records.not_shown(svc.other_person, who, author), records.way_on(r.entity_id)
        except AsmhError as e:                         # it says nothing about the review, which counts again once it can be asked
            why, action = str(e), "the owner's register must be readable: until then nobody approves this change"
        if why:
            out.append({"kind": "OWNER_CHANGE_REVIEW_LAPSED", "requirement": r.entity_id, "supersedes": d["supersedes"], "review_id": ref,
                        "why": why, "action": action})
    return out


__all__ = ["CHANGEABLE", "draft_body", "pending", "propose", "withdraw"]
