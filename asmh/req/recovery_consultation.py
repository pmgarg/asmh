"""Consultation before replanning a requirement misunderstanding (owner decision 7, approved 2026-12-23; FR-VR-21,
AT-FR-VR-21; LLD C03.5 row REQUIREMENT_MISUNDERSTANDING: "Open consultation on the requirement | FAILED_RETRYABLE ->
INVALIDATED; replan after clarification"). K2 overlay CR-0042 (asmh/core/overlays/CR-0042.k2-t16-consultation-before-
replan.json) narrows the text of T16's guard accordingly; T16 keeps its `pre: [replan_class]`.

Pure functions over committed state; the composition (asmh.sched.composition.ControlPlane) uses them:

* `consultation_required(diagnosis, failure_class)`: the failure must be consulted on before T16 replans it. With a
  current diagnosis the diagnosis alone decides (A-R5-5): its recovery class is REQUIREMENT_MISUNDERSTANDING. Without
  one, the failure class is REQUIREMENT_MISUNDERSTANDING (K5, a run's result) or MISSING_CONTEXT (the reference fact
  name the C13.10 table maps to REQUIREMENT_MISUNDERSTANDING). Other classes replan as before.
* `recovery_of(...)`: the failure the consultation is about; `key` binds the consultation to exactly that failure (the
  diagnosis's failure key, else task, attempt, run and class).
* `consultation_record(...)`: the K5 consultation-request body as a task consultation record, asked by the controller,
  with two options: replan with the requirement as clarified, or hold until the requirement changes.
* `unanswered(...)`: why T16 must still hold (None: answered). The ANSWER is the owner's GRANT of the consultation's
  own ASK approval (B's A01: an authorised human, separation of duties, binds current), bound to the task's CURRENT
  binds (B's task_binds), unexpired, decided by a human. The consultation record only names that approval; an answer
  recorded through RequirementsService.answer (a principal mapping, no authentication) is never enough, and its HOLD
  choice keeps the task held even with a GRANT.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Mapping

from asmh.core.api import ValidationError, record_digest, thaw
from asmh.schemas import k5

RECOVERY_CLASS = "REQUIREMENT_MISUNDERSTANDING"
CONSULT_FIRST_FAILURE_CLASSES = frozenset({"REQUIREMENT_MISUNDERSTANDING", "MISSING_CONTEXT"})
REPLAN_OPTION = "Replan the task with the requirement as clarified in this answer"
HOLD_OPTION = "Do not replan: hold the task until the requirement is changed"
OPTIONS = (REPLAN_OPTION, HOLD_OPTION)
ASKED_BY = {"id": "asmh-verification-controller", "kind": "service"}
NOTE = "recovery consultation opened (owner decision 7, LLD C03.5)"


def consultation_required(diagnosis: Any, failure_class: str | None) -> bool:
    if diagnosis is not None:
        return getattr(diagnosis, "recovery_class", None) == RECOVERY_CLASS
    return failure_class in CONSULT_FIRST_FAILURE_CLASSES


def recovery_of(task_id: str, data: Mapping[str, Any], diagnosis: Any, failure_class: str | None) -> dict | None:
    """The failure a consultation must answer before T16, or None when none is needed."""
    if not consultation_required(diagnosis, failure_class):
        return None
    d = thaw(data)
    attempt = int(d.get("attempt", 0) or 0)
    run_id = d.get("current_run_id") if isinstance(d.get("current_run_id"), str) else None
    if diagnosis is not None:
        fk = str(diagnosis.failure_key)
        source, basis = "diagnosis", {"task": task_id, "failure_key": fk}
    else:
        fk = None
        source, basis = "run", {"task": task_id, "attempt": attempt, "run": run_id, "class": failure_class}
    return {"key": record_digest({"recovery_consultation": RECOVERY_CLASS, **basis}), "recovery_class": RECOVERY_CLASS,
            "source": source, "failure_key": fk, "failure_class": failure_class, "attempt": attempt, "run_id": run_id}


def consultation_record(*, consultation_id: str, task_id: str, task: Mapping[str, Any], recovery: Mapping[str, Any],
                        requirement: Mapping[str, Any] | None, requirement_state: str | None) -> dict[str, Any]:
    """The consultation record the controller opens (K5 consultation-request body plus the task record fields)."""
    t = thaw(task)
    ref, crit = None, None
    if requirement is not None and requirement_state not in ("SUPERSEDED", "WITHDRAWN"):
        ref = {"id": requirement["id"], "version": int(requirement["version"])}
        crit = next((c for c in t.get("acceptance_criteria_refs") or () if c in (requirement.get("criteria") or ())),
                    None)
    about = f"requirement {ref['id']} v{ref['version']}" if ref else "the task's requirement"
    body: dict[str, Any] = {
        "question": (f"Task {task_id} failed because {about} was misunderstood "
                     f"(failure class {recovery.get('failure_class') or recovery['recovery_class']}). "
                     "Clarify what the requirement means before the task is replanned."),
        "options": list(OPTIONS), "blocking": True}
    if ref:
        body["requirement_ref"] = ref
        if crit:
            body["criterion_ref"] = crit
    issues = k5().issues("proposals/consultation-request.schema.json", body)
    if issues:
        raise ValidationError(f"recovery consultation body invalid: {issues[:3]}")
    return {"id": consultation_id, "task": task_id, "run": recovery.get("run_id"), "question": body["question"],
            "options": list(body["options"]), "blocking": True, "requirement_ref": ref, "criterion_ref": crit,
            "status": "OPEN", "used": False, "asked_by": dict(ASKED_BY), "recovery": dict(recovery)}


def consultation_for(data: Mapping[str, Any], key: str) -> tuple[str, dict] | None:
    """(id, record) of the task's consultation bound to the failure `key` (the first by id), or None."""
    for cid, rec in sorted((thaw(data).get("consultations") or {}).items()):
        if isinstance(rec, Mapping) and isinstance(rec.get("recovery"), Mapping) and rec["recovery"].get("key") == key:
            return cid, dict(rec)
    return None


def _ts(value: Any) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def unanswered(view: Any, task_id: str, data: Mapping[str, Any], key: str, current_binds_digest: str | None,
               now: datetime) -> str | None:
    """Why the consultation of failure `key` does not answer it yet (None: answered by the owner's GRANT)."""
    found = consultation_for(data, key)
    if found is None:
        return (f"{RECOVERY_CLASS}: no consultation was opened for this failure yet; the owner is asked before the task "
                "is replanned (LLD C03.5, owner decision 7)")
    cid, rec = found
    if rec.get("status") == "ANSWERED" and rec.get("answer") == HOLD_OPTION:
        return f"consultation {cid} was answered: hold the task until the requirement is changed"
    aid = rec.get("approval")
    a = view.projection("approval", aid) if isinstance(aid, str) and aid else None
    if a is None:
        return f"consultation {cid} names no ASK approval yet (fail closed)"
    ad = thaw(a.data)
    if a.state != "GRANTED":
        return f"consultation {cid} is not answered: its ASK {aid} is {a.state}"
    if ad.get("kind") != "ASK" or ad.get("subject") != {"type": "task", "id": task_id}:
        return f"consultation {cid} names approval {aid}, which is not an ASK of task {task_id} (fail closed)"
    if current_binds_digest is None or ad.get("binds_digest") != current_binds_digest:
        return f"the ASK {aid} answering consultation {cid} is bound to an earlier state of the task (stale)"
    exp = _ts(ad.get("expires_at"))
    if exp is None or exp <= now:
        return f"the ASK {aid} answering consultation {cid} has expired (expiry counts as deny)"
    who = ad.get("approver")
    if not isinstance(who, Mapping) or who.get("kind") != "human":
        return f"the ASK {aid} answering consultation {cid} was not decided by a human (fail closed)"
    return None


__all__ = ["ASKED_BY", "CONSULT_FIRST_FAILURE_CLASSES", "HOLD_OPTION", "NOTE", "OPTIONS", "RECOVERY_CLASS",
           "REPLAN_OPTION", "consultation_for", "consultation_record", "consultation_required", "recovery_of",
           "unanswered"]
