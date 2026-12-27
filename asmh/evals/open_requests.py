"""Open approval requests that are nobody's work as an APPROVE or DENY (review finding V-SEE-03).

The conductor (what a person still has to do) and the attended run's approval port (the packets of the owner's signing round) ask here, so
both leave out the same requests: the owner sees each matter once, in the form whose answer changes something.
"""
from __future__ import annotations

from typing import Any, Mapping


def needless(cp: Any, project_id: str) -> set[str]:
    """The open escalations nothing waits for any more (asmh.sched.lapsed): no person's pending work, and no reason to call a product unfinished."""
    told = getattr(getattr(cp, "lapsed_questions", None), "needless", None)
    return told(project_id) if callable(told) else set()


def put_otherwise(cp: Any, project_id: str, approval: Mapping[str, Any]) -> bool:
    """The owner answers this matter with another item: an agent's question with one of its options (RUN-05), a budget stop with new amounts
    (CR-0082; approving its escalation alone resumes nothing)."""
    told = getattr(getattr(cp, "requirements", None), "asked_as_question", None)
    if callable(told) and told(approval):
        return True
    subject = approval.get("subject") or {}
    raises = getattr(cp, "budget_raises", None)
    if approval.get("kind") != "ESCALATION" or subject.get("type") != "task" or raises is None or getattr(cp, "owner_operations", None) is None:
        return False
    return any(n["task"] == subject.get("id") for n in raises.needs(project_id))


__all__ = ["needless", "put_otherwise"]
