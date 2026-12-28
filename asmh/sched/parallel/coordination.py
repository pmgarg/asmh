"""Versioned worker coordination notices (S5.4.3; LLD C03.12, C03.4 T20 fan-out; FR-TG-14; P18 CAID §2.4).

PHASE 5 SKELETON: every operation refuses (asmh/sched/_skeleton.py). Build plan: candidates/skeletons/phase5/build-plan.md.

Workers do not chat; they coordinate through versioned control-plane records
`coordination.notice {kind BLOCKER | INTERFACE_CHANGE_REQUEST | DEPENDENCY_READY | CLARIFICATION | CANCELLATION |
HANDOFF, from_task, subject (interface id@version or task), body, needs_ack_from[]}`.
OPEN ITEM OI-5.1: the backlog requires a K5 JSON Schema for coordination.notice first; none exists in the baseline,
so RECORDS is empty until a CR delivers an approved overlay. An INTERFACE_CHANGE_REQUEST never changes the interface:
it becomes an `interface_contract.update` proposal for the design owner; if accepted, I@v+1 invalidates every RUNNING
or SUCCEEDED task built against I@v (T20), so the other worker is suspended and replanned.
"""
from __future__ import annotations

from typing import Any, Mapping

from asmh.sched._skeleton import refuse

PHASE = 5
STORIES = ("S5.4.3",)
RECORDS: tuple[str, ...] = ()
OPERATIONS = ("submit_notice", "route_interface_change")


def submit_notice(notice: Mapping[str, Any], *, from_task: str) -> str:
    """Validate and record a coordination notice; returns its id. CANCELLATION and HANDOFF go through the scheduler."""
    refuse(__name__, "submit_notice", "S5.4.3", PHASE)


def route_interface_change(notice_id: str) -> dict[str, Any]:
    """Turn an INTERFACE_CHANGE_REQUEST into an interface_contract.update proposal for the design owner."""
    refuse(__name__, "route_interface_change", "S5.4.3", PHASE)
