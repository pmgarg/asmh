"""Research plan graph and replanning (S5.2.1; LLD C09.2, C09.8; FR-RS-05; P19 DuMate §2.2.1, Eq. 3-4, App A.1).

PHASE 5 SKELETON: every operation refuses (asmh/research/_skeleton.py). Build plan: candidates/skeletons/phase5/build-plan.md.

plan_check enforces P19 App A.1: DAG with no same-depth dependencies; depth <= 3 (TBC); exactly one SYNTHESIS node at
the last stage; every node names the unknown or rubric item it serves; relative times made explicit; executed nodes
never removed or recomputed (chi monotone). Failing twice -> ESCALATE. Replan operations ADD | PRUNE | REWIRE | MODIFY
touch only unexecuted nodes and must cite one of the six triggers of C09.8 (TASK_FAILED_OR_OFF_TOPIC,
SECTION_UNCOVERED, INSUFFICIENT_DEPTH, CONFLICTING_EVIDENCE, NEW_HIGH_VALUE_GAP, REQUIREMENT_CHANGED).
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from asmh.research._skeleton import refuse
from asmh.schemas.models.artifacts.research_plan_schema import ResearchPlan

PHASE = 5
STORIES = ("S5.2.1",)
RECORDS = ("artifacts/research-plan.schema.json",)
OPERATIONS = ("plan_check", "replan")


def plan_check(plan: ResearchPlan, *, previous: ResearchPlan | None = None) -> list[str]:
    """Return structural violations of the plan (empty = valid)."""
    refuse(__name__, "plan_check", "S5.2.1", PHASE)


def replan(plan: ResearchPlan, *, triggers: Sequence[str], operations: Sequence[Mapping[str, Any]],
           rationale: str) -> ResearchPlan:
    """Apply replan operations to unexecuted nodes; record trigger, operations and rationale as a new plan version."""
    refuse(__name__, "replan", "S5.2.1", PHASE)
