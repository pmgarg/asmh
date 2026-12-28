"""Isolated parallel workers with worktrees and test-gated merges (S5.1.1; LLD C03.7 delegate step, C11.5; FR-TG-04).

PHASE 5 SKELETON: every operation refuses (asmh/sched/_skeleton.py). Build plan: candidates/skeletons/phase5/build-plan.md.

FR-TG-04: parallel builders only for tasks whose components have isolated worktrees, stable interface contracts and
their own tests; their changes merge only after the tests of both sides pass on the merged result. Each delegated unit
gets its own worktree, ports and database instance (P03 §5.6: worktree isolation does not isolate runtime resources).
Workers inherit sandbox, policy and budget (phase 5 mandatory acceptance).
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from asmh.sched._skeleton import refuse
from asmh.schemas.models.entities.task_schema import Task

PHASE = 5
STORIES = ("S5.1.1",)
RECORDS = ("entities/task.schema.json",)
OPERATIONS = ("check_parallel_preconditions", "delegate_unit")


def check_parallel_preconditions(tasks: Sequence[Task], *, interface_versions: Mapping[str, int],
                                 test_obligations: Mapping[str, Sequence[str]]) -> list[str]:
    """Return the violated preconditions (empty list = parallel execution allowed): isolated worktree per component,
    every shared interface contract at a stable (accepted, unchanged) version, own tests per task. AT-FR-TG-04."""
    refuse(__name__, "check_parallel_preconditions", "S5.1.1", PHASE)


def delegate_unit(unit: Mapping[str, Any], *, base_revision: str, budget: Mapping[str, Any]) -> Task:
    """Lease one unit to a worker with its own worktree at `base_revision`, its own ports and database instance, the
    parent's sandbox profile and policy, and a budget reserved from the parent's ledger (never larger)."""
    refuse(__name__, "delegate_unit", "S5.1.1", PHASE)
