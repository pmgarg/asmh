"""Parallel integration protocol (S5.1.4; LLD C03.7, C03.10, C03.13; FR-TG-09; P18 §2.1-§2.3, §4.2).

PHASE 5 SKELETON: every operation refuses (asmh/sched/_skeleton.py). Build plan: candidates/skeletons/phase5/build-plan.md.

plan_parallel: interface dependency graph from the design compilation (call edges, data flows); every strongly
connected component with more than one unit is merged into one unit (Tarjan); ready units are those whose
dependencies are integrated into the verified baseline; pairs sharing an interface contract, file, database migration
or port are conflicts; choose a conflict-free subset greedily by critical path, capped at max_workers (default 2, TBC).
integrate_branch: rebase onto the latest verified baseline (conflict -> reject and re-lease as REPAIR against base),
merge in an integration worktree, verify the merged candidate with impact-selected regression over BOTH units'
affected sets (C08.3) on the exact merge tree (C03.13); per-branch results are never evidence for the merged
candidate. PASS -> merge request to the phase 1 integration controller (C03.10); FAIL -> diagnose, the later branch is
the repair target.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from asmh.sched._skeleton import refuse
from asmh.schemas.models.artifacts.integration_verification_schema import IntegrationVerification

PHASE = 5
STORIES = ("S5.1.4",)
RECORDS = ("artifacts/integration-verification.schema.json",)
OPERATIONS = ("plan_parallel", "integrate_branch")


def plan_parallel(units: Sequence[Mapping[str, Any]], *, design_compilation: Mapping[str, Any],
                  verified_baseline: str, max_workers: int = 2) -> list[list[str]]:
    """Return the conflict-free groups of unit ids to delegate together (SCC-merged units count as one)."""
    refuse(__name__, "plan_parallel", "S5.1.4", PHASE)


def integrate_branch(branch: Mapping[str, Any], *, verified_baseline: str) -> IntegrationVerification:
    """Rebase, merge and verify the exact merged tree; returns the integration-verification record."""
    refuse(__name__, "integrate_branch", "S5.1.4", PHASE)
