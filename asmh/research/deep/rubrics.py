"""Persistent and ephemeral research rubrics and stopping outcomes (S5.2.2; LLD C09.7, C09.10, C09.14 G16; FR-RS-05;
P19 §2.2.3, Eq. 5-8, Alg. 3, App A.2).

PHASE 5 SKELETON: every operation refuses (asmh/research/_skeleton.py) while runtime phase < 5;
then the gated operations run the ported rules (RULES). Build plan: candidates/skeletons/phase5/build-plan.md.

Persistent rubric: 4-6 items, generated once, then frozen. Ephemeral rubric: 2-4 items regenerated each cycle with gap
types COVERAGE_GAP > DEPTH_IMBALANCE > CONFLICT_TO_RESOLVE, or a single NONE item (adaptive stop). The writer sees only
the persistent rubric. Outcome is derived, never agent-set (agents write only IN_PROGRESS): SOURCE_UNAVAILABLE,
EXPERT_REVIEW_REQUIRED, SUFFICIENT, BUDGET_EXHAUSTED, INCONCLUSIVE in that precedence (port asmh_ref
semantic.derive_outcome). Research rubrics are never verification evidence.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from asmh.research._skeleton import gate, refuse
from asmh.research.deep import rules

PHASE = 5
STORIES = ("S5.2.2",)
RECORDS = ("artifacts/research-plan.schema.json",)
OPERATIONS = ("persistent_rubric", "ephemeral_rubric", "derive_outcome")
RULES = "asmh.research.deep.rules"


def persistent_rubric(question: str, unknowns: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """Generate the frozen 4-6 item orchestration rubric."""
    refuse(__name__, "persistent_rubric", "S5.2.2", PHASE)


def ephemeral_rubric(question: str, unknowns: Sequence[Mapping[str, Any]],
                     evidence: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """Regenerate the 2-4 item gap rubric from the accumulated evidence."""
    refuse(__name__, "ephemeral_rubric", "S5.2.2", PHASE)


def derive_outcome(plan: Mapping[str, Any], *, ledger: Mapping[str, Any] | None, audit_pass: bool | None,
                   budget_exhausted: bool, source_unavailable: bool) -> str:
    """The derived research outcome (C09.10, G16; rules.derive_outcome), from controller data only; IN_PROGRESS while
    work is pending. Gated: refuses below runtime phase 5."""
    gate(__name__, "derive_outcome", "S5.2.2", PHASE)
    return rules.derive_outcome(plan, ledger, audit_pass, budget_exhausted, source_unavailable)
