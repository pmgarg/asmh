"""Depth selection for levels 2 and 3, ADR synthesis and the expert-review route (S5.1.3, S5.3.6; LLD C09.1, C09.10,
C09.11, C03.9; FR-RS-03, FR-SM-14; capability research_level2).

PHASE 5 SKELETON: every operation refuses (asmh/research/_skeleton.py). Build plan: candidates/skeletons/phase5/build-plan.md.

select_depth: first matching rule of the C09.1 table wins; a judge novelty score is recorded, never decisive; lowering
below the rule result needs a REVIEW approval. synthesise_adr: only from a SUFFICIENT (or owner-accepted) result; at
least two options, pros and cons citing claim ids, evidence_refs and unresolved_limitations (port asmh_ref
semantic.sr04_adr); level 3 ADRs carry an expert approval. route_expert_review: the pre-phase-5 fallback
(EXPERT_REVIEW_ROUTE) stays accepted as an option with a REVIEW approval after level 2 is AVAILABLE (S5.3.6).
"""
from __future__ import annotations

from typing import Any, Mapping

from asmh.research._skeleton import refuse
from asmh.schemas.models.artifacts.research_report_schema import ResearchReport
from asmh.schemas.models.proposals.adr_draft_schema import ProposalBodyAdrDraft

PHASE = 5
STORIES = ("S5.1.3", "S5.3.6")
RECORDS = ("artifacts/research-report.schema.json", "proposals/adr-draft.schema.json",
           "entities/architecture-decision.schema.json")
OPERATIONS = ("select_depth", "synthesise_adr", "route_expert_review")


def select_depth(task: Mapping[str, Any], *, signals: Mapping[str, Any]) -> tuple[int, str]:
    """Return (level, rule that fired) for a research request."""
    refuse(__name__, "select_depth", "S5.1.3", PHASE)


def synthesise_adr(report: ResearchReport, *, outcome: str) -> ProposalBodyAdrDraft:
    """Turn a SUFFICIENT research result into an adr.draft proposal body."""
    refuse(__name__, "synthesise_adr", "S5.1.3", PHASE)


def route_expert_review(plan_id: str, *, plan_digest: str, expert: str) -> Mapping[str, Any]:
    """Create the REVIEW approval request that resolves P05 through the expert route."""
    refuse(__name__, "route_expert_review", "S5.3.6", PHASE)
