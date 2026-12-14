"""Research discovery and content-level verification (S5.4.4; LLD C09.15 H16; FR-RS-16; P19 DuMate).

PHASE 5 SKELETON: every operation refuses (asmh/research/_skeleton.py). Build plan: candidates/skeletons/phase5/build-plan.md.

Citation traversal (forward and backward) and query reformulation recorded as research-plan replans; version tracking
of papers, releases and docs with SUPERSEDED marking; passage, equation and table extraction with locators; an
applicability check (environment, scale, versions) per claim; active contradiction search before SUFFICIENT for
DECISIVE claims; unknown publishers are UNVERIFIED until a human adds them to the catalog. Acceptance: planted
superseded and contradicting sources are found.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from asmh.research._skeleton import refuse
from asmh.schemas.models.artifacts.claim_ledger_schema import ClaimLedger
from asmh.schemas.models.artifacts.research_plan_schema import ResearchPlan

PHASE = 5
STORIES = ("S5.4.4",)
RECORDS = ("artifacts/research-plan.schema.json", "artifacts/claim-ledger.schema.json")
OPERATIONS = ("traverse_citations", "track_versions", "search_contradictions")


def traverse_citations(plan: ResearchPlan, *, source_id: str, direction: str) -> ResearchPlan:
    """Add citation-traversal nodes as a recorded replan (direction FORWARD | BACKWARD)."""
    refuse(__name__, "traverse_citations", "S5.4.4", PHASE)


def track_versions(sources: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """Return the sources with SUPERSEDED marks from version tracking."""
    refuse(__name__, "track_versions", "S5.4.4", PHASE)


def search_contradictions(ledger: ClaimLedger, *, claim_id: str) -> list[Mapping[str, Any]]:
    """Actively search for contradicting passages of a DECISIVE claim before SUFFICIENT."""
    refuse(__name__, "search_contradictions", "S5.4.4", PHASE)
