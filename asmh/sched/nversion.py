"""N-version implementation for critical components (S5.3.1, S5.4.1; LLD C03.8, C03.10; FR-TG-11, FR-TG-13 MC; P03 §5.6).

PHASE 5 SKELETON: every operation refuses (asmh/sched/_skeleton.py). Build plan: candidates/skeletons/phase5/build-plan.md.

Only for components whose requirement is MANDATORY and risk-tagged critical. Selection criteria are frozen before any
candidate exists (SR-19); each candidate is an IMPLEMENTATION task with the same criteria, nversion_group, equal
budget, own worktree, ports and DB, verified independently. Eligible = every obligation of the FROZEN obligation set
PASS with evidence read from the evidence store by candidate_ref (never the record's own values; CX-8, AU7-H01).
Ties -> HUMAN_TIEBREAK; none eligible -> NONE_ACCEPTABLE. Port: asmh_ref semantic.derive_selection / sr19_selection,
lifecycle.nversion; cases CX-8, AU7-H01n/n2/k/p/kp. Before phase 5 the fallback is one version plus TEST_REVIEW.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from asmh.sched._skeleton import refuse
from asmh.schemas.models.artifacts.nversion_selection_schema import NVersionSelection
from asmh.schemas.models.artifacts.obligation_set_schema import ObligationSet

PHASE = 5
STORIES = ("S5.3.1", "S5.4.1")
RECORDS = ("artifacts/nversion-selection.schema.json", "artifacts/obligation-set.schema.json")
OPERATIONS = ("open_nversion", "select_candidate")


def open_nversion(spec_task: str, *, criteria: Mapping[str, Any], obligations: ObligationSet,
                  n: int = 2) -> NVersionSelection:
    """Freeze criteria and the obligation set, create n candidate tasks; returns the open selection record."""
    refuse(__name__, "open_nversion", "S5.3.1", PHASE)


def select_candidate(selection: NVersionSelection, *, evidence: Sequence[Mapping[str, Any]]) -> NVersionSelection:
    """Derive eligibility, the selected candidate and the outcome (SR-19); agent-set values are ignored."""
    refuse(__name__, "select_candidate", "S5.4.1", PHASE)
