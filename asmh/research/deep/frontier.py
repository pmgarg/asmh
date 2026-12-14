"""Ready frontier, reflection gate and research loop (S5.2.1, S5.3.2; LLD C09.3, C09.4, C09.6, C09.14 G14, C09.16;
FR-RS-05, FR-RS-09; P19 Alg. 2).

PHASE 5 SKELETON: every operation refuses (asmh/research/_skeleton.py). Build plan: candidates/skeletons/phase5/build-plan.md.

Frontier (SR-09): a node is ready only when every dependency SUCCEEDED with accepted evidence (accepted claim-ledger
evidence or a REPLAYED_CONSISTENT spike report bound to that subtask's unchanged definition, SR-16) or is WAIVED with
an approval naming the plan; an agent-set SUCCEEDED never counts and a FAILED node blocks its dependants (CX-7,
AU7-H07). Reflection: deterministic pre-checks first (out-of-scope -> REJECT, duplicate -> REJECT, no target ->
REVISE), at most 2 rounds (TBC); only ACCEPTED or REVISED_ACCEPTED actions execute. Search is exactly two levels.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from asmh.research._skeleton import refuse
from asmh.schemas.models.artifacts.research_plan_schema import ResearchPlan
from asmh.schemas.models.artifacts.spike_report_schema import SpikeReport

PHASE = 5
STORIES = ("S5.2.1", "S5.3.2")
RECORDS = ("artifacts/research-plan.schema.json", "artifacts/spike-report.schema.json")
OPERATIONS = ("ready_frontier", "reflect", "run_research")


def ready_frontier(plan: ResearchPlan, *, accepted_evidence: Mapping[str, Sequence[str]],
                   spike_reports: Sequence[SpikeReport]) -> list[str]:
    """Return ids of unexecuted nodes whose every dependency is satisfied (P19 Eq. 3 with SR-09 semantics)."""
    refuse(__name__, "ready_frontier", "S5.3.2", PHASE)


def reflect(actions: Sequence[Mapping[str, Any]], *, plan: ResearchPlan, rubrics: Mapping[str, Any],
            evidence: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """Return a reflection verdict per action (ACCEPT | REVISE | REJECT) after the deterministic pre-checks."""
    refuse(__name__, "reflect", "S5.3.2", PHASE)


def run_research(task_id: str, *, budget: Mapping[str, Any], t_max: int = 15) -> ResearchPlan:
    """Run the bounded research loop of C09.3; every iteration commits a new plan version (replayable)."""
    refuse(__name__, "run_research", "S5.2.1", PHASE)
