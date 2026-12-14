"""C07 product discovery, full component (S3.2.1; FR-RQ-05; LLD C07.1 to C07.4). PHASE 3 SKELETON.

Phase 1 already delivers the minimal discovery path (workstream C: `asmh.req` intake `discovery_problems` /
`discovery_submission`, ReqService.submit_discovery; the DISCOVERY approval at P02 binds the report digest). This module
is where the phase 3 algorithm of C07.2 goes. Until phase 3 is authorised and built, every operation refuses with
`Unavailable` (fail closed): nothing here returns a report, a decision or a "PROPOSED -> effective" answer, so no
control is weakened and nothing counts toward acceptance. Nothing under asmh/ imports this module and the package's
public `api.py` exports nothing from it (tests/dev/test_skeleton_phase3.py).

Record shapes are the frozen K5 schemas named below; this module defines no new record type.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping, NoReturn, Sequence

from asmh.core.interfaces import Unavailable

STORY = "S3.2.1"
REPORT_SCHEMA = "artifacts/discovery-report.schema.json"          # K5 DiscoveryReport (TYPED_RECORD)
SUBMIT_SCHEMA = "proposals/discovery-report-submit.schema.json"   # proposal discovery_report.submit
APPROVAL_KIND = "DISCOVERY"                                        # K2 approval kind required at P02

# C07.2 steps, in order. Step 11 is the only write, and it is a proposal (never a direct state write).
STEPS = ("stakeholders", "problem", "users", "journeys", "scope", "metrics", "feasibility", "brownfield",
         "assumptions", "seeds", "submit")


class Feasibility(str, Enum):
    """discovery-report feasibility.technical. RISKY and UNKNOWN become research seeds for the depth selector (C09.1)."""
    FEASIBLE = "FEASIBLE"
    RISKY = "RISKY"
    INFEASIBLE = "INFEASIBLE"
    UNKNOWN = "UNKNOWN"


class StakeholderMark(str, Enum):
    """C06.7 stakeholder-map mark per stakeholder class. A SIMULATED persona never satisfies CONSULTED.
    Not in the draft.6 discovery-report schema (see the phase 3 build plan, CR candidate CR-P3-1)."""
    CONSULTED = "CONSULTED"
    SIMULATED = "SIMULATED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


STAKEHOLDER_CLASSES = ("end user", "administrator", "support", "security", "operations", "compliance", "integrators")


@dataclass(frozen=True)
class DiscoveryInputs:
    """C07.1 inputs, all by reference (content-addressed): the accepted PROJECT_REQUEST, attachments, the C08 index at a
    pinned commit for brownfield projects, and the C20 approved stack and templates."""
    project_id: str
    request_ref: Mapping[str, Any]
    attachment_refs: Sequence[Mapping[str, Any]] = ()
    brownfield_commit: str | None = None
    index_ref: Mapping[str, Any] | None = None
    catalogue_digest: str | None = None


def _refuse(op: str) -> NoReturn:
    raise Unavailable(f"C07 product discovery {op}: phase 3 is not authorised; {STORY} is a fail-closed skeleton",
                      story=STORY, phase=3)


class DiscoveryEngine:
    """Runs only inside a DISCOVERY task (AUTH-1: pre-specification, read-only, no side effects)."""

    def discover(self, inputs: DiscoveryInputs) -> Mapping[str, Any]:
        """C07.2 steps 1-10: a K5 DiscoveryReport draft (every unsourced statement an assumption, C06.5)."""
        _refuse("discover")

    def stakeholder_round(self, inputs: DiscoveryInputs, named_roles: Sequence[str]) -> Mapping[str, Any]:
        """C07.2 step 1: one question round to the owner to confirm and add stakeholders (C07.4 round limit)."""
        _refuse("stakeholder_round")

    def conflicts(self, report: Mapping[str, Any]) -> Sequence[Mapping[str, Any]]:
        """C07.4: contradictory statements across sources, for the owner to resolve."""
        _refuse("conflicts")

    def submit(self, task: Mapping[str, Any], report: Mapping[str, Any]) -> str:
        """C07.2 step 11: discovery_report.submit proposal -> DISCOVERY approval request to the product owner."""
        _refuse("submit")

    def effective(self, project_id: str, report_digest: str) -> bool:
        """FR-RQ-05: outputs take effect only once a GRANTED DISCOVERY approval binds this exact report digest."""
        _refuse("effective")

    def revise(self, project_id: str, changed_request_ref: Mapping[str, Any]) -> Mapping[str, Any]:
        """C07.3: a changed request after approval creates a new report version (P06 if requirements were approved)."""
        _refuse("revise")
