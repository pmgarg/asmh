"""Validate-and-repair loop and repair-ticket admission (S5.2.3, S5.3.4; LLD C09.12 Validate and repair, C13.12,
C13.18; FR-RS-07, FR-RS-12; SR-20).

PHASE 5 SKELETON: every operation refuses (asmh/research/_skeleton.py). Build plan: candidates/skeletons/phase5/build-plan.md.

Each round: REQUIREMENT_REVIEW (verification controller, semantic_judge profile, independent of the generator) and
RUNTIME_VALIDATION (INSTALL, IMPORT, ENTRY_POINTS, SMOKE, BENCHMARK); the preservation invariant own(u), proj(u),
prov(u) non-empty and verdict(u) in Y for every active unit; otherwise a repair ticket with protected units (already
PASS) and files, scope FILE_LOCAL | INTERFACE_LEVEL, feedback tier. admit_repair_ticket (SR-20): reverify_units must
cover the impact closure over the file dependency graph (not the textual diff); an edit to a passed protected unit
needs approval_ref naming an approval and a justification; an entry written by the repair task itself authorises
nothing (CX-6). Unresolved verdicts stay in the final report. Port asmh_ref semantic.derive_reverify, sr20_repair.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from asmh.research._skeleton import refuse
from asmh.schemas.models.artifacts.paper_contract_schema import PaperContract
from asmh.schemas.models.artifacts.repair_ticket_schema import RepairTicket
from asmh.schemas.models.artifacts.repro_validation_report_schema import ReproValidationReport

PHASE = 5
STORIES = ("S5.2.3", "S5.3.4")
RECORDS = ("artifacts/repro-validation-report.schema.json", "artifacts/repair-ticket.schema.json")
OPERATIONS = ("validate_and_repair", "admit_repair_ticket")


def validate_and_repair(contract: PaperContract, *, repair_budget: int = 3) -> list[ReproValidationReport]:
    """Run up to `repair_budget` validation rounds; returns both reports of every round."""
    refuse(__name__, "validate_and_repair", "S5.2.3", PHASE)


def admit_repair_ticket(ticket: RepairTicket, *, file_deps: Mapping[str, Sequence[str]],
                        passed_units: Sequence[str], approvals: Sequence[Mapping[str, Any]]) -> RepairTicket:
    """Admit a repair ticket only when SR-20 holds; otherwise refuse before the repair task exists."""
    refuse(__name__, "admit_repair_ticket", "S5.3.4", PHASE)
