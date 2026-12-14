"""Paper contract: units, work packages, evidence, freeze (S5.2.3, S5.3.4, S5.4.2; LLD C09.12 Prepare/Plan, C13.18;
FR-RS-07, FR-RS-12, FR-VR-27 MC; SR-03).

PHASE 5 SKELETON: every operation refuses (asmh/research/_skeleton.py). Build plan: candidates/skeletons/phase5/build-plan.md.

validate_before_freeze (SR-03): a source passage per unit; exactly one owning package; a surface; a verification
target; metric tolerances with a source (PAPER | AUTHOR_CODE | STATISTICAL | EXPERT_APPROVED; non-paper tolerances need
an expert approval); a stochastic protocol for training/evaluation/metric units; requirement review enabled; reused
reference code under an allowed licence (every evidence entry read); no duplicate unit/package/evidence ids; no
unknown or cyclic package dependencies; no unresolved evidence; no evidence used by a unit its package does not own;
a file tree when surfaces are declared and no surface outside it; at least one active unit; a DESCOPED unit needs a
descope approval naming this contract. `frozen` is derived: only the controller freezes; a submitted contract that
claims frozen is rejected. Port asmh_ref semantic.validate_before_freeze, sr03_paper_contract; cases AU7-H05n/n2/n3/p.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from asmh.research._skeleton import refuse
from asmh.schemas.models.artifacts.file_contract_schema import FileContract
from asmh.schemas.models.artifacts.paper_contract_schema import PaperContract

PHASE = 5
STORIES = ("S5.2.3", "S5.3.4", "S5.4.2")
RECORDS = ("artifacts/paper-contract.schema.json", "artifacts/file-contract.schema.json")
OPERATIONS = ("prepare_units", "plan_packages", "validate_before_freeze", "freeze_paper_contract")


def prepare_units(paper_source_id: str, *, reference_repos: Sequence[Mapping[str, Any]]) -> PaperContract:
    """Chunk the paper, extract and deduplicate implementation units, collect reference evidence (licence-checked)."""
    refuse(__name__, "prepare_units", "S5.2.3", PHASE)


def plan_packages(contract: PaperContract) -> tuple[PaperContract, list[FileContract]]:
    """Group units into work packages and project the contract into file contracts covering every surface."""
    refuse(__name__, "plan_packages", "S5.2.3", PHASE)


def validate_before_freeze(contract: PaperContract, *, approvals: Sequence[Mapping[str, Any]]) -> list[str]:
    """Return SR-03 violations (empty = freezable)."""
    refuse(__name__, "validate_before_freeze", "S5.3.4", PHASE)


def freeze_paper_contract(contract: PaperContract, *, approvals: Sequence[Mapping[str, Any]]) -> PaperContract:
    """Controller-only freeze after validate_before_freeze passes; returns the frozen version."""
    refuse(__name__, "freeze_paper_contract", "S5.4.2", PHASE)
