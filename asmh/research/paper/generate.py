"""Contract-conditioned file generation with provenance (S5.2.3; LLD C09.12 Generate; FR-RS-07; P20 §3.3).

PHASE 5 SKELETON: every operation refuses (asmh/research/_skeleton.py). Build plan: candidates/skeletons/phase5/build-plan.md.

Files are generated in topological order of depends_on_files, each conditioned only on its file contract, its owner
package's evidence and the generated dependency files (no sibling-package reference code as global context). Each file
returns an implementation-provenance record mapping regions to unit and evidence ids and listing inferred choices.
"""
from __future__ import annotations

from typing import Sequence

from asmh.research._skeleton import refuse
from asmh.schemas.models.artifacts.file_contract_schema import FileContract
from asmh.schemas.models.artifacts.implementation_provenance_schema import ImplementationProvenance
from asmh.schemas.models.artifacts.paper_contract_schema import PaperContract

PHASE = 5
STORIES = ("S5.2.3",)
RECORDS = ("artifacts/implementation-provenance.schema.json",)
OPERATIONS = ("generate_files",)


def generate_files(contract: PaperContract, *, file_contracts: Sequence[FileContract]) -> list[ImplementationProvenance]:
    """Generate every contracted file in dependency order; one provenance record per file."""
    refuse(__name__, "generate_files", "S5.2.3", PHASE)
