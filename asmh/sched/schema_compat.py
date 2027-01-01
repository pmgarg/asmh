"""Sound schema compatibility (draft.5, final audit J01), the C10.5 / SR-08 comparator.

Phase 2: the one implementation now lives in C10 (asmh/arch/compat.py, exported by asmh.arch.api as schema_compare).
This module only re-exports it, so the phase 1 records that cite this path (implementation ledger S1.16.1, the
traceability register) stay valid; it can be removed when those records are updated.
"""
from asmh.arch.api import schema_compare as compare

__all__ = ["compare"]
