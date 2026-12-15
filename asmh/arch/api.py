"""Public interface of C10 (LLD-C10).

S1.16.8 (FR-SM-14): the capability register and phase fallbacks. `CapabilityRegister(...).guards()` supplies the
K2 guard `capability_available` (P07, T01, T03) for the composition root; `judge_calibrated()` and `trace_mode()`
answer the phase questions of SR-07 (verification) and the trace report. Architecture selection, ADRs and the design
compiler follow in later stories. Implementation status is tracked per story in governance/implementation-ledger.json.
"""
from asmh.arch.capabilities import (DESIGN_RECORD, FALLBACKS, Capability, CapabilityRegister,  # noqa: F401
                                    current_design_record, design_binds, design_record_digest, manual_design_reviewed, register,
                                    register_problems)

from asmh.arch.design_first import planning_refusals  # noqa: F401

__all__ = ["planning_refusals", "DESIGN_RECORD", "FALLBACKS", "Capability", "CapabilityRegister", "current_design_record",
           "design_binds", "design_record_digest", "manual_design_reviewed", "register", "register_problems"]
