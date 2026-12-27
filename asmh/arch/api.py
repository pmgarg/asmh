"""Public interface of C10 (LLD-C10).

S1.16.8 (FR-SM-14): the capability register and phase fallbacks. `CapabilityRegister(...).guards()` supplies the
K2 guard `capability_available` (P07, T01, T03) for the composition root; `judge_calibrated()` and `trace_mode()`
answer the phase questions of SR-07 (verification) and the trace report. Implementation status is tracked per story in
governance/implementation-ledger.json.

Phase 2 (w1; S2.4.1-S2.4.4, S2.6.3, S2.6.4, S2.7.1, S2.7.8, S2.7.9): the design compiler (compiler.py), SR-01 coverage
(coverage.py), interface semantics and the sound schema comparator (semantic.py, compat.py), domain profiles
(profiles.py) and the frozen architecture basis with SR-25 comparison (architecture.py).
"""
from asmh.arch.capabilities import (DESIGN_RECORD, FALLBACKS, Capability, CapabilityRegister,  # noqa: F401
                                    current_design_record, design_binds, design_record_digest, manual_design_reviewed, register,
                                    register_problems)

from asmh.arch.adaptation import adaptation_decisions, adaptation_problems, affected_criteria, target_changed  # noqa: F401
from asmh.arch.design_first import planning_refusals  # noqa: F401
from asmh.arch.architecture import (ARCH_DIMENSIONS, HeldArtifacts, compare_architectures,  # noqa: F401
                                    comparison_problems, constraint_digest, design_fingerprint, feasibility_check, feasibility_verdict,
                                    freeze_basis, spike_meets, still_current)
from asmh.arch.compat import compare as schema_compare  # noqa: F401
from asmh.arch.compiler import (CompileResult, CycleError, ProposedSynthesizer, SpecSynthesizer,  # noqa: F401
                                extraction_question,
                                Synthesizer, compile_design, criterion_realisers, elicitation_questions, order_problems,
                                order_respected, planning_tasks, requirement_graph, spec_catalogue)
from asmh.arch.coverage import (check_submitted_report, cli_only_criteria, coverage_report,  # noqa: F401
                                derive_coverage, satisfaction)
from asmh.arch.pdf_text import Reading, read_pdf
from asmh.arch.api_spec import parse_spec, spec_doubts
from asmh.arch.reading import NOT_FOUND
from asmh.arch.source_host import SourceFile, SourceReader
from asmh.arch.source_text import OPAQUE, SPECS, TABLES, TEXTS, is_pdf, read_rows, read_source, suffix, uncommented
from asmh.arch.profiles import PROFILES, Profile, check_profile_record, profile  # noqa: F401
from asmh.arch.semantic import (analyzer_required, canon_route, compat_analysis, compat_evidence, contract_digest,  # noqa: F401
                                tool_covers, derive_flow_compat, derive_implementation_state,  # noqa: F401
                                derive_interface_reuse, event_schemas, interface_change, normalise_signature, schema_compat,
                                sr08_interface)

__all__ = ["planning_refusals", "DESIGN_RECORD", "FALLBACKS", "Capability", "CapabilityRegister", "current_design_record",
           "design_binds", "design_record_digest", "manual_design_reviewed", "register", "register_problems",
           # phase 2 w1
           "adaptation_decisions", "adaptation_problems", "affected_criteria", "target_changed",
           "ARCH_DIMENSIONS", "HeldArtifacts", "compare_architectures", "comparison_problems", "constraint_digest", "design_fingerprint",
           "feasibility_check", "feasibility_verdict", "freeze_basis", "spike_meets", "still_current", "schema_compare",
           "CompileResult", "CycleError", "ProposedSynthesizer", "SpecSynthesizer", "Synthesizer", "compile_design",
           "criterion_realisers", "elicitation_questions", "order_problems", "order_respected", "planning_tasks", "requirement_graph", "spec_catalogue",
           "check_submitted_report", "cli_only_criteria", "coverage_report", "derive_coverage", "satisfaction",
           "PROFILES", "Profile", "check_profile_record", "profile", "extraction_question",
           "Reading", "OPAQUE", "SPECS", "TABLES", "TEXTS", "NOT_FOUND", "SourceFile", "SourceReader", "is_pdf", "parse_spec", "read_pdf", "read_rows", "read_source", "spec_doubts",
           "suffix", "uncommented",
           "analyzer_required", "canon_route", "compat_analysis", "compat_evidence", "contract_digest", "tool_covers", "derive_flow_compat", "derive_implementation_state", "derive_interface_reuse",
           "event_schemas", "interface_change", "normalise_signature", "schema_compat", "sr08_interface"]

# Phase 2 (S2.2.2, S2.2.3): ADR rule checks and quality targets into the ARCHITECTURE and QUALITY gates
from asmh.arch.adr_checks import (ARC1_KINDS, architecture_items as adr_check_items, compile_checks as compile_adr_checks,  # noqa: E402
                                  import_graph, inline_rule, rule_problems as adr_rule_problems, run_check as run_adr_check,
                                  spec_problems as rule_spec_problems,
                                  suite_problems as adr_suite_problems, unread_imports, unread_source)
from asmh.arch.quality import quality_gate, set_before_coding  # noqa: E402

__all__ += ["ARC1_KINDS", "adr_check_items", "adr_rule_problems", "adr_suite_problems", "inline_rule", "compile_adr_checks", "import_graph", "quality_gate", "set_before_coding",
            "rule_spec_problems", "run_adr_check", "unread_imports", "unread_source"]
