"""Public interface of C12 (LLD-C12): context bundle builder and store (S1.8.1), strategies, guard, compaction and
handoff (S1.8.2), loop detector (S1.8.3), artifact warm-start (S1.17.8). Other modules import C12 only here."""
from asmh.context.bundle import (BUILDER_ROLES, KIND_ORDER, Bundle, BundleStore, CandidateItem, Exclusion, build_bundle,
                                 SECRET_PATTERNS, contains_secret)
from asmh.context.strategy import (STRATEGIES, Compaction, ContextGuard, Message, compact, estimate_tokens,
                                   handoff_summary, select_strategy)
from asmh.context.optional_strategies import HINTS_VERSION, REMINDER_NUMBERS, Reminders, recovery_hint, reminder_numbers, reminders, settings as optional_settings
from asmh.context.repository_files import RepositoryContext, paths_in
from asmh.context.run_context import ArchiveFailed, RunContext, is_overflow
from asmh.context.loop import CONTRACT_KINDS, PROGRESS_STEP, LoopDetector, LoopVerdict, RunLoopMonitor, WorkState, fingerprint
from asmh.context.task_context import (ADR_RULE, CONSUMES, DELIVERABLES, PROTECTED_SOURCES, REWORK_RECORDS, TaskContext, objective_text,
                                       PROTECTED_DECLARATION, PROTECTED_INPUTS, ProtectedSources,
                                       declare_protected_inputs,
                                       material_digest, plane_protected_of, protected_leaks, requirement_words, without_revealing, words_reveal)
from asmh.context.protected_inputs import (FORMAT as PROTECTED_INPUTS_FORMAT, SCAN_WRITER, ResolvedProtectedInputs,
                                           context_scan_problems, declaration_problems, started_runs,
                                           declare_protected_inputs_from_records, hidden_criteria_digest,
                                           hidden_suite_digest, resolve_protected_inputs)
from asmh.context.warmstart import (INTAKE_BASIS, IncrementStart, VerifiedBaseline, baseline_currency, recorded_suites,
                                   checkout_baseline, start_increment, verify_baseline_evidence)

__all__ = ["CONTRACT_KINDS", "PROGRESS_STEP", "HINTS_VERSION", "REMINDER_NUMBERS", "Reminders", "reminder_numbers", "reminders", "optional_settings", "recovery_hint", "REWORK_RECORDS", "BUILDER_ROLES", "KIND_ORDER", "Bundle", "BundleStore", "CandidateItem", "Exclusion", "build_bundle",
           "SECRET_PATTERNS", "contains_secret", "STRATEGIES", "Compaction", "ContextGuard", "Message", "compact", "estimate_tokens",
           "handoff_summary", "select_strategy", "ArchiveFailed", "RunContext", "is_overflow", "RepositoryContext", "paths_in",
           "LoopDetector", "LoopVerdict", "RunLoopMonitor", "WorkState", "fingerprint", "IncrementStart",
           "VerifiedBaseline", "baseline_currency", "recorded_suites", "start_increment", "checkout_baseline", "verify_baseline_evidence", "INTAKE_BASIS",
           "ADR_RULE", "CONSUMES", "DELIVERABLES", "PROTECTED_SOURCES", "TaskContext", "objective_text", "protected_leaks",
           "material_digest", "requirement_words", "without_revealing", "words_reveal", "plane_protected_of", "PROTECTED_INPUTS", "ProtectedSources", "PROTECTED_DECLARATION",
           "declare_protected_inputs",
           "PROTECTED_INPUTS_FORMAT", "SCAN_WRITER", "declaration_problems",
           "ResolvedProtectedInputs", "context_scan_problems", "started_runs", "declare_protected_inputs_from_records",
           "hidden_criteria_digest", "hidden_suite_digest", "resolve_protected_inputs"]
