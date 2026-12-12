"""Public interface of C12 (LLD-C12): context bundle builder and store (S1.8.1), strategies, guard, compaction and
handoff (S1.8.2), loop detector (S1.8.3), artifact warm-start (S1.17.8). Other modules import C12 only here."""
from asmh.context.bundle import (BUILDER_ROLES, KIND_ORDER, Bundle, BundleStore, CandidateItem, Exclusion, build_bundle,
                                 SECRET_PATTERNS, contains_secret)
from asmh.context.strategy import (STRATEGIES, Compaction, ContextGuard, Message, compact, estimate_tokens,
                                   handoff_summary, select_strategy)
from asmh.context.loop import LoopDetector, LoopVerdict, fingerprint
from asmh.context.warmstart import IncrementStart, VerifiedBaseline, start_increment

__all__ = ["BUILDER_ROLES", "KIND_ORDER", "Bundle", "BundleStore", "CandidateItem", "Exclusion", "build_bundle",
           "SECRET_PATTERNS", "contains_secret", "STRATEGIES", "Compaction", "ContextGuard", "Message", "compact", "estimate_tokens",
           "handoff_summary", "select_strategy", "LoopDetector", "LoopVerdict", "fingerprint", "IncrementStart",
           "VerifiedBaseline", "start_increment"]
