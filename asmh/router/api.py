"""Public interface of C05 (LLD-C05): pinned routing with evaluation-gated changes (S1.6.5) and model profiles with
profile-aware matching (S1.6.8). Other modules import C05 only through this file (LLD-0.1)."""
from asmh.router.escalation import diagnosed, escalate
from asmh.router.profiles import (MODEL_FEATURES, ModelProfiles, estimate_cost_usd, family, gateway_pricing,
                                  profile_gaps, validate_profile)
from asmh.router.routing import (MIN_REPEATED_RUNS, RouteDecision, RoutedModels, check_routing_change, route, table_digest,
                                 validate_table)

__all__ = ["ModelProfiles", "diagnosed", "escalate", "gateway_pricing", "MODEL_FEATURES", "estimate_cost_usd", "family", "profile_gaps", "validate_profile", "MIN_REPEATED_RUNS",
           "RouteDecision", "RoutedModels", "check_routing_change", "route", "table_digest", "validate_table"]
from asmh.router.workload import BY as BY_WORKLOAD_CLASS  # noqa: E402
from asmh.router.workload import WorkloadModels, class_usage, evaluate_classes  # noqa: E402

__all__ += ["BY_WORKLOAD_CLASS", "WorkloadModels", "class_usage", "evaluate_classes"]
