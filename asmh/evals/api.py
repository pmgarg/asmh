"""Public interface of asmh.evals (LLD-0.1)."""
from asmh.evals.capabilities import FR_EV_10, Capability, CapabilityRegistry
from asmh.evals.exit_report import check_exit_report, metric_catalogue, phase_exit_passes, template
from asmh.evals.runner import (ComparisonSpec, EvalConfiguration, TrialExecutor, TrialResult, preflight,
                               render_markdown, run_comparison)
from asmh.evals.stats import (DEFAULT_MMI, Interval, PairedComparison, bootstrap_mean_interval, compare_paired, holm,
                              paired_lower_bound_t, sign_flip_p, verdict)

__all__ = ["FR_EV_10", "Capability", "CapabilityRegistry", "check_exit_report", "metric_catalogue",
           "phase_exit_passes", "template", "ComparisonSpec", "EvalConfiguration", "TrialExecutor", "TrialResult",
           "preflight", "render_markdown", "run_comparison", "DEFAULT_MMI", "Interval", "PairedComparison",
           "bootstrap_mean_interval", "compare_paired", "holm", "paired_lower_bound_t", "sign_flip_p", "verdict"]
