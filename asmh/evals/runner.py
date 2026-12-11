"""Evaluation runner (LLD C17.3; FR-EV-01 mandatory control, FR-EV-03, FR-EV-13; S0.3.4).

A comparison is pre-registered as a `ComparisonSpec` (its digest is fixed before any trial runs). The runner refuses
to start when configurations differ in model, total budget or mandatory-control set (FR-EV-01), when a matched-budget
harness-scaling baseline (best-of-N, sequential refinement) is missing (FR-EV-13), or when trials per project and
configuration are below 5 (FR-EV-03). Every configuration runs every task the same number of times; infrastructure
failures count as zero (C17.3, P08 App A.1); a configuration's spend is capped at its total budget (SI-01 #8) and a
trial refused for exhausted budget scores zero. Trial execution is delegated to a `TrialExecutor`.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from statistics import fmean
from typing import Any, Mapping, Protocol

from asmh.core.api import PolicyDenied, ValidationError, config_model, record_digest, validate_config
from asmh.evals.stats import DEFAULT_MMI, DEFAULT_SEED, MIN_TRIALS, bootstrap_mean_interval, compare_paired

ROLES = ("CANDIDATE", "PLAIN_AGENT", "BEST_OF_N", "SEQUENTIAL_REFINEMENT", "HARNESS_SCALING", "OTHER")
REQUIRED_BASELINES = ("BEST_OF_N", "SEQUENTIAL_REFINEMENT")
TRIAL_STATUS = ("OK", "INFRA_FAILURE", "BUDGET_EXHAUSTED")


@dataclass(frozen=True)
class EvalConfiguration:
    id: str
    role: str
    model: str
    total_budget_usd: float
    config: Mapping[str, Any]              # full harness configuration (mandatory keys included)

    def mandatory_controls(self) -> dict:
        m = config_model()
        return {k: self.config[k] for k in sorted(m.mandatory) if k in self.config}


@dataclass(frozen=True)
class ComparisonSpec:
    id: str
    candidate: str
    configurations: tuple[EvalConfiguration, ...]
    tasks: tuple[str, ...]
    trials: int = MIN_TRIALS
    mmi: float = DEFAULT_MMI
    seed: int = DEFAULT_SEED

    def digest(self) -> str:
        return record_digest({"id": self.id, "candidate": self.candidate, "tasks": list(self.tasks),
                              "trials": self.trials, "mmi": self.mmi, "seed": self.seed,
                              "configurations": [{"id": c.id, "role": c.role, "model": c.model,
                                                  "total_budget_usd": c.total_budget_usd,
                                                  "config_digest": record_digest(dict(c.config))}
                                                 for c in self.configurations]})


@dataclass(frozen=True)
class TrialResult:
    score: float                           # 0..1 (hidden-test based success measure of the task)
    spend_usd: float
    status: str = "OK"
    detail: str = ""


class TrialExecutor(Protocol):
    def run(self, configuration: EvalConfiguration, task: str, trial: int, budget_usd: float) -> TrialResult: ...


def preflight(spec: ComparisonSpec) -> None:
    """All refusal rules; raises PolicyDenied (FR-EV-01/13 controls) or ValidationError (malformed spec)."""
    cfgs = spec.configurations
    ids = [c.id for c in cfgs]
    if len(ids) != len(set(ids)):
        raise ValidationError("duplicate configuration ids")
    if spec.candidate not in ids:
        raise ValidationError(f"candidate {spec.candidate} is not a configuration")
    if not spec.tasks or len(set(spec.tasks)) != len(spec.tasks):
        raise ValidationError("tasks must be a non-empty list of distinct task ids")
    bad_roles = [c.id for c in cfgs if c.role not in ROLES]
    if bad_roles:
        raise ValidationError(f"unknown roles for {bad_roles}")
    if not isinstance(spec.trials, int) or spec.trials < MIN_TRIALS:
        raise PolicyDenied(f"at least {MIN_TRIALS} trials per project and configuration are required (FR-EV-03)")
    for c in cfgs:
        validate_config(dict(c.config))
        if not (c.total_budget_usd > 0):
            raise ValidationError(f"{c.id}: total budget must be > 0")
    problems = []
    for attr, label in (("model", "model"), ("total_budget_usd", "total budget")):
        vals = {getattr(c, attr) for c in cfgs}
        if len(vals) != 1:
            problems.append(f"configurations differ in {label}: {sorted(map(str, vals))}")
    mand = config_model().mandatory
    for c in cfgs:
        missing = sorted(mand - set(c.config))
        if missing:
            problems.append(f"{c.id}: mandatory controls not set: {missing}")
    digests = {record_digest(c.mandatory_controls()) for c in cfgs}
    if len(digests) != 1:
        problems.append("configurations differ in their mandatory-control set")
    roles = {c.role for c in cfgs if c.id != spec.candidate}
    missing_b = [r for r in REQUIRED_BASELINES if r not in roles]
    if missing_b:
        problems.append(f"matched-budget baselines missing: {missing_b} (FR-EV-13)")
    if problems:
        raise PolicyDenied("comparison refused", issues=problems)


@dataclass
class ConfigurationResult:
    id: str
    role: str
    per_task: dict[str, float] = field(default_factory=dict)
    trials: list[dict] = field(default_factory=list)
    spend_usd: float = 0.0
    infra_failures: int = 0
    budget_refusals: int = 0


def run_comparison(spec: ComparisonSpec, executor: TrialExecutor) -> dict:
    preflight(spec)
    spec_digest = spec.digest()
    per_trial_budget = spec.configurations[0].total_budget_usd / (len(spec.tasks) * spec.trials)
    results: dict[str, ConfigurationResult] = {}
    for c in spec.configurations:
        r = ConfigurationResult(c.id, c.role)
        for task in spec.tasks:
            scores = []
            for k in range(1, spec.trials + 1):
                remaining = c.total_budget_usd - r.spend_usd
                if remaining < per_trial_budget * (1 - 1e-9):
                    tr = TrialResult(0.0, 0.0, "BUDGET_EXHAUSTED", "configuration budget exhausted")
                else:
                    tr = executor.run(c, task, k, per_trial_budget)
                    if tr.status not in TRIAL_STATUS:
                        raise ValidationError(f"executor returned unknown status {tr.status}")
                    if not 0.0 <= tr.score <= 1.0 or tr.spend_usd < 0:
                        raise ValidationError("executor returned an out-of-range score or negative spend")
                if tr.status == "INFRA_FAILURE":
                    r.infra_failures += 1
                if tr.status == "BUDGET_EXHAUSTED":
                    r.budget_refusals += 1
                score = tr.score if tr.status == "OK" else 0.0
                r.spend_usd += tr.spend_usd
                scores.append(score)
                r.trials.append({"task": task, "trial": k, "status": tr.status, "score": score,
                                 "spend_usd": tr.spend_usd, "detail": tr.detail})
            r.per_task[task] = fmean(scores)
        results[c.id] = r
    cand = results[spec.candidate]
    comps = compare_paired(spec.candidate, cand.per_task,
                           {cid: r.per_task for cid, r in results.items() if cid != spec.candidate},
                           mmi=spec.mmi, seed=spec.seed)
    c0 = spec.configurations[0]
    report = {
        "comparison_id": spec.id, "spec_digest": spec_digest,
        "matched": {"model": c0.model, "total_budget_usd": c0.total_budget_usd,
                    "mandatory_controls_digest": record_digest(c0.mandatory_controls())},
        "trials_per_task": spec.trials, "tasks": list(spec.tasks), "mmi": spec.mmi,
        "interval_method": "percentile bootstrap over tasks, seed %d" % spec.seed,
        "test_method": "paired sign-flip, Holm-corrected; intervals Bonferroni-corrected",
        "configurations": [],
        "comparisons": [{**asdict(x), "corrected_interval": asdict(x.corrected_interval)} for x in comps],
    }
    for c in spec.configurations:
        r = results[c.id]
        ci = bootstrap_mean_interval(list(r.per_task.values()), seed=spec.seed)
        report["configurations"].append({
            "id": c.id, "role": c.role, "model": c.model, "total_budget_usd": c.total_budget_usd,
            "mandatory_controls_digest": record_digest(c.mandatory_controls()),
            "n_tasks": len(r.per_task), "n_trials": len(r.trials), "mean": fmean(r.per_task.values()),
            "ci95": [ci.low, ci.high], "spend_usd": r.spend_usd, "infra_failures": r.infra_failures,
            "budget_refusals": r.budget_refusals, "per_task": r.per_task, "trials": r.trials})
    report["report_digest"] = record_digest({k: v for k, v in report.items()})
    return report


def render_markdown(report: dict) -> str:
    m = report["matched"]
    lines = [f"# Evaluation report {report['comparison_id']}", "",
             f"Pre-registered spec {report['spec_digest']}. Model {m['model']}, total budget "
             f"{m['total_budget_usd']} USD per configuration, mandatory controls {m['mandatory_controls_digest']} "
             f"(identical in every configuration). {report['trials_per_task']} trials per task, "
             f"{len(report['tasks'])} tasks. Minimum meaningful improvement {report['mmi']}.", "",
             "| Configuration | Role | n tasks | n trials | Mean | 95% interval | Spend USD | Infra failures |",
             "|---|---|---|---|---|---|---|---|"]
    for c in report["configurations"]:
        lines.append(f"| {c['id']} | {c['role']} | {c['n_tasks']} | {c['n_trials']} | {c['mean']:.4f} | "
                     f"[{c['ci95'][0]:.4f}, {c['ci95'][1]:.4f}] | {c['spend_usd']:.2f} | {c['infra_failures']} |")
    lines += ["", f"Paired comparisons ({report['test_method']}):", "",
              "| Candidate | Baseline | Mean difference | Corrected 95% interval | p | p (Holm) | Verdict |",
              "|---|---|---|---|---|---|---|"]
    for x in report["comparisons"]:
        ci = x["corrected_interval"]
        lines.append(f"| {x['candidate']} | {x['baseline']} | {x['mean_difference']:+.4f} | "
                     f"[{ci['low']:+.4f}, {ci['high']:+.4f}] | {x['p_value']:.4f} | {x['p_holm']:.4f} | "
                     f"{x['verdict']} |")
    return "\n".join(lines) + "\n"
