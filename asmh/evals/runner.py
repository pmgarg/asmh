"""Evaluation runner (LLD C17.3; FR-EV-01 mandatory control, FR-EV-03, FR-EV-13; S0.3.4).

Pre-registration: a `ComparisonSpec` is deep-immutable and its digest (including the digest of every configuration's
complete effective configuration) is fixed before any trial runs (IR04).

Refusals before any trial (FR-EV-01/03/13, IR01): a configuration that is not a complete, compliant effective
configuration (every mandatory control present, always-on controls enabled) - even if every configuration has the
same disabled value; configurations differing in model, total budget or mandatory-control set; a missing matched-
budget baseline (best-of-N, sequential refinement); fewer than 5 trials; invalid budgets.

Budget (C17.3, SI-01 #8, IR03): the matched total budget of a configuration includes the harness-optimisation spend
it already used; the rest is split into equal per-trial reservations. Before each trial the runner reserves one
allocation from the remaining budget (none left: the trial is BUDGET_EXHAUSTED and scores zero, no call); the
executor receives the reservation as its hard limit; afterwards the actual spend is settled. A non-finite or
negative spend, or a spend above the reservation, is a budget violation: the actual spend is kept, no further
trials run, and the comparison is INVALID (no verdicts). This is a post-execution check: the hard cap before
spending is the executor's and the model gateway's job (C02.5 budgets, C17.4), so reports say
`budget_enforcement: "settlement-checked"` and never claim a hard cap.

Task admission (review 03): every task needs a SignedAdmission verified against the trusted issuer keys
(asmh/evals/admission.py). The executor receives exactly the admitted test ids; a trial's score is derived by the
runner from the reported outcome of exactly those tests (1.0 when every admitted test passed, else 0.0). Missing,
extra or unknown outcomes make the trial a task-evidence violation and the comparison INVALID. ACCEPTANCE needs
every task ACCEPTANCE_ELIGIBLE, SEALED and admitted by the Z6 issuer.

Qualification (IR05): ACCEPTANCE comparisons need >= 10 paired tasks and may claim BETTER/WORSE only when the
FR-EV-13 interval rule and the Holm-corrected paired test agree; DESCRIPTIVE comparisons report numbers only.
"""
from __future__ import annotations

import json
import math
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from statistics import fmean
from typing import Any, Iterable, Mapping, Protocol

from asmh.core.api import (NON_WAIVABLE_ITEMS, SEPARATE_GRADING, PolicyDenied, ValidationError, config_model, freeze, record_digest, thaw,
                           validate_config)
from asmh.evals.admission import AdmissionVerifier, SignedAdmission, TaskAdmission
from asmh.evals.trial_journal import TrialJournal
from asmh.evals.stats import (ACCEPTANCE_MIN_TASKS, DEFAULT_MMI, DEFAULT_SEED, MIN_TRIALS, bootstrap_mean_interval,
                              compare_paired)
from asmh.policy.api import gate_items

ROLES = ("CANDIDATE", "PLAIN_AGENT", "BEST_OF_N", "SEQUENTIAL_REFINEMENT", "HARNESS_SCALING", "OTHER")
# P0EV-01 (owner decision 31): how a result was graded. The one method whose result counts for a decision: the assertions run in a
# process the candidate cannot reach (validity.py). Anything else, a report from before this key included, is descriptive.
GRADING = SEPARATE_GRADING
REQUIRED_BASELINES = ("BEST_OF_N", "SEQUENTIAL_REFINEMENT")
TRIAL_STATUS = ("OK", "INFRA_FAILURE", "BUDGET_EXHAUSTED")
PURPOSES = ("ACCEPTANCE", "DESCRIPTIVE")
_EPS = 1e-9


def _money(value: Any, what: str, *, positive: bool) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ValidationError(f"{what} must be a finite number")
    if value < 0 or (positive and value == 0):
        raise ValidationError(f"{what} must be {'> 0' if positive else '>= 0'}")
    return float(value)


def non_waivable_claims(config: Mapping[str, Any]) -> list[str]:
    """The items a configuration closes to waivers beyond those the contract closes for everybody."""
    fixed = {i for items in gate_items().values() for i, waivable in items.items() if not waivable}
    return sorted(set(config.get(NON_WAIVABLE_ITEMS) or ()) - fixed)


@dataclass(frozen=True)
class EvalConfiguration:
    id: str
    role: str
    model: str
    total_budget_usd: float
    config: Mapping[str, Any]              # complete effective configuration; frozen on construction
    optimisation_spend_usd: float = 0.0    # harness-optimisation spend charged to this configuration (C17.3)

    def __post_init__(self):
        object.__setattr__(self, "config", freeze(self.config))
        more = non_waivable_claims(self.config)
        if more:                                        # DEC28-06: a compared run has no gates and no waivers, so nothing would enforce it
            raise ValidationError(f"{self.id}: {NON_WAIVABLE_ITEMS} closes {more}, which nothing enforces in an evaluated run")
        object.__setattr__(self, "total_budget_usd", _money(self.total_budget_usd, f"{self.id}: total budget",
                                                            positive=True))
        object.__setattr__(self, "optimisation_spend_usd", _money(self.optimisation_spend_usd,
                                                                  f"{self.id}: optimisation spend", positive=False))
        if self.optimisation_spend_usd >= self.total_budget_usd:
            raise ValidationError(f"{self.id}: optimisation spend uses the whole matched budget")

    @property
    def trial_budget_usd(self) -> float:
        return self.total_budget_usd - self.optimisation_spend_usd

    def config_digest(self) -> str:
        return validate_config(self.config)

    def mandatory_controls(self) -> dict:
        m = config_model()
        return {k: thaw(self.config[k]) for k in sorted(m.mandatory) if k in self.config}


@dataclass(frozen=True)
class ComparisonSpec:
    id: str
    candidate: str
    configurations: tuple[EvalConfiguration, ...]
    tasks: tuple[str, ...]
    trials: int = MIN_TRIALS
    mmi: float = DEFAULT_MMI
    seed: int = DEFAULT_SEED
    purpose: str = "DESCRIPTIVE"
    admissions: tuple[SignedAdmission, ...] = ()
    environment_digest: str | None = None  # S0.3.7: every trial must report running in exactly this environment
    grading: str | None = None             # P0EV-01: every trial must report being graded by exactly this method
    # CR-0097 clause 2: the admitted hidden tests whose result rests only on what the candidate says of itself ("task::test"), as they were
    # measured before the run; None: not measured. Neither can decide anything: what such a test says is not established
    own_report: tuple[str, ...] | None = None

    def __post_init__(self):
        object.__setattr__(self, "configurations", tuple(self.configurations))
        object.__setattr__(self, "tasks", tuple(str(t) for t in self.tasks))
        object.__setattr__(self, "admissions", tuple(self.admissions))
        if self.own_report is not None:
            object.__setattr__(self, "own_report", tuple(sorted(str(t) for t in self.own_report)))

    def digest(self) -> str:
        env = {} if self.environment_digest is None else {"environment_digest": self.environment_digest}
        how = {} if self.grading is None else {"grading": self.grading}
        how |= {} if self.own_report is None else {"own_report": list(self.own_report)}
        return record_digest({**env, **how, "id": self.id, "candidate": self.candidate, "tasks": list(self.tasks),
                              "trials": self.trials, "mmi": self.mmi, "seed": self.seed, "purpose": self.purpose,
                              "admissions": [a.digest() for a in self.admissions],
                              "configurations": [{"id": c.id, "role": c.role, "model": c.model,
                                                  "total_budget_usd": c.total_budget_usd,
                                                  "optimisation_spend_usd": c.optimisation_spend_usd,
                                                  "config_digest": c.config_digest()}
                                                 for c in self.configurations]})


@dataclass(frozen=True)
class TrialResult:
    outcomes: Mapping[str, str]            # admitted hidden-test id -> passed | failed | ... (graded evidence)
    spend_usd: float
    status: str = "OK"
    detail: str = ""
    environment_digest: str | None = None  # digest of the benchmark environment the trial actually ran in
    metrics: Mapping[str, Any] | None = None   # review 05 IR19: multi-step and project metrics (scoring.py)
    grading: str | None = None             # P0EV-01: the method that made `outcomes` (GRADING)


class TrialExecutor(Protocol):
    def run(self, configuration: EvalConfiguration, task: str, trial: int, budget_usd: float,
            admitted_tests: tuple[str, ...]) -> TrialResult:
        """Run one trial and grade it on exactly `admitted_tests`. `budget_usd` is a hard limit the executor (and
        the model gateway it uses) must enforce BEFORE spending; it reports the actual spend."""
        ...


def verify_admissions(spec: ComparisonSpec, verifier: AdmissionVerifier) -> dict[str, TaskAdmission]:
    """One verified admission per task of the spec (review 03); raises PolicyDenied otherwise."""
    if not isinstance(verifier, AdmissionVerifier):
        raise PolicyDenied("a trusted AdmissionVerifier is required: tasks are never admitted on the caller's word")
    out: dict[str, TaskAdmission] = {}
    for sa in spec.admissions:
        a = verifier.verify(sa)
        if a.task_id in out:
            raise PolicyDenied(f"two admissions for task {a.task_id}")
        out[a.task_id] = a
    missing = [t for t in spec.tasks if t not in out]
    extra = sorted(set(out) - set(spec.tasks))
    if missing or extra:
        raise PolicyDenied(f"tasks without a verified admission {missing}; admissions for unlisted tasks {extra}")
    if spec.purpose == "ACCEPTANCE":
        bad = [t for t, a in out.items() if not (a.admission == "ACCEPTANCE_ELIGIBLE" and a.set == "SEALED"
                                                 and a.issuer_zone == "Z6")]
        if bad:
            raise PolicyDenied(f"ACCEPTANCE needs SEALED, Z6-admitted, ACCEPTANCE_ELIGIBLE tasks; not: {sorted(bad)}")
    return out


def preflight(spec: ComparisonSpec, verifier: AdmissionVerifier | None = None) -> dict[str, TaskAdmission]:
    """All refusal rules; raises PolicyDenied (FR-EV-01/03/13 controls) or ValidationError (malformed spec).
    Returns the verified admissions."""
    cfgs = spec.configurations
    if not all(isinstance(c, EvalConfiguration) for c in cfgs):
        raise ValidationError("configurations must be EvalConfiguration objects")
    ids = [c.id for c in cfgs]
    if len(ids) != len(set(ids)):
        raise ValidationError("duplicate configuration ids")
    if spec.candidate not in ids:
        raise ValidationError(f"candidate {spec.candidate} is not a configuration")
    if not spec.tasks or len(set(spec.tasks)) != len(spec.tasks):
        raise ValidationError("tasks must be a non-empty list of distinct task ids")
    if spec.purpose not in PURPOSES:
        raise ValidationError(f"purpose must be one of {PURPOSES}")
    bad_roles = [c.id for c in cfgs if c.role not in ROLES]
    if bad_roles:
        raise ValidationError(f"unknown roles for {bad_roles}")
    if isinstance(spec.trials, bool) or not isinstance(spec.trials, int) or spec.trials < MIN_TRIALS:
        raise PolicyDenied(f"at least {MIN_TRIALS} trials per project and configuration are required (FR-EV-03)")
    _money(spec.mmi, "minimum meaningful improvement", positive=False)
    if spec.purpose == "ACCEPTANCE" and len(spec.tasks) < ACCEPTANCE_MIN_TASKS:
        raise PolicyDenied(f"an ACCEPTANCE comparison needs at least {ACCEPTANCE_MIN_TASKS} paired tasks")
    if spec.purpose == "ACCEPTANCE" and spec.environment_digest is None:
        raise PolicyDenied("an ACCEPTANCE comparison must name its benchmark environment digest (S0.3.7)")
    if spec.purpose == "ACCEPTANCE" and spec.grading != GRADING:
        raise PolicyDenied(f"an ACCEPTANCE comparison needs grading {GRADING}: the candidate must not be able to write its own "
                           f"result (P0EV-01); this one says {spec.grading!r}")
    if spec.purpose == "ACCEPTANCE" and (why := own_report_problem(spec.own_report)):
        raise PolicyDenied(f"an ACCEPTANCE comparison: {why}")
    if spec.grading not in (None, GRADING):
        raise ValidationError(f"unknown grading method {spec.grading!r}")
    if spec.environment_digest is not None and (not isinstance(spec.environment_digest, str)
                                                or not spec.environment_digest.startswith("sha256:")):
        raise ValidationError("environment_digest must be a sha256: digest")
    problems = []
    for c in cfgs:
        try:
            validate_config(c.config)              # complete + compliant, even if every configuration agrees
        except ValidationError as e:
            problems += [f"{c.id}: {i}" for i in e.extensions.get("issues", [e.detail])]
    for attr, label in (("model", "model"), ("total_budget_usd", "total budget")):
        vals = {getattr(c, attr) for c in cfgs}
        if len(vals) != 1:
            problems.append(f"configurations differ in {label}: {sorted(map(str, vals))}")
    if len({record_digest(c.mandatory_controls()) for c in cfgs}) != 1:
        problems.append("configurations differ in their mandatory-control set")
    roles = {c.role for c in cfgs if c.id != spec.candidate}
    missing_b = [r for r in REQUIRED_BASELINES if r not in roles]
    if missing_b:
        problems.append(f"matched-budget baselines missing: {missing_b} (FR-EV-13)")
    if problems:
        raise PolicyDenied("comparison refused", issues=problems)
    return verify_admissions(spec, verifier)


@dataclass
class ConfigurationResult:
    id: str
    role: str
    per_task: dict[str, float] = field(default_factory=dict)
    trials: list[dict] = field(default_factory=list)
    spend_usd: float = 0.0
    infra_failures: int = 0
    budget_refusals: int = 0


def _graded_score(tr: TrialResult, admitted: tuple[str, ...]) -> tuple[float, str | None]:
    """Score from the outcomes of exactly the admitted tests; (0, reason) when the evidence does not match."""
    if not isinstance(tr.outcomes, Mapping):
        return 0.0, "trial reported no test outcomes"
    got = set(tr.outcomes)
    if got != set(admitted):
        return 0.0, (f"outcomes do not match the admitted tests (missing {sorted(set(admitted) - got)[:5]}, "
                     f"extra {sorted(got - set(admitted))[:5]})")
    return (1.0 if all(tr.outcomes[t] == "passed" for t in admitted) else 0.0), None


def _sealed_set(spec: ComparisonSpec, admitted: Mapping[str, TaskAdmission], sets, set_credential) -> str | None:
    """Review 04: a comparison that touches a SEALED task consumes that sealed set exactly once, in this execution
    path. It must use exactly the tasks of one registered, AVAILABLE sealed set (no mixing, no subsets)."""
    sealed = {t: a for t, a in admitted.items() if a.set == "SEALED"}
    if not sealed:
        return None
    if sets is None or not set_credential:
        raise PolicyDenied("a comparison on SEALED tasks needs the set registry and the evaluation-service "
                           "credential: the sealed set is reserved for single use before any trial runs")
    ids = {a.set_id for a in sealed.values()}
    if len(ids) != 1 or len(sealed) != len(admitted):
        raise PolicyDenied("a sealed comparison uses the tasks of exactly one sealed set and nothing else")
    set_id = ids.pop()
    entry = sets.get(set_id)
    if entry is None or entry.kind != "SEALED":
        raise PolicyDenied(f"{set_id} is not a registered sealed set")
    if entry.state != "AVAILABLE":
        raise PolicyDenied(f"{set_id} is {entry.state}; a sealed set is consumed once")
    if set(entry.tasks) != set(spec.tasks):
        raise PolicyDenied(f"the comparison must use all and only the tasks of {set_id}")
    return set_id


def run_comparison(spec: ComparisonSpec, executor: TrialExecutor, verifier: AdmissionVerifier | None = None, *,
                   sets=None, set_credential: str | None = None, parallel: int = 1, journal: Path | None = None,
                   not_run: Mapping[tuple[str, str, int], str] | None = None) -> dict:
    """`parallel` > 1 runs up to that many trials at once (the executor must be thread-safe). Reservations are taken
    before a trial starts and released at settlement, so concurrent trials never hold more than the matched budget;
    the first rule violation stops new trials (trials already running are still recorded, with their spend); results
    are recorded in the canonical configuration/task/trial order, so the report does not depend on timing. `journal`: a file that
    keeps each finished trial (trial_journal.py); the same comparison started again with it runs only the trials it does not hold.
    `not_run`: (configuration, task, trial) -> why, for lost trials that it holds and that are to run again (V-ZC-01). An executor that
    runs trials again says so with `run_again()`: the same keys -> why each earlier attempt was lost; the report shows them beside the
    score (V-WAA-03)."""
    if isinstance(parallel, bool) or not isinstance(parallel, int) or not 1 <= parallel <= MAX_PARALLEL_TRIALS:
        raise ValidationError(f"parallel must be an integer 1..{MAX_PARALLEL_TRIALS}")
    admitted_by_task = preflight(spec, verifier)
    sealed_id = _sealed_set(spec, admitted_by_task, sets, set_credential)
    if sealed_id and journal is not None:
        raise ValidationError("a comparison on a sealed set is run once: it has no journal to resume from")
    reservation, held = None, None
    if journal is not None:
        held = TrialJournal(journal, {"spec": replace(spec, admissions=()).digest(), "tasks": {
            t: [a.task_digest, a.set, a.admission, sorted(a.admitted_tests), a.manifest_digest] for t, a in admitted_by_task.items()}})
    if sealed_id:
        reservation = sets.reserve_final(set_credential, sealed_id, spec.id, [c.id for c in spec.configurations])
        if set(reservation.tasks) != set(spec.tasks):          # changed between the check and the reservation
            sets.abort_final(set_credential, reservation, "reserved tasks differ from the comparison")
            raise PolicyDenied(f"{sealed_id} tasks changed; reservation aborted (set retired)")
    try:
        for key, why in (not_run or {}).items():
            held.reopen(key, why)
        report = _run_reserved(spec, executor, admitted_by_task, reservation, parallel, held)
    except BaseException as e:
        if reservation is not None:
            sets.abort_final(set_credential, reservation, f"run failed: {type(e).__name__}: {e}")
        raise
    finally:
        if held is not None:
            held.close()
    if reservation is not None:
        sets.complete_final(set_credential, reservation, report["report_digest"])
    # outside report_digest (which stays reproducible); the set registry binds the reservation to that digest
    report["sealed_use"] = ({"set_id": reservation.set_id, "reservation_id": reservation.reservation_id,
                             "state": "RETIRED", "report_digest": report["report_digest"]}
                            if reservation is not None else None)
    return report



MAX_PARALLEL_TRIALS = 8
_NO_RESERVATION = TrialResult({}, 0.0, "BUDGET_EXHAUSTED", "no reservation left in the matched budget")


def _breaks_rule(spec: ComparisonSpec, tr: TrialResult, allocation: float, admitted: tuple[str, ...]) -> bool:
    """The fail-stop conditions of the settlement loop, checked as soon as a trial returns."""
    if tr.status not in TRIAL_STATUS:
        return True
    spend = tr.spend_usd
    if isinstance(spend, bool) or not isinstance(spend, (int, float)) or not math.isfinite(spend) or spend < 0 \
            or spend > allocation + _EPS:
        return True
    if tr.status == "OK" and (_graded_score(tr, admitted)[1] or tr.grading != spec.grading):
        return True
    return _other_environment(spec, tr)


def _other_environment(spec: ComparisonSpec, tr: TrialResult) -> bool:
    """A trial that ran elsewhere than the spec says, or does not say where it was graded. One the infrastructure lost before an
    environment was established names none: it scores zero as a failure of the infrastructure, which is no evidence of another one."""
    if spec.environment_digest is None or (tr.status == "INFRA_FAILURE" and tr.environment_digest is None):
        return False
    return tr.environment_digest != spec.environment_digest


def _execute_trials(spec: ComparisonSpec, executor: TrialExecutor, admitted_by_task: Mapping[str, TaskAdmission],
                    n_trials: int, parallel: int, journal: TrialJournal | None = None) -> dict:
    """Start the trials in canonical order, at most `parallel` at once. A trial starts only if its configuration's
    matched budget still covers its allocation after the spend settled so far AND the allocations of its running
    trials; otherwise it is recorded as BUDGET_EXHAUSTED without running. A trial of the journal is settled first and not run again;
    one that ends is in the journal before anything else counts on it. After the first rule violation or executor
    error no trial starts; running ones finish and are returned (an error is re-raised after they finish)."""
    from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait

    out: dict = {}
    settled = {c.id: c.optimisation_spend_usd for c in spec.configurations}
    held = {c.id: 0.0 for c in spec.configurations}
    state: dict[str, Any] = {"stop": False, "error": None}

    def settle(key, c, allocation, admitted, get):
        held[c.id] -= allocation
        try:
            tr = get()
        except BaseException as e:                       # noqa: BLE001 - re-raised once running trials finish
            state["stop"] = True
            state["error"] = state["error"] or e
            return
        out[key] = tr
        s = tr.spend_usd
        if not isinstance(s, bool) and isinstance(s, (int, float)) and math.isfinite(s) and s >= 0:
            settled[c.id] += s
        if _breaks_rule(spec, tr, allocation, admitted):
            state["stop"] = True

    def trial(key, c, allocation, admitted):
        tr = executor.run(c, key[1], key[2], allocation, admitted)
        if journal is not None and isinstance(tr, TrialResult):
            journal.add(key, tr)
        return tr

    if journal is not None:
        for c in spec.configurations:
            for key in [(c.id, t, k) for t in spec.tasks for k in range(1, spec.trials + 1)]:
                if key in journal.done:
                    held[c.id] += c.trial_budget_usd / n_trials
                    settle(key, c, c.trial_budget_usd / n_trials, admitted_by_task[key[1]].admitted_tests,
                           lambda: TrialResult(**journal.done[key]))

    pool = ThreadPoolExecutor(max_workers=parallel) if parallel > 1 else None
    running: dict = {}
    try:
        for c in spec.configurations:
            allocation = c.trial_budget_usd / n_trials
            for task in spec.tasks:
                admitted = admitted_by_task[task].admitted_tests
                for k in range(1, spec.trials + 1):
                    while len(running) >= parallel:
                        done, _ = wait(running, return_when=FIRST_COMPLETED)
                        for f in sorted(done, key=lambda f: running[f][0]):
                            settle(*running.pop(f), f.result)
                    if state["stop"]:
                        raise StopIteration
                    key = (c.id, task, k)
                    if key in out:
                        continue
                    if c.total_budget_usd - settled[c.id] - held[c.id] + _EPS < allocation:
                        out[key] = _NO_RESERVATION
                        continue
                    held[c.id] += allocation
                    if pool is None:
                        settle(key, c, allocation, admitted, lambda: trial(key, c, allocation, admitted))
                    else:
                        running[pool.submit(trial, key, c, allocation, admitted)] = \
                            (key, c, allocation, admitted)
    except StopIteration:
        pass
    finally:
        if pool is not None:
            for f in list(running):
                wait([f])
                settle(*running.pop(f), f.result)
            pool.shutdown(wait=True)
    if state["error"] is not None:
        raise state["error"]
    return out

def _run_reserved(spec: ComparisonSpec, executor: TrialExecutor, admitted_by_task: Mapping[str, TaskAdmission],
                  reservation=None, parallel: int = 1, journal: TrialJournal | None = None) -> dict:
    spec_digest = spec.digest()
    n_trials = len(spec.tasks) * spec.trials
    results: dict[str, ConfigurationResult] = {}
    violations: list[dict] = []
    env_violations: list[dict] = []
    ran = _execute_trials(spec, executor, admitted_by_task, n_trials, parallel, journal)
    repeated = executor.run_again() if hasattr(executor, "run_again") else {}
    for c in spec.configurations:
        r = ConfigurationResult(c.id, c.role, spend_usd=c.optimisation_spend_usd)
        allocation = c.trial_budget_usd / n_trials
        for task in spec.tasks:
            scores = []
            for k in range(1, spec.trials + 1):
                if (c.id, task, k) not in ran:          # not started: an earlier trial broke a rule (fail-stop)
                    break
                tr = ran[(c.id, task, k)]
                if tr is _NO_RESERVATION:
                    tr = TrialResult({}, 0.0, "BUDGET_EXHAUSTED", "no reservation left in the matched budget")
                else:
                    admitted = admitted_by_task[task].admitted_tests
                    if tr.status not in TRIAL_STATUS:
                        raise ValidationError(f"executor returned unknown status {tr.status}")
                    spend = tr.spend_usd
                    if isinstance(spend, bool) or not isinstance(spend, (int, float)) or not math.isfinite(spend) \
                            or spend < 0:
                        violations.append({"configuration": c.id, "task": task, "trial": k,
                                           "reason": f"invalid spend {spend!r}"})
                        tr = replace(tr, spend_usd=0.0)
                    elif spend > allocation + _EPS:
                        violations.append({"configuration": c.id, "task": task, "trial": k,
                                           "reason": f"spend {spend} above reservation {allocation}"})
                    graded, why = _graded_score(tr, admitted) if tr.status == "OK" else (0.0, None)
                    if why:
                        violations.append({"configuration": c.id, "task": task, "trial": k,
                                           "reason": f"task evidence violation: {why}"})
                    if tr.status == "OK" and tr.grading != spec.grading:
                        violations.append({"configuration": c.id, "task": task, "trial": k,
                                           "reason": f"trial graded by {tr.grading!r}, spec requires {spec.grading!r}"})
                    if _other_environment(spec, tr):
                        env_violations.append({"configuration": c.id, "task": task, "trial": k,
                                               "reason": f"trial ran in environment {tr.environment_digest!r}, "
                                                         f"spec requires {spec.environment_digest}"})
                if tr.status == "INFRA_FAILURE":
                    r.infra_failures += 1
                if tr.status == "BUDGET_EXHAUSTED":
                    r.budget_refusals += 1
                score = graded if tr.status == "OK" else 0.0
                r.spend_usd += tr.spend_usd
                scores.append(score)
                r.trials.append({"task": task, "trial": k, "status": tr.status, "score": score,
                                 "reserved_usd": allocation, "spend_usd": tr.spend_usd, "detail": tr.detail,
                                 "environment_digest": tr.environment_digest,
                                 "outcomes": dict(sorted((tr.outcomes or {}).items())),
                                 "metrics": thaw(tr.metrics) if tr.metrics is not None else None})
            if scores:
                r.per_task[task] = fmean(scores)
        results[c.id] = r
    for r in results.values():
        if r.spend_usd > spec.configurations[0].total_budget_usd + _EPS:
            violations.append({"configuration": r.id, "reason": f"total spend {r.spend_usd} above matched budget"})
    c0 = spec.configurations[0]
    report = {
        "comparison_id": spec.id, "spec_digest": spec_digest, "purpose": spec.purpose,
        "status": "INVALID" if violations or env_violations else "COMPLETE", "budget_violations": violations,
        "environment_digest": spec.environment_digest, "environment_violations": env_violations, "grading": spec.grading,
        "own_report": None if spec.own_report is None else list(spec.own_report),
        "budget_enforcement": "settlement-checked (hard cap before spending is the executor's and gateway's)",
        "matched": {"model": c0.model, "total_budget_usd": c0.total_budget_usd,
                    "mandatory_controls_digest": record_digest(c0.mandatory_controls())},
        "trials_per_task": spec.trials, "tasks": list(spec.tasks), "mmi": spec.mmi,
        "admissions": {t: {"set_id": a.set_id, "task_digest": a.task_digest, "set": a.set, "admission": a.admission,
                           "issuer": a.issuer, "issuer_zone": a.issuer_zone, "n_admitted_tests": len(a.admitted_tests),
                           "manifest_digest": a.manifest_digest} for t, a in admitted_by_task.items()},
        "interval_method": "percentile bootstrap over tasks, seed %d" % spec.seed,
        "test_method": "paired sign-flip, Holm-corrected; intervals Bonferroni-corrected",
        "configurations": [], "comparisons": [],
    }
    if parallel > 1:                           # serial reports stay byte-identical to earlier ones
        report["parallel_trials"] = parallel
    complete = not violations and not env_violations and all(len(r.per_task) == len(spec.tasks) for r in results.values())
    if complete:
        cand = results[spec.candidate]
        comps = compare_paired(spec.candidate, cand.per_task,
                               {cid: r.per_task for cid, r in results.items() if cid != spec.candidate},
                               mmi=spec.mmi, seed=spec.seed, qualification=spec.purpose,
                               if_passed={cid: lost_as_passed(r.trials) for cid, r in results.items() if r.infra_failures})
        report["comparisons"] = [{k: v for k, v in asdict(x).items() if k != "if_lost_passed"} | {"corrected_interval": asdict(x.corrected_interval)}
                                 | ({"if_lost_passed": dict(x.if_lost_passed)} if x.if_lost_passed else {})
                                 | ({"lost_trials": {"candidate": cand.infra_failures, "baseline": results[x.baseline].infra_failures}}
                                    if any(r.infra_failures for r in results.values()) else {}) for x in comps]
    for c in spec.configurations:
        r = results[c.id]
        vals = list(r.per_task.values())
        ci = bootstrap_mean_interval(vals, seed=spec.seed) if vals else None
        report["configurations"].append({
            "id": c.id, "role": c.role, "model": c.model, "total_budget_usd": c.total_budget_usd,
            "optimisation_spend_usd": c.optimisation_spend_usd, "config_digest": c.config_digest(),
            "mandatory_controls_digest": record_digest(c.mandatory_controls()),
            "n_tasks": len(r.per_task), "n_trials": len(r.trials), "mean": fmean(vals) if vals else None,
            "ci95": [ci.low, ci.high] if ci else None, "spend_usd": r.spend_usd, "infra_failures": r.infra_failures,
            "budget_refusals": r.budget_refusals, "per_task": r.per_task, "trials": r.trials,
            "metrics_summary": metrics_summary(r.trials, [t for x in results.values() for t in x.trials]),
            **({"no_choice": blind} if (blind := no_choice(r.trials)) else {}),
            **({"lost_trials": lost} if (lost := lost_trials(r.trials)) else {}),
            **({"trials_run_again": again} if (again := [f"{t}/trial-{k}: {w}" for (cid, t, k), whys in sorted(repeated.items())
                                                         if cid == c.id for w in whys]) else {})})
    report["report_digest"] = record_digest(report)
    return report


def no_choice(trials: list[dict]) -> list[str]:
    """The tasks where an arm of several samples had nothing to choose by, as the executor's metrics say (V-P0-03; FR-EV-02, FR-EV-13)."""
    return sorted({t["task"] for t in trials if ((t.get("metrics") or {}).get("choice") or {}).get("visible_tests") == 0})


def lost_trials(trials: list[dict]) -> list[str]:
    """The trials that the infrastructure lost, by name and reason: each counts 0 in the score (P08#03), so they stand beside it."""
    out = []
    for t in trials:
        if t["status"] == "INFRA_FAILURE":
            try:
                why = json.loads(t["detail"])["why"]
            except (ValueError, KeyError, TypeError):
                why = t["detail"]
            out.append(f"{t['task']}/trial-{t['trial']}: {str(why)[:300]}")
    return out


def lost_as_passed(trials: Iterable[Mapping]) -> dict[str, float]:
    """task -> its mean score if every trial that the infrastructure lost had passed: the most that nobody can rule out (V-WAA-02)."""
    by: dict[str, list[float]] = {}
    for t in trials:
        by.setdefault(t["task"], []).append(1.0 if t["status"] == "INFRA_FAILURE" else t["score"])
    return {task: fmean(xs) for task, xs in by.items()}


_RATE_KEYS = ("strict_sequence_success", "final_state_success", "recovered")
_PROJECT_KEYS = ("BUILD_SUCCESS", "PUBLIC_INTERFACE_COMPATIBILITY", "REPO_INTEGRATION", "COMPLETE_PRODUCT_SUCCESS")


def _applies(trials: list[dict]) -> set[tuple[str, str]]:
    """(task, project metric) that some trial of the comparison shows to apply: a task's obligations are the same in every trial."""
    out = set()
    for t in trials:
        p = (t.get("metrics") or {}).get("project") or {}
        out |= {(t.get("task", ""), k) for k in _PROJECT_KEYS
                if p.get(k) is not None or k in (*p.get("required_obligations", ()), *(["COMPLETE_PRODUCT_SUCCESS"] if p else ()))}
    return out


def metrics_summary(trials: list[dict], comparison: list[dict] | None = None) -> dict | None:
    """Review 05 IR19: per configuration, the share of trials with strict whole-sequence success, final-state
    success and recovery; mean per-step success and cumulative-regression rates; the five project metrics (share
    of trials where an applicable obligation held; trials where it does not apply are not counted).

    P0A-05: a trial that did not finish (budget, wall clock, infrastructure) has no metrics and succeeded in nothing: it counts in every
    success rate, as it counts zero in the score (C17.3). An obligation that applies and that a finished trial did not establish has no
    rate: neither success nor failure is known (`not_established` says in how many trials; V-UC-01). The rate of
    complete products of the tasks without an original repository then stands apart, since it can be known when that of all tasks cannot
    (V-WC-02): for every configuration, also for one whose repository tasks all failed, or the two could not be compared (V-XC-04).
    The regression rate is of the measured trials only (`n_trials_with_metrics` of `n_trials`): what never ran shows no regression and
    no absence of one.
    `comparison`: the trials of every configuration, which show what applies to a task that no trial of this one finished."""
    comparison = trials if comparison is None else comparison
    if not any(t.get("metrics") for t in comparison):
        return None
    ms, n = [t["metrics"] for t in trials if t.get("metrics")], len(trials)
    out: dict[str, Any] = {"n_trials": n, "n_trials_with_metrics": len(ms)}
    for k in _RATE_KEYS:
        out[k + "_rate"] = sum(1.0 for m in ms if m["sequence"][k]) / n if n else 0.0
    out["per_step_success_rate"] = math.fsum(m["sequence"]["per_step_success_rate"] for m in ms) / n if n else 0.0
    out["cumulative_regression_rate"] = fmean(m["sequence"]["cumulative_regression_rate"] for m in ms) if ms else None
    out["trials_with_regression"] = sum(1 for m in ms if m["sequence"]["cumulative_regression"])
    out["REQUIREMENT_COVERAGE"] = math.fsum(m["project"]["REQUIREMENT_COVERAGE"] for m in ms) / n if n else 0.0
    applies = _applies(comparison)
    for k in _PROJECT_KEYS:
        held = [t["metrics"]["project"].get(k) if t.get("metrics") else False for t in trials if (t.get("task", ""), k) in applies]
        unknown = sum(h is None for h in held)
        out[k] = {"rate": sum(h is True for h in held) / len(held) if held and not unknown else None, "applicable": len(held),
                  **({"not_established": unknown} if unknown else {})}
    if any(t.get("metrics") and t["metrics"]["project"].get("COMPLETE_PRODUCT_SUCCESS") is None
           and (t.get("task", ""), "COMPLETE_PRODUCT_SUCCESS") in applies for t in comparison):
        held = [bool(t.get("metrics")) and t["metrics"]["project"].get("COMPLETE_PRODUCT_SUCCESS") for t in trials
                if (task := t.get("task", ""), "REPO_INTEGRATION") not in applies and (task, "COMPLETE_PRODUCT_SUCCESS") in applies]
        known = held and all(h is not None for h in held)
        out["COMPLETE_PRODUCT_SUCCESS"]["without_original_repository"] = {
            "rate": sum(h is True for h in held) / len(held) if known else None, "applicable": len(held)}
    return out


# Keys a report carries outside its digest: the digest itself, the sealed-set binding written after the digest
# (it names the digest), and the CR-0006 pipeline-baseline annotation added by tools/pipeline_baseline.py.
UNDIGESTED_KEYS = ("report_digest", "sealed_use", "pipeline_baseline")


def verify_report_digest(report) -> bool:
    try:
        return report.get("report_digest") == record_digest({k: v for k, v in report.items()
                                                             if k not in UNDIGESTED_KEYS})
    except Exception:                                   # a value JCS cannot represent never verifies
        return False


def own_report_problem(tests) -> str | None:
    """CR-0097 clause 2: a separate process is necessary and not sufficient. Why the scores qualify nothing (None: they may)."""
    if not isinstance(tests, (list, tuple)):
        return "nobody measured which hidden tests rest only on the candidate's own report: not established, descriptive only (CR-0097)"
    return f"the results of {list(tests)[:5]} rest only on the candidate's own report: not established, descriptive only (CR-0097)" if tests else None


def grading_problem(report) -> str | None:
    """Why a report's scores decide nothing (None: they may). A report that does not name the separated method was graded where the
    candidate could write the result, as every report of phase 0 was."""
    how = report.get("grading") if isinstance(report, Mapping) else None
    return own_report_problem(report.get("own_report")) if how == GRADING else (f"graded by {how or 'the method of phase 0, in the process of the candidate'}: quarantined, "
                                        f"descriptive only (P0EV-01); a decision needs {GRADING}")


def render_markdown(report: dict) -> str:
    m = report["matched"]
    lines = [f"# Evaluation report {report['comparison_id']} ({report['purpose']}, {report['status']})", "",
             f"Pre-registered spec {report['spec_digest']}. Model {m['model']}, total budget "
             f"{m['total_budget_usd']} USD per configuration (including optimisation spend), mandatory controls "
             f"{m['mandatory_controls_digest']} (identical in every configuration). {report['trials_per_task']} "
             f"trials per task, {len(report['tasks'])} tasks. Minimum meaningful improvement {report['mmi']}. "
             f"Budget enforcement: {report['budget_enforcement']}.", ""]
    lines.append(f"Benchmark environment: {report.get('environment_digest') or 'not bound (descriptive only)'}.")
    if grading_problem(report):
        lines.append(f"QUARANTINED scores: {grading_problem(report)}.")
    for v in report["budget_violations"]:
        lines.append(f"* BUDGET VIOLATION: {v}")
    for v in report.get("environment_violations", []):
        lines.append(f"* ENVIRONMENT VIOLATION: {v}")
    lines += ["", "| Configuration | Role | n tasks | n trials | Mean | 95% interval | Spend USD | Infra failures |",
              "|---|---|---|---|---|---|---|---|"]
    for c in report["configurations"]:
        mean = "-" if c["mean"] is None else f"{c['mean']:.4f}"
        ci = "-" if c["ci95"] is None else f"[{c['ci95'][0]:.4f}, {c['ci95'][1]:.4f}]"
        lines.append(f"| {c['id']} | {c['role']} | {c['n_tasks']} | {c['n_trials']} | {mean} | {ci} | "
                     f"{c['spend_usd']:.2f} | {c['infra_failures']} |")
    for c in report["configurations"]:
        if c.get("lost_trials"):
            lines += ["", f"{len(c['lost_trials'])} of {c['n_trials']} trials of {c['id']} were lost by the infrastructure and count 0 in its score "
                          "and rates, which says nothing about the configuration:", *(f"* {x}" for x in c["lost_trials"])]
        if c.get("no_choice"):
            lines += ["", f"{c['id']} tries several samples and keeps the one that passes most of the task's visible tests. These tasks have no visible test, so "
                          f"its first sample that ended was graded and the others bought nothing: {', '.join(c['no_choice'])}. There it is one agent with "
                          "a part of the budget, and its score says nothing of a choice among samples."]
        if c.get("trials_run_again"):
            lines += ["", f"{len(c['trials_run_again'])} earlier attempts at trials of {c['id']} are in no score: their loss ended the whole run, and the "
                          "trials ran again when the owner had it continued:", *(f"* {x}" for x in c["trials_run_again"])]
    if any(c.get("metrics_summary") for c in report["configurations"]):
        lines += ["", "Multi-step and project metrics (share of all trials, one that did not finish counts as not successful; "
                  "regression rate: of the measured trials; review 05 IR19):", "",
                  "| Configuration | Measured trials | Strict sequence | Final state | Recovered | Per-step | Regression rate | "
                  "Build | Interface | Repo integration | Complete product |", "|---|---|---|---|---|---|---|---|---|---|---|"]
        for c in report["configurations"]:
            m = c.get("metrics_summary")
            if not m:
                continue
            f = lambda k: f"not established ({m[k]['not_established']} of {m[k]['applicable']})" if m[k].get("not_established") \
                else "-" if m[k]["rate"] is None else f"{m[k]['rate']:.2f} ({m[k]['applicable']})"  # noqa: E731
            apart = m["COMPLETE_PRODUCT_SUCCESS"].get("without_original_repository") or {}
            alone = f"; {apart['rate']:.2f} ({apart['applicable']}) on the tasks without an original repository" \
                if apart.get("rate") is not None else ""
            regression = "-" if m["cumulative_regression_rate"] is None else f"{m['cumulative_regression_rate']:.2f}"
            measured = f"{m['n_trials_with_metrics']} of {m.get('n_trials', c['n_trials'])}"
            lines.append(f"| {c['id']} | {measured} | {m['strict_sequence_success_rate']:.2f} | {m['final_state_success_rate']:.2f} "
                         f"| {m['recovered_rate']:.2f} | {m['per_step_success_rate']:.2f} | "
                         f"{regression} | {f('BUILD_SUCCESS')} | "
                         f"{f('PUBLIC_INTERFACE_COMPATIBILITY')} | {f('REPO_INTEGRATION')} | "
                         f"{f('COMPLETE_PRODUCT_SUCCESS')}{alone} |")
    lines += ["", f"Paired comparisons ({report['test_method']}):", "",
              "| Candidate | Baseline | Mean difference | Corrected 95% interval | p | p (Holm) | Verdict |",
              "|---|---|---|---|---|---|---|"]
    for x in report["comparisons"]:
        ci = x["corrected_interval"]
        lines.append(f"| {x['candidate']} | {x['baseline']} | {x['mean_difference']:+.4f} | "
                     f"[{ci['low']:+.4f}, {ci['high']:+.4f}] | {x['p_value']:.4f} | {x['p_holm']:.4f} | "
                     f"{x['verdict']} |")
    if any(x["verdict"] == "NOT_ESTABLISHED" for x in report["comparisons"]):
        lines += ["", "NOT_ESTABLISHED: the difference is claimed for neither side, because it does not hold when the trials that the infrastructure "
                      "lost are counted as passed."]
    if not report["comparisons"]:
        lines.append("| - | - | - | - | - | - | no verdicts (comparison not complete) |")
    return "\n".join(lines) + "\n"
