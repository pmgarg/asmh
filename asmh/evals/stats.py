"""Evaluation statistics (LLD C17.3, C17.7; FR-EV-03, FR-EV-13; S0.3.9). Pure, deterministic functions.

* Task-level analysis: trials are averaged per task; tasks are the unit of resampling (C17.3 "bootstrap over tasks").
* Intervals: percentile bootstrap with a fixed seed (reproducible reports).
* Paired tests: sign-flip (randomisation) test on per-task differences; exact for n <= EXACT_MAX, otherwise a seeded
  Monte Carlo with the (count+1)/(N+1) estimator. Multiple comparisons: Holm (p-values), Bonferroni (intervals).
* Verdict: BETTER only when the mean improvement exceeds the pre-registered minimum meaningful improvement (MMI) and
  the corrected interval's lower bound is above zero; WORSE symmetrically; everything else, including any win inside
  the noise band, is NO_DIFFERENCE (FR-EV-13).
* SR-23 promotion bound (`paired_lower_bound_t`) is the reference formula (t quantile via Cornish-Fisher from the
  Bonferroni z), kept identical so that the optimiser (C17.6, later) and the reference agree.
"""
from __future__ import annotations

import itertools
import math
import random
from dataclasses import dataclass
from statistics import NormalDist, fmean
from typing import Any, Mapping, Sequence

from asmh.core.api import ValidationError

DEFAULT_MMI = 0.03          # 3 percentage points (TBC, C17.3)
DEFAULT_SEED = 20261211
BOOTSTRAP_B = 10_000
EXACT_MAX = 16
MC_PERMUTATIONS = 100_000
MIN_TRIALS = 5              # FR-EV-03 default
ACCEPTANCE_MIN_TASKS = 10   # FR-EV-06 (10 to 20 projects) and SR-23 (at least 10 pre-registered paired tasks)
ALPHA = 0.05


def _check(xs: Sequence[float], what: str) -> list[float]:
    vals = [float(x) for x in xs]
    if not vals:
        raise ValidationError(f"{what}: no values")
    if any(math.isnan(v) or math.isinf(v) for v in vals):
        raise ValidationError(f"{what}: non-finite value")
    return vals


@dataclass(frozen=True)
class Interval:
    low: float
    high: float
    level: float


def bootstrap_mean_interval(xs: Sequence[float], level: float = 0.95, seed: int = DEFAULT_SEED,
                            b: int = BOOTSTRAP_B) -> Interval:
    vals = _check(xs, "bootstrap")
    if not 0 < level < 1:
        raise ValidationError("interval level must be in (0, 1)")
    n = len(vals)
    if n == 1:
        return Interval(vals[0], vals[0], level)
    rng = random.Random(seed)
    means = sorted(fmean(rng.choices(vals, k=n)) for _ in range(b))
    alpha = 1 - level
    lo_i = max(0, math.floor(alpha / 2 * b))
    hi_i = min(b - 1, math.ceil((1 - alpha / 2) * b) - 1)
    return Interval(means[lo_i], means[hi_i], level)


def sign_flip_p(diffs: Sequence[float], seed: int = DEFAULT_SEED) -> float:
    """Two-sided p-value of the paired sign-flip test of mean difference = 0."""
    d = _check(diffs, "sign-flip")
    n = len(d)
    obs = abs(sum(d))
    eps = 1e-12 * max(1.0, obs)
    if all(x == 0 for x in d):
        return 1.0
    if n <= EXACT_MAX:
        hits = sum(1 for signs in itertools.product((1, -1), repeat=n)
                   if abs(sum(s * x for s, x in zip(signs, d))) >= obs - eps)
        return hits / 2 ** n
    rng = random.Random(seed)
    hits = sum(1 for _ in range(MC_PERMUTATIONS)
               if abs(sum(x if rng.random() < 0.5 else -x for x in d)) >= obs - eps)
    return (hits + 1) / (MC_PERMUTATIONS + 1)


def holm(pvalues: Sequence[float]) -> list[float]:
    """Holm step-down adjusted p-values (monotone, capped at 1), in input order."""
    m = len(pvalues)
    order = sorted(range(m), key=lambda i: pvalues[i])
    adj, running = [0.0] * m, 0.0
    for rank, i in enumerate(order):
        running = max(running, min(1.0, (m - rank) * pvalues[i]))
        adj[i] = running
    return adj


def t_quantile(z: float, nu: int) -> float:
    """Student t quantile from the normal quantile (Cornish-Fisher; as the reference semantic.t_quantile)."""
    return (z + (z ** 3 + z) / (4 * nu) + (5 * z ** 5 + 16 * z ** 3 + 3 * z) / (96 * nu ** 2)
            + (3 * z ** 7 + 19 * z ** 5 + 17 * z ** 3 - 15 * z) / (384 * nu ** 3))


def bonferroni_z(m: int, level: float = 0.95) -> float:
    return NormalDist().inv_cdf(1 - (1 - level) / (2 * m))


def paired_lower_bound_t(diffs: Sequence[float], comparisons: int = 3) -> float:
    """SR-23: lower bound of the two-sided 95% interval of the mean paired difference, Bonferroni-corrected."""
    d = _check(diffs, "paired bound")
    n = len(d)
    if n < 2:
        return float("-inf")
    m = fmean(d)
    sd = math.sqrt(sum((x - m) ** 2 for x in d) / (n - 1))
    z = round(bonferroni_z(comparisons), 3)          # LLD C17.7 states z = 2.394 for three baselines
    return m - t_quantile(z, n - 1) * sd / math.sqrt(n)


@dataclass(frozen=True)
class PairedComparison:
    candidate: str
    baseline: str
    n_tasks: int
    mean_difference: float
    corrected_interval: Interval       # Bonferroni over `comparisons`
    p_value: float
    p_holm: float
    mmi: float
    qualification: str                 # ACCEPTANCE | DESCRIPTIVE
    verdict: str                       # BETTER | WORSE | NO_DIFFERENCE | INCONCLUSIVE | NOT_ESTABLISHED | NOT_QUALIFIED
    if_lost_passed: Mapping[str, Any] | None = None    # the same analysis with the worse side's lost trials counted as passed (V-SBX-01)


def verdict(mean_diff: float, ci: Interval, mmi: float) -> str:
    """FR-EV-13 interval rule (MMI and corrected interval)."""
    if mean_diff > mmi and ci.low > 0:
        return "BETTER"
    if mean_diff < -mmi and ci.high < 0:
        return "WORSE"
    return "NO_DIFFERENCE"


def qualified_verdict(mean_diff: float, ci: Interval, mmi: float, p_holm: float, n_tasks: int,
                      qualification: str) -> str:
    """IR05. Only an ACCEPTANCE comparison (pre-registered, >= ACCEPTANCE_MIN_TASKS paired tasks) can claim a
    difference: the FR-EV-13 interval rule must hold AND the Holm-corrected paired test must agree (p < ALPHA);
    when the interval rule fires but the test does not, the result is INCONCLUSIVE (no claim). A DESCRIPTIVE
    comparison reports its numbers with verdict NOT_QUALIFIED."""
    if qualification != "ACCEPTANCE":
        return "NOT_QUALIFIED"
    if n_tasks < ACCEPTANCE_MIN_TASKS:
        return "NOT_QUALIFIED"
    v = verdict(mean_diff, ci, mmi)
    if v != "NO_DIFFERENCE" and not p_holm < ALPHA:
        return "INCONCLUSIVE"
    return v


def established(said: str, second: Mapping[str, Any], mmi: float, n_tasks: int, qualification: str) -> str:
    """The claim ``said``, or NOT_ESTABLISHED when the analysis with the lost trials counted as passed does not say it too (V-WAA-02)."""
    low, high = second["corrected_interval"]
    return said if qualified_verdict(second["mean_difference"], Interval(low, high, 0.95), mmi, second["p_holm"], n_tasks,
                                     qualification) == said else "NOT_ESTABLISHED"


def compare_paired(candidate: str, cand_scores: dict[str, float], baselines: dict[str, dict[str, float]],
                   mmi: float = DEFAULT_MMI, level: float = 0.95, seed: int = DEFAULT_SEED,
                   qualification: str = "DESCRIPTIVE", family_size: int | None = None,
                   if_passed: Mapping[str, Mapping[str, float]] | None = None) -> list[PairedComparison]:
    """Candidate against each baseline on the same tasks (per-task mean scores), corrected as one family of
    `family_size` comparisons (default: these baselines). See :func:`compare_family`."""
    return compare_family([(candidate, cand_scores, baselines, qualification)], mmi=mmi, level=level, seed=seed,
                          family_size=family_size, if_passed=if_passed)[0]


def compare_family(groups: Sequence[tuple[str, dict[str, float], dict[str, dict[str, float]], str]], *,
                   mmi: float = DEFAULT_MMI, level: float = 0.95, seed: int = DEFAULT_SEED,
                   family_size: int | None = None,
                   if_passed: Mapping[str, Mapping[str, float]] | None = None) -> list[list[PairedComparison]]:
    """FR-EV-13 / LLD C17.3 over ONE family of comparisons made in several groups (checkpoint 22 FEVALS-02: the main
    comparisons and the ablations, each group paired over its own tasks). Every interval is Bonferroni-corrected to
    1 - (1 - level) / m and the p-values are Holm-adjusted together, m = `family_size` (default: the comparisons
    given). A pre-registered family larger than the comparisons given (e.g. ablations of slices not analysed here)
    counts the missing ones as never rejected (p = 1): Holm stays valid and the correction never shrinks with the
    choice of what is analysed. A family smaller than the comparisons given is refused.

    ``if_passed`` (V-WAA-02; owner, 27 December 2026: no claim of superiority from incomplete measurements): name -> task -> the score with
    the trials that the infrastructure lost counted as passed, for each configuration that lost any. The numbers keep the zeros of C17.3,
    which are careful for the configuration that lost trials and a gift to the other one. So BETTER or WORSE stands only when the same
    analysis says it too with the lost trials of the configuration that comes off worse counted as passed; else it is NOT_ESTABLISHED."""
    if not (isinstance(mmi, (int, float)) and math.isfinite(mmi)) or mmi < 0:
        raise ValidationError("minimum meaningful improvement must be a finite number >= 0")
    given = 0
    for _c, _cs, baselines, qualification in groups:
        if qualification not in ("ACCEPTANCE", "DESCRIPTIVE"):
            raise ValidationError("qualification must be ACCEPTANCE or DESCRIPTIVE")
        if not baselines:
            raise ValidationError("a comparison needs at least one baseline")
        given += len(baselines)
    m = given if family_size is None else family_size
    if isinstance(m, bool) or not isinstance(m, int) or m < given:
        raise ValidationError(f"the comparison family ({family_size!r}) must count at least the {given} comparisons "
                              "made")
    raw, scored = [], []
    for gi, (candidate, cand_scores, baselines, qualification) in enumerate(groups):
        tasks = sorted(cand_scores)
        for name, sc in sorted(baselines.items()):
            if set(sc) != set(tasks):
                raise ValidationError(f"baseline {name} was not run on the same tasks as {candidate} (unpaired)")
            diffs = [cand_scores[t] - sc[t] for t in tasks]
            corrected = bootstrap_mean_interval(diffs, level=1 - (1 - level) / m, seed=seed)
            raw.append((gi, candidate, name, len(tasks), diffs, Interval(corrected.low, corrected.high, level),
                        sign_flip_p(diffs, seed), qualification))
            scored.append((tasks, cand_scores, sc))
    adj = holm([r[6] for r in raw] + [1.0] * (m - given))[:given]
    careful, seen = [], if_passed or {}
    for (_gi, candidate, name, n, diffs, _ci, p, _q), (tasks, mine, theirs) in zip(raw, scored):
        worse = name if fmean(diffs) > 0 else candidate
        if worse in seen:
            high = seen[worse]
            if not all(t in high for t in tasks):
                raise ValidationError(f"{worse}: no score for every task with its lost trials counted as passed")
            diffs = [mine[t] - high[t] if worse == name else high[t] - theirs[t] for t in tasks]
            p = sign_flip_p(diffs, seed)
        careful.append((diffs, p))
    careful_p = holm([p for _, p in careful] + [1.0] * (m - given))[:given]
    out: list[list[PairedComparison]] = [[] for _ in groups]
    for (gi, candidate, name, n, diffs, ci, p, qualification), ph, (low, _), low_ph in zip(raw, adj, careful, careful_p):
        md = fmean(diffs)
        said = qualified_verdict(md, ci, mmi, ph, n, qualification)
        second = None
        if said in ("BETTER", "WORSE") and seen:
            at = bootstrap_mean_interval(low, level=1 - (1 - level) / m, seed=seed)
            second = {"mean_difference": fmean(low), "corrected_interval": [at.low, at.high], "p_holm": low_ph}
            said = established(said, second, mmi, n, qualification)
        out[gi].append(PairedComparison(candidate, name, n, md, ci, p, ph, mmi, qualification, said, second))
    return out
