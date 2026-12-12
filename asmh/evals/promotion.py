"""SR-23 harness promotion check (S0.4.3; LLD C17.3; semantic rule SR-23; FR-EV-15).

PROMOTE needs, in one COMPLETE, ACCEPTANCE-purpose comparison report whose digest verifies:
  * the three matched-budget baselines: parallel sampling (BEST_OF_N), SEQUENTIAL_REFINEMENT and HARNESS_SCALING,
    each with a total budget within 5% of the candidate's;
  * paired per-task results on the same pre-registered tasks, at least ACCEPTANCE_MIN_TASKS of them;
  * against EACH baseline, the Bonferroni-corrected (three comparisons) 95% lower bound of the mean paired difference
    (`paired_lower_bound_t`) at or above the minimum meaningful improvement. A policy may raise the pre-registered
    MMI, never lower it;
  * no changed file on a mandatory-control implementation path (computed from the changed files, never a flag).
Anything else is REJECT with the reasons. A DESCRIPTIVE report (for example the CR-0006 pipeline baseline) never
promotes. This module decides; it does not install anything (the optimiser, C17.6, acts on the decision)."""
from __future__ import annotations

from typing import Iterable, Mapping

from asmh.evals.runner import verify_report_digest
from asmh.evals.stats import ACCEPTANCE_MIN_TASKS, paired_lower_bound_t

SR23_BASELINES = ("BEST_OF_N", "SEQUENTIAL_REFINEMENT", "HARNESS_SCALING")
BUDGET_TOLERANCE = 0.05


def sr23_promotion(report: Mapping, candidate: str, *, changed_files: Iterable[str] = (),
                   mandatory_paths: Mapping[str, str] | None = None, policy_mmi: float | None = None) -> dict:
    errors: list[str] = []
    hit = sorted({(mandatory_paths or {})[f] for f in changed_files if f in (mandatory_paths or {})})
    if hit:
        errors.append(f"SR-23: candidate changes mandatory-control implementation {hit}; mandatory controls are never optimised")
    if not verify_report_digest(report):
        return _out("REJECT", errors + ["SR-23: report digest does not verify"], {})
    if report.get("status") != "COMPLETE":
        errors.append(f"SR-23: report status {report.get('status')!r}, not COMPLETE")
    if report.get("purpose") != "ACCEPTANCE":
        errors.append(f"SR-23: report purpose {report.get('purpose')!r}; only an ACCEPTANCE comparison can promote")
    cfgs = {c["id"]: c for c in report.get("configurations", [])}
    cand = cfgs.get(candidate)
    if cand is None:
        return _out("REJECT", errors + [f"SR-23: candidate {candidate!r} not in the report"], {})
    by_role: dict[str, list[dict]] = {}
    for c in cfgs.values():
        if c["id"] != candidate:
            by_role.setdefault(c["role"], []).append(c)
    mmi = max(float(report.get("mmi", 0.0)), float(policy_mmi) if policy_mmi is not None else 0.0)
    tasks = list(report.get("tasks", []))
    per_c = cand.get("per_task") or {}
    if set(per_c) != set(tasks) or len(tasks) < ACCEPTANCE_MIN_TASKS:
        errors.append(f"SR-23: paired per-task results on at least {ACCEPTANCE_MIN_TASKS} pre-registered tasks are "
                      f"required (candidate has {len(per_c)} of {len(tasks)})")
    bounds = {}
    budget = cand["total_budget_usd"]
    for role in SR23_BASELINES:
        found = by_role.get(role, [])
        if len(found) != 1:
            errors.append(f"SR-23: baseline {role} {'missing' if not found else 'ambiguous'}")
            continue
        b = found[0]
        if abs(b["total_budget_usd"] - budget) > BUDGET_TOLERANCE * budget:
            errors.append(f"SR-23: {role} budget {b['total_budget_usd']} not within 5% of the candidate's {budget}")
        per_b = b.get("per_task") or {}
        if set(per_b) != set(per_c) or not per_c:
            errors.append(f"SR-23: {role} was not run on the same pre-registered tasks as the candidate")
            continue
        lo = paired_lower_bound_t([per_c[t] - per_b[t] for t in sorted(per_c)], comparisons=len(SR23_BASELINES))
        bounds[role] = lo
        if not lo >= mmi:
            errors.append(f"SR-23: paired difference vs {role} has lower bound {lo:.4f}, below the minimum "
                          f"meaningful improvement {mmi}")
    return _out("REJECT" if errors else "PROMOTE", errors, bounds, mmi)


def _out(decision: str, errors: list[str], bounds: dict, mmi: float | None = None) -> dict:
    return {"rule": "SR-23", "decision": decision, "errors": errors, "lower_bounds": bounds, "mmi": mmi}
