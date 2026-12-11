"""Multi-step and project-level scoring (LLD C17.2; FR-EV-12; S0.3.8).

Given the hidden-test outcomes after each step of an attempt (outcomes[n] = results of the tests of steps 1..n
after step n), compute per-step success, cumulative regression (a later step breaking an earlier step's tests) and
whole-sequence success, plus the five project metrics."""
from __future__ import annotations

from asmh.evals.corpus import TaskPackage


def multi_step_scores(task: TaskPackage, outcomes: dict[int, dict[str, str]]) -> dict:
    per_step, regressions = {}, []
    for n in range(1, task.steps + 1):
        res = outcomes.get(n, {})
        per_step[n] = all(res.get(t.id) == "passed" for t in task.tests_of(n))
        for t in task.tests:
            if t.step < n and outcomes.get(t.step, {}).get(t.id) == "passed" and res.get(t.id) != "passed":
                regressions.append({"test": t.id, "passed_after_step": t.step, "broken_at_step": n})
    final = outcomes.get(task.steps, {})
    whole = all(final.get(t.id) == "passed" for t in task.tests)
    steps_with_regression = len({r["broken_at_step"] for r in regressions})
    return {"per_step_success": per_step,
            "per_step_success_rate": sum(per_step.values()) / task.steps,
            "cumulative_regression": regressions,
            "cumulative_regression_rate": steps_with_regression / max(1, task.steps - 1) if task.steps > 1 else 0.0,
            "whole_sequence_success": whole}


def project_metrics(task: TaskPackage, final: dict[str, str], build_ok: bool, interface_ok: bool | None,
                    repo_suite_ok: bool | None) -> dict:
    """Five project metrics (C17.2): BUILD_SUCCESS, REQUIREMENT_COVERAGE (share of behaviours whose tests all
    pass), PUBLIC_INTERFACE_COMPATIBILITY, REPO_INTEGRATION (the repository's own suite passes; brownfield),
    COMPLETE_PRODUCT_SUCCESS (build and every hidden test). None = not applicable to this task."""
    behaviours: dict[str, bool] = {}
    for t in task.tests:
        for b in t.behaviours:
            key = f"{t.step}:{b}"
            behaviours[key] = behaviours.get(key, True) and final.get(t.id) == "passed"
    coverage = sum(behaviours.values()) / len(behaviours) if behaviours else 0.0
    every = all(final.get(t.id) == "passed" for t in task.tests)
    return {"BUILD_SUCCESS": build_ok, "REQUIREMENT_COVERAGE": coverage,
            "PUBLIC_INTERFACE_COMPATIBILITY": interface_ok,
            "REPO_INTEGRATION": repo_suite_ok if task.brownfield else None,
            "COMPLETE_PRODUCT_SUCCESS": bool(build_ok and every)}
