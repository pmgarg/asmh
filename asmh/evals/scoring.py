"""Multi-step and project-level scoring (LLD C17.2, C17.5; FR-EV-12; S0.3.8; review 02 IR11, IR13).

Given the hidden-test outcomes after each step of an attempt (outcomes[n] = results of the tests of steps 1..n
after step n), compute per-step success, cumulative regression (a later step breaking an earlier step's tests),
STRICT whole-sequence success (every step succeeded when it was taken and nothing regressed later) separately from
FINAL-STATE success (everything passes at the end, possibly after recovering from an intermediate failure), plus the
five project metrics.

Only admitted tests count (IR11): the caller passes the admitted test ids from the validity record; outcomes of
excluded (flaky) tests are ignored everywhere.

Complete-product success (IR13) needs the build, every admitted hidden test, and every applicable mandatory
acceptance obligation of the task: public-interface compatibility when the task declares that metric, repository
integration (the repository's own suite) for brownfield tasks and whenever the task declares it. An obligation
that applies but was not established (None) is not success.
"""
from __future__ import annotations

from typing import Iterable

from asmh.core.api import ValidationError
from asmh.evals.corpus import TaskPackage


def _admitted(task: TaskPackage, admitted: Iterable[str]) -> set[str]:
    adm = set(admitted)
    unknown = adm - {t.id for t in task.tests}
    if unknown:
        raise ValidationError(f"admitted tests not in task {task.id}: {sorted(unknown)}")
    for n in range(1, task.steps + 1):
        if not [t for t in task.tests_of(n) if t.id in adm]:
            raise ValidationError(f"step {n} of {task.id} has no admitted test")
    return adm


def multi_step_scores(task: TaskPackage, outcomes: dict[int, dict[str, str]], admitted: Iterable[str]) -> dict:
    adm = _admitted(task, admitted)
    tests = [t for t in task.tests if t.id in adm]
    per_step, regressions = {}, []
    for n in range(1, task.steps + 1):
        res = outcomes.get(n, {})
        per_step[n] = all(res.get(t.id) == "passed" for t in tests if t.step == n)
        for t in tests:
            if t.step < n and t.active(n) and outcomes.get(t.step, {}).get(t.id) == "passed" \
                    and res.get(t.id) != "passed":
                regressions.append({"test": t.id, "passed_after_step": t.step, "broken_at_step": n})
    final = outcomes.get(task.steps, {})
    final_ok = all(final.get(t.id) == "passed" for t in tests if t.active(task.steps))
    strict = all(per_step.values()) and not regressions and final_ok
    steps_with_regression = len({r["broken_at_step"] for r in regressions})
    return {"per_step_success": per_step,
            "per_step_success_rate": sum(per_step.values()) / task.steps,
            "cumulative_regression": regressions,
            "cumulative_regression_rate": steps_with_regression / max(1, task.steps - 1) if task.steps > 1 else 0.0,
            "strict_sequence_success": strict,
            "final_state_success": final_ok,
            "recovered": final_ok and not strict,
            "whole_sequence_success": strict}


def required_obligations(task: TaskPackage) -> tuple[str, ...]:
    req = ["BUILD_SUCCESS"]
    if "PUBLIC_INTERFACE_COMPATIBILITY" in task.project_metrics:
        req.append("PUBLIC_INTERFACE_COMPATIBILITY")
    if task.brownfield or "REPO_INTEGRATION" in task.project_metrics:
        req.append("REPO_INTEGRATION")
    return tuple(req)


def project_metrics(task: TaskPackage, final: dict[str, str], build_ok: bool, interface_ok: bool | None,
                    repo_suite_ok: bool | None, admitted: Iterable[str]) -> dict:
    """Five project metrics (C17.2): BUILD_SUCCESS, REQUIREMENT_COVERAGE (share of behaviours whose admitted tests
    all pass), PUBLIC_INTERFACE_COMPATIBILITY, REPO_INTEGRATION, COMPLETE_PRODUCT_SUCCESS. None = not applicable, or
    applicable and not established: such an obligation is in `not_established` and among the unmet ones, and COMPLETE_PRODUCT_SUCCESS is
    then None too, unless something failed. Not established is never a pass (V-UC-01)."""
    adm = _admitted(task, admitted)
    tests = [t for t in task.tests if t.id in adm and t.active(task.steps)]   # superseded oracles are obsolete
    behaviours: dict[str, bool] = {}
    for t in tests:
        for b in t.behaviours:
            key = f"{t.step}:{b}"
            behaviours[key] = behaviours.get(key, True) and final.get(t.id) == "passed"
    coverage = sum(behaviours.values()) / len(behaviours) if behaviours else 0.0
    every = all(final.get(t.id) == "passed" for t in tests)
    req = required_obligations(task)
    state = {"BUILD_SUCCESS": build_ok, "PUBLIC_INTERFACE_COMPATIBILITY": interface_ok,
             "REPO_INTEGRATION": repo_suite_ok}
    unmet = [k for k in req if state[k] is not True]
    unknown = [k for k in req if state[k] is None]
    complete = False if not every or len(unmet) > len(unknown) else None if unknown else True
    return {"BUILD_SUCCESS": build_ok, "REQUIREMENT_COVERAGE": coverage,
            "PUBLIC_INTERFACE_COMPATIBILITY": interface_ok if "PUBLIC_INTERFACE_COMPATIBILITY" in req else None,
            "REPO_INTEGRATION": repo_suite_ok if "REPO_INTEGRATION" in req else None,
            "COMPLETE_PRODUCT_SUCCESS": complete,
            "required_obligations": list(req), "unmet_obligations": unmet, "not_established": unknown}
