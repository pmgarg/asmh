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
    all pass), PUBLIC_INTERFACE_COMPATIBILITY, REPO_INTEGRATION, COMPLETE_PRODUCT_SUCCESS. None = not applicable."""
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
    return {"BUILD_SUCCESS": build_ok, "REQUIREMENT_COVERAGE": coverage,
            "PUBLIC_INTERFACE_COMPATIBILITY": interface_ok if "PUBLIC_INTERFACE_COMPATIBILITY" in req else None,
            "REPO_INTEGRATION": repo_suite_ok if "REPO_INTEGRATION" in req else None,
            "COMPLETE_PRODUCT_SUCCESS": bool(every and not unmet),
            "required_obligations": list(req), "unmet_obligations": unmet}


# ---------------------------------------------------------------- PUBLIC_INTERFACE_COMPATIBILITY (review 05 IR19)
# Static, so it never runs candidate code: the public surface of a Python tree is every public top-level function and
# class (and the public methods of those classes) of every non-test module, with its positional parameter names and
# which of them have defaults. A later state is compatible with an earlier one when every public name of the earlier
# state still exists, keeps its required positional parameters in order, and adds parameters only with defaults
# (or keyword-only with defaults, or *args/**kwargs).
_SKIP_PARTS = {".asmh", "_asmh_hidden_tests", ".git", "__pycache__", "tests", "test", "docs"}


def _sig(fn) -> dict:
    a = fn.args
    pos = [x.arg for x in a.posonlyargs + a.args]
    n_def = len(a.defaults)
    required = pos[:len(pos) - n_def] if n_def else pos
    kwreq = [k.arg for k, d in zip(a.kwonlyargs, a.kw_defaults) if d is None]
    return {"params": pos, "required": required, "kwonly_required": kwreq,
            "varargs": a.vararg is not None, "varkw": a.kwarg is not None}


def public_interface(root) -> dict:
    import ast
    from pathlib import Path
    root = Path(root)
    surface: dict = {}
    for f in sorted(root.rglob("*.py")):
        rel = f.relative_to(root)
        if f.is_symlink() or set(rel.parts) & _SKIP_PARTS or rel.name.startswith("test_") \
                or rel.name.endswith("_test.py") or rel.name in ("conftest.py", "setup.py"):
            continue
        if any(p.startswith("_") and p != "__init__.py" for p in rel.parts):
            continue
        try:
            tree = ast.parse(f.read_bytes())
        except (SyntaxError, ValueError):
            continue                                      # BUILD_SUCCESS reports it
        mod = ".".join(rel.with_suffix("").parts).removesuffix(".__init__")
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not node.name.startswith("_"):
                surface[f"{mod}:{node.name}"] = _sig(node)
            elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
                surface[f"{mod}:{node.name}"] = {"class": True}
                for m in node.body:
                    if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)) and \
                            (not m.name.startswith("_") or m.name == "__init__"):
                        surface[f"{mod}:{node.name}.{m.name}"] = _sig(m)
    return surface


def interface_breaks(before: dict, after: dict) -> list[str]:
    out = []
    for name, sb in sorted(before.items()):
        sa = after.get(name)
        if sa is None:
            out.append(f"{name}: removed")
            continue
        if sb.get("class") or sa.get("class"):
            if bool(sb.get("class")) != bool(sa.get("class")):
                out.append(f"{name}: kind changed")
            continue
        if sa["params"][:len(sb["params"])] != sb["params"] and not sa["varargs"]:
            out.append(f"{name}: positional parameters changed {sb['params']} -> {sa['params']}")
        elif len(sa["required"]) > len(sb["required"]):
            out.append(f"{name}: new required parameters {sa['required'][len(sb['required']):]}")
        if set(sa["kwonly_required"]) - set(sb["kwonly_required"]):
            out.append(f"{name}: new required keyword-only parameters")
        if (sb["varargs"] and not sa["varargs"]) or (sb["varkw"] and not sa["varkw"]):
            out.append(f"{name}: *args/**kwargs removed")
    return out
