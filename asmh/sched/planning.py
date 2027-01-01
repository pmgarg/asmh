"""SR-24 risk-sensitive planning cycle (S1.16.6; FR-TG-10; LLD C03.6; semantic-rules.yaml SR-24; P01 §3.2, §3.4, §5).

The planner proposes candidates with the eight K5 signals; the control plane DERIVES the cycle's priorities and never
takes the planner's choice (its `selected` flags and `score` are ignored and overwritten):

```
class(c)  = REPAIR if capability(c) is REGRESSED or severity >= 0.8
            else INVESTIGATION if evidence_uncertainty >= 0.6 else c.class
            (a declared class that differs from the derived one is refused, reference kernel plan_cycle)
eligible  = candidates with budget_fit > 0
ranked    = sort eligible by (REPAIR < PRESERVATION < INVESTIGATION < GROWTH, -weighted score)
selected  = ranked[:3]
if repair_streak >= 3 and no GROWTH selected: the last slot goes to the best GROWTH candidate (no starvation)
```

`repair_streak` is derived from the register's cycle history (trailing cycles whose mix has repair > 0 and growth 0),
never supplied. The result is stored in the K5 capability register `planning` block (one controller record per
project, written by ProjectCapabilities.plan_cycle) and admission (asmh.sched.admission) checks every
IMPLEMENTATION or REPAIR task of a `task_graph.update` against it: no planning cycle -> no build work (AT3-05),
an objective outside the derived selection is refused, and the task's criteria must belong to the selected
capability or to an APPROVED requirement that supersedes one of its requirements (reviewer 2 A8).

The function is a port of the reference kernel `semantic.derive_priorities`; tests use the kernel as the oracle.
"""
from __future__ import annotations

import math
from typing import Any, Iterable, Mapping

from asmh.core.api import ValidationError
from asmh.core.interfaces.digests import record_digest

CLASS_ORDER = {"REPAIR": 0, "PRESERVATION": 1, "INVESTIGATION": 2, "GROWTH": 3}
SIGNALS = ("importance", "severity", "dependency_criticality", "repair_cost", "regression_history", "budget_fit",
           "expected_gain", "evidence_uncertainty")
DEFAULT_WEIGHTS = {"importance": 3, "severity": 3, "dependency_criticality": 2, "regression_history": 2,
                   "expected_gain": 1, "budget_fit": 1, "repair_cost": -1, "evidence_uncertainty": -1}
MAX_PRIORITIES = 3
GROWTH_FLOOR_STREAK = 3
BLOCKER_SEVERITY = 0.8
INVESTIGATION_UNCERTAINTY = 0.6
GROWTH_FLOOR = round(1 / MAX_PRIORITIES, 6)          # K5 policy.growth_floor: one reserved slot of three
BUILD_KINDS = ("IMPLEMENTATION", "REPAIR")


def weights_digest(weights: Mapping[str, float] = DEFAULT_WEIGHTS) -> str:
    return record_digest(dict(weights))


def score_candidate(c: Mapping[str, Any], weights: Mapping[str, float] = DEFAULT_WEIGHTS) -> float:
    return round(sum(weights[k] * c["signals"][k] for k in weights), 6)


def derived_class(c: Mapping[str, Any], capability_status: Mapping[str, str]) -> str:
    s = c["signals"]
    if capability_status.get(c.get("capability")) == "REGRESSED" or s["severity"] >= BLOCKER_SEVERITY:
        return "REPAIR"
    if s["evidence_uncertainty"] >= INVESTIGATION_UNCERTAINTY:
        return "INVESTIGATION"
    return c["class"]


def derive_priorities(candidates: list[Mapping[str, Any]], capability_status: Mapping[str, str], repair_streak: int,
                      *, max_priorities: int = MAX_PRIORITIES,
                      growth_floor_streak: int = GROWTH_FLOOR_STREAK) -> tuple[list[str], list[str]]:
    """(selected objectives in priority order, SR-24 class errors). Same result as asmh_ref derive_priorities."""
    errs = [f"SR-24: {c['objective']} class {c['class']} but derived {derived_class(c, capability_status)}"
            for c in candidates if c["class"] != derived_class(c, capability_status)]
    fit = [c for c in candidates if c["signals"]["budget_fit"] > 0]
    ranked = sorted(fit, key=lambda c: (CLASS_ORDER[derived_class(c, capability_status)], -score_candidate(c)))
    sel = ranked[:max_priorities]
    if repair_streak >= growth_floor_streak and not any(derived_class(c, capability_status) == "GROWTH" for c in sel):
        growth = [c for c in ranked if derived_class(c, capability_status) == "GROWTH"]
        if growth and len(sel) == max_priorities:
            sel = sel[:-1] + [growth[0]]
        elif growth:
            sel = sel + [growth[0]]
    return [c["objective"] for c in sel], errs


def repair_streak(cycles: Iterable[Mapping[str, Any]]) -> int:
    """Trailing repair-only cycles: mix.repair > 0 and mix.growth == 0. A cycle without a mix ends the streak."""
    n = 0
    for c in reversed(list(cycles)):
        mix = c.get("mix")
        if not mix or mix.get("growth", 0) != 0 or mix.get("repair", 0) <= 0:
            break
        n += 1
    return n


def check_candidates(candidates: Any, known_capabilities: set[str]) -> list[dict]:
    """Structural checks before derivation (fail closed): objectives unique and non-empty, known class, all eight
    signals finite numbers in [0, 1], a named capability must be in the register."""
    if not isinstance(candidates, list) or not candidates:
        raise ValidationError("SR-24: a planning cycle needs at least one candidate")
    errs, out, seen = [], [], set()
    for i, c in enumerate(candidates):
        if not isinstance(c, Mapping):
            errs.append(f"SR-24: candidate {i} is not an object")
            continue
        obj = c.get("objective")
        if not isinstance(obj, str) or not obj.strip():
            errs.append(f"SR-24: candidate {i} has no objective")
        elif obj in seen:
            errs.append(f"SR-24: duplicate objective {obj!r}")
        seen.add(obj)
        if c.get("class") not in CLASS_ORDER:
            errs.append(f"SR-24: {obj!r}: class {c.get('class')!r} is not one of {sorted(CLASS_ORDER)}")
        sig = c.get("signals")
        if not isinstance(sig, Mapping) or set(sig) != set(SIGNALS):
            errs.append(f"SR-24: {obj!r}: signals must be exactly {list(SIGNALS)}")
        else:
            bad = [k for k in SIGNALS if type(sig[k]) not in (int, float) or not math.isfinite(sig[k])
                   or not 0 <= sig[k] <= 1]
            if bad:
                errs.append(f"SR-24: {obj!r}: signals {bad} must be finite numbers from 0 to 1")
        cap = c.get("capability")
        if cap is not None and cap not in known_capabilities:
            errs.append(f"SR-24: {obj!r}: capability {cap!r} is not in the project's capability register")
        out.append({"objective": obj, "class": c.get("class"), **({"capability": cap} if cap is not None else {}),
                    "signals": {k: sig.get(k) for k in SIGNALS} if isinstance(sig, Mapping) else {}})
    if errs:
        raise ValidationError("; ".join(errs), reasons=errs)
    return out


def mix_of(classes: Iterable[str]) -> dict[str, int]:
    classes = list(classes)
    return {"growth": classes.count("GROWTH"), "repair": classes.count("REPAIR"),
            "preservation": classes.count("PRESERVATION")}


def build_task_errors(view: Any, register: Mapping[str, Any] | None, add_tasks: list[Mapping[str, Any]]) -> list[str]:
    """Admission side of SR-24 for the build tasks (IMPLEMENTATION, REPAIR) of one task_graph.update."""
    build = [a for a in add_tasks if a.get("kind") in BUILD_KINDS]
    if not build:
        return []
    plan = (register or {}).get("_plan")
    if not plan:
        return ["SR-24: IMPLEMENTATION or REPAIR tasks may be added only after the controller derived a planning "
                "cycle (plan_cycle)"]
    sel, caps = plan["selected"], plan["capability_of"]
    by_id = {c["id"]: c for c in register.get("capabilities", [])}
    errs = []
    for a in build:
        c = a.get("client_ref")
        if a["objective"] not in sel:
            errs.append(f"SR-24: {c}: task objective {a['objective']!r} is not one of the derived priorities {sel}")
            continue
        allowed = capability_criteria(view, by_id.get(caps.get(a["objective"])))
        extra = sorted(set(a.get("acceptance_criteria_refs", [])) - allowed)
        if extra:
            errs.append(f"SR-24: {c}: task {a['objective']!r} carries criteria outside its selected capability: "
                        f"{extra}")
    return errs


def capability_criteria(view: Any, cap: Mapping[str, Any] | None) -> set[str]:
    """Criteria a selected capability may touch: those of its requirements and of every APPROVED requirement that
    supersedes one of them (transitively; a changed requirement stays within its capability)."""
    if cap is None:
        return set()
    refs = cap.get("requirement_refs", [])
    own = [p for r in refs if (p := view.projection("requirement", r["id"])) is not None]
    return {k for p in own + current_requirements(view, refs)[0] for k in p.data.get("criteria") or [] if isinstance(k, str)}


def current_requirements(view: Any, refs: Iterable[Mapping[str, Any]]) -> tuple[list[Any], list[str]]:
    """(the APPROVED requirements that `refs` [{id, version}] stand for now, the refs that stand for none). A ref stands for the version it
    names and for every version that supersedes it, however many came in between. One whose last version the owner withdrew asks for nothing
    any more: it is in neither list. Any other ref without an approved requirement (unknown, another version, not approved) is missing."""
    after: dict[str, list[Any]] = {}
    for p in view.projections("requirement"):
        s = p.data.get("supersedes")
        s = s.get("id") if isinstance(s, Mapping) else s
        if isinstance(s, str):
            after.setdefault(s, []).append(p)
    live: dict[str, Any] = {}
    missing = []
    for ref in refs:
        first = view.projection("requirement", ref["id"])
        if first is not None and str(first.data.get("version", first.version)) != str(ref["version"]):
            first = None
        line, todo, seen = ([] if first is None else [first]), [ref["id"]], {ref["id"]}
        while todo:
            for p in after.get(todo.pop(), ()):
                if p.entity_id not in seen:
                    seen.add(p.entity_id)
                    line.append(p)
                    todo.append(p.entity_id)
        now = {p.entity_id: p for p in line if p.state == "APPROVED"}
        live.update(now)
        if not now and not any(p.state == "WITHDRAWN" for p in line):
            missing.append(f"{ref['id']}@{ref['version']}")
    return [live[k] for k in sorted(live)], sorted(set(missing))
