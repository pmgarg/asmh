"""Non-functional targets per ISO/IEC 25010 with checks, and the QUALITY gate item QLT-1 (S2.2.3; FR-AC-03;
LLD C13.19 quality model; gates.yaml QLT-1).

A target is a measurable value set before coding and linked to a check:

    {id, version, characteristic, sub_characteristic?, metric, operator (<=, <, >=, >, ==), value, unit,
     check {kind: METRIC|TEST|SCAN, ref}, requirement?, set_at}

Characteristics follow ISO/IEC 25010:2023 (functional suitability, performance efficiency, compatibility,
interaction capability, reliability, security, maintainability, flexibility, safety); the 2011 names usability and
portability are accepted as aliases. `target_problems` refuses a target that is not measurable or has no check;
`set_before_coding` refuses targets set after the first implementation task started. `quality_gate` lists EVERY
target with its check result (AT-FR-AC-03): a target without a measurement is UNVERIFIABLE, which fails QLT-1 like
a missed target (gates.yaml: UNVERIFIABLE counts as FAIL for a mandatory item). A target or measurement that is not a
finite number never passes, and no target at all is a failure, not an empty success.
"""
from __future__ import annotations

import math
import operator
from typing import Any, Iterable, Mapping

CHARACTERISTICS = ("FUNCTIONAL_SUITABILITY", "PERFORMANCE_EFFICIENCY", "COMPATIBILITY", "INTERACTION_CAPABILITY",
                   "RELIABILITY", "SECURITY", "MAINTAINABILITY", "FLEXIBILITY", "SAFETY")
ALIASES = {"USABILITY": "INTERACTION_CAPABILITY", "PORTABILITY": "FLEXIBILITY"}
OPS = {"<=": operator.le, "<": operator.lt, ">=": operator.ge, ">": operator.gt, "==": operator.eq}
CHECK_KINDS = ("METRIC", "TEST", "SCAN")


def finite(v: Any) -> bool:
    """A real, finite number (NaN compares false with everything and an infinite bound is no bound)."""
    try:
        return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)
    except OverflowError:                                    # an integer no float holds (P2C-03: named, never raised)
        return False


def characteristic(name: Any) -> str | None:
    n = str(name or "").strip().upper().replace(" ", "_").replace("-", "_")
    n = ALIASES.get(n, n)
    return n if n in CHARACTERISTICS else None


def target_problems(t: Mapping[str, Any]) -> list[str]:
    E = []
    tid = t.get("id", "?")
    if characteristic(t.get("characteristic")) is None:
        E.append(f"{tid}: characteristic {t.get('characteristic')!r} is not an ISO/IEC 25010 characteristic")
    if not isinstance(t.get("metric"), str) or not t["metric"].strip():
        E.append(f"{tid}: no metric")
    if t.get("operator") not in OPS:
        E.append(f"{tid}: operator must be one of {sorted(OPS)}")
    if not finite(t.get("value")):
        E.append(f"{tid}: value must be a finite number (measurable target)")
    if not t.get("unit"):
        E.append(f"{tid}: no unit")
    ch = t.get("check") or {}
    if ch.get("kind") not in CHECK_KINDS or not ch.get("ref"):
        E.append(f"{tid}: not linked to a check {{kind: {'|'.join(CHECK_KINDS)}, ref}}")
    return E


def set_before_coding(targets: Iterable[Mapping[str, Any]], first_implementation_start: str | None) -> list[str]:
    """Targets must exist before the first IMPLEMENTATION task of the scope started (RFC 3339 UTC strings compare
    lexically when both use the same format)."""
    if first_implementation_start is None:
        return []
    return [f"{t.get('id')}: set at {t.get('set_at')} after coding started at {first_implementation_start}"
            for t in targets if not t.get("set_at") or str(t["set_at"]) > first_implementation_start]


def quality_gate(targets: Iterable[Mapping[str, Any]], measurements: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    """`measurements`: target id -> {value, ref, by, why?} from the verification controller (`why`: how it was measured, or
    why it could not be). `late` on a target: why it was not set before coding (FR-AC-03), which fails it. Returns QLT-1
    with one row per target and per-characteristic coverage."""
    rows, bad = [], []
    ts = list(targets)
    for t in ts:
        probs = target_problems(t)
        m = measurements.get(t.get("id")) or {}
        val = m.get("value")
        if probs:
            verdict, why = "FAIL", "; ".join(probs)
        elif t.get("late"):
            verdict, why = "FAIL", str(t["late"])
        elif m.get("by") != "asmh-verification-controller":
            verdict, why = "UNVERIFIABLE", str(m.get("why") or "no controller measurement")
        elif not finite(val):
            verdict, why = "UNVERIFIABLE", "measurement is not a finite number"
        else:
            ok = OPS[t["operator"]](val, t["value"])
            verdict, why = ("PASS" if ok else "FAIL"), f"{t['metric']} = {val} {t['unit']} (target {t['operator']} {t['value']})"
            why += f"; {m['why']}" if m.get("why") else ""
        rows.append({"target": t.get("id"), "version": t.get("version"), "characteristic": characteristic(t.get("characteristic")),
                     "metric": t.get("metric"), "check": dict(t.get("check") or {}), "measured": val,
                     "measurement_ref": m.get("ref"), "verdict": verdict, "why": why,
                     **({"set_at": t["set_at"]} if "set_at" in t else {})})
        if verdict != "PASS":
            bad.append(f"{t.get('id')}: {verdict} ({why})")
    covered = sorted({r["characteristic"] for r in rows if r["characteristic"]})
    return {"item": "QLT-1", "verdict": "FAIL" if bad or not ts else "PASS", "rows": rows, "failures": bad,
            "characteristics": covered} | ({} if ts else {"failures": ["no quality target is set"]})
