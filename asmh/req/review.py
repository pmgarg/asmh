"""Automated specification review rounds, independent requirement-quality review and the stakeholder map
(S1.7.1, S1.17.7; FR-RQ-07, FR-RQ-13; LLD C06.1, C06.7; P14 §3.1-§3.2, §4.6; ISO/IEC/IEEE 29148).

* `review_rounds` is the automated reviewer pass before sign-off: deterministic checks for unambiguity,
  completeness, consistency and testability, with at most `max_rounds` (default 3) refinement rounds. A model-based
  refiner may be plugged in; the verdicts are always recomputed by these checks, never taken from the refiner.
* `apply_quality_review` applies the result of the independent REQUIREMENT_REVIEW verification job (C13.14): every
  requirement is judged on the eight 29148 characteristics and the set on completeness and consistency. Item verdicts
  come from the verification controller (SR-07 derives them from scores); the author of a requirement can never be
  its reviewer. Any FAIL or UNVERIFIABLE is a defect and blocks SPEC like a BLOCKING ambiguity.
* `stakeholder_map_problems` checks the discovery stakeholder map: each class CONSULTED, SIMULATED or NOT_APPLICABLE
  with a reason; a simulated persona never counts as consulted and its answers never count as a stakeholder
  statement.
"""
from __future__ import annotations

from typing import Any, Callable, Iterable, Mapping, Sequence

from asmh.core.api import ValidationError, record_digest, thaw
from asmh.req.linter import VAGUE, lint_criteria

CHARACTERISTICS_29148 = ("necessary", "unambiguous", "complete", "singular", "feasible", "verifiable", "correct",
                         "conforming")
SET_CHARACTERISTICS = ("complete", "consistent")
STAKEHOLDER_CLASSES = ("end_user", "administrator", "support", "security", "operations", "compliance", "integrators")
MAP_STATUSES = ("CONSULTED", "SIMULATED", "NOT_APPLICABLE")
MAX_ROUNDS = 3

Refiner = Callable[[list[dict[str, Any]], list[str]], list[dict[str, Any]]]


def _norm(s: str) -> str:
    return " ".join(str(s).lower().split())


def check_set(drafts: Sequence[Mapping[str, Any]], report: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """One deterministic review pass over requirement drafts (proposal bodies or entity data) and the elicitation
    report. Returns the K5 elicitation-report `review` verdicts with findings (without the round count)."""
    f = {"unambiguity": [], "completeness": [], "consistency": [], "testability": []}
    seen_titles: dict[str, str] = {}
    by_trigger: dict[tuple[str, str], tuple[str, str]] = {}
    for n, r in enumerate(drafts, 1):
        rid = r.get("id") or f"R{n}"
        crit = r.get("acceptance_criteria") or []
        for e in lint_criteria(crit):
            (f["unambiguity"] if "vague" in e else f["testability"]).append(f"{rid} {e}")
        stmt = _norm(r.get("statement", ""))
        vague = [w for w in VAGUE if f" {w} " in f" {stmt} "]
        if vague and not any(ch.isdigit() for ch in stmt):
            f["unambiguity"].append(f"{rid} statement: vague term without a number: {', '.join(vague)}")
        if not crit:
            f["completeness"].append(f"{rid}: no acceptance criteria")
        if r.get("kind") == "NON_FUNCTIONAL" and not (r.get("quality_characteristic") and r.get("target")):
            f["completeness"].append(f"{rid}: NON_FUNCTIONAL without quality characteristic and target")
        t = _norm(r.get("title", ""))
        if t in seen_titles:
            f["consistency"].append(f"{rid}: same title as {seen_titles[t]}")
        seen_titles.setdefault(t, rid)
        for c in crit:
            key = (_norm(c.get("given", "")), _norm(c.get("when", "")))
            then = _norm(c.get("then", ""))
            if key in by_trigger and by_trigger[key][1] != then:
                f["consistency"].append(f"{rid}: same Given/When as {by_trigger[key][0]} with a different Then")
            by_trigger.setdefault(key, (rid, then))
    if report:
        for a in report.get("ambiguities") or []:
            if a["status"] == "OPEN" and a["severity"] in ("BLOCKING", "MAJOR"):
                f["unambiguity"].append(f"ambiguity {a['id']} ({a['severity']}) OPEN")
        for c in report.get("conflicts") or []:
            if c["status"] == "OPEN":
                f["consistency"].append(f"stakeholder conflict {c['id']} OPEN")
        for rd in report.get("rounds") or []:
            for q in rd["questions"]:
                if q["status"] == "UNANSWERED":
                    f["completeness"].append(f"question {q['id']} UNANSWERED")
    out = {k: ("FAIL" if v else "PASS") for k, v in f.items()}
    out["findings"] = [x for k in ("unambiguity", "completeness", "consistency", "testability") for x in f[k]]
    return out


def review_rounds(drafts: Sequence[Mapping[str, Any]], report: Mapping[str, Any] | None = None, *,
                  refine: Refiner | None = None, max_rounds: int = MAX_ROUNDS) -> tuple[dict[str, Any], list[dict]]:
    """FR-RQ-07: review, refine, re-review, at most `max_rounds` refinements (default 3, configurable 0..3 per K5).
    Returns (review record for the elicitation report, final drafts). What still fails goes to the human with the
    findings; the review never claims PASS for a check it did not pass."""
    if not isinstance(max_rounds, int) or not 0 <= max_rounds <= MAX_ROUNDS:
        raise ValidationError(f"max_rounds must be 0..{MAX_ROUNDS}")
    cur = [thaw(d) for d in drafts]
    rounds = 0
    res = check_set(cur, report)
    while res["findings"] and refine is not None and rounds < max_rounds:
        cur = [thaw(d) for d in refine(cur, list(res["findings"]))]
        rounds += 1
        res = check_set(cur, report)
    return {"rounds": rounds, **res}, cur


# ----------------------------------------------------------------------------------------- independent 29148 review

def quality_items(requirement_ids: Iterable[str]) -> list[str]:
    """The rubric items the REQUIREMENT_REVIEW job must score: each requirement on each 29148 characteristic, and the
    set on completeness and consistency."""
    return [f"{r}:{c}" for r in sorted(requirement_ids) for c in CHARACTERISTICS_29148] + \
           [f"SET:{c}" for c in SET_CHARACTERISTICS]


def apply_quality_review(requirements: Mapping[str, Mapping[str, Any]], result: Mapping[str, Any]
                         ) -> dict[str, list[str]]:
    """Apply a REQUIREMENT_REVIEW result {job_id, assurance_type, reviewer, verdicts {item: verdict}} to the
    requirements (id -> entity data). Returns the defects per requirement id ("SET" for set-level ones). Refuses a
    result from the author of a reviewed requirement, from another job type, or with missing items (a missing item is
    never a pass)."""
    if result.get("assurance_type") != "REQUIREMENT_REVIEW":
        raise ValidationError("quality review must come from a REQUIREMENT_REVIEW verification job")
    reviewer = result.get("reviewer") or {}
    for rid, d in requirements.items():
        if (d.get("created_by") or {}).get("id") == reviewer.get("id"):
            raise ValidationError(f"the author of {rid} cannot review it (independent review, C06.7)")
    verdicts = result.get("verdicts") or {}
    expected = quality_items(requirements)
    missing = [i for i in expected if i not in verdicts]
    if missing:
        raise ValidationError(f"review result misses items {missing[:5]}")
    defects: dict[str, list[str]] = {}
    for item in expected:
        v = verdicts[item]
        if v not in ("PASS", "FAIL", "UNVERIFIABLE"):
            raise ValidationError(f"{item}: verdict {v!r}")
        if v != "PASS":
            owner, _, ch = item.partition(":")
            defects.setdefault(owner, []).append(f"{ch} {v}")
    return defects


# ----------------------------------------------------------------------------------------- stakeholder map

def stakeholder_map_problems(smap: Sequence[Mapping[str, Any]], report: Mapping[str, Any] | None = None) -> list[str]:
    """Entries {class, concerns[], status, reason?, stakeholder_ids[]}. Every class is listed; NOT_APPLICABLE and
    SIMULATED need a reason; CONSULTED needs at least one real stakeholder who answered a question in the elicitation
    rounds; a simulated persona's answers never back a STAKEHOLDER_STATEMENT assumption."""
    errs: list[str] = []
    by_class = {}
    for e in smap:
        c = e.get("class")
        if c not in STAKEHOLDER_CLASSES:
            errs.append(f"unknown stakeholder class {c!r}")
            continue
        if c in by_class:
            errs.append(f"class {c} listed twice")
        by_class[c] = e
        st = e.get("status")
        if st not in MAP_STATUSES:
            errs.append(f"{c}: status {st!r} not in {MAP_STATUSES}")
        if st in ("NOT_APPLICABLE", "SIMULATED") and not str(e.get("reason") or "").strip():
            errs.append(f"{c}: {st} needs a reason")
        if not e.get("concerns") and st != "NOT_APPLICABLE":
            errs.append(f"{c}: no concerns recorded")
    for c in STAKEHOLDER_CLASSES:
        if c not in by_class:
            errs.append(f"class {c} missing from the stakeholder map")
    simulated = {s for e in smap if e.get("status") == "SIMULATED" for s in e.get("stakeholder_ids") or []}
    answered = set()
    if report:
        answered = {q.get("answered_by") for rd in report.get("rounds") or [] for q in rd["questions"]
                    if q["status"] == "ANSWERED" and q.get("answered_by")}
        sim_sources = {s["source_id"] for s in report.get("sources") or [] if s.get("stakeholder") in simulated}
        for a in report.get("assumptions") or []:
            if a["basis"] == "STAKEHOLDER_STATEMENT" and {r["source_id"] for r in a.get("source_refs") or []} & sim_sources:
                errs.append(f"{a['id']}: a simulated persona's answer is not a stakeholder statement")
    for c, e in by_class.items():
        if e.get("status") == "CONSULTED":
            real = set(e.get("stakeholder_ids") or []) - simulated
            if not real & answered:
                errs.append(f"{c}: CONSULTED but no real stakeholder of the class answered in the elicitation rounds")
    return errs


def stakeholder_map_digest(smap: Sequence[Mapping[str, Any]]) -> str:
    return record_digest({"stakeholder_map": [thaw(e) for e in smap]})
