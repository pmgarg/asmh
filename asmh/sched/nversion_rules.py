"""SR-19 N-version selection over the frozen obligation set (phase 5 stories S5.3.1, S5.4.1; LLD C03.8; FR-TG-11,
FR-TG-13 MC; P03 §5.6).

Ported from the frozen reference kernel (design/baseline/tools/asmh_ref/semantic.py: derive_selection,
sr19_selection); tests in tests/dev/test_phase5_rules.py (reviewer CX-8, audit AU7-H01, differential). Eligibility and
metrics come only from the controller's evidence store (current, signed, bound to the candidate), never from the
selection record; a candidate is eligible only when every obligation of the set frozen with the criteria has
controller-observed PASS evidence. Pure function; reached at runtime only through the gated operations of
nversion.py, which refuse below runtime phase 5.
"""
from __future__ import annotations

from typing import Any, Mapping

BUDGET_OVERRUN = 1.05          # a candidate may spend at most 5% over its (equal) budget


def derive_selection(sel: Mapping[str, Any], evidence: Mapping[str, Mapping[str, Any]] | None = None
                     ) -> tuple[Any, str, list[str]]:
    """Return (selected candidate_no or None, outcome SELECTED | HUMAN_TIEBREAK | NONE_ACCEPTABLE, violations)."""
    errors: list[str] = []
    cands = sel["candidates"]
    frozen_at = sel["criteria"]["frozen_at"]
    evidence = evidence or {}
    if any(x["created_at"] <= frozen_at for x in cands):
        errors.append("SR-19: a candidate existed before the selection criteria were frozen")
    if len({x["budget_usd"] for x in cands}) != 1:
        errors.append("SR-19: unequal candidate budgets")
    if any(x["spent_usd"] > x["budget_usd"] * BUDGET_OVERRUN for x in cands):
        errors.append("SR-19: a candidate exceeded its budget by more than 5%")
    if len({x["workspace"] for x in cands}) != len(cands):
        errors.append("SR-19: candidates share a workspace")

    def ev_of(x: Mapping[str, Any]) -> list[Mapping[str, Any]]:
        ref = x.get("candidate_ref", x["candidate_no"])
        return [evidence[i] for i in x.get("evidence_ids", [])
                if i in evidence and evidence[i].get("current") and evidence[i].get("signed")
                and evidence[i].get("candidate") == ref]

    for x in cands:
        missing = [i for i in x.get("evidence_ids", []) if i not in evidence]
        if missing:
            errors.append(f"SR-19: candidate {x['candidate_no']} cites evidence not in the controller store: {missing}")
    frozen = list(sel["criteria"].get("mandatory_obligations") or [])
    if not frozen:
        errors.append("SR-19: no frozen mandatory obligation set; candidates cannot be compared")

    def mandatory_ok(x: Mapping[str, Any]) -> bool:
        evs = ev_of(x)
        if not frozen or not evs:
            return False
        if "candidate_ref" in x and not x["candidate_ref"]:
            return False                                   # no frozen candidate, nothing to judge (RV7-H01-e)
        by: dict[Any, list] = {}
        for e in evs:
            by.setdefault(e.get("obligation_id"), []).append(e)
        return (all(by.get(o) and all(e["outcome"] == "PASS" and e.get("channel", "CONTROLLER_OBSERVED") ==
                                      "CONTROLLER_OBSERVED" for e in by[o]) for o in frozen)
                and all(e["outcome"] == "PASS" for e in evs if e.get("mandatory", True)))

    def metric(x: Mapping[str, Any], name: str):
        vals = [e["metrics"][name] for e in ev_of(x) if name in e.get("metrics", {})]
        return vals[-1] if vals else None

    metrics = sel["criteria"]["metrics"]
    eligible = [x for x in cands if mandatory_ok(x) and all(metric(x, m["name"]) is not None for m in metrics)]
    if not eligible:
        return None, "NONE_ACCEPTABLE", errors

    def score(x: Mapping[str, Any]) -> float:
        return sum(m["weight"] * (metric(x, m["name"]) if m["direction"] == "MAX" else -metric(x, m["name"]))
                   for m in metrics)

    eligible.sort(key=score, reverse=True)
    if len(eligible) > 1 and abs(score(eligible[0]) - score(eligible[1])) < 1e-9:
        return None, "HUMAN_TIEBREAK", errors
    return eligible[0]["candidate_no"], "SELECTED", errors


def sr19_selection(sel: Mapping[str, Any], evidence: Mapping[str, Mapping[str, Any]] | None = None) -> list[str]:
    """Reject a selection record whose outcome or selected candidate differ from the derived ones."""
    win, outcome, errors = derive_selection(sel, evidence)
    if "outcome" in sel and sel["outcome"] != outcome:
        errors.append(f"SR-19: outcome {sel['outcome']} but derived {outcome}")
    if "selected" in sel and sel["selected"] != win:
        errors.append(f"SR-19: selected {sel['selected']} but derived {win}")
    return errors
