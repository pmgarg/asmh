"""Persistent and ephemeral rubrics, and why a research stopped (S5.2.2; LLD C09.7, C09.10, C09.14 G16; FR-RS-05; P19 Eq. 5 to 8, Alg. 3).

The rubrics are written by the research agent and guide it; they are never verification evidence. The controller holds their form: the
persistent one is written once and stays, the ephemeral one is written anew after each cycle, and the writer of the report is shown only the first
(`writer_view`). The outcome is `semantics.derive_outcome`; `reason` says in words what it rests on.
"""
from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

GAPS = ("COVERAGE_GAP", "DEPTH_IMBALANCE", "CONFLICT_TO_RESOLVE")             # in this order (C09.7)
_NUMBER = re.compile(r"[\s\d.,/%+-]*")


def _items(items: Iterable[Mapping], kind: str) -> list[str]:
    items = list(items)
    ids = [i["id"] for i in items]
    E = [f"C09.7: rubric item {i['id']} is {i['kind']}, not {kind}" for i in items if i["kind"] != kind]
    E += [f"C09.7: `guidance` of {i['id']} must say what to do, not give a score" for i in items if _NUMBER.fullmatch(str(i["guidance"])[:200])]
    return E + [f"C09.7: rubric id {d} is given twice" for d in sorted({x for x in ids if ids.count(x) > 1})]


def rubric_problems(prior: Mapping | None, plan: Mapping) -> list[str]:
    per, eph = plan["persistent_rubric"], plan.get("ephemeral_rubric") or []
    E = _items(per, "PERSISTENT") + _items(eph, "EPHEMERAL")
    if not 4 <= len(per) <= 6:
        E.append(f"C09.7: the persistent rubric has 4 to 6 items, not {len(per)}")
    E += [f"C09.7: persistent item {i['id']} has a gap_type; gaps belong to the ephemeral rubric" for i in per if i.get("gap_type")]
    if prior is not None and per != prior["persistent_rubric"]:
        E.append("C09.7: the persistent rubric is written once, with the first version, and stays")
    gaps = [i.get("gap_type") for i in eph]
    if "NONE" in gaps and len(gaps) != 1:
        E.append("C09.7: gap_type NONE (nothing more to look for) stands alone")
    elif gaps and gaps != ["NONE"]:
        if None in gaps:
            E.append("C09.7: every ephemeral item names its gap_type")
        elif gaps != sorted(gaps, key=GAPS.index):
            E.append(f"C09.7: the ephemeral items stand in the order {', '.join(GAPS)}")
        if not 2 <= len(gaps) <= 4:
            E.append("C09.7: the ephemeral rubric has 2 to 4 items, or one item with gap_type NONE")
    was = {s["id"]: s["status"] for s in (prior or {}).get("subtasks") or ()}
    ended = [s["id"] for s in plan["subtasks"] if s["status"] in ("SUCCEEDED", "FAILED") and s["type"] != "SYNTHESIS" and was.get(s["id"]) != s["status"]]
    if ended and not eph:
        E.append(f"C09.7: {', '.join(ended)} ended: write the ephemeral rubric anew from the evidence there is now (2 to 4 gaps, or one item NONE)")
    return E


def writer_view(plan: Mapping) -> dict[str, Any]:
    """The plan as the writer of the report sees it (P19 Eq. 8): no moving gaps."""
    return {**plan, "ephemeral_rubric": [], "reflections": [], "replans": []}


def reason(outcome: str, *, unanswered: Iterable[str] = (), contested: Iterable[str] = (), level: int = 2, audited: bool = True, must: Iterable[str] = (),
           stopped_by: str = "", asked_by: str = "") -> str:
    """The stopping reason of C09.10, from the same facts the outcome is derived from."""
    un, con, must = list(unanswered), list(contested), list(must)
    if outcome == "SUFFICIENT":
        return "every unknown is answered by a supported decisive claim, nothing more is to be looked for, and the report passed its audit"
    if outcome == "SOURCE_UNAVAILABLE":
        return "a source that a decisive claim needs cannot be read"
    if outcome == "EXPERT_REVIEW_REQUIRED":
        return (f"{asked_by} chose the review by an expert" if asked_by else "level 3 research ends with the review by an expert" if level == 3 else
                f"decisive claims stay contested: {', '.join(con)}" if con else "the research was left to an expert")
    if outcome == "BUDGET_EXHAUSTED":
        return stopped_by or "the budget of the research is spent"
    left = [f"unanswered: {', '.join(un)}"] * bool(un) + must + ["the report has no passed audit"] * (not audited) + [stopped_by] * bool(stopped_by)
    return "; ".join(left) or "the research ended without what its outcome needs"


__all__ = ["GAPS", "reason", "rubric_problems", "writer_view"]
