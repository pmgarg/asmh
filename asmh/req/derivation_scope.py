"""The derivation_scope rubric (owner decision 10, approved 2026-12-23; FR-VR-17, FR-RQ-11; LLD C10.1).

The owner's four yes/no questions for a requirement split from (derived from) an approved parent; ALL must pass:

  RB-FROM-PARENT  Does it come from the original requirement? Every child criterion cites at least one criterion of
                  the parent version it derives from, and only such criteria (SR-14).
  RB-ADDS-NOTHING Does it add nothing new? No child criterion states a value or limit (a number with its unit and
                  comparator, an UPPER-CASE constant, a quoted literal) that the parent criteria it cites do not state.
  RB-KEEPS-VALUES Does it keep every value and limit? Every value or limit of each cited parent criterion is stated by
                  the child criteria that cite it, unchanged.
  RB-TESTABLE     Can it be tested? The child criteria pass the FR-RQ-01 criterion linter (Given/When/Then, an
                  observable outcome, no vague quantifier without a number).

Deterministic checks come first and decide: `check(...)` is computed from the committed child criteria (and their
criterion trace) and the committed parent version, never taken from a proposal or a stored verdict. A child failing
any item is refused as a derived requirement: it is not within its parent's scope, so no scope review is ordered, no
review (an LLM judge's rubric score or a human's decision) can confirm it, and Q06 never approves it; only the frozen
SR-14 path remains (Q01 and the owner's SPEC approval of it as a requirement in its own right). An LLM judgement
(the derivation_scope review job's rubric score) is advisory only: it is scored against `rubric(...)` (the same four
items, all mandatory) and can only confirm, never override, a deterministic PASS. The release-bound part of FR-VR-17
("fails the gate" of a release) is deferred to phase 4 (owner decision 2).

The value check is conservative by construction: a rewording that moves or respells a value ("EUR 120" for "120
EUR") fails the item; that refuses the derivation (the owner decides it as a new requirement), it never passes one.
"""
from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

from asmh.core.api import thaw
from asmh.req.linter import lint_criteria

DECISION = "owner decision 10 (2026-12-23)"
ITEMS = (
    ("RB-FROM-PARENT", "Does it come from the original requirement?"),
    ("RB-ADDS-NOTHING", "Does it add nothing new?"),
    ("RB-KEEPS-VALUES", "Does it keep every value and limit?"),
    ("RB-TESTABLE", "Can it be tested?"),
)
ITEM_IDS = tuple(i for i, _ in ITEMS)
_CMP = (r"at most|at least|no more than|no less than|not more than|not less than|up to|below|above|under|over|"
        r"less than|more than|fewer than|greater than|within|before|after|<=|>=|<|>|=")
_NUM = re.compile(r"(?i)(?:\b(" + _CMP + r")\s+)?(?<![\w.])(-?\d+(?:[.,]\d+)?)"
                  r"(?:\s*(%|(?:(?:of|the|these|those|its|their|his|her|all)\s+)*[a-z]+\b))?")
# a word after a number that only goes on with the sentence is no unit ("the total is 5 and ...")
_NO_UNIT = frozenset("and or but nor so then than to from in on at by with without for if when while until unless is are was were be has have had "
                     "do does as per a an the of that which who this not no it they before after below above under over within more less".split())
_CONST = re.compile(r"\b[A-Z][A-Z0-9_]{1,}\b")
_QUOTED = re.compile(r"[\"`]([^\"`]+)[\"`]|(?<!\w)'([^']+)'(?!\w)")       # an apostrophe opens no quotation
_CMP_NORM = {"no more than": "at most", "not more than": "at most", "up to": "at most", "<=": "at most",
             "no less than": "at least", "not less than": "at least", ">=": "at least", "under": "below",
             "less than": "below", "fewer than": "below", "<": "below", "over": "above", "more than": "above",
             "greater than": "above", ">": "above"}


def _unit(words: str) -> str:
    """What a number counts, in one spelling: "20 notes", "20 of the notes" and "20 note" state the same (SW1-15)."""
    w = words.lower().split()[-1] if words else ""
    if w in _NO_UNIT:
        return ""
    return w[:-1] if len(w) > 3 and w.endswith("s") and not w.endswith(("ss", "us", "is")) else w


def values(criterion: Mapping[str, Any]) -> frozenset[str]:
    """The values and limits a criterion states (its Given, When and Then text)."""
    text = " ".join(str(criterion.get(k) or "") for k in ("given", "when", "then"))
    out = set()
    for cmp_, num, unit in _NUM.findall(text):
        c = _CMP_NORM.get(cmp_.lower(), cmp_.lower()) if cmp_ else ""
        out.add(f"num:{c}:{num.replace(',', '.')}:{_unit(unit)}")
    out |= {f"const:{m}" for m in _CONST.findall(text)}
    out |= {f"quoted:{(a or b).strip()}" for a, b in _QUOTED.findall(text)}
    return frozenset(out)


def _parent_criteria(parent: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    return {str(c.get("id")): c for c in parent.get("acceptance_criteria") or () if isinstance(c, Mapping)}


def check(child_criteria: Iterable[Mapping[str, Any]], parent: Mapping[str, Any]) -> dict[str, Any]:
    """The four items over child criteria {given, when, then, parent_criteria} and the parent version's data.
    Returns {"decision", "items": [{"id", "question", "passed", "reasons"}], "passed"}."""
    kids = [thaw(c) for c in child_criteria]
    pcs = _parent_criteria(thaw(parent))
    reasons: dict[str, list[str]] = {i: [] for i in ITEM_IDS}
    if not kids:
        reasons["RB-FROM-PARENT"].append("the derived requirement has no criteria")
    cited_by: dict[str, list[int]] = {}
    for n, c in enumerate(kids, 1):
        cited = [str(x) for x in c.get("parent_criteria") or ()]
        bad = [x for x in cited if x not in pcs]
        if not cited or bad:
            reasons["RB-FROM-PARENT"].append(
                f"AC{n} cites no criterion of the parent version" if not cited
                else f"AC{n} cites {bad}, not criteria of the parent version")
        good = [x for x in cited if x in pcs]
        for x in good:
            cited_by.setdefault(x, []).append(n)
        own = values(c)
        allowed = frozenset().union(*(values(pcs[x]) for x in good)) if good else frozenset()
        extra = sorted(own - allowed)
        if extra:
            reasons["RB-ADDS-NOTHING"].append(f"AC{n} states {extra}, which its parent criteria do not")
    for x, ns in sorted(cited_by.items()):
        kept = frozenset().union(*(values(kids[n - 1]) for n in ns))
        lost = sorted(values(pcs[x]) - kept)
        if lost:
            reasons["RB-KEEPS-VALUES"].append(f"parent criterion {x}: {lost} not kept by the child criteria citing it")
    lint = lint_criteria([{k: c.get(k) for k in ("given", "when", "then")} for c in kids]) if kids else []
    if lint:
        reasons["RB-TESTABLE"].extend(lint)
    items = [{"id": i, "question": q, "passed": not reasons[i], "reasons": reasons[i]} for i, q in ITEMS]
    return {"decision": DECISION, "items": items, "passed": all(it["passed"] for it in items)}


def child_criteria_of(data: Mapping[str, Any]) -> list[dict[str, Any]]:
    """A committed derived requirement's criteria with the parent criteria its criterion trace records for each."""
    d = thaw(data)
    trace = {t.get("child_criterion"): list(t.get("parent_criteria") or ())
             for t in (d.get("derived_from") or {}).get("criterion_trace") or () if isinstance(t, Mapping)}
    return [{"given": c.get("given"), "when": c.get("when"), "then": c.get("then"),
             "parent_criteria": trace.get(c.get("id"), [])}
            for c in d.get("acceptance_criteria") or () if isinstance(c, Mapping)]


def check_record(data: Mapping[str, Any], parent: Mapping[str, Any] | None) -> dict[str, Any]:
    """The four items recomputed from a committed derived requirement and its committed parent (None: the parent is
    unknown, every item fails closed)."""
    if parent is None:
        items = [{"id": i, "question": q, "passed": False, "reasons": ["the parent requirement is unknown"]}
                 for i, q in ITEMS]
        return {"decision": DECISION, "items": items, "passed": False}
    return check(child_criteria_of(data), parent)


def failed_items(result: Mapping[str, Any]) -> list[str]:
    return [f"{it['id']}: {'; '.join(it['reasons'])}" for it in result.get("items") or () if not it.get("passed")]


def rubric(*, project_id: str, rubric_id: str, requirement_versions: list[Mapping[str, Any]],
           judge: Mapping[str, Any], created_at: str, produced_by: Mapping[str, Any], version: int = 1) -> dict:
    """The K5 VerificationRubric of the derivation_scope family for the advisory review: the owner's four items, each
    MANDATORY (one failed item fails the score whatever the weighted score; UNVERIFIABLE counts as failure). The judge
    configuration (model, prompt digest, calibration report) is the composition's; nothing here invents one."""
    bands = [{"min": 0, "max": 3, "meaning": "FAIL"}, {"min": 4, "max": 6, "meaning": "PARTIAL"},
             {"min": 7, "max": 10, "meaning": "PASS"}]
    return {"artifact_type": "VerificationRubric", "schema_version": "1.0.0-draft.3", "project_id": project_id,
            "version": version, "created_at": created_at, "produced_by": {"principal": dict(produced_by)},
            "rubric_id": rubric_id, "family": "derivation_scope",
            "requirement_versions": [dict(v) for v in requirement_versions],
            "items": [{"id": i, "text": q, "mandatory": True, "weight": 1, "evidence_required": ["TRACE_LINK"],
                       "bands": bands} for i, q in ITEMS],
            "pass_threshold": 1.0, "judge": dict(judge)}


__all__ = ["DECISION", "ITEMS", "ITEM_IDS", "check", "check_record", "child_criteria_of", "failed_items", "rubric",
           "values"]
