"""Criterion linter and criterion IDs (S1.7.1; FR-RQ-01, FR-RQ-02; LLD C06.2).

A criterion is rejected when it has no Given or no Then clause, when its Then clause names no observable outcome, or
when it uses a vague quantifier ("fast", "user-friendly") without a number. Each accepted criterion gets the stable ID
`<req-id>.AC<n>` (K5 criterionId). The linter is deterministic: the same text always gives the same findings.
"""
from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

VAGUE = ("fast", "quick", "quickly", "slow", "user-friendly", "user friendly", "easy", "easily", "intuitive",
         "simple", "efficient", "efficiently", "robust", "scalable", "responsive", "seamless", "seamlessly",
         "appropriate", "appropriately", "reasonable", "reasonably", "adequate", "adequately", "sufficient",
         "flexible", "modern", "secure", "securely", "high performance", "performant", "minimal", "optimal",
         "as soon as possible", "asap", "many", "few", "several", "large", "small", "etc", "and so on",
         "if possible", "where possible", "as needed", "normally", "usually", "generally")
WEASEL_THEN = ("works", "work correctly", "is handled", "are handled", "behaves correctly", "functions properly",
               "is supported", "is correct", "as expected", "properly", "correctly", "is ok", "is fine")
OBSERVABLE = ("return", "returns", "respond", "responds", "response", "status", "show", "shows", "display",
              "displays", "contain", "contains", "include", "includes", "equal", "equals", "record", "records",
              "recorded", "store", "stores", "stored", "reject", "rejects", "rejected", "refuse", "refuses",
              "refused", "accept", "accepts", "accepted", "emit", "emits", "emitted", "send", "sends", "sent",
              "create", "creates", "created", "delete", "deletes", "deleted", "update", "updates", "updated",
              "list", "lists", "listed", "export", "exports", "exported", "log", "logs", "logged", "error", "fail",
              "fails", "is", "are", "has", "have", "becomes", "become", "set", "sets", "receive", "receives",
              "notify", "notifies", "notified", "count", "within", "at most", "at least", "no more than", "exactly")
_NUMBER = re.compile(r"\d")
_WORD = lambda w: re.compile(r"(?<![a-z0-9-])" + re.escape(w) + r"(?![a-z0-9-])", re.I)   # noqa: E731
_VAGUE_RE = [(w, _WORD(w)) for w in VAGUE]
_WEASEL_RE = [(w, _WORD(w)) for w in WEASEL_THEN]
_OBS_RE = [_WORD(w) for w in OBSERVABLE]


def lint_criterion(c: Mapping[str, Any], label: str = "criterion") -> list[str]:
    errs: list[str] = []
    given, when, then = (str(c.get(k) or "").strip() for k in ("given", "when", "then"))
    if not given:
        errs.append(f"{label}: no Given clause")
    if not then:
        errs.append(f"{label}: no Then clause")
    if not when:
        errs.append(f"{label}: no When clause")
    vague = sorted({w for clause in (given, when, then) if not _NUMBER.search(clause)
                    for w, rx in _VAGUE_RE if rx.search(clause)})
    if vague:                                    # per clause: a number elsewhere does not make "fast" measurable
        errs.append(f"{label}: vague quantifier without a number: {', '.join(vague)}")
    if then:
        weasel = [w for w, rx in _WEASEL_RE if rx.search(then)]
        quoted = re.search(r"[\"'`].+[\"'`]", then)
        if weasel and not (_NUMBER.search(then) or quoted):
            errs.append(f"{label}: Then clause names no observable outcome ({', '.join(weasel)})")
        elif not (any(rx.search(then) for rx in _OBS_RE) or _NUMBER.search(then) or quoted):
            errs.append(f"{label}: Then clause names no observable outcome")
    return errs


def lint_criteria(criteria: Iterable[Mapping[str, Any]]) -> list[str]:
    crit = list(criteria)
    if not crit:
        return ["no acceptance criteria"]
    errs: list[str] = []
    seen: dict[tuple[str, str, str], int] = {}
    for n, c in enumerate(crit, 1):
        errs += lint_criterion(c, f"AC{n}")
        key = tuple(" ".join(str(c.get(k) or "").lower().split()) for k in ("given", "when", "then"))
        if key in seen:
            errs.append(f"AC{n}: duplicates AC{seen[key]}")
        seen.setdefault(key, n)
    return errs


def criterion_ids(req_id: str, criteria: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Stable IDs `<req-id>.AC<n>` in order; the Given/When/Then text is kept as written."""
    return [{"id": f"{req_id}.AC{n}", "given": c["given"], "when": c["when"], "then": c["then"]}
            for n, c in enumerate(criteria, 1)]
