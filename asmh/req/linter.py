"""Criterion linter and criterion IDs (S1.7.1; FR-RQ-01, FR-RQ-02; LLD C06.2).

A criterion is rejected when it has no Given or no Then clause, when its Then clause names no observable outcome (a weak
phrase such as "works correctly" with no number or quoted value beside it, or no statement at all), or when it uses a vague
quantifier ("fast", "user-friendly") without a number. A word is judged as the sentence uses it (RUN-07): quoted text and
code are the product's data, and a word that names a value ("size large", "the plan Simple", "the Secure flag") says exactly
which one. Any other verb is an outcome a tester can look for ("disappears", "turns red", "downloads as"): there is no list
of accepted verbs. Each accepted criterion gets the stable ID `<req-id>.AC<n>` (K5 criterionId). The linter is
deterministic: the same text always gives the same findings.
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
               "is supported", "is correct", "as expected", "properly", "correctly", "is ok", "is fine", "well", "smoothly",
               "gracefully", "proceeds", "proceed", "goes on", "is good", "is nice", "looks good", "looks nice", "is better", "understands",
               "understand", "feels", "enjoys", "is happy", "are happy", "is satisfied", "are satisfied", "makes sense")
_NUMBER = re.compile(r"\d")
_WORD = lambda w: re.compile(r"(?<![a-z0-9-])" + re.escape(w) + r"(?![a-z0-9-])", re.I)   # noqa: E731
_VAGUE_RE = [(w, _WORD(w)) for w in VAGUE]
_WEASEL_RE = [(w, _WORD(w)) for w in WEASEL_THEN]
_QUOTED = re.compile(r"`([^`]*)`|\"([^\"]*)\"|“([^”]*)”|(?<!\w)'([^']*)'(?!\w)")
_NAMES = r"(?:sizes?|plans?|tiers?|modes?|themes?|levels?|categor(?:y|ies)|options?|difficult(?:y|ies)|priorit(?:y|ies)|named|called|labell?ed)"
_NAMED = re.compile(r"\b" + _NAMES + r":?\s+(?:[\w-]+,\s+(?:(?:and|or)\s+)?|[\w-]+\s+(?:and|or)\s+){0,5}$", re.I)
_COUNTED = re.compile(r"\b(?:how|too|as)\s+$", re.I)            # "too many requests", "as many rows as notes"
_ADVERBS = {"fast", "quick", "slow", "asap", "as soon as possible"}


def _blank(text: str) -> str:
    """`text` with its quoted strings and code spans blanked: data, never words of the sentence."""
    return _QUOTED.sub(lambda m: " " * len(m.group(0)), text)


def vague_words(text: str, context: str = "") -> list[str]:
    """The vague quantifiers a text uses as such: not in quoted text or code, not as the name of a value (a word quoted in
    `context`, the whole criterion; a capitalised name; the word after "size", "plan", "named" ...)."""
    t = _blank(text)
    values = {" ".join(next(g for g in m.groups() if g is not None).lower().split()) for m in _QUOTED.finditer(f"{text} {context}")}

    def names_a_value(w: str, m: re.Match) -> bool:
        before, word = t[:m.start()], m.group(0)
        return (w in values or word[0].isupper() and word[1:].islower() and bool(re.search(r"[\w,)]\s+$", before))
                or w == "many" and bool(_COUNTED.search(before))
                or not w.endswith("ly") and w not in _ADVERBS and bool(_NAMED.search(before)))
    return sorted({w for w, rx in _VAGUE_RE if any(not names_a_value(w, m) for m in rx.finditer(t))})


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
                    for w in vague_words(clause, f"{given} {when} {then}")})
    if vague:                                    # per clause: a number elsewhere does not make "fast" measurable
        errs.append(f"{label}: vague quantifier without a number: {', '.join(vague)}")
    if then:
        said = _blank(then)
        weasel = [w for w, rx in _WEASEL_RE if rx.search(said)]
        valued = _NUMBER.search(then) or re.search(r"[\"'`“].+[\"'`”]", then)
        if weasel and not valued:
            errs.append(f"{label}: Then clause names no observable outcome ({', '.join(weasel)})")
        elif not valued and len(re.findall(r"\w+", said)) < 2:             # "success", "ok": nothing is said of anything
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
