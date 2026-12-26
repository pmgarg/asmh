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
# SW1-17: a speed is measured in time, size, share or rate; "fast for 5 users" and "quick in 3 places" measure nothing
_SPEED = frozenset(("fast", "quick", "quickly", "slow", "responsive", "efficient", "efficiently", "performant", "high performance", "asap",
                    "as soon as possible"))
_MEASURE = re.compile(r"\d\s*(?:%|x\b|(?:ns|µs|us|ms|s|secs?|seconds?|m|mins?|minutes?|h|hours?|days?|kb|mb|gb|kib|mib|gib|bytes?|fps|rps|qps|"
                      r"(?:requests?|calls?|rows?|pages?|notes?|items?|times?)\s*(?:per|/|an?|each|every)\s*\w+)\b)", re.I)
# a judgement instead of an outcome: "is nice", "has good performance", "looks clean and tidy". Only as what is SAID of
# something; "a good" or "clean" elsewhere is the product's own word ("the label is \"good\"", "the clean build is listed")
_JUDGED = (r"(?:good|nice|great|bad|better|clean|tidy|neat|pretty|beautiful|attractive|appealing|elegant|pleasant|pleasing|decent|polished|"
           r"professional|satisfactory|satisfying|acceptable|helpful|convenient|comfortable|sensible|suitable|proper|excellent|perfect|smooth|"
           r"high[- ]quality|well[- ]designed|well[- ]structured|user[- ]centric|okay|awesome)")
_JUDGEMENT = re.compile(rf"\b(?:is|are|looks?|feels?|seems?|appears?|stays?|remains?|has|have|gives?|offers?|provides?|shows?)\s+"
                        rf"(?:(?:an?|the|very|quite|really|always|still|more|visually|generally)\s+)*({_JUDGED})(?![\w-])"
                        r"(?!\s+(?:till|until|through|for\s+\d|on\s+\d))", re.I)
# the value of a field may be such a word: "the state is good", "status and grade are bad"
_FIELD = re.compile(r"\b(?:states?|status|labels?|ratings?|grades?|marks?|categor(?:y|ies)|types?|class|badges?|flags?|tags?|value|field\s+\w+|condition)\s*$",
                    re.I)
_CLAUSE = re.compile(r"[,;]\s+|\s+(?:and|but|while)\s+(?=(?:the|a|an|it|its|each|every|all|no)\b)", re.I)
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
    vague = sorted({w for clause in (given, when, then) for w in vague_words(clause, f"{given} {when} {then}")
                    if not (_MEASURE if w in _SPEED and clause == then else _NUMBER).search(clause)})
    if vague:                                    # per clause: a number elsewhere does not make "fast" measurable
        errs.append(f"{label}: vague quantifier without a number: {', '.join(vague)}")
    if then:
        said = _blank(then)
        weasel = [w for w, rx in _WEASEL_RE if rx.search(said)]
        valued = _NUMBER.search(then) or re.search(r"[\"'`“].+[\"'`”]", then)
        judged = sorted({m[1].lower() for part in _CLAUSE.split(said) if not _NUMBER.search(part) for m in _JUDGEMENT.finditer(part)
                         if not _FIELD.search(part[:m.start()])})
        if judged:                                # each clause on its own: "HTTP 200" beside it does not make "nice" observable
            errs.append(f"{label}: Then clause states a judgement, not an observable outcome ({', '.join(judged)})")
        elif weasel and not valued:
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
