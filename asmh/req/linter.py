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


# Phase 2: the design compiler gives every criterion a protected test of its own, and the controller refuses a test that
# passes on a product that does nothing (asmh.verify.test_analysis NULL_CANDIDATES: the same status for every call, with
# an empty body). A criterion that states no more than such a status can never have an accepted test: P07 never opens.
EMPTY_PRODUCT_CODES = frozenset({"200", "404", "500"})          # test_status_only_criteria pins it to NULL_CANDIDATES
_FILLER = frozenset("""a an the and or of to with by for from in is are be will shall should must it its that this then http
https status code codes response responses respond responds responded answer answers answered reply replies return returns
returned give gives get gets receive receives received send sends sent client clients caller callers user service server
api endpoint request requests success successful successfully succeeds ok internal error not found""".split())
_IDLE = frozenset("""a an the and is are has have been it service server api app application product program process system
client clients user running run runs started start starts up ready available deployed installed launched healthy reachable
listening online normally any no state given with exists http""".split())
_TOKENS = re.compile(r"[a-z0-9_$./{}\[\]\"'=:?&%-]+")
_VERB = re.compile(r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b")
_REQUEST = re.compile(r"\brequests?\b|\bcalls?\b", re.I)
# "0 files" is what a product that does nothing leaves behind too: the disk view of a test exempts nothing (CP19-02)
_NO_FILES = re.compile(r"\b(?:(?:the|its|that)\s+)?(?:own\s+)?(?:working\s+)?(?:directory|folder)\s+(?:still\s+)?(?:contains?|holds?|has)\s+"
                       r"(?:0|zero|no)\s+(?:new\s+)?files?\b|\b(?:the|its)\s+(?:own\s+)?(?:working\s+)?(?:directory|folder)\s+is\s+(?:still\s+)?empty\b", re.I)
_EMPTY_START = re.compile(r"\b(?:in|with|from)\s+(?:an|its(?:\s+own)?)\s+empty\s+(?:working\s+)?(?:directory|folder)\b", re.I)
_MORE_STEPS = re.compile(r"\b(?:then|after|before|again|twice|second|repeat\w*|and\s+(?:sends?|calls?|requests?))\b", re.I)


def status_only_problem(c: Mapping[str, Any]) -> str | None:
    """Why no protected test of this criterion alone can tell the product from an empty one (None: one can). Only when
    ALL hold: the Then names nothing but a status an empty product also answers (or bare success); the Given names no
    state, setting or value; the When is one request. A body, a header, another status, a stated precondition or a
    second step is something to test, and the criterion is accepted; "the folder contains 0 files" adds nothing (an empty product
    writes none either). Deterministic; it judges no wording."""
    given, when, then = (str(c.get(k) or "") for k in ("given", "when", "then"))
    no_files = bool(_NO_FILES.search(then))
    if no_files:                                           # then further requests of the When add nothing either
        given, then = _EMPTY_START.sub(" ", given), _NO_FILES.sub(" ", then)
    said = [t.strip(".'\"") for t in _TOKENS.findall(then.lower())]
    codes = {t for t in said if re.fullmatch(r"[1-5]\d\d", t)} | ({"200"} if "2xx" in said else set())
    rest = [t for t in said if t and t not in _FILLER and t not in codes and t != "2xx"]
    success = bool({"ok", "success", "successful", "successfully", "succeeds"} & set(said))
    if no_files:
        rest = [t for t in rest if t not in ("both", "all", "each", "every", "statuses", "their")]
    if rest or not (codes or success or no_files) or not codes <= EMPTY_PRODUCT_CODES:
        return None
    if any(t.strip(".'\"") not in _IDLE and not re.fullmatch(r"[\w-]+\.(?:py|sh)", t.strip(".'\""))
           for t in _TOKENS.findall(given.lower()) if t.strip(".'\"")):
        return None
    if not no_files and (len(_VERB.findall(when) or _REQUEST.findall(when)) > 1 or _MORE_STEPS.search(when)):
        return None
    named = " and ".join((["HTTP " + ", ".join(sorted(codes))] if codes else ["success"] if success else [])
                         + (["an empty folder"] if no_files else []))
    return (f"the Then clause names only {named}, which a product that "
            "does nothing answers too, so no protected test of it can be accepted: name what else is observable (the "
            "response body, a header, stored state), or state in the Given what the product must already do or hold")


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
