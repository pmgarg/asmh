"""Refused constraints and their one rewrite (CR-0023 as amended by CR-0024, owner 2026-12-17 02:35/02:37 UTC).

Phase 1 evaluates no recorded constraint before merge, so `constraint.add` is refused in run (CR-0023). Nothing is
dropped: the refused constraint is kept as `record:refused_constraint` (status REFUSED) with its statement. The
author may rewrite it ONCE as a requirement (`requirement.draft`) whose acceptance criteria or `prohibitions` carry
it, citing it in `source_refs` as {source_id "refused-constraint", kind "SECTION", value <record id>}. The rewrite
must keep the constraint's semantics: the CR-0021 facet comparison (values with units, conditions, polarity) of the
refused statement against the rewrite's criteria and prohibitions, deterministic, no model call. A MISSING,
CHANGED_VALUE or REVERSED facet refuses the rewrite and escalates the constraint to the owner as a verifier
capability gap (status ESCALATED); so does a rewrite the verifier cannot route (workstream D's obligation_route,
reported by the composition through `escalate`). An ESCALATED constraint is never rewritten again, deleted or
weakened by an agent: the owner decides (internal review SW3-05: `RequirementsService.settle_escalated_constraints` asks,
one ask-only bounded wait per escalation; GRANT = the owner drops the constraint, status DROPPED; DENY = it is REFUSED
again and gets one more rewrite, status REFUSED with the decision). No requirement is submitted (Q01) while a constraint is
REFUSED or ESCALATED (`unsettled`). A constraint already REWRITTEN is not rewritten a second time (the draft
that carries it may be revised, and is re-checked). ELICITATION does not complete while a refused constraint of the
project is still REFUSED (neither rewritten nor escalated).

`criterion_facets(text)` exposes the same extractor for test review (CR-0024 C3): a criterion's explicit values and
its polarity (refusal, error, limit, negation)."""
from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

from asmh.core.api import ValidationError, record_digest, thaw

REFUSED_RECORD = "refused_constraint"
SOURCE_ID = "refused-constraint"
LOCATOR_KIND = "SECTION"
STATES = ("REFUSED", "REWRITTEN", "ESCALATED", "DROPPED")
BLOCKING_FINDINGS = ("MISSING", "CHANGED_VALUE", "REVERSED")


# ------------------------------------------------------------------------------------------------ facets
# SW1-01: what a Then must SHOW, not which words it holds. A status is a number at a status's place ("HTTP 400", "the status is
# 404", "answers 409"), never any number of 3 digits ("the total is 450"). A refusal is a word of refusing or an error said
# to happen; "the field error is null", "no error" and "the count of failed logins" say something else.
_CODE = (r"(?<![\w.])(?P<n>[2-5](?:\d\d|xx))(?![\w%]|[.,]\d)"
         r"(?=(?<=xx)|\s*(?:$|[.,;:()\[\]/|\"'`-]|(?:and|or|if|when|with|for|because|but|error|status|response|answer|ok|created|accepted|"
         r"no content|not found|bad request|unauthori[sz]ed|forbidden|conflict|gone|method not allowed|unprocessable|too many|"
         r"internal server error|payload too large|content too large|unsupported|in|on|to|as|is|while|since|until|then|instead|"
         r"rather|without|naming|saying|that|whose|which|the)\b))")
_STATUS = re.compile(r"(?:^|(?<![\w$.,-])(?:https?(?:/\d(?:\.\d)?)?|status(?:[- ]codes?)?|codes?|answers?|responses?|respon(?:ds?|ded)|replies|"
                     r"reply|returns?|returned|gets?|receives?|errors?|with|refused|rejected|denied|fails?|a|an|any|or|and|either)"
                     r"(?:\s+(?:is|are|of|with|status|code|a|an|any|by|as|either|error|be|must|http|[=:]))*\s*[=:]?\s*)" + _CODE, re.IGNORECASE)
# "the client sees 400", "gives 422": a status only where the criterion is about a request ("the sum gives 450" is a value)
_SEEN = re.compile(r"\b(?:sees?|gives?|yields?|shows?|produces?|results? in|ends? (?:in|with))\s+(?:an?\s+|http\s+)*" + _CODE, re.IGNORECASE)
_REQUEST = re.compile(r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+/|\bhttp\b|(?i:\b(?:http )?requests?\b)")
# "a status in the range 400 to 599", "status 400-499", "a status of at least 400 and below 500", "a status of 400 or higher"
_STATUS_RANGE = re.compile(
    r"\b(?:https?|status(?:es)?|codes?)\b[^.;]{0,40}?(?:(?<![\w.])(?P<a>[1-5]\d\d)\s*(?:to|through|and|[-–—])\s*(?P<b>[1-5]\d\d)(?![\w%]|[.,]\d)"
    r"|(?:at least|>=|≥)\s*(?P<c>[1-5]00)(?:\s*(?:and|but|,)\s*(?:is\s+)?(?:below|under|less than|<)\s*(?P<d>[1-6]00))?(?![\w%]|[.,]\d)"
    r"|(?<![\w.])(?P<e>[1-5]00)\s+(?:or|and)\s+(?:higher|above|more|greater|over|up)\b)", re.IGNORECASE)
# "the status is 200, not 401 or 403" (paid run 51946599942, "no authentication"): the answer to observe is the 200, the others are
# examples of what it is not. "not 401" alone, and "404, not 200", stay as written.
_NOT_STATUS = re.compile(r"[,;(]?\s*(?:and\s+|but\s+)?(?:not|never)\s+(?:an?\s+)?(?:HTTP\s+)?[1-5]\d\d(?!\w|[.,]\d)"
                         r"(?:\s*(?:,\s*(?:or\s+|nor\s+)?|/|or\s+|nor\s+)(?:HTTP\s+)?[1-5]\d\d(?!\w|[.,]\d))*\)?", re.IGNORECASE)
_REFUSAL = re.compile(r"\b(?:refus\w*|reject\w*|den(?:y|ies|ied)|forbidden|(?:not|never) (?:be )?(?:allowed|permitted|accepted|possible)|"
                      r"unauthori[sz]ed|(?:is|are|be|gets?|was|were) blocked|turned (?:down|away))\b", re.IGNORECASE)
_FAILS = re.compile(r"\b(?:(?:an?|the|with|as) (?:[\w'-]+ ){0,3}?(?:error|failure|exception)|error (?:message|text|code|status|answer|response|page|"
                    r"object|body)|errors?(?= (?:is|are) (?:shown|returned|raised|reported|given|sent|displayed|printed))|fails|must fail|"
                    r"(?:will|does|to) fail|raises?|crash(?:es)?|non-?zero|(?:is|are) (?:invalid|an error))\b", re.IGNORECASE)
# where such a word says that nothing is refused, or names a thing of the product
_NOT_REFUSED = re.compile(
    r"\b(?:no|not|never|without|none of|neither|nor|zero|0|\w+n['’]t)\s+(?:(?:an?|any|the|be|is|are|of|longer|more|more than|get|gets|\d+)\s+)*(?:[\w-]+\s+)??"
    r"(?:errors?|exceptions?|failures?|refus\w*|reject\w*|den(?:y|ies|ied)|blocked|fail(?:s|ed)?|crash\w*|forbidden|unauthori[sz]ed)\b"
    r"|\b(?:the\s+)?(?:field|column|value|key|property|attribute|flag|count(?:er)?|number|total|list|share|rate|sum)\s+(?:(?:of|named|called)\s+)?"
    r"(?:the\s+)?[`\"']?(?:errors?|exceptions?|failures?|failed|refus\w*|reject\w*|denied|blocked|crash\w*)\b[`\"']?"
    r"|\b(?:errors?|failures?|exceptions?|rejections?|refusals?|crashes)\s+(?:(?:is|are|=|:)\s+)?(?:null|none|empty|absent|missing|zero|0|false|"
    r"rates?|counts?|logs?|lists?|columns?|numbers?|totals?|reports?|pages?\s+count)\b"
    r"|\b(?:refused|rejected|denied|blocked|failed)\s+(?=(?:orders?|logins?|requests?\s+(?:is|are|count|list)|payments?|users?|jobs?|entries|entry|"
    r"rows?|items?|attempts?|applications?|count|list|column)\b)", re.IGNORECASE)
_LIMIT = re.compile(r"\b(?:at most|at least|no more than|no fewer than|maximum|minimum|max|min|limit(?:ed|s)?|"
                    r"exceed\w*|up to|within|under|below|above|over)\b|[<>]=?|≤|≥", re.IGNORECASE)


def _observed(then: str) -> str:
    """The Then without the statuses it only excludes, when it names the success to observe."""
    rest = _NOT_STATUS.sub(" ", then)
    return rest if rest != then and any(m["n"][0] in "23" for m in _STATUS.finditer(rest)) else then


def named_statuses(then: Any, about: Any = "") -> list[str]:
    """The HTTP statuses a Then names, in its order ("400", or "4xx" for any of a class); ``about``: the whole criterion, for a Then that says a status
    without the word."""
    from asmh.req import coverage as C
    text = " ".join(str(then or "").split())
    quoted = [m.span() for m in C._QUOTE.finditer(text)]                   # the text of an answer, not its status
    out = []
    seen = [*_STATUS.finditer(text), *(_SEEN.finditer(text) if _REQUEST.search(f"{about or ''} {text}") else ())]
    for m in sorted(seen, key=lambda m: m.start("n")):
        if not any(a < m.start("n") < b and not re.fullmatch(r"\W*[2-5]\d\d\W*", text[a:b]) for a, b in quoted):
            out.append(m["n"].lower())
    # "409 or 422", "400/422", "400, 404": the list a status starts
    for m in re.finditer(r"(?<![\w.])[2-5]\d\d(?:\s*(?:,|/|or|and|,\s*or)\s*[2-5]\d\d)+(?![\w%])", text):
        ns = re.findall(r"\d{3}", m[0])
        if ns[0] in out:
            out += [n for n in ns if n not in out]
    for m in _STATUS_RANGE.finditer(text):
        a = int(m["a"] or m["c"] or m["e"])
        b = int(m["b"]) if m["b"] else int(m["d"]) - 1 if m["d"] else 599
        if a < b and a % 100 == 0 and b % 100 == 99:                       # whole classes: any status of them
            out = [n for n in out if not a <= int(n.replace("xx", "00")) <= b + 1] + [f"{k}xx" for k in range(a // 100, b // 100 + 1)]
    return list(dict.fromkeys(out))


def refused_outcome(then: Any, about: Any = "") -> list[str]:
    """[ERROR|REFUSAL] of what a Then must show: a named 4xx/5xx status, or a refusal or error said in words. A Then that also
    names a success status shows a success ("HTTP 200 and the total is 450"); what it says beside that is a value the `values`
    check demands."""
    from asmh.req import coverage as C
    names = named_statuses(then, about)
    if any(n[0] in "23" for n in names):
        return []
    said = _NOT_REFUSED.sub(" ", C._QUOTE.sub(" ", " ".join(str(then or "").split())))
    refusal = bool(_REFUSAL.search(said)) or any(n in ("400", "401", "403", "404", "405", "409", "422", "429") for n in names)
    error = bool(names) or bool(_FAILS.search(said))
    return [n for n, on in (("ERROR", error), ("REFUSAL", refusal)) if on]


# SW1-01 (owner, Dec 27 2026): "at most 20 notes" in a Then is a cap on what the product gives out. It is not a refusal (that is a
# Then that says so) and not the range of an input: "for a total up to 100", "a title of up to 80 characters is accepted".
_CUT_TO = re.compile(r"\b(?:limited|capped|cut|shortened|truncated|trimmed|restricted|clipped)(?: off| down)? (?:to|at|after)(?: the)?"
                     r"(?: (?:first|last|newest|latest|top))?\W*$", re.IGNORECASE)
_INPUT_RANGE = re.compile(r"\b(?:when|if|where|whose|unless|once|while|for(?! (?:each|every|all|any)\b))\b", re.IGNORECASE)
# "a total of up to 100 costs 5", "an order of at most 3 items ships free": the bound names the input and the verb follows it
_SAID = re.compile(r"\b(?:is|are|be|been|has|have|having|with|had|holds?|contains?|shows?|lists?|returns?|gives?|includes?|displays?|prints?|"
                   r"carr(?:y|ies)|outputs?|reports?|sends?|sees?|gets?|receives?|answers?|stays?|remains?|costs?|exceeds?|keeps?|names?|"
                   r"writes?|adds?|(?:lists?|pages?|array|table|set|feed|body|answer|response|results?|maximum|limit) of|there)\b", re.IGNORECASE)
_VERB_NEXT = re.compile(r"^\s+(?!(?:in|on|at|of|for|per|and|or|but|long|each|every|from|to|by|with|as|than|when|if|even|altogether|total)\b)[a-z]", re.IGNORECASE)
_TAKEN_IN = re.compile(r"\b(?:accept\w*|valid|allow\w*|permit\w*|support\w*)\b", re.IGNORECASE)
_MAY_UP_TO = re.compile(r"\b(?:can|may|able)\b.*\bup to\W*$", re.IGNORECASE)
# what the product itself uses or does, which no input of a test pushes over the bound: a time, its memory, its own retries
_OWN_USE = re.compile(r"\b(?:memory|ram|cpu|latency|duration|delay|time|took|takes?|fast|status(?:es)?|https?)\b", re.IGNORECASE)
_OWN_UNIT = re.compile(r"^\s*-?(?:ms|s|h|d|(?:milli|micro)?sec(?:ond)?s?|min(?:ute)?s?|hours?|days?|weeks?|months?|years?|(?:re)?tr(?:y|ies)|attempts?|"
                       r"times|redirects?|threads?|process(?:es)?|workers?|connections?)\b", re.IGNORECASE)
_SIZE_UNIT = re.compile(r"^\s*-?(?P<u>char(?:acter)?s?|letters?|digits?|bytes?|[kmg]i?b|(?:kilo|mega|giga)bytes?)\b", re.IGNORECASE)
_SCALE = {"k": 1000, "m": 1000 ** 2, "g": 1000 ** 3}
_AMOUNT_UNIT = re.compile(r"^\s*(?:[%$€£]|(?:percent|eur|euros?|usd|dollars?|gbp|pounds?|inr|rupees?|cents?|points?|degrees?|km|kg|cm|mm|m|g|"
                          r"miles?|meters?|metres?|litres?|liters?)\b)", re.IGNORECASE)
_THINGS = re.compile(r"^\s+(?!(?:is|was|has|as|this|its|does|less|plus|across|unless)\b)(?:(?!and\b|or\b|in\b|on\b|at\b|of\b|for\b|per\b|is\b|are\b)[a-z-]+ ){0,2}?"
                     r"(?:(?!(?:is|was|has|as|this|its|does|less|plus|across|unless)\b)[a-z-]+s|people|children|data|media|entry)\b", re.IGNORECASE)


# where the bound says when a result holds, and not how much the product gives out (V-UA-04): "applies to orders below 50",
# "the game ends after at most 9 moves", "the tax is 0 below 10000", "the bill is free with fewer than 3 items"
_HOLDS_FOR = re.compile(r"\b(?:because|since|until|before|after|provided|given|appl(?:y|ies) (?:to|for|from)|(?:is|are|costs?|stays?|remains?|be) "
                        r"(?:free|zero|nothing|(?P<n>[$€£]?\d[\d.,]*)\s*(?:%|percent|eur|usd|euros?|dollars?)?)(?: (?:with|for|at|on))?\W*$)", re.IGNORECASE)
_ROUNDED = re.compile(r"\bround\w*\b|\bprecision\b", re.IGNORECASE)
_DECIMALS = re.compile(r"^\s*(?:decimals?|decimal (?:places?|digits?)|fraction(?:al)? digits?|significant)\b", re.IGNORECASE)
_MEASURED = re.compile(r"\b(?:temperature|humidity|pressure|speed|battery|voltage|signal|cpu load)\b", re.IGNORECASE)     # no input of a test raises it
_STATUS_SAID = re.compile(r"\b(?:https?\s+)?(?:status(?:\s+code)?\s+)?[2-5]\d\d\b", re.IGNORECASE)


def output_capacities(then: Any, about: Any = "") -> list[dict[str, Any]]:
    """The caps a Then puts on an output: [{"limit": number, "strict": bool (the limit itself is over it), "kind": "THINGS" ("at
    most 20 notes") | "SIZE" (characters, bytes) | "AMOUNT" ("the discount is at most 50"), "text"}]. A test of one creates
    what would exceed it and looks at the answer; no refusal is asked for. [] for a Then that shows a refusal (its negative
    case sends the refused input) and for the range of an input. Read from the words of the approved criterion, so a sentence
    may be read wrongly. Not read, a reviewer's question: a bound on what the product itself uses or does (time, memory, its
    retries), a lower bound ("at least 1"), an exact number ("the 20 newest notes", "only the first 5 matches"), a
    measured quantity ("the temperature shown is below 100"), a limit that is not a number."""
    from asmh.req import coverage as C
    text = " ".join(_observed(str(then or "")).split())
    if refused_outcome(text, about):
        return []
    statuses = set(named_statuses(text, about))
    out: list[dict[str, Any]] = []
    for clause, negated in C._clauses(C._QUOTE.sub(lambda m: "_" * len(m[0]), text)):
        t = C._digits(clause)
        for m in C._ANY_NUMBER.finditer(t):
            num, before, after = m.group(1), t[:m.start(1)], t[m.end(1):]
            side = C._limit_side(t, m.span(1)) or (("max", False) if _CUT_TO.search(before) else None)
            if side is None or num in statuses:
                continue
            if side[0] == "above" and negated:
                side = ("max", False)                       # "never shows more than 20"
            if side[0] not in ("max", "below") or (side[0] == "below" and negated):
                continue
            if _INPUT_RANGE.search(before) or _TAKEN_IN.search(t) or _MAY_UP_TO.search(before) or _OWN_USE.search(_STATUS_SAID.sub(" ", t)) \
                    or _OWN_UNIT.match(after) or _DECIMALS.match(after) or _ROUNDED.search(before):
                continue
            try:
                limit = float(num.replace(",", ""))
            except ValueError:
                continue
            after = re.sub(r"^\W*(?:or|and) (?:less|fewer|shorter|smaller|lower|under)\b", "", after, flags=re.IGNORECASE)
            after = re.sub(r"^\s+of (?:the|its|his|her|their|your)\b(?:\s+[\w-]+(?:'s|\u2019s|s'|s\u2019)(?=\s))?", "", after, flags=re.IGNORECASE)  # "20 of the user's notes"
            size = _SIZE_UNIT.match(after)
            if size:
                kind, unit = "SIZE", size["u"].lower()
                limit *= _SCALE.get(unit[0], 1) if re.fullmatch(r"[kmg]i?b|(?:kilo|mega|giga)bytes?", unit) else 1
            elif not _AMOUNT_UNIT.match(after) and not re.search(r"[$€£]\s*$", before) and (_THINGS.match(after) or limit == 1):
                kind = "THINGS"
            else:
                kind = "AMOUNT"
            u = size or (_THINGS if kind == "THINGS" else _AMOUNT_UNIT).match(after)
            start = re.search(r"(?:at most|up to|(?:no|not) (?:more|over)[\w ]*?|(?:fewer|less) than|under|below|a? ?max\w*(?: of)?)\W*$", before, re.IGNORECASE)
            named = before[:start.start()] if start else before
            when = None if _CUT_TO.search(before) else _HOLDS_FOR.search(named)
            if when and when["n"] not in statuses or kind == "AMOUNT" and _MEASURED.search(named) \
                    or re.match(r"\W*(?:with|and) (?:at most|up to|no more than|not more than)\b", after, re.IGNORECASE):
                continue
            if named.strip() and not _SAID.search(named) and not _CUT_TO.search(before) and _VERB_NEXT.match(after[u.end() if u else 0:]):
                continue
            if not 0 < limit < float("inf") or (kind == "AMOUNT" and limit == 100 and re.match(r"\s*(?:%|percent)", after)):
                continue                                    # nothing is over 100 %, or over a number of 309 digits
            cap = {"limit": int(limit) if limit == int(limit) else limit, "strict": side[0] == "below", "kind": kind,
                   "text": clause.strip(" ,;.")}
            if cap not in out:
                out.append(cap)
    return out


def criterion_facets(criterion: Any) -> dict[str, Any]:
    """The explicit values and polarity of a criterion (a Given/When/Then mapping, or its text), with the CR-0021
    extractor: {values: [...], then_values: [...], negative, conditional, polarity: [ERROR|REFUSAL|LIMIT|NEGATED]}.
    `polarity` is from the Then (what must be observed); `values` from the whole criterion. A test of a criterion
    whose polarity holds ERROR or REFUSAL needs a negative case: it sends the refused input and asserts the refusal.
    LIMIT alone demands no refusal; `capacity` holds the bounds of it that cap an output (:func:`output_capacities`), whose
    test creates what would exceed them."""
    from asmh.req import coverage as C
    if isinstance(criterion, Mapping):
        gw = f"{criterion.get('given', '')} {criterion.get('when', '')}"
        then = str(criterion.get("then", ""))
        text = f"{gw} {then}"
    else:
        text = then = str(criterion or "")
        gw = ""
    then = _observed(then)
    pol = refused_outcome(then, text) + (["LIMIT"] if _LIMIT.search(then) else [])
    if C._negative(then):
        pol.append("NEGATED")
    return {"values": C.statement_values(text), "then_values": C.statement_values(then),
            "negative": C._negative(then), "conditional": bool(C._CONDITION.search(gw or text)), "polarity": pol,
            "capacity": output_capacities(then, text)}


def semantic_findings(statement: str, rewrite: Mapping[str, Any]) -> list[dict[str, str]]:
    """CR-0021 facet comparison of a refused constraint's statement (as a one-paragraph "request") against the
    rewrite's criteria, prohibitions and target: the MISSING / CHANGED_VALUE / REVERSED findings (each {kind, part,
    message}). Every part of the statement is taken as cited by the rewrite (it cites the constraint as a whole)."""
    from asmh.req import coverage as C
    stmts = C.request_statements(statement)
    if not stmts:
        return [{"kind": "MISSING", "part": "", "message": "MISSING: the refused constraint has no statement"}]
    req = {**{k: thaw(v) for k, v in rewrite.items()}, "id": str(rewrite.get("id") or "the rewrite"),
           "source_refs": [{"source_id": C.REQUEST_SOURCE_ID, "kind": C.LOCATOR_KIND, "value": s["id"],
                            "excerpt_digest": s["digest"]} for s in stmts]}
    rep = C.coverage_report(statement, [req])
    return [f for f in rep["findings"] if f["kind"] in BLOCKING_FINDINGS]


# ------------------------------------------------------------------------------------------------ records
def refused_record(*, project_id: str, proposal_id: str | None, task: Mapping[str, Any], run_id: str | None,
                   body: Any, at: str) -> dict[str, Any]:
    b = thaw(body) if isinstance(body, Mapping) else {"raw": str(body)[:4000]}
    return {"project_id": project_id, "proposal_id": proposal_id, "task_id": task.get("id"), "run_id": run_id,
            "statement": str(b.get("statement") or ""), "constraint": b, "status": "REFUSED", "refused_at": at,
            "cr": "CR-0023", "attempts": [], "rewritten_as": None, "escalation": None,
            "constraint_digest": record_digest(b)}


def cited_constraints(body: Any) -> list[str]:
    """The refused-constraint record ids a requirement body cites in source_refs."""
    refs = (thaw(body) if isinstance(body, Mapping) else {}).get("source_refs") or ()
    return sorted({str(r.get("value")) for r in refs if isinstance(r, Mapping) and r.get("source_id") == SOURCE_ID})


def refused_constraints(view: Any, project_id: str) -> list[dict[str, Any]]:
    """Every refused constraint of the project: [{id, status, statement, proposal_id, rewritten_as, escalation,
    attempts}], by id."""
    out = []
    for p in sorted(_list(view, f"record:{REFUSED_RECORD}"), key=lambda p: p.entity_id):
        d = thaw(p.data)
        if d.get("project_id") == project_id:
            out.append({"id": p.entity_id, "version": p.version, **{k: d.get(k) for k in (
                "status", "statement", "proposal_id", "task_id", "rewritten_as", "escalation", "attempts", "decisions")}})
    return out


def escalations(view: Any, project_id: str) -> list[dict[str, Any]]:
    """The owner's queue (verifier capability gaps): refused constraints ESCALATED, with their reason."""
    return [r for r in refused_constraints(view, project_id) if r["status"] == "ESCALATED"]


def unsettled(view: Any, project_id: str) -> list[str]:
    """SW3-05: why the specification of the project is not submitted yet: each constraint that waits for its rewrite or for
    the owner's decision, in words. One whose requirement was withdrawn is asked about next (`uncarried`)."""
    what = {"REFUSED": "waits for its rewrite", "ESCALATED": "waits for the owner's decision",
            "REWRITTEN": "waits for the owner's decision: the requirement that carried it was withdrawn"}
    return [f"refused constraint {r['id']} (\"{str(r['statement'])[:160]}\") {what[r['status']]}"
            for r in refused_constraints(view, project_id) if r["status"] in what and (r["status"] != "REWRITTEN" or uncarried(view, r))]


def uncarried(view: Any, data: Mapping[str, Any]) -> bool:
    """FR-04-6: the constraint was rewritten as a requirement that is WITHDRAWN, so nothing of the specification says it any more."""
    p = _get(view, "requirement", str(data.get("rewritten_as"))) if data.get("status") == "REWRITTEN" else None
    return p is not None and p.state == "WITHDRAWN"


def sent_back(view: Any, project_id: str) -> tuple[str, dict[str, Any]] | None:
    """SW3-05: (digest, {constraint id: what failed}) of the constraints the owner's DENY gave one more rewrite that nobody
    has written yet; None without one. The digest covers the decisions, so a later DENY is a new one."""
    back = {r["id"]: r for r in refused_constraints(view, project_id) if r["status"] == "REFUSED" and r.get("decisions")}
    if not back:
        return None
    return record_digest({"constraints_sent_back": {c: r["decisions"][-1]["approval"] for c, r in back.items()}}), {
        c: {"statement": r["statement"], "decision": r["decisions"][-1]["approval"],
            "failed_rewrites": [a for a in r["attempts"] or () if a.get("outcome") != "ACCEPTED"][-2:]}
        for c, r in back.items()}


def escalation_key(record_id: str, data: Mapping[str, Any]) -> str:
    """The wait key of one escalation: the constraint and exactly what is asked about it (a changed record is another
    question; a decision of the old one does not count for it)."""
    d = thaw(data)
    return f"refused-constraint:{record_id}:" + record_digest({k: d.get(k) for k in (
        "statement", "attempts", "escalation", "decisions")}).split(":", 1)[-1][:16]


def decided(data: Mapping[str, Any], *, drop: bool, approval: str, by: Any, key: str, at: str) -> dict[str, Any]:
    """The ESCALATED record after the owner's decision: DROPPED, or REFUSED again for one more rewrite. The history of
    attempts and decisions is kept."""
    d = thaw(data)
    return {**d, "status": "DROPPED" if drop else "REFUSED", "escalation": None, "rewritten_as": None,
            "decisions": [*(d.get("decisions") or ()), {
                "outcome": "DROPPED" if drop else "REWRITE_AGAIN", "approval": approval, "by": thaw(by), "wait": key,
                "at": at, "escalation": d.get("escalation")}]}


def rewrites_of(view: Any, requirement_id: str) -> list[dict[str, Any]]:
    """The refused constraints a requirement carries (REWRITTEN as it): the composition routes that requirement's
    obligations (D's obligation_route) and escalates each unroutable one with `escalate`."""
    return [r for p in _list(view, f"record:{REFUSED_RECORD}")
            for r in [dict(thaw(p.data), id=p.entity_id)] if r.get("rewritten_as") == requirement_id]


def open_findings(view: Any, project_id: str) -> list[str]:
    """ELICITATION completion: refused constraints neither rewritten nor escalated."""
    return [f"refused constraint {r['id']} (\"{str(r['statement'])[:160]}\") is not rewritten: rewrite it once as a "
            f"requirement.draft whose criteria or prohibitions carry it and cite it in source_refs as "
            f"{{\"source_id\": \"{SOURCE_ID}\", \"kind\": \"{LOCATOR_KIND}\", \"value\": \"{r['id']}\"}}"
            for r in refused_constraints(view, project_id) if r["status"] == "REFUSED"]


def rewrite_check(view: Any, project_id: str, body: Mapping[str, Any], *, requirement_id: str
                  ) -> tuple[list[str], list[tuple[str, dict[str, Any]]]]:
    """(refusals, updates) for a requirement.draft body that cites refused constraints, or that revises the requirement one was rewritten
    as (FR-04-6: it carries that constraint, whether it still cites it or not), before anything is recorded.
    `requirement_id`: the requirement the draft becomes (its own id, or the DRAFT it revises). `updates` are
    (record id, new data) for the caller to write: an escalation on a failed rewrite, whatever else happens."""
    refusals: list[str] = []
    updates: list[tuple[str, dict[str, Any]]] = []
    for cid in sorted({*cited_constraints(body), *(r["id"] for r in rewrites_of(view, requirement_id) if r["status"] == "REWRITTEN")}):
        p = _get(view, f"record:{REFUSED_RECORD}", cid)
        d = thaw(p.data) if p is not None else None
        if d is None or d.get("project_id") != project_id:
            refusals.append(f"source_refs cites refused constraint {cid!r}, which this project does not have")
            continue
        if d["status"] == "ESCALATED":
            refusals.append(f"refused constraint {cid} is escalated to the owner as a verifier capability gap "
                            f"({(d.get('escalation') or {}).get('reason', '')}); it is not rewritten again: leave it "
                            "to the owner")
            continue
        if d["status"] == "DROPPED":
            refusals.append(f"refused constraint {cid} was dropped by the owner: do not cite or carry it")
            continue
        if d["status"] == "REWRITTEN" and d.get("rewritten_as") != requirement_id:
            refusals.append(f"refused constraint {cid} is already rewritten as {d.get('rewritten_as')}; a constraint "
                            "is rewritten once (revise that requirement instead)")
            continue
        found = semantic_findings(str(d.get("statement") or ""), {**thaw(body), "id": requirement_id})
        if not found:
            continue
        msgs = [f["message"] for f in found]
        if d["status"] == "REWRITTEN":           # a revision of the rewrite: refused, the accepted rewrite stays
            refusals.append(f"this revision no longer carries refused constraint {cid}: {'; '.join(msgs[:4])}")
            continue
        refusals.append(f"the rewrite of refused constraint {cid} changes its meaning ({'; '.join(msgs[:4])}); the "
                        "constraint is escalated to the owner as a verifier capability gap and is not rewritten "
                        "again (CR-0024)")
        updates.append((cid, {**d, "status": "ESCALATED", "attempts": [*d.get("attempts", []), {
            "requirement_id": requirement_id, "outcome": "SEMANTICS_CHANGED", "findings": msgs}],
            "escalation": {"reason": "rewrite changes the constraint's meaning", "findings": msgs,
                           "by": "asmh-requirements"}}))
    return refusals, updates


def rewritten(view: Any, body: Mapping[str, Any], *, requirement_id: str) -> list[tuple[str, dict[str, Any]]]:
    """Updates marking every refused constraint the accepted draft cites REWRITTEN as `requirement_id`."""
    out = []
    for cid in cited_constraints(body):
        p = _get(view, f"record:{REFUSED_RECORD}", cid)
        d = thaw(p.data) if p is not None else None
        if d is None or d["status"] != "REFUSED":
            continue
        out.append((cid, {**d, "status": "REWRITTEN", "rewritten_as": requirement_id, "attempts": [
            *d.get("attempts", []), {"requirement_id": requirement_id, "outcome": "ACCEPTED", "findings": []}]}))
    return out


def escalation_update(data: Mapping[str, Any], reason: str, *, by: str) -> dict[str, Any]:
    """The ESCALATED form of a refused constraint record (e.g. its rewrite has no verification route)."""
    d = thaw(data)
    if d.get("status") == "ESCALATED":
        return d
    if not str(reason or "").strip():
        raise ValidationError("an escalation needs a reason")
    return {**d, "status": "ESCALATED", "escalation": {"reason": str(reason), "by": by,
                                                       "rewritten_as": d.get("rewritten_as")}}


def _list(view: Any, entity_type: str) -> Iterable[Any]:
    projections = getattr(view, "projections", None)
    if hasattr(projections, "list"):
        return projections.list(entity_type)
    return projections(entity_type)


def _get(view: Any, entity_type: str, entity_id: str) -> Any:
    projections = getattr(view, "projections", None)
    if hasattr(projections, "get"):
        return projections.get(entity_type, entity_id)
    return view.projection(entity_type, entity_id)


__all__ = ["BLOCKING_FINDINGS", "LOCATOR_KIND", "REFUSED_RECORD", "SOURCE_ID", "STATES", "cited_constraints",
           "criterion_facets", "decided", "escalation_key", "escalation_update", "escalations", "named_statuses", "output_capacities",
           "open_findings", "refused_constraints", "refused_outcome", "sent_back", "unsettled",
           "refused_record", "rewrite_check", "rewrites_of", "rewritten", "semantic_findings"]
