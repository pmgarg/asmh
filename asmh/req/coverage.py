"""CR-0021 (APPROVED 2026-12-16, revision 2): request-to-specification coverage, a pass of the existing automated
specification review (FR-RQ-07) that reads the request end of the RTM (requirement `source_refs`) backwards.

Real-model run 37: the request said "`server.py` listens on port 8080 (or $PORT when set)"; no approved criterion
mentioned $PORT and the specification was approved. FR-RQ-08 only checks requirement -> source.

Deterministic, no model call (CR-0021 section 7):

1. Atomic parts. The accepted request is split into statements S1..Sn (paragraphs, bullets, sentences, semicolons),
   then each statement into parts Sn.a, Sn.b, ... at coordinated clauses that each carry a value, at negated list
   items ("no X, no Y") and at condition / default / exception markers ("(or ... when ...)", "unless", "except",
   "otherwise", "by default"). Citing Sn cites every part of the statement. Each part has an id, text and digest.
2. Facets. Each part's explicit values (number with its unit, $VARIABLE, code span, quoted string, path, file name,
   HTTP method), whether it is conditional (a condition, default or exception marker) and its polarity (negation).
3. Mapping. A requirement cites a part or its statement with {source_id "request", kind SECTION, value "S<n>[.x]",
   excerpt_digest <digest of what it cites>}. A part is COVERED only when citing requirements carry every facet:
   every value in a criterion (given/when/then), an NFR target or a prohibition, with the part's polarity; for a
   conditional part, the value in the Given/When of the criterion carrying it; for a negative part without values, a
   prohibition or a criterion whose Then is negated, sharing a content word with the part.
4. Findings: MISSING (part not cited, or a facet not carried), CHANGED_VALUE (a citing carrier has another value of
   the same kind: 8081 for 8080, 404 for 400, "5 ms" for "5 s"), REVERSED (opposite polarity), CONTRADICTION (two
   citing criteria with the same Given/When and a different Then), STALE_CITATION (unknown part, wrong digest),
   UNRESOLVED (an elicitation-report ambiguity or conflict naming the part that the owner has not resolved).
5. An assumption never covers a part (owner condition 5); it may record an interpretation, but a requirement must
   still carry the part.
6. Owner resolution. An ambiguity (`affects`) or conflict (`between`) naming a part blocks the part until the project
   owner grants the ASK approval of a record:request_resolution bound to the part digest and the request digest
   (`resolutions_of`). A granted EXCLUDE resolution makes the part EXCLUDED_BY_OWNER. B's grant check refuses anyone
   but the owner (evaluation operator, agent, service, requester).
7. The report (`coverage_report`) binds the request digest, each part digest, the requirements it read (id, version,
   content binding), its findings and the resolutions. `report_stale` says when it no longer describes committed
   state; requirement_binds then returns None, so the SPEC approval is not current.

Limit: the clause split and facet extraction are syntactic. A behaviour change with no value, marker or polarity
change is left to the SPEC approver and the 29148 REQUIREMENT_REVIEW, who see each part beside its citing criteria.
"""
from __future__ import annotations

import re
from typing import Any, Iterable, Mapping, Sequence

from asmh.core.api import bytes_digest, record_digest, thaw

REQUEST_COVERAGE = True                  # CR-0021 APPROVED 2026-12-16 16:17 UTC (owner card)
REQUEST_SOURCE_ID = "request"
LOCATOR_KIND = "SECTION"
RESOLUTION_RECORD = "request_resolution"
RESOLUTION_SUBJECT = "request_resolution"
DECISIONS = ("EXCLUDE", "CLARIFY")
FINDING_KINDS = ("MISSING", "CHANGED_VALUE", "REVERSED", "CONTRADICTION", "STALE_CITATION", "UNRESOLVED")

_WS = re.compile(r"\s+")
_BULLET = re.compile(r"^\s*(?:[-*•]|\d+[.)])\s+")
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9`\"'(\[$])")
_CODE = re.compile(r"`([^`]+)`")
_QUOTED = re.compile(r"\"([^\"]{1,200})\"")
_VAR = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?")
_PATH = re.compile(r"(?<![\w/.:])(/[A-Za-z0-9_\-{}<>.]+(?:/[A-Za-z0-9_\-{}<>.]+)*)")
_FILE = re.compile(r"(?<![\w/.-])([A-Za-z0-9_\-]+(?:\.[A-Za-z0-9_\-]+)*\.(?:py|sh|js|mjs|ts|tsx|json|ya?ml|toml|md|txt"
                   r"|csv|html?|css|sql|go|rs|java|rb|php|c|h|cpp|ini|cfg|env|lock|gz|tgz|tar|zip|whl|jar|xml|log|db"
                   r"|sqlite))\b")
_REL_PATH = re.compile(r"(?<![\w/.$-])([A-Za-z0-9_.-]+/[A-Za-z0-9_.<>{}-]+(?:/[A-Za-z0-9_.<>{}-]+)*)")
_METHOD = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b")
UNITS = ("ms", "milliseconds", "millisecond", "s", "sec", "secs", "seconds", "second", "min", "mins", "minutes",
         "minute", "h", "hours", "hour", "days", "day", "b", "bytes", "kb", "mb", "gb", "kib", "mib", "gib", "%",
         "percent", "rps", "items", "characters", "chars", "users", "rows", "times", "retries", "px")
_UNIT_ALIASES = {"milliseconds": "ms", "millisecond": "ms", "sec": "s", "secs": "s", "seconds": "s", "second": "s",
                 "mins": "min", "minutes": "min", "minute": "min", "hours": "h", "hour": "h", "day": "days",
                 "bytes": "b", "percent": "%", "characters": "chars"}
_UNIT_RE = "|".join(sorted(map(re.escape, UNITS), key=len, reverse=True))
_NUMBER = re.compile(r"(?<![\w.$/<=&?])(\d+(?:\.\d+)?)(?:\s?(" + _UNIT_RE + r")(?![\w]))?(?![\w.]*\w)", re.IGNORECASE)
_ANY_NUMBER = re.compile(r"(?<![\w.])(\d+(?:\.\d+)?)(?:\s?(" + _UNIT_RE + r")(?![\w]))?(?![\w.]*\w)", re.IGNORECASE)
_NEGATION = re.compile(r"\b(?:no|not|never|none|nor|without|cannot|can't|must not|mustn't|shall not|don't|does not"
                       r"|doesn't|do not|isn't|is not|aren't|are not|refuses?|forbidden|prohibited)\b", re.IGNORECASE)
_CONDITION = re.compile(r"\b(?:if|when|whenever|unless|except|otherwise|by default|default)\b", re.IGNORECASE)
_PAREN_ALT = re.compile(r"\s*\((or|unless|except|otherwise|if|when|default)\b([^)]*)\)", re.IGNORECASE)
_CLAUSE = re.compile(r",?\s+(?:and|but|while|whereas)\s+(?=\S)", re.IGNORECASE)
_STOP = {"the", "and", "with", "that", "this", "from", "into", "when", "once", "only", "other", "each", "every",
         "must", "shall", "should", "will", "have", "has", "for", "who", "which", "their", "them", "they", "then",
         "than", "also", "over", "under", "any", "all", "its", "are", "was", "were", "been", "being", "gets", "get",
         "set", "not", "never", "without", "none", "client", "service", "system", "request", "response", "user"}


def enabled() -> bool:
    """Whether the request coverage pass is on (read at call time; the flag is this module's)."""
    return REQUEST_COVERAGE


def _norm(s: str) -> str:
    return _WS.sub(" ", str(s)).strip()


def statement_digest(text: str) -> str:
    return bytes_digest(_norm(text).encode())


def request_digest(text: str) -> str:
    return bytes_digest(str(text).encode())


def request_statements(text: str) -> list[dict[str, str]]:
    """The accepted request split into numbered statements [{id S<n>, text, digest}] (paragraphs and bullet lines,
    then sentences, then semicolons; whitespace normalised; empty pieces dropped)."""
    pieces: list[str] = []
    for block in re.split(r"\n\s*\n|\n(?=\s*(?:[-*•]|\d+[.)])\s)", str(text or "")):
        block = _BULLET.sub("", block)
        for sentence in _SENTENCE_END.split(_norm(block)):
            pieces += [p for p in (_norm(x) for x in sentence.split(";")) if p]
    return [{"id": f"S{n}", "text": t, "digest": statement_digest(t)} for n, t in enumerate(pieces, 1)]


def _number(n: str, unit: str | None) -> str:
    if not unit:
        return n
    u = unit.lower()
    return f"{n} {_UNIT_ALIASES.get(u, u)}"


def statement_values(text: str) -> list[str]:
    """The explicit values of a text, in order, without duplicates: code spans, quoted strings, $VARIABLES, relative
    paths (dist/product.tar.gz), file names, URL paths (without the query), HTTP methods and numbers with their unit
    ("5 s", "8080")."""
    out: list[str] = []
    rest = str(text)

    def take(v: str) -> None:
        v = v.strip()
        if v and v not in out:
            out.append(v)
    for m in _CODE.finditer(rest):
        take(m.group(1))
    rest = _CODE.sub(" ", rest)
    for m in _QUOTED.finditer(rest):
        take(m.group(1))
    rest = _QUOTED.sub(" ", rest)
    for m in _VAR.finditer(rest):
        take("$" + m.group(1))
    rest = _VAR.sub(" ", rest)
    for m in _REL_PATH.finditer(rest):                    # dist/product.tar.gz
        take(m.group(1).rstrip("."))
    rest = _REL_PATH.sub(" ", rest)
    for m in _FILE.finditer(rest):
        take(m.group(1))
    rest = _FILE.sub(" ", rest)
    for m in _PATH.finditer(rest):
        take(m.group(1).split("?")[0].rstrip("."))
    rest = _PATH.sub(" ", rest)
    for m in _METHOD.finditer(rest):
        take(m.group(1))
    for m in _NUMBER.finditer(rest):
        take(_number(m.group(1), m.group(2)))
    return out


def _negative(text: str) -> bool:
    return bool(_NEGATION.search(str(text)))


def _content_words(text: str) -> set[str]:
    words = re.findall(r"[A-Za-z][A-Za-z\-]{3,}", _CODE.sub(" ", str(text)))
    return {w.lower() for w in words if w.lower() not in _STOP}


def _split_clauses(text: str) -> list[str]:
    """Coordinated clauses that each carry a value; negated list items ("no X, no Y, no Z")."""
    items = [x.strip() for x in re.split(r",\s*(?=(?:and\s+)?(?:no|not|never|without)\b)", text, flags=re.IGNORECASE)]
    if len(items) > 1 and all(_negative(x) for x in items):
        return [re.sub(r"^and\s+", "", x, flags=re.IGNORECASE).rstrip(".") for x in items if x]
    merged: list[str] = []
    for s in _CLAUSE.split(text):
        if merged and (not statement_values(s) or not statement_values(merged[-1])):
            merged[-1] = f"{merged[-1]} and {s}"
        else:
            merged.append(s)
    return merged


def request_parts(text: str) -> list[dict[str, Any]]:
    """The atomic parts of the request: [{id, statement, text, digest, values, conditional, negative}]."""
    out = []
    for s in request_statements(text):
        alts = [(_norm(f"{m.group(1)}{m.group(2)}"), True) for m in _PAREN_ALT.finditer(s["text"])]
        main = _norm(_PAREN_ALT.sub("", s["text"]))
        clauses: list[tuple[str, bool]] = []
        for c in _split_clauses(main):
            c = _norm(c).rstrip(".")
            m = re.search(r"\b(unless|except|otherwise|by default)\b", c, re.IGNORECASE)
            if m and m.start() > 0 and statement_values(c[:m.start()]):
                clauses += [(c[:m.start()].rstrip(", "), False), (c[m.start():], True)]
            else:
                clauses.append((c, bool(_CONDITION.search(c))))
        n = 0
        for t, cond in clauses + alts:
            if not t:
                continue
            pid = f"{s['id']}.{chr(ord('a') + n)}"
            n += 1
            out.append({"id": pid, "statement": s["id"], "text": t, "digest": statement_digest(t),
                        "values": statement_values(t), "conditional": cond, "negative": _negative(t)})
    return out


# ----------------------------------------------------------------------------------------------- carriers
def _variants(value: str) -> list[str]:
    return [value, value[1:]] if value.startswith("$") else [value]


def _carries(text: str, value: str) -> bool:
    """Whole-token match; case-insensitive except for a $VARIABLE, whose name is matched exactly (environment
    variable names are case-sensitive, and the word "port" is not the variable PORT). A number with a unit is
    matched with any spelling of that unit ("5 s" = "5 seconds")."""
    if re.match(r"^\d", value):
        num, _, unit = value.partition(" ")
        for m in _ANY_NUMBER.finditer(str(text)):
            if m.group(1) == num and (not unit or _number(num, m.group(2)).partition(" ")[2] == unit):
                return True
        return False
    exact = value.startswith("$")
    low = str(text) if exact else str(text).casefold()
    for v in _variants(value):
        lv = v if exact else v.casefold()
        if re.match(r"^\w", lv) and re.search(r"\w$", lv):
            if re.search(r"(?<![\w$])" + re.escape(lv) + r"(?!\w)", low):
                return True
        elif lv in low:
            return True
    return False


def _same_kind_other(text: str, value: str) -> str | None:
    """Another value of the same kind as `value` in `text` (CHANGED_VALUE): the same number with another unit, or a
    number with the same digit count and unit; else None."""
    if not re.match(r"^\d", value):
        return None
    num, _, unit = value.partition(" ")
    for m in _ANY_NUMBER.finditer(str(text)):
        got = _number(m.group(1), m.group(2))
        gnum, _, gunit = got.partition(" ")
        if got == value:
            continue
        if gnum == num and unit and gunit and gunit != unit:
            return got
        if gnum != num and gunit == unit and len(num) >= 2 and len(gnum.split(".")[0]) == len(num.split(".")[0]):
            return got
    return None


def _condition_check(part: Mapping[str, Any]):
    """For a conditional part: does a criterion put the condition in its Given/When? The condition is the text from
    the marker on ("if the note is missing", "or $PORT when set"): its values must be in the Given/When; with no value
    there, one of its content words must be; with neither ("when set"), the part's own values (the subject of the
    condition, $PORT) must be."""
    text = str(part["text"])
    m = _CONDITION.search(text)
    cond = text[m.start():] if m else text
    vals = statement_values(cond)
    words = _content_words(re.sub(r"^\W*\w+", "", cond))       # the marker word itself is not content
    if vals:
        return lambda c: all(_carries(c["gw"], v) for v in vals)
    if words:
        return lambda c: bool(words & _content_words(c["gw"]))
    return lambda c: all(_carries(c["gw"], v) for v in part["values"])


def _carriers(req: Mapping[str, Any]) -> list[dict[str, Any]]:
    """What can carry a facet in one requirement: each criterion (given/when kept apart from then), each prohibition
    (negative) and an NFR target."""
    out = []
    for c in req.get("acceptance_criteria") or []:
        if isinstance(c, Mapping):
            gw = f"{c.get('given', '')} {c.get('when', '')}"
            then = str(c.get("then", ""))
            out.append({"ref": str(c.get("id") or req.get("id")), "kind": "criterion", "gw": gw, "then": then,
                        "text": f"{gw} {then}", "negative": _negative(then),
                        "key": (_norm(gw).lower(), _norm(then).lower())})
    for p in req.get("prohibitions") or []:
        rule = p.get("rule", "") if isinstance(p, Mapping) else str(p)
        ref = p.get("id") if isinstance(p, Mapping) else None
        out.append({"ref": str(ref or req.get("id")), "kind": "prohibition", "gw": "", "then": rule, "text": rule,
                    "negative": True, "key": None})
    if req.get("target"):
        t = str(req.get("target"))
        out.append({"ref": f"{req.get('id')}.target", "kind": "target", "gw": "", "then": t, "text": t,
                    "negative": _negative(t), "key": None})
    return out


def _cited(refs: Iterable[Any], parts: Mapping[str, Mapping[str, Any]], statements: Mapping[str, Mapping[str, str]],
           by_statement: Mapping[str, list[str]]) -> tuple[set[str], list[str]]:
    """(part ids cited, stale-citation messages) for a list of K5 sourceLocators."""
    cited, stale = set(), []
    for r in refs or ():
        if not isinstance(r, Mapping) or r.get("source_id") != REQUEST_SOURCE_ID:
            continue
        sid = str(r.get("value") or "")
        if sid in parts:
            want, ids = parts[sid]["digest"], [sid]
        elif sid in statements:
            want, ids = statements[sid]["digest"], by_statement.get(sid, [])
        else:
            stale.append(f"{sid or '(no value)'} is not a part or statement of the accepted request")
            continue
        if r.get("excerpt_digest") not in (None, want):
            stale.append(f"{sid} cited with an excerpt_digest that is not its digest (the request changed?)")
            continue
        cited.update(ids)
    return cited, stale


def requirement_reading(r: Mapping[str, Any]) -> dict[str, Any]:
    """What the report records of a requirement it read: id, version and a digest of the content it judged."""
    return {"id": str(r.get("id")), "version": r.get("version"),
            "binding": record_digest({k: thaw(r.get(k)) for k in ("id", "version", "statement", "priority",
                                                                  "acceptance_criteria", "prohibitions",
                                                                  "source_refs", "target", "clarifications")})}


# ----------------------------------------------------------------------------------------------- the report
def coverage_report(request_text: str, requirements: Sequence[Mapping[str, Any]],
                    assumptions: Iterable[Mapping[str, Any]] = (), entries: Iterable[Mapping[str, Any]] = (),
                    resolutions: Mapping[str, Mapping[str, Any]] | None = None, *, request_id: str = "") -> dict:
    """The coverage report. `requirements`: the project's non-derived DRAFT/PROPOSED/APPROVED requirement data, each
    with `id`; `assumptions`: the elicitation reports' assumptions (they never cover; a part they cite is named in
    its MISSING finding); `entries`: the reports' ambiguities and conflicts ({id, names, status}); `resolutions`:
    part id -> owner-granted resolution {decision, entry, record} (resolutions_of)."""
    stmts = {s["id"]: s for s in request_statements(request_text)}
    parts = request_parts(request_text)
    by_id = {p["id"]: p for p in parts}
    by_stmt: dict[str, list[str]] = {}
    for p in parts:
        by_stmt.setdefault(p["statement"], []).append(p["id"])
    resolutions = {k: thaw(v) for k, v in (resolutions or {}).items()}
    findings: list[dict[str, str]] = []

    def find(kind: str, part: str, msg: str) -> None:
        findings.append({"kind": kind, "part": part, "message": f"{kind}: {msg}"})
    citing: dict[str, list[dict]] = {p: [] for p in by_id}
    for r in requirements:
        cited, stale = _cited(r.get("source_refs"), by_id, stmts, by_stmt)
        for x in stale:
            find("STALE_CITATION", "", f"{r.get('id')} source_refs: {x}")
        for pid in cited:
            citing[pid] += _carriers(r)
    asm_cites: dict[str, list[str]] = {p: [] for p in by_id}
    for a in assumptions:
        cited, stale = _cited(a.get("source_refs"), by_id, stmts, by_stmt)
        for x in stale:
            find("STALE_CITATION", "", f"assumption {a.get('id')} source_refs: {x}")
        for pid in cited:
            asm_cites[pid].append(str(a.get("id")))
    blocking: dict[str, list[str]] = {p: [] for p in by_id}
    for e in entries:
        for name in e.get("names") or ():
            for pid in ([name] if name in by_id else by_stmt.get(name, [])):
                res = resolutions.get(pid)
                if e.get("status") == "OPEN" or res is None or res.get("entry") != e.get("id"):
                    blocking[pid].append(str(e.get("id")))
    rows = []
    for p in parts:
        pid, text = p["id"], p["text"]
        row = {"id": pid, "text": text, "digest": p["digest"], "values": p["values"], "conditional": p["conditional"],
               "negative": p["negative"], "citing": [], "status": "COVERED"}
        rows.append(row)
        res = resolutions.get(pid)
        if blocking[pid]:
            row["status"] = "UNRESOLVED"
            why = "" if RESOLUTION_CURRENT is not None else "; no owner resolution reader composed"
            find("UNRESOLVED", pid, f"{pid} is named by {', '.join(sorted(set(blocking[pid])))} in the elicitation "
                 f"report and the owner has not resolved it (only the project owner can{why}): \"{text}\"")
            continue
        if res is not None and res.get("decision") == "EXCLUDE":
            row.update(status="EXCLUDED_BY_OWNER", resolution=res.get("record"))
            continue
        carriers = citing[pid]
        row["citing"] = sorted({c["ref"] for c in carriers})
        if not carriers:
            row["status"] = "MISSING"
            note = (f" (assumption {', '.join(asm_cites[pid])} cites it, but an assumption never covers an explicit "
                    "request part: a requirement must carry it, or the owner must resolve it)") if asm_cites[pid] else ""
            find("MISSING", pid, f"{pid} is cited by no requirement{note}: \"{text}\"")
            continue
        n0 = len(findings)
        cond_ok = _condition_check(p)
        for v in p["values"]:
            holders = [c for c in carriers if _carries(c["text"], v)]
            right = [c for c in holders if c["negative"] == p["negative"] or c["kind"] == "target"]
            placed = [c for c in right if not p["conditional"] or c["kind"] != "criterion" or cond_ok(c)]
            if placed:
                continue
            other = next((o for c in carriers if (o := _same_kind_other(c["text"], v))), None)
            if holders and not right:
                find("REVERSED", pid, f"{pid} value {v} is carried only with the opposite polarity "
                     f"({', '.join(c['ref'] for c in holders)}): \"{text}\"")
            elif right:
                find("MISSING", pid, f"{pid} value {v} is carried ({', '.join(c['ref'] for c in right)}) but not "
                     f"under its condition: the condition must be in the Given/When of that criterion: \"{text}\"")
            elif other is not None:
                find("CHANGED_VALUE", pid, f"{pid} value {v} is carried as {other} by a citing requirement: \"{text}\"")
            else:
                find("MISSING", pid, f"{pid} value {v} is in no criterion, prohibition or target of a requirement "
                     f"citing it: \"{text}\"")
        if not p["values"]:
            words = _content_words(text)
            same = [c for c in carriers if c["negative"] == p["negative"] and words & _content_words(c["text"])]
            opposite = [c for c in carriers if c["negative"] != p["negative"] and words & _content_words(c["then"])]
            if p["negative"] and not same:
                find("REVERSED" if opposite else "MISSING", pid,
                     f"{pid} is a prohibition and no citing requirement has a prohibition or negated criterion about "
                     f"it" + (f" (stated positively by {', '.join(c['ref'] for c in opposite)})" if opposite else "")
                     + f": \"{text}\"")
            elif not p["negative"] and opposite and not same:
                find("REVERSED", pid, f"{pid} is stated positively but its citing requirements negate it "
                     f"({', '.join(c['ref'] for c in opposite)}): \"{text}\"")
        seen: dict[str, tuple[str, str]] = {}
        for c in carriers:
            if c["key"] is None:
                continue
            gw, then = c["key"]
            if gw in seen and seen[gw][1] != then:
                find("CONTRADICTION", pid, f"{pid}: {seen[gw][0]} and {c['ref']} have the same Given/When and a "
                     f"different Then: \"{text}\"")
            seen.setdefault(gw, (c["ref"], then))
        if len(findings) > n0:
            row["status"] = "FINDINGS"
    return {"request_id": request_id, "request_digest": request_digest(request_text), "parts": rows,
            "requirements": sorted((requirement_reading(r) for r in requirements), key=lambda x: x["id"]),
            "resolutions": dict(sorted(resolutions.items())), "findings": findings,
            "verdict": "FAIL" if findings else "PASS"}


def coverage_findings(request_text: str, requirements: Sequence[Mapping[str, Any]],
                      assumptions: Iterable[Mapping[str, Any]] = (), entries: Iterable[Mapping[str, Any]] = (),
                      resolutions: Mapping[str, Mapping[str, Any]] | None = None) -> list[str]:
    """The findings' messages (empty = every part is covered or excluded by the owner)."""
    return [f["message"] for f in coverage_report(request_text, requirements, assumptions, entries,
                                                  resolutions)["findings"]]


# ----------------------------------------------------------------------------------------------- committed state
def _get(view: Any, entity_type: str, entity_id: str) -> Any:
    """One projection from a ReadView (projection) or a listing-only view (projections)."""
    one = getattr(view, "projection", None)
    if one is not None:
        return one(entity_type, entity_id)
    return next((p for p in view.projections(entity_type) if p.entity_id == entity_id), None)


def accepted_request(view: Any, project_id: str) -> tuple[str, str] | None:
    """(request record id, text) of the project's current ACCEPTED request (the one its request_ref names)."""
    from asmh.req.intake import accepted_request_problem
    pj = _get(view, "project", project_id)
    if pj is None:
        return None
    ref = dict(pj.data.get("request_ref") or {})
    rec = _get(view, "record:project_request", str(ref.get("artifact_id", ""))) if ref.get("artifact_id") else None
    if rec is None or accepted_request_problem(project_id, pj.data, rec):
        return None
    text = rec.data.get("text")
    return (rec.entity_id, str(text)) if text else None


def accepted_request_text(view: Any, project_id: str) -> str | None:
    got = accepted_request(view, project_id)
    return got[1] if got else None


def project_requirements(view: Any, project_id: str, *,
                         replaced_by: tuple[str, ...] = ("DRAFT", "PROPOSED", "APPROVED")) -> list[dict[str, Any]]:
    """The project's non-derived DRAFT/PROPOSED/APPROVED requirements the request is judged against. A version that a
    newer live version supersedes is left out: the set is what the spec will be once that version replaces it, so a
    report made while v2 is pending still describes the project after Q04 supersedes v1 (B's FR-GT-05 composed test:
    v2's SPEC approval otherwise went STALE at its own Q04). `replaced_by`: the states of a successor that replace
    its predecessor (the approved-set view passes ("APPROVED",): a pending v2 does not remove an approved v1)."""
    live = [p for p in sorted(view.projections("requirement"), key=lambda p: p.entity_id)
            if p.data.get("project_id") == project_id and not p.data.get("derived_from")
            and p.state in ("DRAFT", "PROPOSED", "APPROVED")]
    replaced = {p.data.get("supersedes") for p in live if p.data.get("supersedes") and p.state in replaced_by}
    return [{**thaw(p.data), "id": p.entity_id} for p in live if p.entity_id not in replaced]


def project_reports(view: Any, project_id: str) -> list[dict[str, Any]]:
    """The project's recorded elicitation reports, in submission order."""
    reps = sorted((p for p in view.projections("record:elicitation_report") if p.data.get("project_id") == project_id),
                  key=lambda p: (p.data.get("submitted_seq", 0), p.entity_id))
    return [thaw(p.data).get("report") or {} for p in reps]


def report_entries(reports: Sequence[Mapping[str, Any]]) -> tuple[list[dict], list[dict]]:
    """(assumptions, entries) with the latest version of each id across the reports: entries are ambiguities
    (names = affects) and conflicts (names = between), with id, status and resolution text."""
    asm: dict[str, Any] = {}
    ent: dict[str, Any] = {}
    for r in reports:
        for a in r.get("assumptions") or []:
            asm[a["id"]] = a
        for a in r.get("ambiguities") or []:
            ent[f"ambiguity {a['id']}"] = {"id": f"ambiguity {a['id']}", "names": list(a.get("affects") or ()),
                                          "status": a.get("status"), "resolution": a.get("resolution", "")}
        for c in r.get("conflicts") or []:
            ent[f"conflict {c['id']}"] = {"id": f"conflict {c['id']}", "names": list(c.get("between") or ()),
                                         "status": c.get("status"), "resolution": c.get("resolution", "")}
    return list(asm.values()), list(ent.values())


def resolution_record(*, project_id: str, request_id: str, request_text: str, part: Mapping[str, Any],
                      entry: Mapping[str, Any]) -> dict[str, Any]:
    """The record an owner resolution approval binds: the part (id, digest), the request digest and the entry's
    proposed resolution. A resolution text starting "EXCLUDE" proposes to exclude the part; any other one clarifies
    it (a requirement must then still carry the part)."""
    text = str(entry.get("resolution") or "")
    return {"project_id": project_id, "request_id": request_id, "request_digest": request_digest(request_text),
            "part": part["id"], "part_digest": part["digest"], "entry": entry["id"],
            "decision": "EXCLUDE" if text.strip().upper().startswith("EXCLUDE") else "CLARIFY", "text": text}


_RESOLUTION_KEYS = ("project_id", "request_id", "request_digest", "part", "part_digest", "entry", "decision", "text")


def resolution_binds_digest(record: Mapping[str, Any]) -> str:
    """What the owner's ASK approval of a resolution binds (its binds_digest)."""
    return record_digest({k: record.get(k) for k in _RESOLUTION_KEYS})


def resolution_id(record: Mapping[str, Any]) -> str:
    import hashlib
    from asmh.core.api import new_id
    h = hashlib.sha256(resolution_binds_digest(record).encode()).digest()
    return new_id("art", ms=int.from_bytes(h[10:16], "big"), rand=h[:10])


def request_resolution_binds(view: Any, resolution_id: str) -> dict[str, Any] | None:
    """Binds provider for subject type request_resolution (A composes it; the owner's ASK approval binds this): the
    digest of the record (part id and digest, request id and digest, entry, decision, text). None (stale: the approval is not current) when the record
    is missing, the project's accepted request changed, or the part's text changed."""
    p = _get(view, f"record:{RESOLUTION_RECORD}", resolution_id)
    if p is None:
        return None
    r = thaw(p.data)
    pid = str(r.get("project_id"))
    got = accepted_request(view, pid)
    if got is None or r.get("request_digest") != request_digest(got[1]) or r.get("request_id") != got[0]:
        return None
    part = next((x for x in request_parts(got[1]) if x["id"] == r.get("part")), None)
    if part is None or part["digest"] != r.get("part_digest"):
        return None
    # one digest over the record, which holds the request digest and the part digest: the shape A's ApprovalsPort
    # requests ({"artifact_digests": [<C digest>]}), so the approval's binds equal these exactly
    return {"artifact_digests": [resolution_binds_digest(r)]}


def resolutions_of(view: Any, project_id: str, request_text: str, *, current: Any = None) -> dict[str, dict[str, Any]]:
    """part id -> the owner's resolution in force: a record:request_resolution of this project for the current
    request and part digests whose owner ASK approval is current by `current(view, project_id, resolution_id) ->
    (ok, why)`, which is B's ApprovalGuards.owner_resolution_current (owner role, human, unexpired, binds equal;
    composed by A through asmh.req.api.compose_resolution_reader). Fail closed: with no reader composed, no
    resolution counts ("no owner resolution reader composed"), so every named part stays UNRESOLVED."""
    if current is None:
        return {}
    check = current
    parts = {p["id"]: p for p in request_parts(request_text)}
    rdig = request_digest(request_text)
    out: dict[str, dict[str, Any]] = {}
    for p in sorted(view.projections(f"record:{RESOLUTION_RECORD}"), key=lambda x: x.entity_id):
        r = thaw(p.data)
        part = parts.get(str(r.get("part")))
        if (r.get("project_id") != project_id or part is None or r.get("request_digest") != rdig
                or r.get("part_digest") != part["digest"] or not check(view, project_id, p.entity_id)[0]):
            continue
        out[part["id"]] = {"decision": r["decision"], "entry": r["entry"], "record": p.entity_id,
                           "text": r.get("text", "")}
    return out


RESOLUTION_CURRENT: Any = None      # B's ApprovalGuards.owner_resolution_current, set by the composition (A)


def project_report(view: Any, project_id: str) -> dict | None:
    """The coverage report over committed state, or None when the pass is off or there is no accepted request."""
    if not REQUEST_COVERAGE:
        return None
    got = accepted_request(view, project_id)
    if got is None:
        return None
    rid, text = got
    asm, ent = report_entries(project_reports(view, project_id))
    return coverage_report(text, project_requirements(view, project_id), asm, ent,
                           resolutions_of(view, project_id, text, current=RESOLUTION_CURRENT), request_id=rid)


def approved_report(view: Any, project_id: str) -> dict | None:
    """The coverage report over the project's APPROVED (non-derived) requirements only: the specification as approved,
    which is what the specification gate (P03/P04), DESIGN and P07 build on (run 41: two of nine requirements were
    approved while the other seven, which carried the HTTP 400, GET /health, $PORT and build.sh statements, stayed
    DRAFT; the drafted set covered the request, the approved one did not). None when the pass is off. A project with
    no accepted request gets a report with one UNRESOLVED finding (fail closed: coverage cannot be shown)."""
    if not REQUEST_COVERAGE:
        return None
    got = accepted_request(view, project_id)
    if got is None:
        return {"request_id": None, "findings": [{"kind": "UNRESOLVED", "part": "",
                                                  "message": "UNRESOLVED: the project has no accepted request, so "
                                                             "request coverage of the approved specification cannot be "
                                                             "shown"}], "parts": [], "verdict": "FAIL"}
    rid, text = got
    everyone = project_requirements(view, project_id, replaced_by=("APPROVED",))
    approved_ids = {p.entity_id for p in view.projections("requirement") if p.state == "APPROVED"}
    approved = [r for r in everyone if r["id"] in approved_ids]
    asm, ent = report_entries(project_reports(view, project_id))
    res = resolutions_of(view, project_id, text, current=RESOLUTION_CURRENT)
    rep = coverage_report(text, approved, asm, ent, res, request_id=rid)
    stmts = {s_["id"]: s_ for s_ in request_statements(text)}
    parts = request_parts(text)
    by_id = {p_["id"]: p_ for p_ in parts}
    by_stmt: dict[str, list[str]] = {}
    for p_ in parts:
        by_stmt.setdefault(p_["statement"], []).append(p_["id"])
    pending: dict[str, set[str]] = {}
    for r in everyone:
        if r["id"] not in approved_ids and _carriers(r):
            for part in _cited(r.get("source_refs"), by_id, stmts, by_stmt)[0]:
                pending.setdefault(part, set()).add(str(r["id"]))
    for f in rep["findings"]:
        open_refs = sorted(pending.get(f.get("part"), ()))
        if f["kind"] == "MISSING" and open_refs:
            f["message"] += (f" (only requirements not yet APPROVED carry it: {', '.join(open_refs)}; they must be "
                             "submitted and approved, or the owner must resolve the part)")
            f["pending"] = open_refs
    return rep


def approved_findings(view: Any, project_id: str) -> list[str]:
    """The findings of approved_report: empty only when every applicable request part is carried by an APPROVED
    requirement or resolved by the owner (CR-0021 condition 8). Empty when the pass is off."""
    rep = approved_report(view, project_id)
    return [f["message"] for f in rep["findings"]] if rep else []


def project_findings(view: Any, project_id: str) -> list[str]:
    rep = project_report(view, project_id)
    return [f["message"] for f in rep["findings"]] if rep else []


def report_stale(view: Any, project_id: str, report: Mapping[str, Any]) -> str | None:
    """Why a coverage report no longer describes committed state (CR-0021 section 10), or None: the accepted request
    changed, a requirement it read changed or left, one it did not read appeared, or the resolutions changed."""
    got = accepted_request(view, project_id)
    if got is None:
        return "the project has no accepted request"
    if report.get("request_digest") != request_digest(got[1]):
        return "the accepted request changed since the coverage report"
    reqs = sorted((requirement_reading(r) for r in project_requirements(view, project_id)), key=lambda x: x["id"])
    if reqs != list(thaw(report.get("requirements")) or []):
        return "the requirements changed since the coverage report"
    if resolutions_of(view, project_id, got[1], current=RESOLUTION_CURRENT) != dict(thaw(report.get("resolutions")) or {}):
        return "the owner resolutions changed since the coverage report"
    return None


def parts_text(request_text: str) -> str:
    """The numbered statements and parts as the elicitation agent sees them, with digests and facets."""
    lines = []
    st = {s["id"]: s for s in request_statements(request_text)}
    last = None
    for p in request_parts(request_text):
        if p["statement"] != last:
            s = st[p["statement"]]
            lines.append(f"{s['id']} (excerpt_digest {s['digest']}): {s['text']}")
            last = p["statement"]
        facets = []
        if p["values"]:
            facets.append("values: " + ", ".join(p["values"]))
        if p["conditional"]:
            facets.append("condition/default: its value goes in the Given/When of the criterion")
        if p["negative"]:
            facets.append("negative: a prohibition, or a criterion whose Then is negated")
        lines.append(f"  {p['id']} (excerpt_digest {p['digest']}): {p['text']}"
                     + (f"\n      {'; '.join(facets)}" if facets else ""))
    return "\n".join(lines)


statements_text = parts_text

__all__ = ["approved_findings", "approved_report", "DECISIONS", "FINDING_KINDS", "REQUEST_COVERAGE", "REQUEST_SOURCE_ID", "LOCATOR_KIND",
           "RESOLUTION_RECORD", "RESOLUTION_SUBJECT", "accepted_request", "accepted_request_text", "coverage_findings",
           "coverage_report", "enabled", "parts_text", "project_findings", "project_report", "project_requirements",
           "report_entries", "report_stale", "request_digest", "request_parts", "request_statements",
           "RESOLUTION_CURRENT", "request_resolution_binds", "requirement_reading", "resolution_binds_digest", "resolution_id", "resolution_record", "resolutions_of",
           "statement_digest", "statement_values", "statements_text"]


def carrier_refs(req: Mapping[str, Any]) -> list[str]:
    """The refs a coverage report's `citing` lists for this requirement (its criteria, prohibitions and target): what
    a context item uses to show only the request parts this requirement carries (cp21 scale preflight)."""
    return sorted({c["ref"] for c in _carriers(req)})
