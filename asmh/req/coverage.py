"""Request coverage: every statement of the accepted project request, and every explicit value in it, is carried
by the specification or by an acknowledged assumption (FR-RQ-07 completeness against the request; FR-RQ-01, FR-RQ-08).

Real-model run 37: the request said "`server.py` listens on port 8080 (or $PORT when set)"; no approved criterion
mentioned $PORT and the specification was approved. FR-RQ-08 checks one direction only (each requirement value is
sourced or an assumption); nothing checked that each request statement reached the specification.

Two deterministic checks, both completeness findings of the automated specification review:

1. Statements. The accepted request text is split into numbered statements S1..Sn (sentences, bullets, semicolons;
   `request_statements`). A statement is cited by a K5 sourceLocator {source_id "request", kind SECTION, value
   "S<n>", excerpt_digest <statement digest>}. Every statement must be cited by a requirement of the project (DRAFT,
   PROPOSED or APPROVED, not derived) or by an assumption of the project's elicitation reports. A citation whose
   excerpt_digest is not the statement's is stale and does not count.
2. Explicit values. Tokens of a statement that need no judgment (`statement_values`: back-quoted spans, quoted
   strings, $VARIABLES, numbers, URL paths, file names, HTTP methods) must each appear in a criterion (given, when,
   then) or prohibition rule of a requirement citing that statement, or in the statement of an assumption citing it.

An assumption counts only if a SPEC approval must acknowledge it (FR-RQ-08): it is CONFIRMED, or UNVALIDATED and
`affects` names a MANDATORY requirement of the project (so that requirement's SPEC approval lists it in
must_acknowledge). An exclusion or reinterpretation of the request is therefore always seen and acknowledged by the
approver; it is never silent.

Limits (stated in the CR): a paraphrase that changes behaviour without dropping a statement or an explicit value is
not detected here; that stays with the SPEC approver and the independent 29148 REQUIREMENT_REVIEW.

Gated: REQUEST_COVERAGE is False until the owner approves the CR; then it is True in this module (one line).
"""
from __future__ import annotations

import re
from typing import Any, Iterable, Mapping, Sequence

from asmh.core.api import bytes_digest

REQUEST_COVERAGE = False                 # CR (request coverage, FR-RQ-07): False until the owner approves it
REQUEST_SOURCE_ID = "request"
LOCATOR_KIND = "SECTION"

_WS = re.compile(r"\s+")
_BULLET = re.compile(r"^\s*(?:[-*•]|\d+[.)])\s+")
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9`\"'(\[$])")
_CODE = re.compile(r"`([^`]+)`")
_QUOTED = re.compile(r"\"([^\"]{1,200})\"")
_VAR = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?")
_PATH = re.compile(r"(?<![\w/.:])(/[A-Za-z0-9_\-{}<>.]+(?:/[A-Za-z0-9_\-{}<>.]+)*)")
_FILE = re.compile(r"(?<![\w/.-])([A-Za-z0-9_\-]+(?:\.[A-Za-z0-9_\-]+)*\.(?:py|sh|js|mjs|ts|tsx|json|ya?ml|toml|md|txt"
                   r"|csv|html?|css|sql|go|rs|java|rb|php|c|h|cpp|ini|cfg|env|lock))\b")
_METHOD = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b")
_NUMBER = re.compile(r"(?<![\w.$/<])(\d+(?:\.\d+)?)(?![\w.]*\w)")


def enabled() -> bool:
    """Whether the request coverage check is on (read at call time; the flag is this module's)."""
    return REQUEST_COVERAGE


def _norm(s: str) -> str:
    return _WS.sub(" ", str(s)).strip()


def statement_digest(text: str) -> str:
    return bytes_digest(_norm(text).encode())


def request_statements(text: str) -> list[dict[str, str]]:
    """The accepted request split into numbered statements [{id S<n>, text, digest}], deterministically: paragraphs
    and bullet lines, then sentences (a ., ! or ? followed by space and an upper-case letter, digit, quote, bracket or
    `$`), then semicolons. Whitespace is normalised; empty pieces are dropped."""
    pieces: list[str] = []
    for block in re.split(r"\n\s*\n|\n(?=\s*(?:[-*•]|\d+[.)])\s)", str(text or "")):
        block = _BULLET.sub("", block)
        for sentence in _SENTENCE_END.split(_norm(block)):
            pieces += [p for p in (_norm(x) for x in sentence.split(";")) if p]
    return [{"id": f"S{n}", "text": t, "digest": statement_digest(t)} for n, t in enumerate(pieces, 1)]


def statement_values(text: str) -> list[str]:
    """The explicit values of one statement, in order, without duplicates: back-quoted spans, double-quoted strings,
    $VARIABLES (as `$NAME`), URL paths (without the query), file names, HTTP methods and numbers outside the other
    tokens. Words that need judgment (adjectives, verbs, nouns) are never values."""
    out: list[str] = []
    rest = str(text)

    def take(v: str) -> None:
        v = v.strip()
        if v and v not in out:
            out.append(v)
    for m in _CODE.finditer(text):
        take(m.group(1))
    rest = _CODE.sub(" ", rest)
    for m in _QUOTED.finditer(rest):
        take(m.group(1))
    rest = _QUOTED.sub(" ", rest)
    for m in _VAR.finditer(rest):
        take("$" + m.group(1))
    rest = _VAR.sub(" ", rest)
    for m in _FILE.finditer(rest):
        take(m.group(1))
    rest = _FILE.sub(" ", rest)
    for m in _PATH.finditer(rest):
        take(m.group(1).split("?")[0].rstrip("."))
    rest = _PATH.sub(" ", rest)
    for m in _METHOD.finditer(rest):
        take(m.group(1))
    for m in _NUMBER.finditer(rest):
        take(m.group(1))
    return out


def _variants(value: str) -> list[str]:
    """Spellings that carry a value: `$PORT` is carried by `$PORT` or the word PORT; a back-quoted command or path is
    carried by itself."""
    if value.startswith("$"):
        return [value, value[1:]]
    return [value]


def _carries(text: str, value: str) -> bool:
    """Whole-token match; case-insensitive except for a $VARIABLE, whose name is matched exactly (environment
    variable names are case-sensitive, and "port" is not the variable PORT)."""
    exact = value.startswith("$")
    low = text if exact else text.casefold()
    for v in _variants(value):
        lv = v if exact else v.casefold()
        if re.match(r"^\w", lv) and re.search(r"\w$", lv):
            if re.search(r"(?<![\w$])" + re.escape(lv) + r"(?!\w)", low):
                return True
        elif lv in low:
            return True
    return False


def _cites(refs: Iterable[Any], statements: Mapping[str, Mapping[str, str]]) -> tuple[set[str], list[str]]:
    """(statement ids cited, stale citations) by a list of K5 sourceLocators."""
    cited, stale = set(), []
    for r in refs or ():
        if not isinstance(r, Mapping) or r.get("source_id") != REQUEST_SOURCE_ID:
            continue
        sid = str(r.get("value") or "")
        if sid not in statements:
            stale.append(f"{sid or '(no value)'} is not a statement of the accepted request")
        elif r.get("excerpt_digest") not in (None, statements[sid]["digest"]):
            stale.append(f"{sid} cited with an excerpt_digest that is not the statement's")
        else:
            cited.add(sid)
    return cited, stale


def acknowledged(assumption: Mapping[str, Any], mandatory: set[str]) -> bool:
    """An assumption a SPEC approval must acknowledge, or one already CONFIRMED (FR-RQ-08)."""
    status = assumption.get("validation_status", "UNVALIDATED")
    if status == "CONFIRMED":
        return True
    return status == "UNVALIDATED" and bool(set(assumption.get("affects") or ()) & mandatory)


def coverage_findings(request_text: str, requirements: Sequence[Mapping[str, Any]],
                      assumptions: Iterable[Mapping[str, Any]]) -> list[str]:
    """Completeness findings of the request coverage check (empty = every statement and value is carried).
    `requirements`: the project's non-derived DRAFT/PROPOSED/APPROVED requirement data, each with `id`;
    `assumptions`: the assumptions of the project's elicitation reports (later reports override by id)."""
    stmts = request_statements(request_text)
    by_id = {s["id"]: s for s in stmts}
    mandatory = {str(r.get("id")) for r in requirements if r.get("priority") == "MANDATORY"}
    carriers: dict[str, list[str]] = {s: [] for s in by_id}
    out: list[str] = []
    for r in requirements:
        cited, stale = _cites(r.get("source_refs"), by_id)
        out += [f"{r.get('id')} source_refs: {x}" for x in stale]
        if not cited:
            continue
        text = " ".join([" ".join(str(c.get(k, "")) for k in ("given", "when", "then"))
                         for c in (r.get("acceptance_criteria") or r.get("criteria") or []) if isinstance(c, Mapping)]
                        + [str(p.get("rule", "")) for p in r.get("prohibitions") or [] if isinstance(p, Mapping)])
        for sid in cited:
            carriers[sid].append(text)
    unack: dict[str, list[str]] = {s: [] for s in by_id}
    for a in assumptions:
        cited, stale = _cites(a.get("source_refs"), by_id)
        out += [f"assumption {a.get('id')} source_refs: {x}" for x in stale]
        for sid in cited:
            if acknowledged(a, mandatory):
                carriers[sid].append(str(a.get("statement", "")))
            else:
                unack[sid].append(str(a.get("id")))
    for s in stmts:
        sid = s["id"]
        if not carriers[sid]:
            why = (f" (assumption {', '.join(unack[sid])} cites it but no SPEC approval acknowledges it: set its "
                   "`affects` to the MANDATORY requirement it bears on)") if unack[sid] else ""
            out.append(f"request statement {sid} is cited by no requirement and no acknowledged assumption{why}: "
                       f"\"{s['text']}\"")
            continue
        missing = [v for v in statement_values(s["text"]) if not any(_carries(t, v) for t in carriers[sid])]
        for v in missing:
            out.append(f"request statement {sid} value {v} is in no criterion or prohibition of a requirement citing "
                       f"{sid} and in no acknowledged assumption citing it: \"{s['text']}\"")
    return out


def accepted_request_text(view: Any, project_id: str) -> str | None:
    """The text of the project's current ACCEPTED request (the one its request_ref names), or None."""
    from asmh.req.intake import accepted_request_problem
    pj = view.projection("project", project_id)
    if pj is None:
        return None
    ref = dict(pj.data.get("request_ref") or {})
    rec = view.projection("record:project_request", str(ref.get("artifact_id", ""))) if ref.get("artifact_id") else None
    if rec is None or accepted_request_problem(project_id, pj.data, rec):
        return None
    text = rec.data.get("text")
    return str(text) if text else None


def project_findings(view: Any, project_id: str) -> list[str]:
    """coverage_findings over committed state (a ReadView: projection/projections): the accepted request, the
    project's non-derived DRAFT/PROPOSED/APPROVED requirements and the assumptions of its recorded elicitation
    reports (in submission order; a later report's assumption replaces one with the same id). Empty when the check is
    off or the project has no accepted request (nothing to cover; DISCOVERY already refuses that)."""
    if not REQUEST_COVERAGE:
        return []
    from asmh.core.api import thaw
    text = accepted_request_text(view, project_id)
    if text is None:
        return []
    reqs = [{**thaw(p.data), "id": p.entity_id} for p in sorted(view.projections("requirement"), key=lambda p: p.entity_id)
            if p.data.get("project_id") == project_id and not p.data.get("derived_from")
            and p.state in ("DRAFT", "PROPOSED", "APPROVED")]
    reports = sorted((p for p in view.projections("record:elicitation_report") if p.data.get("project_id") == project_id),
                     key=lambda p: (p.data.get("submitted_seq", 0), p.entity_id))
    asm: dict[str, Any] = {}
    for p in reports:
        for a in (thaw(p.data).get("report") or {}).get("assumptions") or []:
            asm[a["id"]] = a
    return coverage_findings(text, reqs, asm.values())


def statements_text(request_text: str) -> str:
    """The numbered statements as the elicitation agent sees them, with the locator to cite each by."""
    lines = []
    for s in request_statements(request_text):
        vals = statement_values(s["text"])
        lines.append(f"{s['id']} (excerpt_digest {s['digest']}): {s['text']}"
                     + (f"\n    explicit values: {', '.join(vals)}" if vals else ""))
    return "\n".join(lines)


__all__ = ["REQUEST_COVERAGE", "enabled", "REQUEST_SOURCE_ID", "LOCATOR_KIND", "acknowledged", "coverage_findings",
           "accepted_request_text", "project_findings", "request_statements", "statement_digest", "statement_values", "statements_text"]
