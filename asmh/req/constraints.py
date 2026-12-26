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
weakened by an agent: the owner decides. A constraint already REWRITTEN is not rewritten a second time (the draft
that carries it may be revised, and is re-checked). ELICITATION does not complete while a refused constraint of the
project is still REFUSED (neither rewritten nor escalated).

`criterion_facets(text)` exposes the same extractor for test review (CR-0024 C3): a criterion's explicit values and
its polarity (refusal, error, limit, negation)."""
from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

from asmh.core.api import ValidationError, record_digest, thaw
from asmh.req.coverage import UNITS

REFUSED_RECORD = "refused_constraint"
SOURCE_ID = "refused-constraint"
LOCATOR_KIND = "SECTION"
STATES = ("REFUSED", "REWRITTEN", "ESCALATED")
BLOCKING_FINDINGS = ("MISSING", "CHANGED_VALUE", "REVERSED")


# ------------------------------------------------------------------------------------------------ facets
_ERROR = re.compile(r"\b(?:error|fails?|failure|crash(?:es)?|exception)\b", re.IGNORECASE)
_REFUSAL = re.compile(r"\b(?:refus\w*|reject\w*|den(?:y|ies|ied)|forbidden|not allowed|unauthori[sz]ed|blocked)\b", re.IGNORECASE)
_LIMIT = re.compile(r"\b(?:at most|at least|no more than|no fewer than|maximum|minimum|max|min|limit(?:ed|s)?|"
                    r"exceed\w*|up to|within|under|below|above|over)\b|[<>]=?|≤|≥", re.IGNORECASE)


# An HTTP status is a number of its own: 2.500, 1,500, 500.25, $500, "500 ms" and 4040 hold no status...
_STATUS = re.compile(r"(?<![\w.,$€£+-])[45]\d\d(?!\w|[.,]\d|\s*(?:%|\b(?:" + "|".join(
    sorted(map(re.escape, set(UNITS) - {"%"}), key=len, reverse=True)) + r")\b))", re.IGNORECASE)
_STATUS_XX = re.compile(r"\b[45]xx\b", re.IGNORECASE)
# ...and it is one only where the criterion speaks of an answer (its words, a method or a URL path). "prints 500" is an output.
_ANSWER = re.compile(r"\b(?:https?|status|code|respon[ds]\w*|repl(?:y|ies|ied)|answer\w*|return\w*|endpoint|request\w*|api|bad request|"
                     r"not found|conflict|unprocessable|too many requests|server error|GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b"
                     r"|(?<![\w.])/[\w{]", re.IGNORECASE)
_REFUSAL_STATUS = frozenset(("400", "401", "403", "404", "405", "409", "422", "429"))


# "the status is 200, not 401 or 403": the named answer is the 200; the others are examples of what it is not
_NOT_STATUS = re.compile(r"[,;(]?\s*(?:and\s+|but\s+)?(?:not|never)\s+(?:an?\s+)?(?:HTTP\s+)?[1-5]\d\d(?!\w|[.,]\d)"
                         r"(?:\s*(?:,\s*(?:or\s+|nor\s+)?|/|or\s+|nor\s+)(?:HTTP\s+)?[1-5]\d\d(?!\w|[.,]\d))*\)?", re.IGNORECASE)
_NAMED_STATUS = re.compile(r"(?<![\w.,-])[123]\d\d(?!\w|[.,]\d)")


def _observed(text: str, then: str) -> str:
    """The Then without the statuses it only excludes, when it names the one to observe; "not 200" alone stays as written."""
    rest = _NOT_STATUS.sub(" ", then)
    return rest if rest != then and _ANSWER.search(text) and _NAMED_STATUS.search(rest) else then


def _statuses(text: str, then: str) -> set[str]:
    """The 4xx and 5xx HTTP statuses the Then names. A Then that is only the number counts too: nothing says it is anything else."""
    if not _ANSWER.search(text) and not re.fullmatch(r"\W*[45]\d\d\W*", then):
        return set()
    return set(_STATUS.findall(then)) | {m.lower() for m in _STATUS_XX.findall(then)}


def criterion_facets(criterion: Any) -> dict[str, Any]:
    """The explicit values and polarity of a criterion (a Given/When/Then mapping, or its text), with the CR-0021
    extractor: {values: [...], then_values: [...], negative, conditional, polarity: [ERROR|REFUSAL|LIMIT|NEGATED]}.
    `polarity` is from the Then (what must be observed); `values` from the whole criterion. A test of a criterion
    whose polarity is non-empty needs a negative case: it sends the refused/limit input and asserts the outcome."""
    from asmh.req import coverage as C
    if isinstance(criterion, Mapping):
        gw = f"{criterion.get('given', '')} {criterion.get('when', '')}"
        then = str(criterion.get("then", ""))
        text = f"{gw} {then}"
    else:
        text = then = str(criterion or "")
        gw = ""
    then = _observed(text, then)
    status = _statuses(text, then)
    pol = [n for n, found in (("ERROR", _ERROR.search(then) or status), ("REFUSAL", _REFUSAL.search(then) or status & _REFUSAL_STATUS),
                              ("LIMIT", _LIMIT.search(then))) if found]
    if C._negative(then):
        pol.append("NEGATED")
    return {"values": C.statement_values(text), "then_values": C.statement_values(then),
            "negative": C._negative(then), "conditional": bool(C._CONDITION.search(gw or text)), "polarity": pol}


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
                "status", "statement", "proposal_id", "task_id", "rewritten_as", "escalation", "attempts")}})
    return out


def escalations(view: Any, project_id: str) -> list[dict[str, Any]]:
    """The owner's queue (verifier capability gaps): refused constraints ESCALATED, with their reason."""
    return [r for r in refused_constraints(view, project_id) if r["status"] == "ESCALATED"]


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
    """(refusals, updates) for a requirement.draft body that cites refused constraints, before anything is recorded.
    `requirement_id`: the requirement the draft becomes (its own id, or the DRAFT it revises). `updates` are
    (record id, new data) for the caller to write: an escalation on a failed rewrite, whatever else happens."""
    refusals: list[str] = []
    updates: list[tuple[str, dict[str, Any]]] = []
    for cid in cited_constraints(body):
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
           "criterion_facets", "escalation_update", "escalations", "open_findings", "refused_constraints",
           "refused_record", "rewrite_check", "rewrites_of", "rewritten", "semantic_findings"]
