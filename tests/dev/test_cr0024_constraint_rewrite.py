"""CR-0024 (owner 2026-12-17 02:37 UTC; amends CR-0023): a refused constraint.add is kept (record:refused_constraint)
and may be rewritten ONCE as a requirement whose criteria or prohibitions carry it, citing it; the rewrite keeps its
semantics by the CR-0021 facet comparison (values with units, conditions, polarity). A rewrite that changes its
meaning is refused and the constraint escalates to the owner as a verifier capability gap; nothing is rewritten again,
deleted or weakened; ELICITATION does not complete while one is left neither rewritten nor escalated. The same
extractor gives test review a criterion's explicit values and polarity (CR-0024 C3)."""
from __future__ import annotations

import pytest

from asmh.core.api import ReadView, ValidationError, thaw
from asmh.req import constraints as RC
from asmh.req.api import (criterion_facets, refused_constraint_escalations, refused_constraint_findings,
                          refused_constraints, rewrites_of)
from tests.dev.test_integration_flow import store, to_requirements  # noqa: F401
from tests.dev.test_req_proposals import SRC, ctx, draft_body, p  # noqa: F401

def crit(given, when, then):
    return {"given": given, "when": when, "then": then}


LIMIT = {"statement": "The service accepts at most 100 requests per minute from one client.", "priority": "MANDATORY",
         "check_kind": "MANUAL", "evidence_type": "DIFF"}


def refuse(p, elic, body=LIMIT, key="c1"):
    with pytest.raises(ValidationError) as e:
        p.c["constraint.add"](ctx(p, elic, "constraint.add", body, key=key))
    msg = str(e.value)
    assert "CR-0023" in msg and "rewrite it ONCE" in msg and RC.SOURCE_ID in msg
    with p.store.read() as u:
        (rec,) = [r for r in refused_constraints(ReadView(u), p.prj) if r["statement"] == body["statement"]]
    assert rec["id"] in msg and rec["status"] == "REFUSED"
    return rec["id"]


def cite(cid):
    return [*SRC, {"source_id": RC.SOURCE_ID, "kind": RC.LOCATOR_KIND, "value": cid}]


def rate(n, then=None):
    return crit(given="one client", when=f"it sends {n} requests within one minute",
                then=then or f"at most {n} requests per minute are answered with HTTP 200")


def state(p, cid):
    with p.store.read() as u:
        return {r["id"]: r for r in refused_constraints(ReadView(u), p.prj)}[cid]


def test_a_refused_constraint_is_kept_and_blocks_elicitation_until_rewritten_once(p):
    elic = to_requirements(p).entity_id
    cid = refuse(p, elic)
    assert refuse(p, elic) == cid                                  # redelivered: the same record, once
    with p.store.read() as u:
        (f,) = refused_constraint_findings(ReadView(u), p.prj)
    assert cid in f and "is not rewritten" in f
    body = draft_body(title="Rate limit", statement="One client is limited to 100 requests per minute.",
                      acceptance_criteria=[rate(100)], source_refs=cite(cid))
    out = p.c["requirement.draft"](ctx(p, elic, "requirement.draft", body, key="d1"))
    rec = state(p, cid)
    assert rec["status"] == "REWRITTEN" and rec["rewritten_as"] == out["id"]
    with p.store.read() as u:
        assert refused_constraint_findings(ReadView(u), p.prj) == []
        assert [r["id"] for r in rewrites_of(ReadView(u), out["id"])] == [cid]
    # once: another requirement citing it is refused; revising the rewrite (same title) is re-checked
    other = draft_body(title="Rate limit again", statement="Clients are limited.", acceptance_criteria=[rate(100)],
                       source_refs=cite(cid))
    with pytest.raises(ValidationError, match="already rewritten"):
        p.c["requirement.draft"](ctx(p, elic, "requirement.draft", other, key="d2"))
    weaker = dict(body, acceptance_criteria=[rate(200)])
    with pytest.raises(ValidationError, match="no longer carries"):
        p.c["requirement.draft"](ctx(p, elic, "requirement.draft", weaker, key="d3"))
    assert state(p, cid)["status"] == "REWRITTEN"                  # the accepted rewrite stays


@pytest.mark.parametrize("criterion,kind", [
    (lambda: rate(200), "CHANGED_VALUE"),                          # 100 -> 200 requests per minute
    (lambda: crit(given="one client", when="it sends requests", then="every request is answered"),
     "MISSING"),                                                   # the limit dropped
])
def test_a_rewrite_that_changes_the_meaning_is_refused_and_escalates_never_looping(p, criterion, kind):
    elic = to_requirements(p).entity_id
    cid = refuse(p, elic)
    body = draft_body(title="Rate limit", statement="Clients are rate limited.", acceptance_criteria=[criterion()],
                      source_refs=cite(cid))
    with pytest.raises(ValidationError, match="escalated to the owner") as e:
        p.c["requirement.draft"](ctx(p, elic, "requirement.draft", body, key="d1"))
    assert kind in str(e.value)
    rec = state(p, cid)
    assert rec["status"] == "ESCALATED" and kind in " ".join(rec["escalation"]["findings"])
    with p.store.read() as u:
        assert [r["id"] for r in refused_constraint_escalations(ReadView(u), p.prj)] == [cid]
        assert refused_constraint_findings(ReadView(u), p.prj) == []   # escalated: not the agent's to finish
        assert not [r for r in u.projections.list("requirement") if r.data.get("title") == "Rate limit"]
    good = dict(body, acceptance_criteria=[rate(100)])             # no second rewrite, even a correct one
    with pytest.raises(ValidationError, match="not rewritten again"):
        p.c["requirement.draft"](ctx(p, elic, "requirement.draft", good, key="d2"))


def test_a_reversed_prohibition_is_refused(p):
    elic = to_requirements(p).entity_id
    cid = refuse(p, elic, {"statement": "The service never writes files to disk.", "priority": "MANDATORY",
                           "check_kind": "MANUAL", "evidence_type": "DIFF"}, key="c2")
    body = draft_body(title="Files", statement="The service stores data.", source_refs=cite(cid),
                      acceptance_criteria=[crit(given="the service runs", when="a client posts data",
                                                then="the service writes files to disk")])
    with pytest.raises(ValidationError, match="REVERSED|MISSING"):
        p.c["requirement.draft"](ctx(p, elic, "requirement.draft", body, key="d1"))
    ok_cid = refuse(p, elic, {"statement": "No authentication is required.", "priority": "MANDATORY",
                              "check_kind": "MANUAL", "evidence_type": "DIFF"}, key="c3")
    body = draft_body(title="No auth", statement="Every endpoint is open.", source_refs=cite(ok_cid),
                      prohibitions=["no authentication is required for any endpoint"])
    p.c["requirement.draft"](ctx(p, elic, "requirement.draft", body, key="d2"))
    assert state(p, ok_cid)["status"] == "REWRITTEN"


def test_unknown_or_foreign_citations_and_the_composition_escalation(p):
    elic = to_requirements(p).entity_id
    body = draft_body(source_refs=cite("con_NOPE"))
    with pytest.raises(ValidationError, match="does not have"):
        p.c["requirement.draft"](ctx(p, elic, "requirement.draft", body, key="d1"))
    cid = refuse(p, elic)
    p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(
        title="Rate limit", statement="Rate limited.", acceptance_criteria=[rate(100)], source_refs=cite(cid)), key="d2"))
    with pytest.raises(ValidationError):
        p.req.escalate_refused_constraint(cid, "  ", by="asmh-integration")
    v = p.req.escalate_refused_constraint(cid, "no verification route for the rewrite (obligation_route)",
                                          by="asmh-integration")
    assert p.req.escalate_refused_constraint(cid, "again", by="x") == v          # idempotent
    rec = state(p, cid)
    assert rec["status"] == "ESCALATED" and rec["escalation"]["rewritten_as"] and "route" in rec["escalation"]["reason"]


def test_criterion_facets_give_test_review_the_values_and_polarity():
    f = criterion_facets({"given": "the service runs on $PORT", "when": "GET /add?a=x&b=1",
                          "then": "the response is HTTP 400 and the request is refused"})
    assert "$PORT" in f["values"] and "400" in f["then_values"]
    assert {"ERROR", "REFUSAL"} <= set(f["polarity"]) and not f["negative"]
    f = criterion_facets("at most 100 requests per minute are answered")
    assert "LIMIT" in f["polarity"] and any(v.startswith("100") for v in f["values"])
    f = criterion_facets({"given": "x", "when": "y", "then": "no file is created"})
    assert f["negative"] and "NEGATED" in f["polarity"]
    assert criterion_facets({"given": "a", "when": "b", "then": 'the body is {"sum": 5}'})["polarity"] == []
<<<<<<< HEAD
=======


@pytest.mark.parametrize("then,polarity", [
    ("it prints 2.500", []), ("it prints 1,500 and 500.25", []), ("the total is $500", []), ("it prints 500", []), ("it prints 4040", []),
    ("the median 404 is printed", []), ("the output is written within 500 ms", ["LIMIT"]), ("the endpoint returns 500 rows", []),
    ("the response is 2.500", []), ("the API answers 450%", []),
    ("the response is HTTP 400", ["ERROR", "REFUSAL"]), ("it answers 404.", ["ERROR", "REFUSAL"]), ("it returns 422, with a reason", ["ERROR", "REFUSAL"]),
    ("the status is 500", ["ERROR"]), ("503", ["ERROR"]), ("any 4xx status", ["ERROR"]), ("404 Not Found", ["ERROR", "REFUSAL", "NEGATED"]),
    ("it prints an error", ["ERROR"]), ("the call is rejected", ["REFUSAL"])])
def test_a_number_is_an_error_only_where_it_is_an_http_status(then, polarity):
    """A test of an ERROR, REFUSAL or LIMIT criterion needs a negative case. "prints 2.500" was read as the status 500, so a right
    test of a printed number was refused. A status keeps its meaning wherever the criterion speaks of an answer."""
    assert criterion_facets({"given": "an input", "when": "the command runs", "then": then})["polarity"] == polarity


def test_a_bare_status_after_a_request_is_an_error():
    assert criterion_facets({"given": "x", "when": "GET /add?a=x", "then": "the client sees 400"})["polarity"] == ["ERROR", "REFUSAL"]
    assert criterion_facets("POST /orders with an empty name gives 422")["polarity"] == ["ERROR", "REFUSAL"]
    assert criterion_facets({"given": "x", "when": "the command adds 200 and 222", "then": "it gives 422"})["polarity"] == []


@pytest.mark.parametrize("then,values,polarity", [
    ("the response status is 200, not 401 or 403", ["200"], []), ("HTTP 200 (not 401/403)", ["200"], []),
    ("the answer is 200, never a 500", ["200"], []),
    ("the status is not 401", ["401"], ["NEGATED"]), ("the status is 404, not 200", ["404", "200"], ["ERROR", "REFUSAL", "NEGATED"])])
def test_a_status_the_then_only_excludes_is_no_refusal_to_observe(then, values, polarity):
    """Paid run 51946599942 wrote "is 200, not 401 or 403" for "no authentication": read as a refusal, so a right test (it asserts
    200) was denied for want of a negative case. "not 401" alone asks for no refusal: the test compares the status with 401."""
    f = criterion_facets({"given": "x", "when": "a client sends GET /health", "then": then})
    assert (f["then_values"], f["polarity"]) == (values, polarity)
>>>>>>> 1fad3e7d (SW1-01 again: a status the Then only excludes is not one to observe, "any 4xx" and "the client sees 400" name a status [skip ci])
