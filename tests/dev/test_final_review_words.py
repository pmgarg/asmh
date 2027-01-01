"""Findings of the final full review of 27 December 2026 about what is read from words and texts: FR-08-1, FR-08-3, FR-13-8,
FR-04-4, FR-04-6, FR-04-7 and FR-13-10. FR-01-2, FR-13-7 and FR-14-4 are in test_long_agent_texts.py."""
from __future__ import annotations

import json
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

from asmh.core.api import Command, PolicyDenied, Unavailable, ValidationError, thaw
from asmh.evals import operator as O
from asmh.evals.conductor import HumanDecision
from asmh.req.api import criterion_facets
from asmh.verify.test_analysis import analyse
from tests.dev.test_integration_flow import (OWNER, SVC, approved_requirement, approved_new_version, manual_design, quality_review, store,  # noqa: F401
                                             to_requirements)
from tests.dev.test_ir_core_recovery import _conductor
from tests.dev.test_task_context import _builder_task, p, rebind_request, with_request  # noqa: F401

# ------------------------------------------------------------------------------------------------ FR-08-1, FR-08-3
BODY = '''
import json, os, urllib.request
def test_v():
    with urllib.request.urlopen("http://%%s:%%s/version" %% (os.environ["ASMH_TARGET_HOST"], os.environ["ASMH_TARGET_PORT"])) as r:
        assert r.status == 200
        assert json.loads(r.read())["version"] == %s
'''


def _values(said, literal):
    then = f'the response is HTTP 200 and the field version is "{said}"'
    c = {"given": "the service runs", "when": "a client sends GET /version", "then": then}
    values = criterion_facets(c)["then_values"]
    assert said in values
    got = analyse({"criterion": "R1.1", "obligation_id": "O1", "launch": {}}, (BODY % literal).encode(),
                  {"id": "O1", "interface_operations": ["GET /version"], "criteria": ["R1.1"]}, criteria_texts={"R1.1": c}, values=values)
    return got["checks"]["values"]["ok"]


@pytest.mark.parametrize("said, other", [
    ("1.2.3", "1.2.3.4"), ("1.2.3", "11.2.3"), ("v1.2.3", "1.2.3"), ("1.2.3 beta", "1.2.3"), ("127.0.0.1", "127.0.0.10"), ("27.12.2026", "27.12.2025"),
    ("Section 3.2.1", "Section 3.2"), ("http://127.0.0.1:8080/x", "http://127.0.0.1:8081/x"), ("1,234.50 EUR", "11,234.50 EUR"),
    ("1,234.50", "-1,234.50"), ("1.234,50", "1.234,5"), ("1,2,3", "1,2,3,4"), ("12,5", "125"), ("10_000", "1000")])
def test_a_value_that_is_no_number_is_compared_as_a_text(said, other):
    assert _values(said, repr(said)) is True and _values(said, repr(other)) is False and _values(said, "5") is False


@pytest.mark.parametrize("said, literal, ok", [
    ("1,234.50", "1234.5", True), ("10,000", "10_000", True), ("10,000", "'10000'", True), ("200 ms", "0.2", True), ("12,5", "125", False), ("1,2,3", "123", False),
    ("5", "15.5", False), ("5", "'5 apples'", True)])
def test_a_number_is_still_compared_as_a_number(said, literal, ok):
    assert _values(said, literal) is ok


def test_a_number_that_is_too_large_is_no_crash():
    assert _values("5", "9" * 400) is False and _values("5", "-" + "9" * 400) is False
    assert analyse({}, (BODY % ("0x" + "f" * 5000)).encode(), {}, criteria_texts={})["checks"]["parse"]["ok"] is False
    assert criterion_facets({"then": f"the list has at most {'9' * 400} notes"})["capacity"] == []


def _asks():
    return {i: {"id": i, "kind": "TEST_REVIEW", "binds_digest": "b", "subject": {"type": "protected_test", "id": i}, "project_id": "prj",
                "required_role": dict(O.EvaluationOperator(None, NS(rule=O.load_rule())).pairs)["TEST_REVIEW"]} for i in ("ap1", "ap2")}


def test_a_check_that_breaks_on_one_approval_leaves_it_to_a_person():
    """The operator's rule never decides it, and the port around the operator, which asks a person for what the rule leaves, is reached."""
    def facts(_pid, handle, _a):
        raise ValueError("could not convert string to float: '1.2.3'")
    nothing = NS(read=lambda: nullcontext(NS(projections=NS(get=lambda *_: None, list=lambda *_: []))))
    rule = type("Rule", (), {"rule": O.load_rule(), "__call__": lambda self, _p: (True, "")})()
    op = O.EvaluationOperator(nothing, rule, test_facts=facts, record=lambda *a, **k: pytest.fail("decided"))
    assert op.decide(_asks()["ap1"]) is None
    assert op.log[-1].outcome == "LEFT_OPEN" and "ValueError" in op.log[-1].reason and "a person" in op.log[-1].reason

    op.test_facts = lambda *_: (_ for _ in ()).throw(Unavailable("the service restarts"))          # an outage is asked again, no person
    with pytest.raises(Unavailable):
        op.decide(_asks()["ap1"])


def test_one_approval_whose_reviewer_breaks_does_not_stop_the_others():
    asks = _asks()

    def decide(a):
        if a["id"] == "ap1":
            raise ValueError("nobody thought of this")
        return HumanDecision(True, {"id": "owner"}, reason="fine")
    c = _conductor(NS(grant=lambda i, *_a, **_k: asks.pop(i)), NS(decide=decide), asks)
    out = c._answer_approvals()
    assert out == ["left open ap1: its reviewer could not decide: ValueError: nobody thought of this", "granted ap2 by owner"]
    c.human = NS(decide=lambda a: (_ for _ in ()).throw(OSError("no space left")))                # an outage stays one of the round
    with pytest.raises(OSError):
        c._answer_approvals()


# ------------------------------------------------------------------------------------------------ FR-13-8
SENTENCE = 'Every unknown path answers with "not found" and a short JSON error.'
TEST_OF_R2 = f'''import os, urllib.request

def test_unknown_path():
    """
    {SENTENCE}
    """
    assert os.environ["ASMH_TARGET"]
'''


def _asks_for(p, req, text, n):
    rec = p.proj("record:project_request", req)
    p.eng.put_record("project_request", req, {**thaw(rec.data), "text": f"Build an expense approval API.\n{text}"}, project_id=p.prj, actor=SVC,
                     idempotency_key=f"request {n}", expected_version=rec.version)
    rebind_request(p, req)


def test_a_sentence_of_an_approved_requirement_is_public_in_every_build_context(p):
    elic = to_requirements(p)
    req = with_request(p)
    r1, apr = approved_requirement(p, elic)
    p.grant(apr)
    p.fire("requirement", r1, "Q02")
    c = {"given": "the service runs", "when": "a client sends GET /nothing", "then": "the body is {\"error\": \"not found\"} with status 404"}
    r2 = p.req.draft({**thaw(elic.data), "id": elic.entity_id}, {
        "title": "Unknown paths", "statement": SENTENCE, "kind": "FUNCTIONAL", "priority": "MANDATORY", "acceptance_criteria": [c],
        "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1"}], "assumption_ids": []}, idempotency_key="d2")
    p.req.submit_spec(r2, review=p.req.current_review(r2), elicitation_report=None, idempotency_key="s2")
    quality_review(p)
    p.grant(p.proj("requirement", r2).data["pending_spec_approval"])
    p.fire("requirement", r2, "Q02")
    manual_design(p, {"interfaces": ["POST /expenses/{id}:approve"], "requirements": [r1, r2]})
    task, run = _builder_task(p, elic, r1), {"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}                 # it names the first requirement only

    p.ctx.protected_of = lambda pid: [TEST_OF_R2]
    _asks_for(p, req, SENTENCE, 1)
    assert p.ctx(run, task)

    secret = "The hidden grader sends the path /zebra/42 as the last one."
    p.ctx.protected_of = lambda pid: [TEST_OF_R2.replace(SENTENCE, secret)]
    _asks_for(p, req, secret, 2)                                                                     # the request alone makes nothing public
    with pytest.raises(PolicyDenied, match="protected test"):
        p.ctx(run, task)

    old = p.proj("requirement", r1).data["statement"]
    p.ctx.protected_of = lambda pid: [TEST_OF_R2.replace(SENTENCE, old)]
    _asks_for(p, req, "", 3)
    new = approved_new_version(p, r1)
    p.fire("requirement", r1, "Q04", OWNER)
    assert p.state("requirement", r1) == "SUPERSEDED" and old not in p.proj("requirement", new).data["statement"]
    _asks_for(p, req, old, 4)
    assert p.ctx(run, {**task, "requirement_refs": [{"id": r2, "version": 1}]})


def test_the_public_words_are_those_that_were_approved_once(p):
    """In plain words too: a request statement or a note shows them without the backslashes of JSON."""
    def req(state, text, project="prj"):
        return NS(state=state, data={"project_id": project, "statement": text, "acceptance_criteria": [{"id": "c", "then": f"{text} then"}]})
    rows = [req("APPROVED", 'a "b" c'), req("SUPERSEDED", "old"), req("DRAFT", "draft"), req("PROPOSED", "proposed"), req("WITHDRAWN", "gone"), req("APPROVED", "x", "other")]
    said = p.ctx._approved_text(NS(projections=NS(list=lambda _k: rows)), "prj")
    assert 'a "b" c' in said and "old then" in said and not {"draft", "proposed", "gone", "x"} & set(said)


# ------------------------------------------------------------------------------------------------ FR-04-4
WHOLE = json.loads((Path(__file__).parent / "data" / "whole_values_cases.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("value,text", WHOLE["not_carried"])
def test_a_longer_path_variable_or_number_is_not_the_requested_one(value, text):
    from asmh.req.coverage import _carries
    assert not _carries(text, value)


@pytest.mark.parametrize("value,text", WHOLE["carried"])
def test_the_requested_value_is_found_where_it_stands_whole(value, text):
    from asmh.req.coverage import _carries
    assert _carries(text, value)


@pytest.mark.parametrize("when,found", [("a client sends GET /items/7", ["MISSING"]), ("a client sends GET /items", [])])
def test_a_list_endpoint_is_missing_when_only_one_entry_is_specified(when, found):
    from asmh.req.coverage import coverage_findings
    from tests.dev.test_request_coverage import cite
    text = "GET /items lists the items."
    req = {"id": "r", "statement": "The items can be listed.", "source_refs": cite("S1", text=text),
           "acceptance_criteria": [{"id": "r.AC1", "given": "items exist", "when": when, "then": "the answer lists the items"}]}
    assert [f.split(":")[0] for f in coverage_findings(text, [req])] == found


# ------------------------------------------------------------------------------------------------ FR-04-6
@pytest.fixture
def limited(tmp_path):
    """A refused constraint that was rewritten as a requirement."""
    from tests.dev import test_cr0024_constraint_rewrite as CR
    from asmh.req.api import proposal_committers
    from tests.dev.test_integration_flow import InMemoryStateStore, Platform
    q = Platform(InMemoryStateStore())
    q.c = proposal_committers(q.req)
    elic = to_requirements(q).entity_id
    cid = CR.refuse(q, elic)
    body = CR.draft_body(title="Rate limit", statement="One client is limited to 100 requests per minute.", acceptance_criteria=[CR.rate(100)],
                         source_refs=CR.cite(cid))
    rid = q.c["requirement.draft"](CR.ctx(q, elic, "requirement.draft", body, key="d1"))["id"]
    return NS(p=q, elic=elic, cid=cid, body=body, rid=rid, CR=CR, state=lambda: CR.state(q, cid),
              revise=lambda key, **over: q.c["requirement.draft"](CR.ctx(q, elic, "requirement.draft", {**body, **over}, key=key)))


def test_a_revision_that_leaves_the_citation_out_still_has_to_carry_the_constraint(limited):
    s = limited
    every = s.CR.crit("one client", "it sends requests", "every request is answered")
    with pytest.raises(ValidationError, match=f"no longer carries refused constraint {s.cid}"):
        s.revise("d2", statement="One client gets an answer to every request.", acceptance_criteria=[every], source_refs=s.CR.SRC)
    with pytest.raises(ValidationError, match="no phase 1 verifier can check what these words say"):                             # its author is told once
        s.revise("d3", statement="A client is limited to 100 requests per minute.", source_refs=s.CR.SRC)
    assert s.revise("d3b", statement="A client is limited to 100 requests per minute.", source_refs=s.CR.SRC)["id"] == s.rid       # it says it all the same
    with pytest.raises(ValidationError, match="no longer carries"):                                                              # and has to go on saying it
        s.revise("d4", acceptance_criteria=[every], source_refs=s.CR.SRC)
    assert s.state()["status"] == "REWRITTEN" and s.p.req.spec_held(s.p.prj) == []


def test_a_constraint_whose_requirement_is_withdrawn_goes_to_the_owner(limited):
    s = limited
    q = s.p.proj("requirement", s.rid)
    s.p.eng.transition(Command("requirement", s.rid, "Q05", q.version, OWNER, "q05", s.p.prj, guard_inputs={"session": True}))
    (held,) = s.p.req.spec_held(s.p.prj)                          # nothing is submitted before the question is asked
    assert s.cid in held and "was withdrawn" in held
    (asked,) = s.p.req.settle_escalated_constraints(s.p.prj)
    assert "the owner is asked" in asked and s.state()["status"] == "ESCALATED" and s.rid in s.state()["escalation"]["reason"]
    assert s.p.req.settle_escalated_constraints(s.p.prj) == []       # once


# ------------------------------------------------------------------------------------------------ FR-04-7
ANSWER = {"consultation": "evd_1", "answer": "no, HTTP 400", "text": "A zero amount is refused with HTTP 400.", "by_task": "tsk_1"}


def test_an_answer_of_the_owner_stays_on_a_revised_requirement(limited):
    s = limited
    crit = s.p.proj("requirement", s.rid).data["criteria"][0]
    s.p.req._put("requirement", s.rid, {"clarifications": [{**ANSWER, "criterion": crit}]}, "clarification applied")
    s.revise("d2", statement="A client is limited to 100 requests per minute, all day.")
    assert thaw(s.p.proj("requirement", s.rid).data["clarifications"]) == [{**ANSWER, "criterion": crit}]
    s.revise("d3", acceptance_criteria=[s.CR.crit("a client", "it sends 100 requests within one minute", "at most 100 requests per minute are answered with HTTP 200")])
    assert thaw(s.p.proj("requirement", s.rid).data["clarifications"]) == [{**ANSWER, "criterion": None}]      # another criterion stands there now


def test_an_answer_of_the_owner_stays_on_the_owners_next_version(tmp_path):
    from tests.dev.test_cp33_h2_owner_change import World
    w = World(tmp_path)
    old = w.p.proj("requirement", w.old)
    crit = old.data["criteria"][0]
    w.p.req._put("requirement", w.old, {"clarifications": [{**ANSWER, "criterion": crit}]}, "clarification applied")
    assert "applied" in w.change()
    new = w.next()
    assert thaw(new.data["clarifications"]) == [{**ANSWER, "criterion": new.data["criteria"][0]}] and new.data["criteria"][0] != crit


# ------------------------------------------------------------------------------------------------ FR-13-10
@pytest.mark.parametrize("sign", ["\u2028", "\u2029", "\x85", " "])
def test_a_line_separator_inside_a_tool_call_does_not_break_the_call(sign):
    from asmh.adapters.pi.channel import ModelTap
    events = [{"type": "message_start", "message": {"model": "m", "usage": {"input_tokens": 5, "output_tokens": 1}}},
              {"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "toolu_1", "name": "write", "input": {}}},
              *({"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": x}}
                for x in ('{"path": "a.js", "content": "a' + sign + "b", '"}')),
              {"type": "content_block_stop", "index": 0}, {"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 9}},
              {"type": "message_stop"}]
    calls = []
    tap = ModelTap(calls.append)
    tap.request(b"POST /v1/messages HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}")
    body = "".join(f"event: {e['type']}\r\ndata: {json.dumps(e, ensure_ascii=False)}\r\n\r\n" for e in events).encode()
    tap.response(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
    (call,) = calls
    assert call["error"] is None and call["tools"] == {"toolu_1": True} and call["output_tokens"] == 9
