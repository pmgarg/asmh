"""Run 37 (request coverage CR, FR-RQ-07 completeness against the request): every statement of the accepted request
and every explicit value in it reaches a criterion, a prohibition or an acknowledged assumption, or the automated
specification review fails completeness (the ELICITATION completion gate, the attached review that SPEC submit and
A's rework controller read). The run 37 shape ($PORT dropped) is refused."""
from __future__ import annotations

import json

import pytest

import asmh.req.coverage as cov
from asmh.context.task_context import REQUEST_COVERAGE_RULE
from asmh.core.api import ReadView, new_id, thaw
from asmh.req.api import request_ref_of
from asmh.req.coverage import (coverage_findings, project_findings, request_statements, statement_digest,
                               statement_values)
from asmh.req.records import spec_approval_request
from tests.dev.test_integration_flow import SVC, store, to_requirements  # noqa: F401
from tests.dev.test_task_context import p  # noqa: F401

RUN37 = ("Build a small HTTP service in Python (standard library only). `server.py` listens on port 8080 (or $PORT "
         "when set) and answers GET /add?a=<integer>&b=<integer> with HTTP 200 and the JSON body {\"sum\": a+b}. A "
         "request with a missing or non-integer parameter gets HTTP 400. GET /health answers HTTP 200 once the "
         "service is ready. No other endpoints, no persistence, no authentication. Users: developers who call it "
         "from scripts.")
S = {s["id"]: s for s in request_statements(RUN37)}


def cite(*sids):
    return [{"source_id": "request", "kind": "SECTION", "value": s, "excerpt_digest": S[s]["digest"]} for s in sids]


def crit(given, when, then):
    return {"given": given, "when": when, "then": then}


ADD = crit("server.py is started", "a client sends GET /add?a=2&b=3 on port 8080",
           'the response is HTTP 200 with JSON body {"sum": 5}')
PORT = crit("server.py is started with $PORT set to 9090", "a client sends GET /add?a=1&b=1 on port 9090",
            'the response is HTTP 200 with JSON body {"sum": 2}')
BAD = crit("the service is running", "a client sends GET /add?a=x&b=1", "the response is HTTP 400")
HEALTH = crit("the service is ready", "a client sends GET /health", "the response is HTTP 200")


def reqs(add_criteria):
    return [
        {"id": "req_A", "priority": "MANDATORY", "source_refs": cite("S1", "S2"), "acceptance_criteria": add_criteria},
        {"id": "req_B", "priority": "MANDATORY", "source_refs": cite("S3"), "acceptance_criteria": [BAD]},
        {"id": "req_C", "priority": "MANDATORY", "source_refs": cite("S4"), "acceptance_criteria": [HEALTH]},
        {"id": "req_D", "priority": "MANDATORY", "source_refs": cite("S5", "S6"), "acceptance_criteria": [HEALTH],
         "prohibitions": [{"id": "req_D.PR1", "rule": "no other endpoints, no persistence, no authentication"}]}]


def asm(statement, affects, status="UNVALIDATED", sids=("S2",)):
    return {"id": "ASM-1", "statement": statement, "basis": "STAKEHOLDER_STATEMENT", "risk_if_wrong": "MEDIUM",
            "owner": "olivia", "validation_status": status, "affects": list(affects), "source_refs": cite(*sids)}


def test_the_request_is_numbered_into_statements_with_their_explicit_values():
    assert [s["id"] for s in S.values()] == ["S1", "S2", "S3", "S4", "S5", "S6"]
    assert S["S2"]["text"].startswith("`server.py` listens on port 8080 (or $PORT when set)")
    assert statement_values(S["S2"]["text"]) == ["server.py", "sum", "$PORT", "/add", "GET", "8080", "200"]
    assert statement_values(S["S3"]["text"]) == ["400"] and statement_values(S["S6"]["text"]) == []
    assert S["S1"]["digest"] == statement_digest("Build a small  HTTP service in Python (standard library only).")
    bullets = request_statements("Goals:\n- Store notes; list notes\n- Delete a note\n\nNo login.")
    assert [b["text"] for b in bullets] == ["Goals:", "Store notes", "list notes", "Delete a note", "No login."]


def test_a_specification_carrying_every_statement_and_value_passes():
    assert coverage_findings(RUN37, reqs([ADD, PORT]), []) == []


def test_run_37_shape_dropping_port_is_refused():
    """The port requirement cites S2 but no criterion mentions $PORT (the word "port" is not the variable): refused,
    naming the value and the statement."""
    found = coverage_findings(RUN37, reqs([ADD]), [])
    assert len(found) == 1 and "request statement S2 value $PORT" in found[0] and "listens on port 8080" in found[0]


def test_a_statement_cited_by_nothing_is_refused_and_a_cited_one_still_needs_its_values():
    r = [x for x in reqs([ADD, PORT]) if x["id"] != "req_B"]                          # S3 (HTTP 400) never cited
    (f,) = coverage_findings(RUN37, r, [])
    assert f.startswith("request statement S3 is cited by no requirement") and "HTTP 400" in f
    r = reqs([ADD, PORT])
    r[1] = {**r[1], "acceptance_criteria": [crit("the service is running", "a client sends GET /add?a=x&b=1",
                                                  "the response is a client error")]}
    (f,) = coverage_findings(RUN37, r, [])                                            # cited, but 400 is missing
    assert "request statement S3 value 400" in f


def test_a_value_moved_into_an_assumption_passes_only_when_a_spec_approval_must_acknowledge_it():
    no_ack = asm("$PORT is not supported in this increment; the service always listens on 8080", affects=[])
    (f,) = coverage_findings(RUN37, reqs([ADD]), [no_ack])
    assert "value $PORT" in f
    on_optional = [{**x, "priority": "OPTIONAL"} if x["id"] == "req_A" else x for x in reqs([ADD])]
    assert coverage_findings(RUN37, on_optional, [{**no_ack, "affects": ["req_A"]}])  # nobody must acknowledge it
    ack = {**no_ack, "affects": ["req_A"]}
    assert coverage_findings(RUN37, reqs([ADD]), [ack]) == []
    # ...and that assumption is exactly what req_A's SPEC approval must acknowledge (FR-RQ-08; B refuses a grant
    # that does not acknowledge each one)
    data = {**reqs([ADD])[0], "assumption_ids": []}
    assert spec_approval_request(data, {"ASM-1": ack})["must_acknowledge"] == ["ASM-1"]
    assert coverage_findings(RUN37, reqs([ADD]), [{**no_ack, "validation_status": "CONFIRMED"}]) == []
    assert coverage_findings(RUN37, reqs([ADD]), [{**ack, "validation_status": "REJECTED"}])
    # an unacknowledged assumption alone does not cover a statement either, and the finding says how to fix it
    r = [x for x in reqs([ADD, PORT]) if x["id"] != "req_B"]
    (f,) = coverage_findings(RUN37, r, [asm("out of scope", affects=[], sids=("S3",))])
    assert "S3 is cited by no requirement" in f and "set its `affects`" in f


def test_stale_or_unknown_citations_do_not_count():
    r = reqs([ADD, PORT])
    r[1] = {**r[1], "source_refs": [{**cite("S3")[0], "excerpt_digest": statement_digest("something else")}]}
    found = coverage_findings(RUN37, r, [])
    assert any("req_B source_refs: S3 cited with an excerpt_digest" in f for f in found)
    assert any(f.startswith("request statement S3 is cited by no requirement") for f in found)
    r[1] = {**r[1], "source_refs": cite("S3") + [{"source_id": "request", "kind": "SECTION", "value": "S9"}]}
    assert coverage_findings(RUN37, r, []) == ["req_B source_refs: S9 is not a statement of the accepted request"]
    other = [{"source_id": "discovery", "kind": "SECTION", "value": "S3"}]            # another source: ignored
    r[1] = {**r[1], "source_refs": other}
    assert any("S3 is cited by no requirement" in f for f in coverage_findings(RUN37, r, []))


def _request(p, text):
    rid = new_id("art")
    rec = p.eng.put_record("project_request", rid, {"artifact_type": "PROJECT_REQUEST", "project_id": p.prj,
                                                    "status": "ACCEPTED", "text": text, "submitted_by": SVC},
                           project_id=p.prj, actor=SVC, idempotency_key=f"req-{rid}")
    proj = p.proj("project", p.prj)
    p.eng.record_data("project", p.prj, {"request_ref": request_ref_of(rec)}, expected_version=proj.version,
                      project_id=p.prj, actor=SVC, note="test: accepted request")


def _draft(p, elic, n, title, sids, criteria, prohibitions=()):
    task = {**thaw(elic.data), "id": elic.entity_id}
    return p.req.draft(task, {"title": title, "statement": f"The service does {title}.", "kind": "FUNCTIONAL",
                              "priority": "MANDATORY", "acceptance_criteria": criteria, "source_refs": cite(*sids),
                              "prohibitions": list(prohibitions), "assumption_ids": []}, idempotency_key=f"d{n}")


def test_the_elicitation_gate_attached_review_and_agent_context_apply_it_only_when_on(p, monkeypatch):
    """Composed path: the ELICITATION completion gate (draft_set_clean), the review attached to the DRAFT set (what
    SPEC submit and A's SPEC_REVIEW_FAILED rework read) and the agent's pinned numbered statements. Off (the CR not
    yet approved): nothing changes."""
    from asmh.adapters.stages import _draft_set_clean
    elic = to_requirements(p)
    _request(p, RUN37)
    _draft(p, elic, 1, "add", ("S1", "S2"), [ADD])                                 # run 37: $PORT dropped
    _draft(p, elic, 2, "bad input", ("S3",), [BAD])
    _draft(p, elic, 3, "health", ("S4",), [HEALTH])
    _draft(p, elic, 4, "scope", ("S5", "S6"), [crit("the service is running", "a client sends GET /other",
                                                    "the response is HTTP 404")],
           prohibitions=["no other endpoints, no persistence, no authentication"])
    task = {**thaw(elic.data), "id": elic.entity_id}

    def gate():
        with p.store.read() as u:
            return _draft_set_clean(ReadView(u), task)

    def view_findings():
        with p.store.read() as u:
            return project_findings(ReadView(u), p.prj)
    run = {"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}

    def bundle():
        return json.loads(p.bundles.resolve(p.ctx(run, task)["ref"]))["contents"]
    assert not cov.REQUEST_COVERAGE                                               # gated off until the CR
    assert view_findings() == [] and not any("request statement" in f for f in gate())
    assert "request-statements" not in bundle()
    review = p.req.attach_review(p.prj)
    assert not any("request statement" in f for f in review["findings"])

    monkeypatch.setattr(cov, "REQUEST_COVERAGE", True)
    (f,) = view_findings()
    assert "request statement S2 value $PORT" in f
    assert any("value $PORT" in x for x in gate())                                # the run cannot complete
    review = p.req.attach_review(p.prj)                                           # what SPEC submit / A read
    assert review["completeness"] == "FAIL" and any("value $PORT" in x for x in review["findings"])
    with p.store.read() as u:
        some = next(x for x in u.projections.list("requirement")
                    if x.data.get("project_id") == p.prj and x.state == "DRAFT")
    assert thaw(p.req.attached_review(some.entity_id)) == review
    items = bundle()
    text = items["request-statements"]
    assert text.startswith(REQUEST_COVERAGE_RULE) and f"S2 (excerpt_digest {S['S2']['digest']})" in text
    assert "explicit values: server.py, sum, $PORT, /add, GET, 8080, 200" in text

    _draft(p, elic, 5, "port setting", ("S2",), [PORT])                           # the agent adds the $PORT case
    assert view_findings() == [] and not any("request statement" in f for f in gate())
    review = p.req.attach_review(p.prj)
    assert not any("request statement" in x for x in review["findings"])
