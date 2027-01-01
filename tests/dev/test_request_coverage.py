"""CR-0021 (APPROVED 2026-12-16, revision 2): request-to-specification coverage in the automated specification
review. Every atomic part of the accepted request is carried by citing requirements with all its facets (values with
units, conditions, polarity), or the owner has resolved it; an assumption never covers a part; the report is bound to
the request digest and the requirement versions. Owner's negative tests: dropped requirement (run 37), changed value
or unit, reversed prohibition, incomplete compound, misleading keyword matches, stale evidence, operator or agent
resolution refused."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

import asmh.req.coverage as cov
from asmh.context.task_context import REQUEST_COVERAGE_RULE
from asmh.core.api import ReadView, ValidationError, new_id, record_digest, thaw
from asmh.policy.api import binds_digest
from asmh.req.api import request_ref_of
from asmh.req.coverage import (coverage_findings, coverage_report, request_parts, request_resolution_binds,
                               resolution_binds_digest, resolution_record, resolutions_of, statement_digest)
from asmh.req.records import requirement_binds
from tests.dev.test_integration_flow import OWNER, SVC, store, to_requirements  # noqa: F401
from tests.dev.test_task_context import p  # noqa: F401

RUN37 = ("Build a small HTTP service in Python (standard library only). `server.py` listens on port 8080 (or $PORT "
         "when set) and answers GET /add?a=<integer>&b=<integer> with HTTP 200 and the JSON body {\"sum\": a+b}. A "
         "request with a missing or non-integer parameter gets HTTP 400. GET /health answers HTTP 200 once the "
         "service is ready. No other endpoints, no persistence, no authentication. Users: developers who call it "
         "from scripts.")
P = {x["id"]: x for x in request_parts(RUN37)}


def cite(*ids, text=RUN37):
    parts = {x["id"]: x for x in request_parts(text)}
    stm = {s["id"]: s for s in cov.request_statements(text)}
    return [{"source_id": "request", "kind": "SECTION", "value": i,
             "excerpt_digest": (parts.get(i) or stm[i])["digest"]} for i in ids]


def crit(given, when, then):
    return {"given": given, "when": when, "then": then}


LISTEN = crit("server.py is started", "a client sends GET /add?a=2&b=3 on port 8080",
              'the response is HTTP 200 with JSON body {"sum": 5}')
PORT = crit("server.py is started with $PORT set to 9090", "a client sends GET /add?a=1&b=1 on port 9090",
            'the response is HTTP 200 with JSON body {"sum": 2}')
BAD = crit("the service is running", "a client sends GET /add?a=x&b=1", "the response is HTTP 400")
HEALTH = crit("the service is ready", "a client sends GET /health", "the response is HTTP 200")
# from phase 2 a criterion says more than a status an empty product answers too
READY = crit("the service is ready", "a client sends GET /health", 'the response is HTTP 200 with JSON body {"status": "UP"}')
SCOPE = ["no other endpoints are served", "no persistence: nothing is written to disk",
         "no authentication is required"]


def reqs(add=(LISTEN, PORT), bad=(BAD,)):
    return [
        {"id": "req_A", "priority": "MANDATORY", "source_refs": cite("S1", "S2"), "acceptance_criteria": list(add)},
        {"id": "req_B", "priority": "MANDATORY", "source_refs": cite("S3"), "acceptance_criteria": list(bad)},
        {"id": "req_C", "priority": "MANDATORY", "source_refs": cite("S4", "S6"), "acceptance_criteria": [HEALTH]},
        {"id": "req_D", "priority": "MANDATORY", "source_refs": cite("S5"), "acceptance_criteria": [HEALTH],
         "prohibitions": [{"id": f"req_D.PR{n}", "rule": r} for n, r in enumerate(SCOPE, 1)]}]


def kinds(found):
    return sorted({f.split(":")[0] for f in found})


# ------------------------------------------------------------------------------------------------ parts and facets
def test_the_request_is_decomposed_into_atomic_parts_with_their_facets():
    assert list(P) == ["S1.a", "S2.a", "S2.b", "S2.c", "S2.d", "S3.a", "S4.a", "S5.a", "S5.b", "S5.c", "S6.a"]
    assert P["S2.a"]["text"] == "`server.py` listens on port 8080" and P["S2.a"]["values"] == ["server.py", "8080"]
    assert P["S2.d"]["text"] == "or $PORT when set" and P["S2.d"]["conditional"] and P["S2.d"]["values"] == ["$PORT"]
    assert P["S2.b"]["values"] == ["/add", "GET", "200"] and P["S3.a"]["values"] == ["400"]
    assert [P[x]["negative"] for x in ("S5.a", "S5.b", "S5.c")] == [True, True, True]
    t = "The cache entry expires after 5 s by default. Return 404 if the note is missing; otherwise return 200."
    got = {x["id"]: x for x in request_parts(t)}
    assert got["S1.a"]["values"] == ["5 s"] and got["S2.a"]["conditional"] and got["S3.a"]["conditional"]
    assert P["S2.a"]["digest"] == statement_digest("`server.py`  listens on port 8080")


def test_a_specification_carrying_every_part_and_facet_passes():
    rep = coverage_report(RUN37, reqs())
    assert rep["verdict"] == "PASS" and rep["findings"] == []
    assert {r["id"]: r["status"] for r in rep["parts"]} == {x: "COVERED" for x in P}
    assert rep["request_digest"] == cov.request_digest(RUN37)
    assert [r["id"] for r in rep["requirements"]] == ["req_A", "req_B", "req_C", "req_D"]


# ------------------------------------------------------------------------------------------------ owner's negatives
def test_a_dropped_requirement_run_37_shape_is_refused_and_the_word_port_does_not_count():
    found = coverage_findings(RUN37, reqs(add=(LISTEN,)))                   # LISTEN says "on port 8080"
    assert len(found) == 1 and found[0].startswith("MISSING: S2.d value $PORT") and "or $PORT when set" in found[0]
    r = [x for x in reqs() if x["id"] != "req_B"]
    (f,) = coverage_findings(RUN37, r)
    assert f.startswith("MISSING: S3.a is cited by no requirement")


def test_a_changed_numeric_value_or_unit_is_refused():
    wrong_port = crit("server.py is started", "a client sends GET /add?a=2&b=3 on port 8081",
                      'the response is HTTP 200 with JSON body {"sum": 5}')
    assert coverage_findings(RUN37, reqs(add=(wrong_port, PORT))) == [
        f"CHANGED_VALUE: S2.a value 8080 is carried as 8081 by a citing requirement: \"{P['S2.a']['text']}\""]
    wrong_status = crit("the service is running", "a client sends GET /add?a=x&b=1", "the response is HTTP 404")
    assert kinds(coverage_findings(RUN37, reqs(bad=(wrong_status,)))) == ["CHANGED_VALUE"]
    t = "A session expires after 5 s of inactivity."
    r = [{"id": "req_S", "source_refs": cite("S1", text=t),
          "acceptance_criteria": [crit("a session idle for 5 ms", "the client calls", "the session has expired")]}]
    (f,) = coverage_findings(t, r)
    assert f.startswith("CHANGED_VALUE: S1.a value 5 s is carried as 5 ms")
    r[0]["acceptance_criteria"] = [crit("a session idle for 5 seconds", "the client calls", "the session has expired")]
    assert coverage_findings(t, r) == []                                     # same value, other spelling of the unit


def test_a_reversed_prohibition_is_refused():
    t = "Requests must not require auth."
    r = [{"id": "req_X", "source_refs": cite("S1", text=t),
          "acceptance_criteria": [crit("a client without credentials", "it sends a request",
                                       "the request requires auth")]}]
    (f,) = coverage_findings(t, r)
    assert f.startswith("REVERSED: S1.a is a prohibition") and "req_X" in f
    r[0]["prohibitions"] = [{"id": "req_X.PR1", "rule": "requests never require auth"}]
    assert coverage_findings(t, r) == []
    t2 = "The API requires an API token header."                             # positive part, only a prohibition
    r2 = [{"id": "req_Y", "source_refs": cite("S1", text=t2), "acceptance_criteria": [],
           "prohibitions": [{"id": "req_Y.PR1", "rule": "the API never requires a token header"}]}]
    assert kinds(coverage_findings(t2, r2)) == ["REVERSED"]


def test_an_incomplete_compound_statement_is_refused():
    first = crit("server.py is started", "a client connects on port 8080", "the connection is accepted")
    found = coverage_findings(RUN37, [{**reqs()[0], "acceptance_criteria": [first]}] + reqs()[1:])
    assert {f.split(":")[1].strip().split(" ")[0] for f in found} == {"S2.b", "S2.c", "S2.d"}
    # the value without its condition: $PORT only in the Then, not in the Given/When
    no_cond = crit("server.py is started", "a client sends GET /add?a=1&b=1 on port 9090",
                   'the response is HTTP 200 with JSON body {"sum": 2} and the service listens on $PORT')
    (f,) = coverage_findings(RUN37, reqs(add=(LISTEN, no_cond)))
    assert f.startswith("MISSING: S2.d value $PORT is carried") and "not under its condition" in f


def test_misleading_keyword_matches_do_not_count():
    # the value in a requirement that does not cite the part
    r = reqs(add=(LISTEN,)) + [{"id": "req_Z", "source_refs": cite("S4"), "acceptance_criteria": [PORT]}]
    assert any(f.startswith("MISSING: S2.d value $PORT") for f in coverage_findings(RUN37, r))
    # the value with the opposite polarity
    never = crit("server.py is started with $PORT set to 9090", "a client connects on port 9090",
                 "the connection is not accepted")
    assert kinds(coverage_findings(RUN37, reqs(add=(LISTEN, never)))) == ["REVERSED"]
    # the value only in an assumption that cites the part (even a CONFIRMED one)
    asm = {"id": "ASM-1", "statement": "$PORT is ignored; the port is always 8080", "basis": "AGENT_INFERENCE",
           "risk_if_wrong": "LOW", "owner": "olivia", "validation_status": "CONFIRMED", "affects": ["req_A"],
           "source_refs": cite("S2.d")}
    (f,) = coverage_findings(RUN37, reqs(add=(LISTEN,)), [asm])
    assert f.startswith("MISSING: S2.d value $PORT")
    dropped = [x for x in reqs() if x["id"] != "req_B"]
    (f,) = coverage_findings(RUN37, dropped, [{**asm, "source_refs": cite("S3.a")}])
    assert "an assumption never covers an explicit request part" in f


def test_contradicting_citing_requirements_are_refused():
    other = crit("the service is running", "a client sends GET /add?a=x&b=1", "the response is HTTP 400 with a body")
    r = reqs() + [{"id": "req_E", "source_refs": cite("S3.a"), "acceptance_criteria": [other]}]
    assert kinds(coverage_findings(RUN37, r)) == ["CONTRADICTION"]


def test_stale_or_unknown_citations_do_not_count():
    r = reqs()
    r[1] = {**r[1], "source_refs": [{**cite("S3")[0], "excerpt_digest": statement_digest("A request gets 401.")}]}
    found = coverage_findings(RUN37, r)
    assert kinds(found) == ["MISSING", "STALE_CITATION"] and any("the request changed?" in f for f in found)
    r[1] = {**r[1], "source_refs": cite("S3") + [{"source_id": "request", "kind": "SECTION", "value": "S9.a"}]}
    assert coverage_findings(RUN37, r) == [
        "STALE_CITATION: req_B source_refs: S9.a is not a part or statement of the accepted request"]


# ------------------------------------------------------------------------------------------------ owner resolution
class View:
    def __init__(self, **by_type):
        self.by_type = by_type

    def projections(self, t):
        return list(self.by_type.get(t, []))

    def projection(self, t, i):
        return next((x for x in self.by_type.get(t, []) if x.entity_id == i), None)


def proj(eid, state, data):
    return SimpleNamespace(entity_id=eid, state=state, data=data, version=1)


def OWNER_SAYS_CURRENT(view, project_id, resolution_id):
    """Stands for B's composed reader answering "current" (its own tests decide who may grant)."""
    return True, ""


@pytest.fixture(autouse=True)
def _no_composed_reader(monkeypatch):
    """RESOLUTION_CURRENT is the composition's module-level port (A's ControlPlane sets it): every test here starts
    without one and sets its own through monkeypatch, so nothing depends on test order or leaks out."""
    monkeypatch.setattr(cov, "RESOLUTION_CURRENT", None)


def _world(text, entry, *, approver=OWNER, state="GRANTED", digest=None, part_id="S6.a"):
    pid, rid = "prj_X", "art_REQ"
    part = {x["id"]: x for x in request_parts(text)}[part_id]
    rec = resolution_record(project_id=pid, request_id=rid, request_text=text, part=part, entry=entry)
    aid = cov.resolution_id(rec)
    req = proj(rid, "RECORDED", {"project_id": pid, "text": text, "status": "ACCEPTED",
                                 "artifact_type": "PROJECT_REQUEST"})
    project = proj(pid, "REQUIREMENTS", {"project_id": pid, "request_ref": request_ref_of(req)})
    view = View(project=[project], **{"record:project_request": [req],
                                      "record:request_resolution": [proj(aid, "RECORDED", rec)]})
    binds = request_resolution_binds(view, aid)
    apr = proj("apr_1", state, {"kind": "ASK", "project_id": pid, "subject": {"type": "request_resolution", "id": aid},
                                "approver": dict(approver), "binds_digest": digest or binds_digest(binds)})
    view.by_type["approval"] = [apr]
    return view, pid, aid


def test_an_open_or_agent_resolved_entry_blocks_and_only_an_owner_grant_resolves_it():
    entry = {"id": "ambiguity AMB-1", "names": ["S2.d"], "status": "OPEN", "resolution": ""}
    (f,) = coverage_findings(RUN37, reqs(), entries=[entry])                   # covered, but OPEN: blocks
    assert f.startswith("UNRESOLVED: S2.d is named by ambiguity AMB-1") and "only the project owner" in f
    agent = {**entry, "status": "RESOLVED", "resolution": "EXCLUDE: $PORT is out of scope for this increment"}
    assert kinds(coverage_findings(RUN37, reqs(add=(LISTEN,)), entries=[agent])) == ["UNRESOLVED"]  # agent alone
    view, pid, aid = _world(RUN37, agent, part_id="S2.d")
    assert resolutions_of(view, pid, RUN37) == {}                              # no reader composed: fail closed
    res = resolutions_of(view, pid, RUN37, current=OWNER_SAYS_CURRENT)
    assert res == {"S2.d": {"decision": "EXCLUDE", "entry": "ambiguity AMB-1", "record": aid,
                            "text": agent["resolution"]}}
    rep = coverage_report(RUN37, reqs(add=(LISTEN,)), entries=[agent], resolutions=res)
    assert rep["verdict"] == "PASS" and {r["id"]: r["status"] for r in rep["parts"]}["S2.d"] == "EXCLUDED_BY_OWNER"
    clarify = {**agent, "resolution": "$PORT means the TCP port; 8080 when unset"}   # a clarification still needs
    view, pid, aid = _world(RUN37, clarify, part_id="S2.d")                          # a requirement carrying it
    res = resolutions_of(view, pid, RUN37, current=OWNER_SAYS_CURRENT)
    assert res["S2.d"]["decision"] == "CLARIFY"
    assert kinds(coverage_findings(RUN37, reqs(add=(LISTEN,)), entries=[clarify], resolutions=res)) == ["MISSING"]
    assert coverage_findings(RUN37, reqs(), entries=[clarify], resolutions=res) == []


def test_with_no_composed_reader_or_a_reader_that_refuses_no_resolution_counts(monkeypatch):
    """Who may resolve is B's (ApprovalGuards.owner_resolution_current: owner role, human, unexpired, equal binds;
    B's tests refuse the operator, agents, other roles and the requester). C has no reader of its own: with none
    composed nothing resolves and the finding says so; a reader that refuses resolves nothing either."""
    entry = {"id": "conflict CON-1", "names": ["S6.a"], "status": "RESOLVED", "resolution": "EXCLUDE: not a behaviour"}
    view, pid, aid = _world(RUN37, entry)
    assert resolutions_of(view, pid, RUN37) == {}
    assert resolutions_of(view, pid, RUN37, current=lambda v, p_, r: (False, "granted by the operator")) == {}
    assert resolutions_of(view, pid, RUN37, current=OWNER_SAYS_CURRENT)["S6.a"]["record"] == aid
    monkeypatch.setattr(cov, "RESOLUTION_CURRENT", None)     # a ControlPlane built by an earlier test composes one
    (f,) = coverage_findings(RUN37, reqs(), entries=[entry])
    assert f.startswith("UNRESOLVED: S6.a") and "no owner resolution reader composed" in f


def test_a_composed_resolution_reader_decides_and_a_stale_resolution_resolves_nothing():
    entry = {"id": "ambiguity AMB-1", "names": ["S6.a"], "status": "RESOLVED", "resolution": "EXCLUDE: not a behaviour"}
    view, pid, aid = _world(RUN37, entry)
    assert resolutions_of(view, pid, RUN37, current=lambda v, p_, r: (False, "expired")) == {}   # B's reader says no
    assert request_resolution_binds(view, aid) == {"artifact_digests": [
        resolution_binds_digest(view.projection("record:request_resolution", aid).data)]}
    changed = RUN37.replace("from scripts", "from notebooks")
    req = view.by_type["record:project_request"][0]
    new_req = proj(req.entity_id, "RECORDED", {**req.data, "text": changed})
    view.by_type["record:project_request"] = [new_req]
    view.by_type["project"] = [proj(pid, "REQUIREMENTS", {"project_id": pid, "request_ref": request_ref_of(new_req)})]
    assert request_resolution_binds(view, aid) is None
    assert resolutions_of(view, pid, changed, current=OWNER_SAYS_CURRENT) == {}     # stale: the part digest moved


# ------------------------------------------------------------------------------------------------ composed
def _request(p, text):
    rid = new_id("art")
    rec = p.eng.put_record("project_request", rid, {"artifact_type": "PROJECT_REQUEST", "project_id": p.prj,
                                                    "status": "ACCEPTED", "text": text, "submitted_by": SVC},
                           project_id=p.prj, actor=SVC, idempotency_key=f"req-{rid}")
    pj = p.proj("project", p.prj)
    p.eng.record_data("project", p.prj, {"request_ref": request_ref_of(rec)}, expected_version=pj.version,
                      project_id=p.prj, actor=SVC, note="test: accepted request")


def _draft(p, elic, n, title, refs, criteria, prohibitions=()):
    task = {**thaw(elic.data), "id": elic.entity_id}
    return p.req.draft(task, {"title": title, "statement": f"The service does {title}.", "kind": "FUNCTIONAL",
                              "priority": "MANDATORY", "acceptance_criteria": list(criteria), "source_refs": refs,
                              "prohibitions": list(prohibitions), "assumption_ids": []}, idempotency_key=f"d{n}")


def _mine(p, kind):
    return [x for x in p.listing(kind) if x.data.get("project_id") == p.prj]


def test_composed_gate_review_spec_submit_binds_and_context(p):
    """The ELICITATION completion gate refuses in run; the attached review FAILs (the findings A's CR-0016
    SPEC_REVIEW_FAILED rework carries back); SPEC submit is refused; once covered, the SPEC approval binds the
    report's digest and stops being current when the request changes. The agent sees the parts in its context."""
    from asmh.adapters.stages import _draft_set_clean
    assert cov.REQUEST_COVERAGE                                                  # CR-0021: on
    elic = to_requirements(p)
    _request(p, RUN37)
    task = {**thaw(elic.data), "id": elic.entity_id}
    a = _draft(p, elic, 1, "add", cite("S1", "S2"), [LISTEN])                    # run 37: $PORT dropped
    _draft(p, elic, 2, "bad input", cite("S3"), [BAD])
    _draft(p, elic, 3, "health", cite("S4", "S6"), [READY])
    _draft(p, elic, 4, "scope", cite("S5"), [READY], prohibitions=SCOPE)

    def gate():
        with p.store.read() as u:
            return _draft_set_clean(ReadView(u), task)
    assert any("S2.d value $PORT" in g for g in gate())                          # the run cannot complete
    review = p.req.attach_review(p.prj)
    assert review["completeness"] == "FAIL" and any("S2.d value $PORT" in f for f in review["findings"])
    assert review["coverage"]["verdict"] == "FAIL"
    with pytest.raises(ValidationError, match="request coverage incomplete"):   # SPEC submit blocked
        p.req.submit_spec(a, review=p.req.current_review(a), elicitation_report=None, idempotency_key="s-a")
    run = {"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}
    text = json.loads(p.bundles.resolve(p.ctx(run, task)["ref"]))["contents"]["request-statements"]
    assert text.startswith(REQUEST_COVERAGE_RULE)
    assert f"S2.d (excerpt_digest {P['S2.d']['digest']}): or $PORT when set" in text

    _draft(p, elic, 5, "port setting", cite("S2.d"), [PORT])                     # the agent adds the $PORT case
    assert not gate()
    review = p.req.attach_review(p.prj)
    assert review["coverage"]["verdict"] == "PASS" and review["completeness"] == "PASS"
    assert p.req.submit_spec(a, review=p.req.current_review(a), elicitation_report=None,
                             idempotency_key="s-a2") == "PROPOSED"
    with p.store.read() as u:
        b = requirement_binds(ReadView(u), a)
    assert record_digest(review["coverage"]) in b["artifact_digests"]
    _request(p, RUN37 + " Responses are JSON.")                                  # the accepted request changes
    with p.store.read() as u:
        assert requirement_binds(ReadView(u), a) is None                         # SPEC approval not current


def test_composed_report_goes_stale_when_the_requirements_change(p):
    elic = to_requirements(p)
    t = "Build a notes API."
    _request(p, t)
    a = _draft(p, elic, 1, "notes", cite("S1", text=t),
               [crit("an empty store", "a client creates a note", "the note is listed")])
    p.req.attach_review(p.prj)                                                   # what the draft committer does
    rep = thaw(p.proj("requirement", a).data)["review"]["coverage"]
    with p.store.read() as u:
        assert requirement_binds(ReadView(u), a) is not None and cov.report_stale(ReadView(u), p.prj, rep) is None
    _draft(p, elic, 2, "notes again", cite("S1", text=t), [crit("one note", "a client deletes it", "it is gone")])
    with p.store.read() as u:                                                    # the old report no longer holds
        assert cov.report_stale(ReadView(u), p.prj, rep) == "the requirements changed since the coverage report"
        assert requirement_binds(ReadView(u), a) is None                         # SPEC approval would not be current
    p.req.attach_review(p.prj)
    new = thaw(p.proj("requirement", a).data)["review"]["coverage"]              # re-attached over both
    assert len(new["requirements"]) == 2


def test_composed_owner_resolution_is_requested_once_and_only_the_owner_grant_excludes(p, monkeypatch):
    """An elicitation report entry naming a part with a proposed resolution gets one record:request_resolution and one
    owner ASK approval request (subject request_resolution, binds = the record's binds digest); until the owner's
    grant is current (B's ApprovalGuards.owner_resolution_current, composed by A) the part is UNRESOLVED."""
    asked = []

    class Approvals:
        def request(self, kind, subject, *, binds_digest, requested_by, must_acknowledge=()):
            asked.append((kind, dict(subject), binds_digest, requested_by))
            return new_id("apr")
    elic = to_requirements(p)
    monkeypatch.setattr(p.req, "approvals", Approvals())
    _request(p, RUN37)
    entry = {"id": "AMB-1", "text": "$PORT behaviour unclear", "severity": "MAJOR", "affects": ["S2.d"],
             "resolution": "EXCLUDE: the service always uses 8080 in this increment", "status": "RESOLVED"}
    p.eng.put_record("elicitation_report", new_id("art"), {"report": {"ambiguities": [entry]}, "task_id": elic.entity_id,
                                                           "submitted_seq": 1, "digest": "sha256:" + "1" * 64},
                     project_id=p.prj, actor=SVC, idempotency_key="er-1")
    for n, (title, refs, crits, pro) in enumerate([("add", cite("S1", "S2.a", "S2.b", "S2.c"), [LISTEN], ()),
                                                   ("bad", cite("S3"), [BAD], ()),
                                                   ("health", cite("S4", "S6"), [READY], ()),
                                                   ("scope", cite("S5"), [READY], SCOPE)]):
        _draft(p, elic, n, title, refs, crits, pro)
    review = p.req.attach_review(p.prj)
    assert [f["kind"] for f in review["coverage"]["findings"]] == ["UNRESOLVED"]
    (rec,) = _mine(p, "record:request_resolution")
    assert rec.data["part"] == "S2.d" and rec.data["decision"] == "EXCLUDE" and rec.data["part_digest"] == P["S2.d"]["digest"]
    assert asked == [("ASK", {"type": "request_resolution", "id": rec.entity_id},
                      resolution_binds_digest(rec.data), "asmh-requirements")]
    p.req.attach_review(p.prj)                                                   # again: no second request
    assert len(_mine(p, "record:request_resolution")) == 1 and len(asked) == 1
    with p.store.read() as u:
        assert request_resolution_binds(ReadView(u), rec.entity_id) == {"artifact_digests": [asked[0][2]]}
    # the composed reader (B) says the owner's grant is current: the part is EXCLUDED_BY_OWNER, the review passes
    monkeypatch.setattr(cov, "RESOLUTION_CURRENT", lambda view, pid, rid: (rid == rec.entity_id, ""))
    review = p.req.attach_review(p.prj)
    assert review["coverage"]["verdict"] == "PASS"
    assert {r["id"]: r["status"] for r in review["coverage"]["parts"]}["S2.d"] == "EXCLUDED_BY_OWNER"
    monkeypatch.setattr(cov, "RESOLUTION_CURRENT", lambda view, pid, rid: (False, "granted by the operator"))
    assert p.req.attach_review(p.prj)["coverage"]["verdict"] == "FAIL"


def _spec_world(states, text=RUN37):
    """A project whose accepted request is `text` and whose requirements (reqs()) are in `states` (id -> state)."""
    pid, rid = "prj_X", "art_REQ"
    req = proj(rid, "RECORDED", {"project_id": pid, "text": text, "status": "ACCEPTED",
                                 "artifact_type": "PROJECT_REQUEST"})
    project = proj(pid, "REQUIREMENTS", {"project_id": pid, "request_ref": request_ref_of(req)})
    rs = [proj(r["id"], states.get(r["id"], "DRAFT"), {**{k: v for k, v in r.items() if k != "id"}, "project_id": pid})
          for r in reqs()]
    return View(project=[project], requirement=rs, **{"record:project_request": [req]}), pid


def test_run41_approving_a_subset_that_drops_request_parts_is_incomplete_although_the_drafts_cover_it():
    """Run 41: nine drafts covered the request; the operator approved two (install.sh, scope) and the project went
    to DESIGN. The specification gate is over the APPROVED set: what only open drafts carry is MISSING, and the
    finding names those drafts."""
    from asmh.req.api import approved_request_coverage_findings, request_coverage_findings
    view, pid = _spec_world({"req_A": "APPROVED", "req_D": "APPROVED", "req_B": "DRAFT", "req_C": "PROPOSED"})
    assert request_coverage_findings(view, pid) == []                  # the drafted set covers the request
    found = approved_request_coverage_findings(view, pid)
    assert found and all(f.startswith("MISSING: ") for f in found), found
    assert any("S3" in f and "only requirements not yet APPROVED carry it: req_B" in f for f in found), found
    assert any("S4" in f and "req_C" in f for f in found), found
    assert not any(f.split(":")[1].strip().startswith(("S1", "S2", "S5")) for f in found), found
    # approving the rest completes it; the same request with nothing approved is incomplete everywhere
    view, pid = _spec_world({r["id"]: "APPROVED" for r in reqs()})
    assert approved_request_coverage_findings(view, pid) == []
    view, pid = _spec_world({})
    assert len(approved_request_coverage_findings(view, pid)) >= len(request_parts(RUN37)) - 1


def test_a_part_dropped_from_the_approved_set_counts_once_the_owner_excludes_it(monkeypatch):
    entry = {"id": "conflict CON-1", "names": ["S3.a"], "status": "RESOLVED", "resolution": "EXCLUDE: later"}
    view, pid = _spec_world({"req_A": "APPROVED", "req_C": "APPROVED", "req_D": "APPROVED", "req_B": "DRAFT"})
    assert any("S3" in f for f in cov.approved_findings(view, pid))
    world, _, aid = _world(RUN37, entry, part_id="S3.a")
    view.by_type.update({k: v for k, v in world.by_type.items() if k not in ("project", "record:project_request")})
    view.by_type["record:elicitation_report"] = [proj("art_E", "RECORDED", {"project_id": pid, "report": {
        "conflicts": [{"id": "CON-1", "between": ["S3.a"], "status": "RESOLVED", "resolution": "EXCLUDE: later"}]}})]
    monkeypatch.setattr(cov, "RESOLUTION_CURRENT", OWNER_SAYS_CURRENT)
    assert not any("S3.a" in f for f in cov.approved_findings(view, pid)), cov.approved_findings(view, pid)


def test_approved_coverage_fails_closed_without_an_accepted_request_and_is_silent_when_the_pass_is_off(monkeypatch):
    view = View(project=[proj("prj_X", "REQUIREMENTS", {"project_id": "prj_X"})])
    (f,) = cov.approved_findings(view, "prj_X")
    assert f.startswith("UNRESOLVED: the project has no accepted request")
    monkeypatch.setattr(cov, "REQUEST_COVERAGE", False)
    assert cov.approved_findings(view, "prj_X") == [] and cov.approved_report(view, "prj_X") is None


def test_a_pending_successor_replaces_its_predecessor_in_the_judged_set_so_its_report_survives_q04():
    """B's FR-GT-05 composed test: v2's coverage report was made while v1 was still APPROVED, so Q04 (v1 ->
    SUPERSEDED) changed the set and v2's own SPEC approval went STALE. The judged set leaves out a version a live
    successor supersedes; the approved-set view keeps v1 until v2 itself is APPROVED."""
    from asmh.req.api import approved_request_coverage_findings

    def world(v1_state, v2_state):
        view, pid = _spec_world({r["id"]: "APPROVED" for r in reqs()})
        a = next(x for x in view.by_type["requirement"] if x.entity_id == "req_A")
        a.state = v1_state
        v2 = proj("req_A2", v2_state, {**a.data, "version": 2, "supersedes": "req_A"})
        view.by_type["requirement"].append(v2)
        return view, pid

    def readings(view, pid):
        return sorted((cov.requirement_reading(r) for r in cov.project_requirements(view, pid)), key=lambda x: x["id"])
    before_q04, pid = world("APPROVED", "APPROVED")
    after_q04, _ = world("SUPERSEDED", "APPROVED")
    assert readings(before_q04, pid) == readings(after_q04, pid)                 # Q04 leaves the judged set as it was
    assert [r["id"] for r in cov.project_requirements(before_q04, pid)].count("req_A") == 0
    pending, _ = world("APPROVED", "DRAFT")                                      # v2 only drafted
    assert "req_A" not in [r["id"] for r in cov.project_requirements(pending, pid)]
    assert approved_request_coverage_findings(pending, pid) == []                # the approved v1 still carries S1/S2
    gone, _ = world("APPROVED", "WITHDRAWN")                                     # a withdrawn successor replaces nothing
    assert "req_A" in [r["id"] for r in cov.project_requirements(gone, pid)]


def test_a_requirement_item_shows_only_the_request_parts_its_own_carriers_cite():
    """cp21 scale preflight (A): the full coverage report is on every requirement and lists every request part, so a
    12 KB request made each requirement item ~50 KB and the item cap cut its statement. The item keeps the report's
    verdict and findings but only the parts THIS requirement's criteria, prohibitions or target cite (a criterion
    with an id is cited by that id, not the requirement id: A's first patch matched neither)."""
    from asmh.context.task_context import requirement_view
    rs = reqs()
    for r in rs:
        r["acceptance_criteria"] = [{**c, "id": f"{r['id']}.AC{n}"} for n, c in enumerate(r["acceptance_criteria"], 1)]
    rep = coverage_report(RUN37, rs)
    assert rep["verdict"] == "PASS"
    shown = {}
    for r in rs:
        v = requirement_view({**r, "project_id": "prj_x", "review": {"verdict": "PASS", "coverage": rep}})
        c = v["review"]["coverage"]
        assert "project_id" not in v and "parts" not in c and "requirements" not in c
        assert c["verdict"] == "PASS" and c["request_digest"] == rep["request_digest"]
        assert c["parts_total"] == len(rep["parts"]) and c["parts_cited"]
        assert v["acceptance_criteria"] == r["acceptance_criteria"]                      # the requirement is whole
        shown[r["id"]] = {x["id"] for x in c["parts_cited"]}
        mine = set(cov.carrier_refs(r))
        assert all(mine & set(x["citing"]) for x in c["parts_cited"])
    # every part is shown on some requirement, and no requirement shows the whole report
    assert set().union(*shown.values()) == {x["id"] for x in rep["parts"]}
    assert all(len(s) < len(rep["parts"]) for s in shown.values())
    assert set(cov.carrier_refs(rs[3])) >= {"req_D.AC1", "req_D.PR1", "req_D.PR2", "req_D.PR3"}
    # data with no coverage report is shown as it is (frozen input thawed)
    assert requirement_view({"id": "req_Z", "statement": "s", "review": {"verdict": "PASS"}}) == \
        {"id": "req_Z", "statement": "s", "review": {"verdict": "PASS"}}
