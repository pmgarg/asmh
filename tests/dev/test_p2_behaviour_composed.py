"""S2.7.5 on the composed phase 2 plane (FR-DT-07; LLD C18.6; AT-FR-DT-07): what the verifier's black-box driver observed
of the candidate decides the behaviour a design states, and only that validates the criterion's link.

What the check trusts: the design's own obligation contract (the current compilation), and the exchange record the
controller's driver container writes next to the protected test; the candidate runs in another container and can only
answer. Who can write it: the verification controller alone (the attempt record is hash-chained and its writer checked).
Probed: a wrong order the test itself does not notice, a test that never drives the states, a design without
transitions, a prose sequence, an observation judged against an older contract, an observation altered in the store, and
the readings of the recorder that must stay UNKNOWN."""
from __future__ import annotations

import json

import pytest

from asmh.core.api import thaw
from asmh.verify import behaviour as B
from asmh.verify.service import DRIVER_BOOT
from tests.dev import test_integration_flow as IF
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_p2_lane_b_composed import OWNER, flow, p10  # noqa: F401
from tests.dev.test_verify_service import needs_grader

SERVER = '''
import http.server, json, sys, urllib.parse
sys.path.insert(0, "/ws")
from calc import add
NEXT = %(order)r
ORDERS = {}
class H(http.server.BaseHTTPRequestHandler):
    def answer(self, code, body):
        body = json.dumps(body).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        self.answer(200, {"result": add(int(q["a"][0]), int(q["b"][0]))})
    def do_POST(self):
        parts = self.path.strip("/").split("/")
        if len(parts) == 1:
            i = str(len(ORDERS) + 1); ORDERS[i] = 0
            return self.answer(201, {"id": i, "state": NEXT[0]})
        ORDERS[parts[1]] += 1
        self.answer(200, {"id": parts[1], "state": NEXT[ORDERS[parts[1]]]})
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
'''
RIGHT, WRONG = ["DRAFT", "SUBMITTED", "APPROVED"], ["DRAFT", "APPROVED", "SUBMITTED"]
# the test drives the whole life of an order and checks only that every step was accepted: the order is not its assertion
DRIVES = (b"import json, os, urllib.request\n\n\n"
          b"def _post(path):\n"
          b"    r = urllib.request.Request(os.environ['ASMH_TARGET'] + path, data=b'{}', method='POST')\n"
          b"    with urllib.request.urlopen(r, timeout=10) as x:\n        return json.load(x)\n\n\n"
          b"def test_an_order_is_accepted_at_every_step():\n"
          b"    o = _post('/orders')\n    assert o['id']\n"
          b"    assert _post('/orders/%s/submit' % o['id'])['state']\n"
          b"    assert _post('/orders/%s/approve' % o['id'])['state']\n")
LOOKS_ONLY = DRIVES.replace(b"    assert _post('/orders/%s/approve' % o['id'])['state']\n", b"")
MACHINE = {"kind": "STATE_MACHINE", "signature": {"states": RIGHT, "transitions": ["DRAFT -> SUBMITTED", "SUBMITTED -> APPROVED"]}}
STATES = {"expected": {"state_changes": ["DRAFT -> SUBMITTED -> APPROVED"]}, "sequence": ["an order is submitted, then approved"]}


def observed(f):
    return [t.get("behaviour") for a in f.rows("verification_attempt") for t in (a.get("tests") or {}).get("TO-ADD") or ()]


def verifies(f):
    """{obligation: the validation of its evidence's `verifies` link}. The plane's first design left a second obligation
    (TO-AC1-1-APPROVE) whose passing test states no behaviour: its link must stay unvalidated throughout."""
    ob = {r["id"]: r.get("obligation_id") for r in f.evidence.store(f.p.prj).all_evidence()}
    out = {ob[x["from"]["id"]]: x["validation"] for x in f.rows("trace_link") if x["edge"] == "verifies"}
    assert out.pop("TO-AC1-1-APPROVE")["status"] == "PROPOSED"
    return out


def gap_tasks(f):
    return [(t.data["kind"], r["role"], r["gap"]) for t in f.p.listing("task") for r in t.data.get("reason") or ()
            if r.get("type") == "TRACE_GAP"]


def confirm(f):
    f.worker("phase2")
    (rev,) = [a for a in f.reviews("design_mapping") if a.data["subject"]["id"] == f.design]
    f.p.grant(rev.entity_id, IF.REVIEWER)
    return f.worker("phase2")


@needs_grader
def test_a_seeded_wrong_transition_order_is_caught_from_what_the_verifier_observed(flow):  # noqa: F811
    f = flow(extra={"server.py": SERVER % {"order": WRONG}}, bb_test=DRIVES, contract=STATES, interface=MACHINE)
    (a,) = f.verify()
    assert f.p.state("task", f.task) != "SUCCEEDED", a
    (b,) = observed(f)
    assert b["checks"]["TRANSITION_SEQUENCE"]["verdict"] == "FAIL" and "'APPROVED', 'SUBMITTED'" in b["checks"][
        "TRANSITION_SEQUENCE"]["why"], b
    assert [r["result"]["outcome"] for r in f.evidence.store(f.p.prj).all_evidence()
            if r.get("obligation_id") == "TO-ADD"] == ["FAIL"]


@needs_grader
def test_the_right_order_validates_the_link_and_an_older_or_altered_observation_does_not(flow):  # noqa: F811
    f = flow(extra={"server.py": SERVER % {"order": RIGHT}}, bb_test=DRIVES, contract=STATES, interface=MACHINE)
    assert f.verify()[0]["action"] == "T12"
    f.merge()
    confirm(f)
    assert verifies(f)["TO-ADD"]["status"] == "VALIDATED" and p10(f) == [] and gap_tasks(f) == []
    trace = f.p.cp.phase2.trace
    ev = next(r for r in f.evidence.store(f.p.prj).all_evidence() if r.get("obligation_id") == "TO-ADD")
    contract = f.comp["test_obligations"][0]["contract"]
    assert trace._behaviour(f.p.prj, ev, contract) == "PASS"
    other = {**contract, "expected": {"state_changes": ["DRAFT -> APPROVED"]}}            # the design moved on
    assert trace._behaviour(f.p.prj, ev, other) == "UNKNOWN"
    assert trace._behaviour(f.p.prj, ev, None) == "UNKNOWN"
    assert trace._behaviour(f.p.prj, {**ev, "id": "evd_" + "0" * 26}, contract) == "UNKNOWN"         # no attempt lists it
    # somebody else writes a further version of the attempt that says PASS: its history no longer holds
    (att,) = [x for x in f.p.listing("record:verification_attempt") if ev["id"] in (x.data.get("evidence_ids") or {}).values()]
    f.p.eng.put_record("verification_attempt", att.entity_id, {**thaw(att.data), "altered": True}, project_id=f.p.prj,
                       actor=IF.SVC, idempotency_key="alter", expected_version=att.version)
    assert trace._behaviour(f.p.prj, ev, contract) == "UNKNOWN"


@needs_grader
@pytest.mark.parametrize("case", ["never_driven", "no_transitions"])
def test_a_passing_test_that_shows_no_behaviour_leaves_a_gap_with_its_owner(flow, case):  # noqa: F811
    f = flow(extra={"server.py": SERVER % {"order": RIGHT}}, interface=MACHINE,
             **({"bb_test": LOOKS_ONLY, "contract": STATES} if case == "never_driven" else
                {"bb_test": DRIVES, "contract": {"expected": {}, "sequence": ["submit it", "approve it"]}}))
    assert f.verify()[0]["action"] == "T12"                    # its own assertions held
    f.merge()
    confirm(f)
    assert verifies(f)["TO-ADD"]["status"] == "PROPOSED"
    assert p10(f), "structural evidence alone validated a state machine criterion"
    kind, role = ("PLANNING", "VERIFICATION_JOB") if case == "never_driven" else ("DESIGN", "DESIGN")
    got = gap_tasks(f)
    assert [g[:2] for g in got] == [(kind, role)] and "TRANSITION_SEQUENCE" in got[0][2], got
    f.worker("phase2")
    assert len(gap_tasks(f)) == 1                              # once


# ------------------------------------------------------------------------------------------------ the readings
def x(n, path, state=None, *, status=200, i="1", method="POST", ms=5.0, test="t"):
    return {"n": n, "test": test, "method": method, "path": path, "status": status, "start_ms": float(n), "ms": ms, "whole": True,
            "body": None if state is None else {"id": i, "state": state}}


@pytest.mark.parametrize("exchanges,verdict", [
    (None, "UNKNOWN"), ([], "UNKNOWN"),
    ([x(0, "/o", "DRAFT"), x(1, "/o/1", "SUBMITTED"), x(2, "/o/1", "APPROVED")], "PASS"),
    ([x(0, "/o", "DRAFT"), x(1, "/o/1", "APPROVED"), x(2, "/o/1", "SUBMITTED")], "FAIL"),
    ([x(0, "/o", "DRAFT"), x(1, "/o/1", "APPROVED")], "UNKNOWN"),                                   # a state was skipped
    ([x(0, "/o", "DRAFT"), x(1, "/o/1", "SUBMITTED"), x(2, "/o/1", "APPROVED", status=409)], "UNKNOWN"),  # refused
    ([x(0, "/o", "DRAFT", i="1"), x(1, "/o/2", "SUBMITTED", i="2"), x(2, "/o/3", "APPROVED", i="3")], "UNKNOWN"),
    ([x(0, "/o", "DRAFT", test="a"), x(1, "/o/1", "SUBMITTED", test="b"), x(2, "/o/1", "APPROVED", test="c")], "UNKNOWN"),
])
def test_transitions_are_read_per_entity_and_test(exchanges, verdict):
    got = B.judge({"expected": {"state_changes": ["DRAFT -> SUBMITTED -> APPROVED"]}}, exchanges)
    assert got["checks"]["TRANSITION_SEQUENCE"]["verdict"] == verdict, got


def test_messages_and_time_limits():
    c = {"sequence": ["POST /o -> 201", "POST /o/{id}/pay -> 200"], "timing": {"max_ms": 100}, "expected": {}}
    ok = [x(0, "/o", status=201), x(1, "/o/1/pay")]
    v = lambda ex: {k: r["verdict"] for k, r in B.judge(c, ex)["checks"].items()}                      # noqa: E731
    assert v(ok) == {"MESSAGE_SEQUENCE": "PASS", "TIMING_BOUND": "PASS"}
    assert v([x(0, "/o", status=201), x(1, "/o/1/pay", status=500)])["MESSAGE_SEQUENCE"] == "FAIL"
    assert v([x(0, "/o/1/pay"), x(1, "/o", status=201)])["MESSAGE_SEQUENCE"] == "UNKNOWN"          # the test never sent it so
    assert v([x(0, "/o", status=201, ms=900.0), x(1, "/o/1/pay", ms=101.0)])["TIMING_BOUND"] == "FAIL"
    assert v([x(0, "/o", status=201, ms=900.0), x(1, "/o/1/pay")])["TIMING_BOUND"] == "PASS"       # the limit is the last step's
    assert v([x(0, "/o", status=201)])["TIMING_BOUND"] == "UNKNOWN"
    slow = [*ok, x(2, "/o/1/pay", status=500, ms=900.0)]                                            # a slow refusal is a slow answer
    assert v(slow)["TIMING_BOUND"] == "FAIL" and v([slow[0], slow[2]])["TIMING_BOUND"] == "UNKNOWN"
    assert B.judge({"sequence": ["pay the order", "ship it"], "expected": {}}, ok) is None         # prose states no order


@pytest.mark.parametrize("text", [None, "", "{", "[]", json.dumps({"format": "asmh-exchanges/1", "complete": False, "exchanges": []}),
                                  json.dumps({"format": "asmh-exchanges/1", "complete": True, "exchanges": [{"n": 3}]})])
def test_a_missing_or_partial_record_is_no_observation(text):
    assert B.read_record(text) is None


def test_the_recorder_joins_only_the_known_boot_program():
    assert B.observing_boot(DRIVER_BOOT).count("_asmh_write()") == 2
    with pytest.raises(ValueError):
        B.observing_boot(DRIVER_BOOT + "pass\n")


def test_the_design_compiler_states_only_what_is_certain():
    crit = {"given": "an order in DRAFT", "when": "a manager approves it", "then": "it is APPROVED within 2 seconds"}
    assert B.stated(crit, [MACHINE]) == {"state_changes": ["DRAFT -> SUBMITTED -> APPROVED"], "max_ms": 2000}
    assert B.stated({**crit, "given": "an order"}, [MACHINE]) == {"max_ms": 2000}
    two = {"kind": "STATE_MACHINE", "signature": {"transitions": ["DRAFT -> A", "DRAFT -> B", "A -> APPROVED", "B -> APPROVED"]}}
    assert "state_changes" not in B.stated(crit, [two])                                             # two shortest paths
    assert B.stated({**crit, "then": "it is APPROVED"}, []) == {}


# ------------------------------------------------------------------------------------------------ bounded gap work
def _end_all(f):
    """The open gap tasks end without a change of the product (the stage tasks the flow drove stay open: not theirs)."""
    for t in f.p.listing("task"):
        if t.state == "PENDING":
            f.p.fire("task", t.entity_id, "T18", IF.SVC)


def _resubmit(f, note):
    """The design again, with the same gap and another digest."""
    with f.p.store.read() as u:
        cur = u.projections.get("record:design_compilation", f.design)
    comp = {**f.comp, "test_obligations": [dict(o, scenario_step=note) for o in f.comp["test_obligations"]]}
    IF.manual_design(f.p, comp, rid=f.design, version=cur.version, review=False)


def _escalations(f):
    return [a for a in f.p.listing("approval") if a.data["kind"] == "ESCALATION" and a.state == "REQUESTED"]


@needs_grader
def test_gap_rework_is_bounded_and_ends_as_the_owners_question(flow):  # noqa: F811
    """TRUST: the controller's own record:trace_gap (project, role, criteria, design and tree at the time) and the plane's
    WaitBounds; an agent writes neither. Probed: an open task, a design submitted again with another digest and the same
    gap, an owner's grant before and after the release of the hold, a gap whose task changed nothing, a denial."""
    f = flow(extra={"server.py": SERVER % {"order": RIGHT}}, interface=MACHINE, bb_test=DRIVES,
             contract={"expected": {}, "sequence": ["submit it", "approve it"]})
    assert f.verify()[0]["action"] == "T12"
    f.merge()
    confirm(f)
    hold = lambda: bool(f.p.proj("project", f.p.prj).data.get("on_hold"))                                # noqa: E731
    assert len(gap_tasks(f)) == 1 and not _escalations(f)
    (d,) = thaw(f.rows("trace_gap")[0]["adaptation"])["decisions"]                # FR-AC-08: the decision it asks to adapt
    assert d["interfaces"] == [i["id"] for i in f.comp["interfaces"]] and not d["root"]
    _resubmit(f, "first")                                                        # its task is open: nothing more
    f.worker("phase2")
    assert len(gap_tasks(f)) == 1
    _end_all(f)
    f.worker("phase2")
    assert len(gap_tasks(f)) == 2 and not _escalations(f)                        # the design changed: the second round
    _end_all(f)
    for n in range(4):                                                           # it is spent, however often it is submitted
        _resubmit(f, f"again {n}")
        f.worker("phase2")
    assert len(gap_tasks(f)) == 2 and hold()
    (ask,) = _escalations(f)
    assert "TRANSITION_SEQUENCE" in next(w["escalation"]["reason"] for w in f.rows("persistent_wait") if w["key"] == "trace-gap:DESIGN")
    f.p.grant(ask.entity_id, OWNER)
    f.worker("phase2")
    assert len(gap_tasks(f)) == 2                                                # granted, not released
    f.p.cp.lifecycle.release_hold(f.p.prj, actor=IF.SVC, expected_version=f.p.proj("project", f.p.prj).version)
    f.worker("phase2")
    assert len(gap_tasks(f)) == 3                                                # one more bounded round
    _end_all(f)                                                                  # and this one changes nothing at all
    f.worker("phase2")
    (ask,) = _escalations(f)
    assert len(gap_tasks(f)) == 3 and hold()
    f.p.approvals.deny(ask.entity_id, OWNER)
    f.p.cp.lifecycle.release_hold(f.p.prj, actor=IF.SVC, expected_version=f.p.proj("project", f.p.prj).version)
    f.worker("phase2")
    assert len(gap_tasks(f)) == 3 and not _escalations(f)                        # denied: it stays held
    assert sorted(g["attempt"] for g in f.rows("trace_gap")) == [1, 2, 3]


# ------------------------------------------------------------------------------------------------ review 3: F1, F4, F5
PATH3 = {"expected": {"state_changes": ["DRAFT -> SUBMITTED -> APPROVED"]}}
THREE = ["DRAFT", "SUBMITTED", "APPROVED"]


def row(n, method, path, body, status=200, **more):
    return {"n": n, "test": "t", "method": method, "path": path, "status": status, "start_ms": n * 10.0, "ms": 5.0, "whole": True, "body": body, **more}


@pytest.mark.parametrize("exchanges,verdict", [
    # three orders of one answer, whatever their id field is called, and three creations
    ([row(0, "GET", "/orders", [{"order_id": n, "status": s} for n, s in enumerate(THREE)])], "UNKNOWN"),
    ([row(0, "GET", "/orders", [{"number": n, "status": s} for n, s in enumerate(THREE)])], "UNKNOWN"),
    ([row(n, "POST", "/orders", {"order_id": n, "status": s}, 201) for n, s in enumerate(THREE)], "UNKNOWN"),
    ([row(n, "POST", "/orders", {"status": s}, 201) for n, s in enumerate(THREE)], "UNKNOWN"),
    ([row(n, "POST", "/orders", {"customer_id": 7, "status": s}, 201) for n, s in enumerate(THREE)], "UNKNOWN"),
    ([row(n, "GET", "/orders/next", {"number_id": n, "status": s}) for n, s in enumerate(THREE)], "UNKNOWN"),
    ([row(0, "GET", "/workflow", {"steps": [{"state": s} for s in THREE]})], "UNKNOWN"),
    # one order's whole history in one answer: the states were told, not seen
    ([row(0, "GET", "/orders/1", {"id": 1, "history": [{"id": 1, "state": s} for s in THREE]})], "UNKNOWN"),
    # an order, an invoice and a parcel that happen to share the number 1
    ([row(n, "POST", p, {"id": 1, "status": s}, 201) for n, (p, s) in enumerate(zip(("/orders", "/invoices", "/parcels"), THREE))],
     "UNKNOWN"),
    # what does show a transition: the order's own id field, an id its path names, one resource read again
    ([row(0, "POST", "/orders", {"order_id": 4, "status": "DRAFT"}, 201), row(1, "POST", "/orders/4/submit", {"orderId": 4, "status": "SUBMITTED"}),
      row(2, "GET", "/orders", [{"order_id": 3, "status": "DRAFT"}, {"order_id": 4, "status": "APPROVED"}])], "PASS"),
    ([row(0, "POST", "/orders", {"id": "a", "status": "DRAFT"}, 201), row(1, "POST", "/orders/a/submit", {"status": "SUBMITTED"}),
      row(2, "GET", "/orders/a", {"status": "APPROVED"})], "PASS"),
    ([row(n, "GET", "/door", {"state": s}) for n, s in enumerate(THREE)], "PASS"),
    # review 4, CV1: things of several kinds with one id, read from lists, created with 200, wrapped, or below several parents
    ([row(n, "GET", p, [{"id": 1, "state": s}]) for n, (p, s) in enumerate(zip(("/orders", "/invoices", "/parcels"), THREE))], "UNKNOWN"),
    ([row(n, "POST", p, {"id": 1, "state": s}) for n, (p, s) in enumerate(zip(("/orders", "/invoices", "/parcels"), THREE))], "UNKNOWN"),
    ([row(n, "GET", "/all", {k: [{"id": 1, "state": s}]}) for n, (k, s) in enumerate(zip(("orders", "invoices", "parcels"), THREE))], "UNKNOWN"),
    ([row(n, "GET", f"/orders/{n}", {"id": n, "lines": [{"id": 1, "state": s}]}) for n, s in enumerate(THREE)], "UNKNOWN"),
    ([row(0, "POST", "/orders", {"id": 1, "state": "DRAFT"}, 201), row(1, "POST", "/orders/1/invoices", {"id": 1, "state": "SUBMITTED"}),
      row(2, "GET", "/orders/1", {"id": 1, "state": "APPROVED"})], "UNKNOWN"),
    ([row(0, "GET", "/orders/1", {"id": 1, "state": "DRAFT"}), row(1, "GET", "/orders/1/next", {"id": 1, "state": "SUBMITTED"}),
      row(2, "GET", "/orders/1/next", {"id": 1, "state": "APPROVED"})], "UNKNOWN"),
    # things whose own id is not known as one: numbers below a customer, whatever is the latest
    ([row(9, "POST", "/customers", {"id": 7, "status": "active"}, 201)]
     + [row(n, "POST", "/customers/7/orders", {"number": f"A{n}", "status": s}) for n, s in enumerate(THREE)], "UNKNOWN"),
    *[([row(n, "GET", "/orders/latest", {k: f"A{n}", "state": s}) for n, s in enumerate(THREE)], "UNKNOWN") for k in ("number", "key", "code")],
    # another field of the same thing, and another thing after the first one was deleted
    ([row(n, "GET", "/orders/1", {"id": 1, f: s}) for n, (f, s) in enumerate(zip(("state", "payment_status", "state"), THREE))], "UNKNOWN"),
    ([row(0, "POST", "/orders", {"id": 1, "state": "DRAFT"}, 201), row(1, "DELETE", "/orders/1", None, 204),
      row(2, "POST", "/orders", {"id": 1, "state": "SUBMITTED"}, 201), row(3, "GET", "/orders/1", {"id": 1, "state": "APPROVED"})], "UNKNOWN"),
    # and what stays seen: envelopes, a collection below its parent, a state resource, an answer with a new time
    ([row(0, "POST", "/v1/orders", {"data": {"id": 1, "state": "DRAFT"}}, 201), row(1, "PATCH", "/v1/orders/1", {"order": {"id": 1, "state": "SUBMITTED"}}),
      row(2, "GET", "/v1/orders", {"orders": [{"id": 1, "state": "APPROVED"}, {"id": 2, "state": "DRAFT"}]})], "PASS"),
    ([row(0, "POST", "/customers/7/orders", {"id": 1, "state": "DRAFT"}, 201), row(1, "POST", "/customers/7/orders/1/submit", {"id": 1, "state": "SUBMITTED"}),
      row(2, "GET", "/customers/7", {"id": 7, "orders": [{"id": 1, "state": "APPROVED"}]})], "PASS"),
    ([row(n, "GET", "/orders/1/status", {"status": s, "updated_at": n}) for n, s in enumerate(THREE)], "PASS"),
])
def test_a_transition_is_seen_only_on_one_known_thing_in_two_answers(exchanges, verdict):
    got = B.judge(PATH3, exchanges)
    assert got["checks"]["TRANSITION_SEQUENCE"]["verdict"] == verdict, got


def test_a_limit_needs_its_message_and_a_step_without_a_status_needs_a_success():
    v = lambda c, ex, wire=None: {k: r["verdict"] for k, r in B.judge(c, ex, wire)["checks"].items()}          # noqa: E731
    health = [row(0, "GET", "/health", {"ok": True})]
    assert v({"timing": {"max_ms": 200}}, health) == {"TIMING_BOUND": "UNKNOWN"}
    assert v({"timing": {"max_ms": 200}, "sequence": ["SEND A -> B", "SEND C -> D"]}, health, [])["TIMING_BOUND"] == "UNKNOWN"
    two = {"timing": {"max_ms": 200}, "sequence": ["POST /a", "GET /b"]}
    assert v(two, [row(0, "POST", "/a", {}), row(1, "GET", "/b", {}, 500)]) == {"MESSAGE_SEQUENCE": "UNKNOWN", "TIMING_BOUND": "UNKNOWN"}
    assert v(two, [row(0, "POST", "/a", {}), row(1, "GET", "/b", {})]) == {"MESSAGE_SEQUENCE": "PASS", "TIMING_BOUND": "PASS"}
    refused = {"timing": {"max_ms": 200}, "sequence": ["POST /a", "GET /b -> 404"]}
    assert v(refused, [row(0, "POST", "/a", {}), row(1, "GET", "/b", {}, 404)]) == {"MESSAGE_SEQUENCE": "PASS", "TIMING_BOUND": "PASS"}


EMPTY = row(0, "GET", "/ledger", [])
FLOW = {"sequence": ["FLOW POST /orders#amount -> GET /ledger#total"], "expected": {}}


@pytest.mark.parametrize("exchanges,verdict", [
    ([EMPTY, row(1, "POST", "/orders", {"id": 1}, 201, sent={"amount": 41.5}), row(2, "GET", "/ledger", {"rows": [{"total": 41.5}]})], "PASS"),
    ([EMPTY, row(1, "POST", "/orders", {"amount": 41.5}, 201), row(2, "GET", "/ledger", [{"total": 41.5}])], "PASS"),            # answered
    ([EMPTY, row(1, "POST", "/orders", {}, 201, sent={"amount": 41.5}), row(2, "GET", "/ledger", [{"total": 40.5}])], "UNKNOWN"),  # changed
    ([EMPTY, row(1, "POST", "/orders", {}, 201, sent={"amount": 41.5}), row(2, "GET", "/ledger", [{"other": 41.5}])], "UNKNOWN"),
    ([row(0, "POST", "/orders", {}, 201, sent={"amount": 41.5}), row(1, "GET", "/ledger", [{"total": 41.5}])], "UNKNOWN"),  # a seeded row?
    ([row(0, "GET", "/ledger", {}, 500), row(1, "POST", "/orders", {}, 201, sent={"amount": 41.5}),
      row(2, "GET", "/ledger", [{"total": 41.5}])], "UNKNOWN"),                                                       # no reading
    ([row(0, "GET", "/ledger", [{"total": 41.5}]), row(1, "POST", "/orders", {}, 201, sent={"amount": 41.5})], "UNKNOWN"),
    ([row(0, "GET", "/ledger", [{"total": 41.5}]), row(1, "POST", "/orders", {}, 201, sent={"amount": 41.5}),
      row(2, "GET", "/ledger", [{"total": 41.5}])], "UNKNOWN"),                                                       # it was there before
    ([EMPTY, row(1, "POST", "/orders", {}, 400, sent={"amount": 41.5}), row(2, "GET", "/ledger", [{"total": 41.5}])], "UNKNOWN"),  # refused
    ([EMPTY, row(1, "POST", "/orders", {}, 201, sent={"amount": True}), row(2, "GET", "/ledger", [{"total": True}])], "UNKNOWN"),
])
def test_a_data_flow_is_what_was_given_read_back_later(exchanges, verdict):
    assert B.judge(FLOW, exchanges)["checks"]["DATA_FLOW_ASSERTION"]["verdict"] == verdict


def test_a_404_before_shows_the_value_absent_only_at_the_very_path_read_later():
    c = {"sequence": ["FLOW PUT /items/{id}#price -> GET /items/{id}/price#price"], "expected": {}}
    v = lambda first, then: B.judge(c, [row(0, "GET", f"/items/{first}/price", {}, 404), row(1, "PUT", "/items/7", {}, 200, sent={"price": 9}),  # noqa: E731
                                        row(2, "GET", f"/items/{then}/price", {"price": 9})])["checks"]["DATA_FLOW_ASSERTION"]["verdict"]
    assert v(7, 7) == "PASS" and v(8, 7) == "UNKNOWN"


def test_messages_in_order_are_about_the_same_thing():
    """Review 4, CV6 (a): order 1 paid and order 2 shipped is no order paid and then shipped."""
    v = lambda seq, *ex: B.judge({"sequence": seq, "expected": {}}, list(ex))["checks"]["MESSAGE_SEQUENCE"]["verdict"]     # noqa: E731
    two = ["POST /orders/{id}/pay", "POST /orders/{id}/ship"]
    pay, ship = (lambda n, i: row(n, "POST", f"/orders/{i}/pay", {})), (lambda n, i, st=200: row(n, "POST", f"/orders/{i}/ship", {}, st))
    assert v(two, pay(0, 1), ship(1, 2)) == "UNKNOWN" and v(two, pay(0, 1), ship(1, 1)) == "PASS"
    assert v(two, pay(0, 1), pay(1, 2), ship(2, 2)) == "PASS"                                    # interleaved things
    stated = ["POST /orders/{id}/pay -> 200", "POST /orders/{id}/ship -> 200"]
    assert v(stated, pay(0, 1), ship(1, 1, 409)) == "FAIL" and v(stated, pay(0, 1), ship(1, 2, 409)) == "UNKNOWN"
    assert v(["POST /orders/{id}/pay", "POST /orders/{order}/ship"], pay(0, 1), ship(1, 2)) == "UNKNOWN"     # one collection, one place
    assert v(["POST /orders/{oid}/pay", "GET /bills/{oid}"], pay(0, 1), row(1, "GET", "/bills/2", {})) == "UNKNOWN"
    made = ["POST /orders -> 201", "POST /orders/{id}/pay"]
    new = lambda n, body: row(n, "POST", "/orders", body, 201)                                   # noqa: E731
    assert v(made, new(0, {"id": 7}), pay(1, 7)) == "PASS" and v(made, new(0, {"data": {"order_id": "7"}}), pay(1, 7)) == "PASS"
    assert v(made, new(0, {"id": 7}), pay(1, 1)) == "UNKNOWN" and v(made, new(0, {"customer_id": 1}), pay(1, 1)) == "PASS"
    assert v(made, new(0, None), pay(1, 7)) == "PASS"                                            # one create, one thing after it
    assert v(made, new(0, None), new(1, None), pay(2, 7)) == "UNKNOWN" and v(made, pay(0, 7), new(1, None), pay(2, 7)) == "UNKNOWN"


def test_a_conversation_about_two_subjects_shows_no_order_and_no_transition():
    c = {"sequence": ["SEND ATTACH -> ACCEPT", "SEND DETACH -> RELEASED"], "expected": {"state_changes": ["OFF -> ON -> OFF"]}}
    talk = lambda *said: [{"n": n, "test": "t", "conn": 1, "way": w, "text": t + "\n"} for n, (w, t) in enumerate(said)]   # noqa: E731
    v = lambda c, *said: {k: r["verdict"] for k, r in B.judge(c, [], talk(*said))["checks"].items()}                       # noqa: E731
    both = lambda x: {"TRANSITION_SEQUENCE": x, "MESSAGE_SEQUENCE": x}                                                    # noqa: E731
    js = lambda t, i: json.dumps({"type": t, "ue_id": i, "seq": len(t)})                                                # noqa: E731
    for a, b in ((("ATTACH ue1", "DETACH ue1"), "PASS"), (("ATTACH ue1", "DETACH ue2"), "UNKNOWN"), (("ATTACH", "DETACH"), "PASS"),
                 ((js("ATTACH", 1), js("DETACH", 1)), "PASS"), ((js("ATTACH", 1), js("DETACH", 2)), "UNKNOWN")):
        assert v(c, ("S", a[0]), ("R", "ACCEPT"), ("S", a[1]), ("R", "RELEASED")) == both(b), a
    named = {"sequence": ["SEND HELLO v1 -> OK", "SEND ATTACH -> ACCEPT"], "expected": {}}
    assert v(named, ("S", "HELLO v1"), ("R", "OK"), ("S", "ATTACH ue1"), ("R", "ACCEPT")) == {"MESSAGE_SEQUENCE": "PASS"}


def test_overlapping_requests_are_judged_round_by_round():
    c = {"sequence": ["CONCURRENT 2 POST /seats/{id}/book -> 1x201 1x409"], "expected": {}}
    pair = lambda k, st, gap=1.0: [{**row(0, "POST", f"/seats/{k}/book", {}, s), "start_ms": k * 100 + n * gap}             # noqa: E731
                                   for n, s in enumerate(st)]
    rounds = lambda *rs: [dict(x, n=n) for n, x in enumerate(x for r in rs for x in r)]                                # noqa: E731
    v = lambda ex: B.judge(c, ex)["checks"]["INTERLEAVING"]["verdict"]                                               # noqa: E731
    good = [pair(k, (201, 409)) for k in range(B.MIN_ROUNDS)]
    assert v(rounds(*good)) == "PASS" and v(rounds(*good[1:])) == "UNKNOWN"
    assert v(rounds(*good, pair(9, (201, 201)))) == "FAIL"                                       # one seat sold twice
    assert v(rounds(*(pair(k, (201, 409), gap=50.0) for k in range(9)))) == "UNKNOWN"            # one after the other
    assert v(rounds(*(pair(k, (201,)) for k in range(9)))) == "UNKNOWN"
    # review 4, CV6 (c): a request without an answer, a round of another size, one that did not overlap
    lost = pair(9, (201, 409))
    lost[1].update(status=None, ms=None)
    assert v(rounds(*good, lost)) == "FAIL"
    assert v(rounds(*good, pair(9, (201, 409, 409)))) == v(rounds(*good, pair(9, (201,)))) == "UNKNOWN"
    assert v(rounds(*good, pair(9, (201, 409), gap=50.0))) == "PASS" and v(rounds(*good, pair(9, (201, 201), gap=50.0))) == "UNKNOWN"
    blind = pair(9, (201, 201))
    blind[1]["ms"] = None
    assert v(rounds(*good, blind)) == "UNKNOWN"
    assert B.judge({"sequence": ["CONCURRENT 2 POST /x -> 1x201"], "expected": {}}, []) is None       # the answers do not add up


def test_the_kind_of_a_criterion_comes_from_the_design_and_a_plain_pass_does_not_prove_it():
    from asmh.sched.phase2_design import unstated_behaviour
    from asmh.sched.phase2_trace import behaviour_kinds
    from asmh.thread.trace_behaviour import assess
    ifs = [{"id": "IF-A", "kind": "API_OPERATION", "realises": ["R.1", "R.2"], "signature": {"operation": "POST /orders"}},
           {"id": "IF-B", "kind": "API_OPERATION", "realises": ["R.1"], "signature": {"operation": "GET /ledger"}}]
    flow_ = {"event": "order.paid", "producer": "IF-A", "consumer": "IF-B"}
    comp = lambda seq, *flows: {"interfaces": ifs, "data_flows": list(flows), "test_obligations": [               # noqa: E731
        {"id": "TO-1", "tier": 2, "criteria": ["R.1", "R.2"], "interfaces": ["IF-A"], "contract": {"sequence": seq}}]}
    kinds, obls = behaviour_kinds(comp(["pay it"], flow_))
    assert kinds == {"R.1": "DATA_FLOW"} and len(unstated_behaviour(comp(["pay it"], flow_))) == 1
    seen = [{"obligation": "TO-1", "kind": "TEST", "verdict": "PASS", "observed_by": "asmh-verification-controller",
             "artifact_versions": {"E": "1"}, "release": None}]
    got = assess(kinds["R.1"], obls["R.1"], seen, artifact_versions={"E": "1"}, release=None)
    assert got["behavioural"] == "NOT_ASSESSED" and got["gap"]["role"] == "DESIGN"
    stated = comp(FLOW["sequence"], flow_)
    assert behaviour_kinds(stated)[0]["R.1"] == "DATA_FLOW" and unstated_behaviour(stated) == []
    assert behaviour_kinds(comp([], flow_, {**flow_, "event": "order.sent"}))[0]["R.1"] == "CROSS_COMPONENT_INVARIANT"
    assert behaviour_kinds(comp(["CONCURRENT 2 POST /orders -> 1x201 1x409"]))[0] == {"R.1": "CONCURRENCY", "R.2": "CONCURRENCY"}
    say = {"sequence": ["FLOW POST /orders#a -> GET /ledger#b", "FLOW POST /orders#a -> GET /elsewhere#b", "pay it"]}
    assert B.submitted_steps(say, ifs) == say["sequence"][:1]                                    # only operations of the design


def test_a_concurrency_text_is_routed_only_with_the_overlap_stated():
    from asmh.verify.capabilities import register_limit
    texts = {"R.1": {"given": "a free seat", "when": "two concurrent bookings arrive", "then": "one is refused with 409"}}
    ob = lambda *seq: {"id": "TO-1", "level": "INTEGRATION", "criteria": ["R.1"], "contract": {"sequence": list(seq)}}       # noqa: E731
    step = "CONCURRENT 2 POST /seats/{id}/book -> 1x201 1x409"
    limit = lambda o, route="BLACK_BOX_TEST", phase=2: register_limit(o, {"interfaces": []}, route, criteria_texts=texts, phase=phase)  # noqa: E731
    assert limit(ob(step)) is None
    assert "CONCURRENT <n>" in limit(ob("book it twice")) and "concurrency harness" in limit(ob(step), phase=1)
    assert "concurrency harness" in limit(ob(step), route="IN_PROCESS_TEST")


CONCURRENT_SERVER = '''
import http.server, json, threading, time
SEATS, LOCK = {}, threading.Lock()
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        seat = self.path.split("/")[2]
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        time.sleep(0.05)
        with LOCK:
            code = 409 if seat in SEATS else 201
            SEATS.setdefault(seat, body["who"])
        self.out(code, {"seat": seat})
    def do_GET(self):
        self.out(200, {"holder": SEATS.get(self.path.split("/")[2])})
    def out(self, code, body):
        body = json.dumps(body).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
'''


def test_the_recorder_sees_threads_and_what_was_sent(tmp_path):
    """The real recorder in a driver-like process, against a real server: rounds sent from two threads, a value read back."""
    import http.server
    import os
    import subprocess
    import sys
    import threading
    ns: dict = {}
    exec(CONCURRENT_SERVER, ns)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ns["H"])
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    drive = '''
import threading, urllib.error, urllib.request
base = "http://127.0.0.1:%s" % _os.environ["ASMH_TARGET_PORT"]
def book(seat, who):
    r = urllib.request.Request(base + "/seats/%s/book" % seat, data=_json.dumps({"who": who}).encode(), method="POST")
    try:
        urllib.request.urlopen(r).read()
    except urllib.error.HTTPError as e:
        e.read()
for n in range(6):
    urllib.request.urlopen(base + "/seats/%d/holder" % n).read()
    ts = [threading.Thread(target=book, args=(n, "%s%d" % (w, n))) for w in "ab"]
    [t.start() for t in ts]; [t.join() for t in ts]
for n in range(6):
    urllib.request.urlopen(base + "/seats/%d/holder" % n).read()
_asmh_write()
'''
    out = tmp_path / "observed.json"
    env = {**os.environ, "ASMH_TARGET_HOST": "127.0.0.1", "ASMH_TARGET_PORT": str(srv.server_port)}
    r = subprocess.run([sys.executable, "-c", B.RECORDER.replace("/out/observed.json", str(out)) + drive], env=env, capture_output=True, text=True)
    srv.shutdown()
    assert r.returncode == 0, r.stderr
    seen = B.read_record(out.read_text())
    got = B.judge({"sequence": ["CONCURRENT 2 POST /seats/{id}/book -> 1x201 1x409", "FLOW POST /seats/{id}/book#who -> GET /seats/{id}/holder#holder"],
                   "expected": {}}, seen)
    assert {k: c["verdict"] for k, c in got["checks"].items()} == {"INTERLEAVING": "PASS", "DATA_FLOW_ASSERTION": "PASS"}, got


ONE = {"expected": {"state_changes": ["DRAFT -> SUBMITTED"]}}


def _get(n, path, body):
    return row(n, "GET", path, body)


@pytest.mark.parametrize("exchanges,verdict", [
    # review of the fixes, FV1: what a query chose, whatever is the latest, and a thing that was made again
    ([_get(0, "/lines?order=5", [{"id": 1, "state": "DRAFT"}]), _get(1, "/lines?order=6", [{"id": 1, "state": "SUBMITTED"}])], "UNKNOWN"),
    ([_get(0, "/lines?order=5", [{"id": 1, "state": "DRAFT"}]), _get(1, "/lines?order=5&page=1", [{"id": 1, "state": "SUBMITTED"}])], "PASS"),
    ([_get(0, "/orders/7", {"id": 7, "state": "DRAFT"}), _get(1, "/orders?customer=3", [{"id": 7, "state": "SUBMITTED"}])], "PASS"),
    ([row(0, "POST", "/orders", {"id": 7}, 201), _get(1, "/orders?customer=3", [{"id": 7, "state": "DRAFT"}]),
      row(2, "POST", "/orders/7/submit", {"id": 7, "state": "SUBMITTED"})], "PASS"),
    ([_get(0, "/orders/latest", {"state": "DRAFT"}), _get(1, "/orders/latest", {"state": "SUBMITTED"})], "UNKNOWN"),
    ([_get(0, "/orders/latest", {"number": 4, "open": True, "state": "DRAFT"}), _get(1, "/orders/latest", {"number": 4, "open": False, "state": "SUBMITTED"})],
     "PASS"),
    ([row(0, "POST", "/orders", {"id": 1, "state": "DRAFT"}, 201), row(1, "POST", "/orders/1/delete", None, 204),
      row(2, "POST", "/orders", {"id": 1, "state": "SUBMITTED"}, 201)], "UNKNOWN"),
    ([row(0, "POST", "/orders", {"id": 1, "state": "DRAFT"}, 201), row(1, "POST", "/orders", {"id": 1, "state": "SUBMITTED"}, 201)], "UNKNOWN"),
    # FV4: a second state field, a number with a field that follows the state, a status beside the data
    ([_get(n, "/orders/7", {"id": 7, "state": s, "payment_status": "UNPAID"}) for n, s in enumerate(THREE[:2])], "PASS"),
    ([_get(n, "/orders/7", {"number": "7", "state": s, "editable": n == 0}) for n, s in enumerate(THREE[:2])], "PASS"),
    ([_get(n, "/orders/7", {"status": "success", "data": {"id": 7, "state": s}}) for n, s in enumerate(THREE[:2])], "PASS"),
])
def test_what_makes_two_answers_be_about_one_thing(exchanges, verdict):
    got = B.judge(ONE, exchanges)
    assert got["checks"]["TRANSITION_SEQUENCE"]["verdict"] == verdict, got


def test_two_requests_that_name_different_ids_are_no_order_of_steps():
    v = lambda seq, *ex: B.judge({"sequence": seq, "expected": {}}, list(ex))["checks"]["MESSAGE_SEQUENCE"]["verdict"]     # noqa: E731
    post = lambda n, path, sent=None, body=None: row(n, "POST", path, body or {}, 201, sent=sent)                         # noqa: E731
    pay = ["POST /payments", "POST /shipments"]
    for a, b, want in (({"order_id": 1}, {"order_id": 2}, "UNKNOWN"), ({"order_id": 1}, {"order_id": 1}, "PASS"), ({"orderId": 1}, {"order": {"id": 2}}, "UNKNOWN"),
                       ({"order": 1}, {"order": 2}, "UNKNOWN"), ({"amount": 5}, {"address": "x"}, "PASS"),
                       ({"order_id": 1, "approver_id": 7}, {"order_id": 1, "approver_id": 8}, "PASS"),          # two people, one order
                       ({"order_id": 1, "user_id": 7}, {"order_id": 2, "user_id": 7}, "UNKNOWN")):
        assert v(pay, post(0, "/payments", a), post(1, "/shipments", b)) == want, (a, b)
    assert v(pay, post(0, "/payments?order=1"), post(1, "/shipments?order=2")) == "UNKNOWN"
    assert v(pay, post(0, "/payments", {"cart": 3}, {"order_id": 1}), post(1, "/shipments", {"order_id": 2})) == "UNKNOWN"
    assert v(pay, post(0, "/payments", None, {"payment_id": 1, "event_id": 4}), post(1, "/shipments", None, {"event_id": 5})) == "PASS"
    made = ["POST /orders", "POST /payments"]
    assert v(made, post(0, "/orders", {}, {"id": 5}), post(1, "/payments", {"order_id": 9})) == "UNKNOWN"
    assert v(made, post(0, "/orders", {}, {"id": 5}), post(1, "/payments", {"order_id": "5"})) == "PASS"
    act = ["POST /users", "POST /activations"]                                                   # review 5, FV10: who acts is also a thing that is made
    for f in ("user_id", "userId", "user_uuid"):
        assert v(act, post(0, "/users", {}, {"id": 5}), post(1, "/activations", {f: 9})) == "UNKNOWN", f
        assert v(act, post(0, "/users", {}, {"id": 5}), post(1, "/activations", {f: 5})) == "PASS", f
    assert v(act, post(0, "/users", {}, {"id": 5}), post(1, "/activations?user_id=9")) == "UNKNOWN"
    assert v(act, post(0, "/users", {}, {"id": 5}), post(1, "/activations", {"user": "ann"})) == "PASS"               # a name, not the id
    assert v(["POST /sessions", "POST /uploads"], post(0, "/sessions", {}, {"id": "s1"}), post(1, "/uploads", {"session_id": "s2"})) == "UNKNOWN"
    back = ["POST /activations", "POST /users/{id}/suspend"]
    assert v(back, post(0, "/activations", {"user_id": 5}), post(1, "/users/9/suspend")) == "UNKNOWN"
    assert v(back, post(0, "/activations", {"user_id": 5}), post(1, "/users/5/suspend")) == "PASS"
    by = ["POST /users", "POST /orders/{id}/submit", "POST /orders/{id}/approve"]                                     # one order, another user approves it
    assert v(by, post(0, "/users", {}, {"id": 5}), post(1, "/orders/1/submit", {"user_id": 5}), post(2, "/orders/1/approve", {"user_id": 9})) == "PASS"
    two = ["POST /customers/{id}/activate", "POST /orders/{id}/submit"]                          # {id} of two collections
    assert v(two, post(0, "/customers/3/activate"), post(1, "/orders/8/submit")) == "PASS"
    assert v(two, post(0, "/customers/3/activate"), post(1, "/orders/8/submit", {"customer_id": 4})) == "UNKNOWN"


def test_a_flow_is_read_before_and_after_at_one_place():
    c = {"sequence": ["FLOW POST /transfers#amount -> GET /accounts/{id}#balance"], "expected": {}}
    put = row(1, "POST", "/transfers", {"id": 9}, 201, sent={"amount": 100})
    v = lambda a, b, c=c, put=put: B.judge(c, [_get(0, a, {"balance": 0}), put, _get(2, b, {"balance": 100})])["checks"]["DATA_FLOW_ASSERTION"]["verdict"]  # noqa: E731
    assert v("/accounts/1", "/accounts/2") == "UNKNOWN" and v("/accounts/2", "/accounts/2") == "PASS"
    assert v("/accounts/2?day=1", "/accounts/2") == "UNKNOWN"
    new = {"sequence": ["FLOW POST /accounts#amount -> GET /accounts/{id}#balance"], "expected": {}}             # it did not exist before
    assert v("/accounts/1", "/accounts/9", new, row(1, "POST", "/accounts", {"id": 9}, 201, sent={"amount": 100})) == "PASS"


def test_messages_with_different_fields_name_them_and_the_same_name_is_one_value():
    talk = lambda *said: [{"n": n, "test": "t", "conn": 1, "way": "SR"[n % 2], "text": t + "\n"} for n, t in enumerate(said)]     # noqa: E731
    v = lambda c, *said: set(r["verdict"] for r in B.judge(c, [], talk(*said))["checks"].values())                       # noqa: E731
    seq = ["SEND ATTACH {ue} -> CHALLENGE", "SEND AUTH {res} -> ACCEPT", "SEND DETACH {ue} -> OK"]
    c = {"sequence": seq, "expected": {"state_changes": ["OFF -> CHALLENGED -> ON -> OFF"]}}
    assert v(c, "ATTACH ue1", "CHALLENGE n", "AUTH r", "ACCEPT", "DETACH ue1", "OK") == {"PASS"}
    assert v(c, "ATTACH ue1", "CHALLENGE n", "AUTH r", "ACCEPT", "DETACH ue2", "OK") == {"UNKNOWN"}
    assert v(c, "ATTACH ue1", "CHALLENGE n", "AUTH r", "REJECT", "DETACH ue1", "OK") == {"FAIL"}
    assert v(c, "ATTACH ue1", "CHALLENGE n", "RESET", "OK", "AUTH r", "ACCEPT", "DETACH ue1", "OK") == {"PASS", "UNKNOWN"}    # what RESET did is not known
    js = lambda t, **k: json.dumps({"type": t, **k})                                                                  # noqa: E731
    assert v(c, js("ATTACH", ue=1), js("CHALLENGE"), js("AUTH", ue=1, res="x"), js("ACCEPT"), js("DETACH", ue=1), js("OK")) == {"PASS"}
    plain = {"sequence": ["SEND ATTACH -> CHALLENGE", "SEND AUTH -> ACCEPT"], "expected": {}}
    assert v(plain, js("ATTACH", ue=1), js("CHALLENGE"), js("AUTH", ue=1, res="x"), js("ACCEPT")) == {"PASS"}
    assert v(plain, "ATTACH v1 ue1", "CHALLENGE", "AUTH v1 ue2", "ACCEPT") == {"UNKNOWN"}
    # the compiler writes the names itself when the fields of the messages differ, and leaves them out when they do not
    msg = lambda m, *f: {"id": m, "kind": "PROTOCOL_MESSAGE", "signature": {"transport": "TCP", "message": m, "fields": [{"name": x} for x in f]}}  # noqa: E731
    assert B.with_arguments(["ATTACH", "AUTH"], [msg("ATTACH", "ue"), msg("AUTH", "res")]) == ["ATTACH {ue}", "AUTH {res}"]
    assert B.with_arguments(["ATTACH", "DETACH"], [msg("ATTACH", "ue"), msg("DETACH", "ue")]) == ["ATTACH", "DETACH"]
