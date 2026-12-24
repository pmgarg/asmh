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
    return {"n": n, "test": test, "method": method, "path": path, "status": status, "start_ms": float(n), "ms": ms,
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
