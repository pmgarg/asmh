"""Independent review RUN-01 and RUN-10 (CR-0074; FR-CP-07, FR-EV-11): what a model call costs that brought no answer.

A request the provider refuses (an HTTP error status with its documented error object) generated nothing and settles at zero; so
does a call that never left this host. Before, each was booked at the reserved maximum: seven overloaded answers used up USD 10,
and one of them stopped every later paid run of the plane for good. An answer that was LOST stays booked at its maximum and
stops every further paid call and run of the plane (owner decision 15) until the owner resolves it with a signed file."""
from __future__ import annotations

import io
import json
import socket
import threading
import urllib.error
import urllib.request
from datetime import timedelta

import pytest

from asmh.api import usage as U
from asmh.core.api import PolicyDenied, ReadView, cost_nothing, new_id, provider_refusal, record_digest, thaw
from asmh.sched.api import OwnerOperations
from asmh.security.gateway import NotSent, PinnedHTTPS, _ticket_bound
from tests.dev.owner_signing import owner_register, signed_operation
from tests.dev.test_cp23_usage_completeness import COMPLETE_SSE, Provider, entry, gateway, ledger_file, req
from tests.dev.test_cp23_usage_completeness import RR
from tests.dev.test_cp27_cr0028_usage_settlement import NEXT, _paid_build, _plane_world, body, forward, records, usage
from tests.dev.test_task_run_machines import PRJ

pytestmark = pytest.mark.usefixtures("replay_gate_stand_in")


def refusal(kind="overloaded_error", **more):
    return json.dumps({"type": "error", "error": {"type": kind, "message": "Overloaded"}, **more}).encode()


def one_call(tmp_path, provider, run="r:one"):
    g = gateway(run, ledger_file(tmp_path / "gov.json", entry(run, 1.0)), provider, budget=1.0)
    out = g.handle("/v1/messages", {}, req())
    return out, g.records[-1], RR.account(run)


@pytest.mark.parametrize("status, kind", [(400, "invalid_request_error"), (401, "authentication_error"), (402, "billing_error"),
                                          (403, "permission_error"), (404, "not_found_error"), (413, "request_too_large"),
                                          (429, "rate_limit_error"), (529, "overloaded_error")])
def test_a_request_the_provider_refused_costs_nothing_and_says_so(tmp_path, status, kind):
    answer = refusal(kind, request_id="req_011CSHoEeqs5C35K2UUqR7Fy")
    out, r, acct = one_call(tmp_path, Provider(answer, "application/json", status=status))
    assert out == (status, "application/json", answer)                       # the runtime still sees the provider's own answer
    assert (r.charged_usd, r.uncertain_usd, r.basis, r.output_tokens) == (0.0, 0.0, "MEASURED", 0) and r.reserved_usd > 0
    assert f"HTTP {status} {kind}" in r.usage_problem
    assert acct["uncertain_calls"] == 0 and acct["measured_usd"] == 0 and acct["exposure_usd"] == 0


@pytest.mark.parametrize("why, status, ctype, answer", [
    ("an answer's usage beside the error", 529, "application/json", refusal(usage={"input_tokens": 1})),
    ("a field the table does not name", 529, "application/json", refusal(cost=1)),
    ("the provider had begun the work", 504, "application/json", refusal("timeout_error")),
    ("the provider failed, which is no refusal", 500, "application/json", refusal("api_error")),
    ("an error type the table does not name", 500, "application/json", refusal("strange_error")),
    ("a proxy's page", 502, "text/html", b"<html>Bad gateway</html>"),
    ("not the documented shape", 529, "application/json", b'{"error": {"type": "overloaded_error"}}'),
    ("the type twice", 529, "application/json", b'{"type": "error", "type": "error", "error": {"type": "overloaded_error", "message": ""}}'),
    ("an error object with status 200", 200, "application/json", refusal()),
    ("an error inside a stream", 200, "text/event-stream", b"event: error\ndata: " + refusal() + b"\n\n"),
    ("a stream with an error status", 529, "text/event-stream", COMPLETE_SSE),
])
def test_anything_else_stays_booked_at_the_maximum(tmp_path, why, status, ctype, answer):
    _, r, acct = one_call(tmp_path, Provider(answer, ctype, status=status))
    assert r.charged_usd == r.reserved_usd > 0 and r.uncertain_usd > 0.99 * r.reserved_usd and r.basis == "MAXIMUM" and acct["uncertain_calls"] == 1, why
    assert provider_refusal(status, ctype, answer) is None


def test_twenty_overloaded_answers_leave_the_whole_budget(tmp_path):
    g = gateway("r:many", ledger_file(tmp_path / "gov.json", entry("r:many", 0.05)),
                Provider(refusal(), "application/json", status=529), budget=0.05)
    assert {g.handle("/v1/messages", {}, req())[0] for _ in range(20)} == {529}
    assert g.gateway.budget.remaining == pytest.approx(0.05)


def test_a_call_that_never_left_this_host_costs_nothing(tmp_path):
    _, r, acct = one_call(tmp_path, Provider(fail=NotSent("no TLS connection to the provider: ConnectionRefusedError")))
    assert (r.status, r.charged_usd, r.basis) == (502, 0.0, "MEASURED") and "not sent" in r.usage_problem
    assert acct["uncertain_calls"] == 0


def test_an_outage_of_the_name_service_books_nothing(tmp_path, monkeypatch):
    """FR-11-1: with the real transport and its own resolver. BEFORE: every call of the outage booked its whole reservation as uncertain."""
    from asmh.security.egress import EgressPolicy
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: (_ for _ in ()).throw(socket.gaierror(-3, "Temporary failure in name resolution")))
    _, r, acct = one_call(tmp_path, PinnedHTTPS("api.example.com", 443, EgressPolicy(["api.example.com:443"])))
    assert (r.status, r.charged_usd, r.basis) == (502, 0.0, "MEASURED") and "not sent" in r.usage_problem and acct["uncertain_calls"] == 0


def test_only_a_connection_that_did_not_open_counts_as_not_sent(monkeypatch):
    from asmh.security.egress import EgressPolicy
    policy = EgressPolicy(["api.example.com:443"])

    def no_name(h, p):
        raise socket.gaierror("no such name")
    with _ticket_bound("t"):
        with pytest.raises(NotSent, match="resolved"):
            PinnedHTTPS("api.example.com", 443, policy, resolve=no_name)("/v1/messages", {}, b"{}")
        # FR-11-1: the resolver a deployed gateway really uses turns the same outage into "no address"
        monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: no_name(*a[:2]))
        with pytest.raises(NotSent, match="resolved"):
            PinnedHTTPS("api.example.com", 443, policy)("/v1/messages", {}, b"{}")
        with pytest.raises(PolicyDenied) as e:                  # an address of this host's own network: refused, and nothing was sent
            PinnedHTTPS("api.example.com", 443, policy, resolve=lambda h, p: ["10.0.0.1"])("/v1/messages", {}, b"{}")
        assert isinstance(e.value, NotSent)
        t = PinnedHTTPS("api.example.com", 443, policy, resolve=lambda h, p: ["93.184.216.34"])
        monkeypatch.setattr(socket, "create_connection", lambda *a, **k: (_ for _ in ()).throw(ConnectionRefusedError()))
        with pytest.raises(NotSent, match="ConnectionRefusedError"):
            t("/v1/messages", {}, b"{}")

        class Broken:                                       # connected, then the connection broke while the request was sent
            def sendall(self, *a):
                raise BrokenPipeError

            def close(self):
                pass

            def settimeout(self, _s):
                pass

            def makefile(self, *a, **k):
                return io.BytesIO()                         # and no answer is behind it
        monkeypatch.setattr(socket, "create_connection", lambda *a, **k: Broken())
        monkeypatch.setattr(t, "context", type("C", (), {"wrap_socket": lambda self, raw, **k: raw})())
        with pytest.raises(BrokenPipeError):
            t("/v1/messages", {}, b"{}")


# ------------------------------------------------------------------------------------------------ RUN-10: the next paid run
LOST = (200, "text/event-stream", b"event: error\ndata: " + refusal() + b"\n\n")


def world_after(answers):
    p, w, run = _plane_world()
    forward(w, p.cp.budget, run, [(body(), a) for a in answers] + [(body(), usage())])
    w.put("execution_run", run, "COMPLETED", {})
    return p, w, run


def test_an_overloaded_answer_does_not_stop_the_next_paid_run(tmp_path):
    p, w, run = world_after([(529, "application/json", refusal())] * 5)
    st = [r["settlement"] for r in records(w, run)]
    assert len(st) == 6 and [s["charged_usd"] for s in st[:5]] == [0.0] * 5 and {s["basis"] for s in st} == {"MEASURED"}
    assert _paid_build(p, tmp_path)({"run_id": NEXT}).paid()


def test_one_lost_answer_stays_booked_and_named_and_stops_the_next_paid_run(tmp_path):
    p, w, run = world_after([LOST])
    assert [r["settlement"]["basis"] for r in records(w, run)] == ["MAXIMUM", "MEASURED"]
    with pytest.raises(PolicyDenied, match=r"\[ACCOUNTING\].*uncertain.*USAGE_RESOLUTION"):
        _paid_build(p, tmp_path)({"run_id": NEXT})
    with w.store.read() as u:
        rep = U.run_cost_report(ReadView(u), [run], profiles=p.cp.model_profiles)
    assert not rep["ok"] and any("uncertain charge" in x for x in rep["problems"])


def test_a_run_that_is_already_live_makes_no_further_paid_call_either(tmp_path, monkeypatch):
    """Causal: the same gateway is asked before the charge, after it, and after the owner's resolution. The hold answers before anything
    is reserved, claimed or forwarded; no task is leased, and the owner is asked once per charge."""
    p, w, run = _plane_world()
    monkeypatch.setattr(p.cp, "_run_admission_port", lambda *a: lambda: None)                   # the data rule has its own tests
    g = _paid_build(p, tmp_path)({"run_id": NEXT})
    g.admission()
    assert p.cp.charge_needs(PRJ) == [] and not p.cp.scheduler(PRJ).hold()
    forward(w, p.cp.budget, run, [(body(), LOST)])
    server = g.serve("127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{server.server_address[1]}/v1/messages", data=req()), timeout=20)
        answer = e.value.read()
    finally:
        server.shutdown()
    assert json.loads(answer)["error"]["type"] == "accounting_hold" and cost_nothing(e.value.code, "application/json", answer)
    assert g.records == []                                                                       # refused before the gateway saw it
    (need,) = p.cp.charge_needs(PRJ)
    assert (need["kind"], need["run"], need["problem"]) == ("UNCERTAIN_CHARGE", run, "ERROR") and need["charged_usd"] == need["reserved_usd"] > 0
    assert p.cp.scheduler(PRJ).hold() and p.cp.charge_needs(new_id("prj")) == []
    o = Owner(p, w, tmp_path)
    o.ops.step(PRJ)
    assert json.loads((o.dir / "questions.json").read_text())["charges"] == [{k: v for k, v in need.items() if k not in ("kind", "action")}]
    assert ": applied (" in o.sign(usage_record=need["usage_record"], digest=need["digest"], reason="network fault at 14:02")[0]
    g.admission()
    assert not p.cp.scheduler(PRJ).hold() and "charges" not in json.loads((o.dir / "questions.json").read_text())


def test_a_free_plane_is_never_held():
    """The scripted model of a development plane costs nothing: its uncertain answers hold nobody."""
    p, w, run = _plane_world()
    forward(w, p.cp.budget, run, [(body(), LOST)])
    assert p.cp.uncertain_charges() == [] == p.cp.charge_needs(PRJ) and not p.cp.scheduler(PRJ).hold()


@pytest.mark.parametrize("answer", [(200, "application/json", b'{"type": "message"}'), (200, "text/plain", b"hello")])
def test_an_answer_that_arrived_and_cannot_be_measured_stops_the_next_paid_run_at_once(tmp_path, answer):
    p, _, _ = world_after([answer])
    with pytest.raises(PolicyDenied, match=r"\[ACCOUNTING\]"):
        _paid_build(p, tmp_path)({"run_id": NEXT})


class Owner:
    def __init__(self, p, w, tmp_path):
        self.p, self.w, self.dir = p, w, tmp_path / "ops" / PRJ
        self.dir.mkdir(parents=True)
        p.cp.directory = type(p.cp.directory)({**p.cp.directory.principals, "olivia-owner": {"kind": "human", "roles": ["owner"]}})  # P0B-01
        self.ops = OwnerOperations(p.cp, tmp_path / "ops", trust_of=owner_register)

    def unmeasured(self):
        with self.w.store.read() as u:
            return [(r.entity_id, record_digest(thaw(r.data))) for r in u.projections.list(f"record:{U.USAGE_RECORD}")
                    if r.data["settlement"]["basis"] == "MAXIMUM"]

    def sign(self, **target):
        now = self.p.cp.clock.dt()
        (self.dir / f"{new_id('evt')}.json").write_text(json.dumps(signed_operation({
            "capability": "USAGE_RESOLUTION", "operation": "accept", "projects": [PRJ], "target": target, "decision_ref": "d 1",
            "nonce": new_id("evt"), "granted_at": now.isoformat(), "expires_at": (now + timedelta(hours=1)).isoformat()})))
        return self.ops.step(PRJ)


def test_the_owners_signed_resolution_of_every_such_call_lets_the_plane_go_on(tmp_path):
    p, w, run = world_after([LOST] * 3 + [(200, "text/plain", b"hello")])
    o, build = Owner(p, w, tmp_path), _paid_build(p, tmp_path)
    rows = o.unmeasured()
    before = records(w, run)
    for i, (rid, digest) in enumerate(rows):
        with pytest.raises(PolicyDenied, match=r"\[ACCOUNTING\]"):
            build({"run_id": NEXT})
        assert ": applied (" in o.sign(usage_record=rid, digest=digest, reason="network fault at 14:02")[0]
    assert build({"run_id": NEXT}).paid()
    assert records(w, run) == before                                         # booked as it was, and still reported
    with w.store.read() as u:
        assert not U.run_cost_report(ReadView(u), [run], profiles=p.cp.model_profiles)["ok"]


def test_a_resolution_counts_only_for_the_unmeasured_record_it_names(tmp_path):
    p, w, run = world_after([(200, "text/plain", b"hello")])
    o = Owner(p, w, tmp_path)
    ((rid, digest),) = o.unmeasured()
    with w.store.read() as u:
        good = next(r for r in u.projections.list(f"record:{U.USAGE_RECORD}") if r.data["settlement"]["basis"] == "MEASURED")
    for target, why in [({"usage_record": rid, "digest": "sha256:" + "0" * 64, "reason": "x"}, "other content"),
                        ({"usage_record": rid, "digest": digest}, "exactly"),
                        ({"usage_record": new_id("art"), "digest": digest, "reason": "x"}, "no usage record"),
                        ({"usage_record": good.entity_id, "digest": record_digest(thaw(good.data)), "reason": "x"}, "nothing to resolve")]:
        assert "refused" in (line := o.sign(**target)[0]) and why in line, line
    with pytest.raises(PolicyDenied, match=r"\[ACCOUNTING\]"):
        _paid_build(p, tmp_path)({"run_id": NEXT})


def above(kind):
    """An answer whose figures show far more than was reserved: with complete usage, or cut off after the first event."""
    n = 90_000_000
    if kind == "MEASURED":
        return usage(inp=n)
    start = {"id": "m", "type": "message", "role": "assistant", "content": [], "model": json.loads(body())["model"], "stop_reason": None,
             "stop_sequence": None, "usage": {"input_tokens": n, "output_tokens": 1}}
    return 200, "text/event-stream", b"event: message_start\ndata: " + json.dumps({"type": "message_start", "message": start}).encode() + b"\n\n"


@pytest.mark.parametrize("kind", ["MEASURED", "MAXIMUM"])
def test_a_charge_above_its_reservation_is_held_and_shown_and_resolved_with_one_signature(tmp_path, kind):
    """V-UA-02 (CR-0028: "an uncertain or overrun charge ... until resolved by the owner"): after the owner's resolution every paid run
    stayed refused for the overrun, tasks were leased all the same, and nobody was asked."""
    p, w, run = world_after([above(kind)])
    o, build = Owner(p, w, tmp_path), _paid_build(p, tmp_path)
    before = records(w, run)
    st = before[0]["settlement"]
    assert st["basis"] == kind and st["over_reservation"] and st["charged_usd"] > st["reserved_usd"]
    (need,) = p.cp.charge_needs(PRJ)
    assert need["over_reservation"] and need["charged_usd"] == st["charged_usd"] and p.cp.scheduler(PRJ).hold()
    with pytest.raises(PolicyDenied, match="no further paid call"):
        p.cp.require_no_uncertain_charge()
    with pytest.raises(PolicyDenied, match=r"\[ACCOUNTING\].*overrun.*USAGE_RESOLUTION"):
        build({"run_id": NEXT})
    assert ": applied (" in o.sign(usage_record=need["usage_record"], digest=need["digest"], reason="seen on the invoice")[0]
    assert build({"run_id": NEXT}).paid() and not p.cp.charge_needs(PRJ) and not p.cp.scheduler(PRJ).hold()
    assert records(w, run) == before
    with w.store.read() as u:
        rep = U.run_cost_report(ReadView(u), [run], profiles=p.cp.model_profiles)
    assert not rep["ok"] and any("overrun" in x for x in rep["problems"])
