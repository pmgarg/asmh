"""Checkpoint 24, finding CP23-03 (P1 before paid): incomplete or malformed provider protocol accepted as COMPLETE.

The independent probe ran asmh.security.gateway's parser on: start-only SSE -> INCOMPLETE (right), a valid fixture ->
COMPLETE (right), an orphan `content_block_delta` for a never-opened index -> COMPLETE, an unknown
`content_block_unrecognized` event -> COMPLETE, an invented non-empty stop_reason -> COMPLETE (all three wrong: the
answer does not follow the provider protocol, so its usage proves nothing and the call must book its maximum).

The rule now: the supported provider protocol is PINNED in code (asmh.security.gateway.PROTOCOL, "Anthropic Messages
API, anthropic-version 2023-06-01"): the SSE lifecycle message_start -> (content_block_start i -> content_block_delta
i* -> content_block_stop i)* with i = 0, 1, 2 ... -> message_delta+ -> message_stop (ping anywhere before
message_stop; `error` = ERROR), the content block and delta types, the allowed stop_reason set, the usage fields and
their monotonic cumulative values, and a plausibility floor of the output usage against the generated content the
answer carries. Anything else (unknown event type, orphan / duplicate / out-of-order frame, invented or conflicting
stop_reason, unknown billable usage, low reported usage) is not COMPLETE and books the conservative MAXIMUM (the
reservation is kept, nothing released, the uncertain part recorded) in the gateway's own Budget, the reservation's
aggregate account and the run budget. A request asking another protocol version (anthropic-version) is refused before
anything is reserved or forwarded.

Every test goes through the REAL gateway (B's RoutedGateway -> ModelGateway.handle -> assess_usage) with a
provider-shaped offline transport that declares nothing (so it is PAID) and records instead of sending: no network,
no key, no spend. Registry and witness are per test (tests/dev/conftest.py)."""
from __future__ import annotations

import http.client
import json
import socket

import pytest

from asmh.core.interfaces import PolicyDenied
from asmh.security import reservation_registry as RR
from asmh.security.api import RESERVATION_BENCHMARK
from asmh.security.egress import EgressPolicy
from asmh.security.gateway import (CACHE_WRITE_FACTOR, PROTOCOL, USAGE_FIELDS, GatewayConfig, ModelGateway,
                                   PinnedHTTPS, Price, actual_usd, assess_usage, worst_case_usd)
from tests.dev.test_cp22_aggregate_budget import BENCH_P, _load, arm_controls, entry, ledger_file
from tests.dev.test_cp23_usage_completeness import (CAP, FULL_START, MODEL, PRICE, PROBE_SSE, STOP, TEXT, WORST,
                                                    Provider, delta, gateway, message, req, sse, start)

PATH = "/v1/messages"


# checkpoint 24 review CP23-06 residual: every paid composition now needs a current $0 replay gate pass; these tests
# exercise the layers below that gate with recording fakes (conftest.replay_gate_stand_in; the gate's own tests:
# test_cp25_paid_composition_gate.py, test_cp24_replay_authority.py, test_cp22d_replay_gate.py)
pytestmark = pytest.mark.usefixtures("replay_gate_stand_in")


# ----------------------------------------------------------------------------------------- provider-shaped answers
def block(i, kind="text", *deltas, **cb):
    """One content block's frames: start i, the deltas, stop i."""
    body = {"text": {"type": "text", "text": ""}, "tool_use": {"type": "tool_use", "id": f"toolu_{i}", "name": "f",
                                                                "input": {}},
            "thinking": {"type": "thinking", "thinking": ""},
            "redacted_thinking": {"type": "redacted_thinking", "data": "b3BhcXVl"}}[kind]
    return [{"type": "content_block_start", "index": i, "content_block": {**body, **cb}},
            *({"type": "content_block_delta", "index": i, "delta": d} for d in deltas),
            {"type": "content_block_stop", "index": i}]


def td(text="4"):
    return {"type": "text_delta", "text": text}


S = start(**FULL_START)
# a realistic multi-block answer: thinking (with its signature), redacted thinking, text, a tool call; pings between
RICH = [*block(0, "thinking", {"type": "thinking_delta", "thinking": "add them"},
               {"type": "signature_delta", "signature": "c2lnbmF0dXJl"}),
        {"type": "ping"},
        *block(1, "redacted_thinking"),
        *block(2, "text", td("The sum is "), td("4.")),
        *block(3, "tool_use", {"type": "input_json_delta", "partial_json": '{"a": '},
               {"type": "input_json_delta", "partial_json": "2}"})]
RICH_SSE = sse(S, *RICH, delta(out=40, stop="tool_use"), STOP)
RICH_COST = (20 * 1.0 + 40 * 5.0) / 1e6
RICH_JSON = json.dumps({"id": "msg_1", "type": "message", "role": "assistant", "model": MODEL,
                        "content": [{"type": "thinking", "thinking": "add them", "signature": "c2ln"},
                                    {"type": "text", "text": "The sum is 4."},
                                    {"type": "tool_use", "id": "toolu_1", "name": "f", "input": {"a": 2}}],
                        "stop_reason": "tool_use", "stop_sequence": None,
                        "usage": {"input_tokens": 20, "output_tokens": 40, "cache_creation_input_tokens": 0,
                                  "cache_read_input_tokens": 0, "service_tier": "standard",
                                  "server_tool_use": None}}).encode()
ORPHAN = {"type": "content_block_delta", "index": 7, "delta": td("free")}
UNRECOGNIZED = {"type": "content_block_unrecognized", "index": 0}


# ===================================================================================== the reviewer's exact probes
@pytest.mark.parametrize("why, body, want", [
    ("start-only", PROBE_SSE, "INCOMPLETE"),
    ("valid fixture", sse(S, *TEXT, delta(), STOP), "COMPLETE"),
    ("orphan content_block_delta for a never-opened index", sse(S, ORPHAN, delta(), STOP), "INVALID"),
    ("unknown content_block_unrecognized", sse(S, UNRECOGNIZED, delta(), STOP), "UNSUPPORTED"),
    ("invented non-empty stop_reason", sse(S, *TEXT, delta(stop="billing_complete"), STOP), "UNSUPPORTED"),
])
def test_reviewer_probes_on_the_parser(why, body, want):
    v = assess_usage(200, "text/event-stream", body)
    assert v.status == want, (why, v)
    assert (v.usage is not None) == (want == "COMPLETE")


# ============================================================================================== positive controls
@pytest.mark.parametrize("ctype, body, cost", [("text/event-stream", RICH_SSE, RICH_COST),
                                               ("application/json", RICH_JSON, RICH_COST)])
def test_a_complete_rich_answer_settles_measured_through_the_gateway(tmp_path, ctype, body, cost):
    gov = ledger_file(tmp_path / "gov.json", entry("r:ok24", CAP))
    p = Provider(body, ctype)
    g = gateway("r:ok24", gov, p)
    assert g.handle(PATH, {}, req())[0] == 200 and len(p.calls) == 1
    r = g.records[-1]
    assert (r.usage_status, r.usage_reported, r.basis, r.uncertain_usd) == ("COMPLETE", True, "MEASURED", 0.0)
    assert r.usage_protocol == PROTOCOL.version and r.settlement_problem == ""
    assert r.charged_usd == pytest.approx(cost) and r.reserved_usd == pytest.approx(WORST)
    acct = RR.account("r:ok24")
    assert acct["measured_usd"] == pytest.approx(cost) and acct["uncertain_calls"] == 0 and acct["inflight"] == {}
    assert g.gateway.budget.reserved == pytest.approx(0, abs=1e-12)
    assert g.gateway.budget.spent == pytest.approx(cost)


def test_every_pinned_stop_reason_is_complete_and_the_table_is_explicit():
    assert PROTOCOL.anthropic_version == "2023-06-01"
    assert PROTOCOL.stop_reasons == frozenset({"end_turn", "max_tokens", "stop_sequence", "tool_use", "pause_turn",
                                               "refusal", "model_context_window_exceeded"})
    for stop in sorted(PROTOCOL.stop_reasons):
        assert assess_usage(200, "text/event-stream", sse(S, *TEXT, delta(stop=stop), STOP)).complete, stop
        assert assess_usage(200, "application/json", message(stop=stop)).complete, stop


def test_a_block_with_no_delta_and_an_answer_with_no_block_are_complete():
    """The documented lifecycle has zero or more deltas per block (redacted_thinking carries none) and zero or more
    blocks (an empty end_turn answer)."""
    assert assess_usage(200, "text/event-stream", sse(S, *block(0, "redacted_thinking"), delta(), STOP)).complete
    assert assess_usage(200, "text/event-stream", sse(S, delta(), STOP)).complete
    assert assess_usage(200, "text/event-stream", sse({"type": "ping"}, S, delta(), {"type": "ping"}, STOP)).complete


# ======================================================================================== the full negative list
BIG = "x" * 20_000                                    # 20 kB of generated text


def _bad():
    # lifecycle / unknown frames
    yield "orphan delta, never-opened index", "INVALID", sse(S, ORPHAN, delta(), STOP)
    yield "orphan delta beside a valid block", "INVALID", sse(S, *TEXT, ORPHAN, delta(), STOP)
    yield "delta for an already closed index", "INVALID", sse(S, *TEXT, {"type": "content_block_delta", "index": 0,
                                                                       "delta": td()}, delta(), STOP)
    yield "stop for a never-opened index", "INVALID", sse(S, {"type": "content_block_stop", "index": 0}, delta(), STOP)
    yield "duplicate content_block_start", "INVALID", sse(S, TEXT[0], TEXT[0], delta(), STOP)
    yield "restarted closed index", "INVALID", sse(S, *TEXT, *TEXT, delta(), STOP)
    yield "first block index 1 (not sequential)", "INVALID", sse(S, *block(1), delta(), STOP)
    yield "index skipped", "INVALID", sse(S, *block(0), *block(2), delta(), STOP)
    yield "interleaved blocks", "INVALID", sse(S, block(0)[0], block(1)[0], delta(), STOP)
    yield "index not an integer", "INVALID", sse(S, *block("0"), delta(), STOP)
    yield "block left open at message_delta", "INVALID", sse(S, *TEXT[:3], delta(), STOP)
    yield "block left open at message_stop", "INVALID", sse(S, delta(), TEXT[0], STOP)
    yield "unknown event type content_block_unrecognized", "UNSUPPORTED", sse(S, UNRECOGNIZED, delta(), STOP)
    yield "unknown top-level event without usage", "UNSUPPORTED", sse(S, *TEXT, {"type": "message_annotation"},
                                                                       delta(), STOP)
    yield "unknown content block type (server tool)", "UNSUPPORTED", sse(
        S, {"type": "content_block_start", "index": 0, "content_block": {"type": "server_tool_use", "id": "s",
                                                                          "name": "web_search", "input": {}}},
        {"type": "content_block_stop", "index": 0}, delta(), STOP)
    yield "unknown delta type", "UNSUPPORTED", sse(S, *block(0, "text", {"type": "image_delta", "data": "x"}), delta(),
                                                   STOP)
    yield "delta type of another block kind", "INVALID", sse(S, *block(0, "text", {"type": "input_json_delta",
                                                                                   "partial_json": "{}"}), delta(), STOP)
    yield "delta text not a string", "INVALID", sse(S, *block(0, "text", {"type": "text_delta", "text": 4}), delta(),
                                                    STOP)
    yield "unnamed event (no event: line)", "INVALID", sse(S, *TEXT, delta()) + b'data: {"type": "message_stop"}\n\n'
    yield "message_start with content", "INVALID", sse(
        {**S, "message": {**S["message"], "content": [{"type": "text", "text": "x"}]}}, delta(), STOP)
    yield "message_start already stopped", "INVALID", sse(
        {**S, "message": {**S["message"], "stop_reason": "end_turn"}}, delta(), STOP)
    yield "message_start from a user role", "INVALID", sse({**S, "message": {**S["message"], "role": "user"}},
                                                           delta(), STOP)
    yield "message_delta without delta object", "INVALID", sse(S, *TEXT, {"type": "message_delta", "usage": {
        "output_tokens": 12}}, STOP)
    # stop reasons
    yield "invented stop_reason", "UNSUPPORTED", sse(S, *TEXT, delta(stop="billing_complete"), STOP)
    yield "stop_reason not a string", "INVALID", sse(S, *TEXT, delta(stop=["end_turn"]), STOP)
    yield "conflicting stop_reasons", "INVALID", sse(S, *TEXT, delta(out=5, stop="tool_use"), delta(), STOP)
    yield "stop_reason withdrawn by a later delta", "INVALID", sse(S, *TEXT, delta(out=5), delta(stop=None), STOP)
    # duplicates / order
    yield "duplicate message_start", "INVALID", sse(S, S, *TEXT, delta(), STOP)
    yield "duplicate message_stop", "INVALID", sse(S, *TEXT, delta(), STOP, STOP)
    yield "message_stop before message_delta", "INCOMPLETE", sse(S, *TEXT, STOP)
    yield "content after message_delta", "INVALID", sse(S, delta(), *TEXT, STOP)
    yield "content_block_stop before its start", "INVALID", sse(S, TEXT[3], TEXT[0], delta(), STOP)
    yield "content before message_start", "INVALID", sse(*TEXT, S, delta(), STOP)
    yield "ping after message_stop", "INVALID", sse(S, *TEXT, delta(), STOP, {"type": "ping"})
    # usage: contradictory, low, non-monotonic, unpriced
    yield "output usage goes down (start 50, final 12)", "INVALID", sse(start(**{**FULL_START, "output_tokens": 50}),
                                                                        *TEXT, delta(out=12), STOP)
    yield "output usage goes down between deltas", "INVALID", sse(S, *TEXT, delta(out=30), delta(out=12), STOP)
    yield "input usage restated lower", "INVALID", sse(S, *TEXT, delta(input_tokens=2), STOP)
    yield "low reported output below the streamed content", "INVALID", sse(S, *block(0, "text", td(BIG)),
                                                                           delta(out=1), STOP)
    yield "low reported output below streamed tool input", "INVALID", sse(
        S, *block(0, "tool_use", {"type": "input_json_delta", "partial_json": json.dumps({"x": BIG})}),
        delta(out=2, stop="tool_use"), STOP)
    yield "server tool use reported (unpriced)", "UNSUPPORTED", sse(S, *TEXT, delta(server_tool_use={
        "web_search_requests": 3}), STOP)
    yield "priority service tier (unpriced)", "UNSUPPORTED", sse(start(**FULL_START, service_tier="priority"), *TEXT,
                                                                 delta(), STOP)
    yield "unknown non-zero usage count", "UNSUPPORTED", sse(S, *TEXT, delta(audio_output_tokens=900), STOP)
    yield "error event", "ERROR", sse(S, *TEXT, {"type": "error", "error": {"type": "overloaded_error"}})


BAD = list(_bad())


def _bad_json():
    good = {"input_tokens": 20, "output_tokens": 12, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}

    def doc(**kw):
        d = json.loads(message())
        d.update(kw)
        return json.dumps(d).encode()

    yield "invented stop_reason", "UNSUPPORTED", message(stop="billing_complete")
    yield "stop_reason not a string", "INVALID", message(stop=7)
    yield "assistant role missing (user)", "INVALID", doc(role="user")
    yield "content not a list", "INVALID", doc(content="4")
    yield "unknown content block", "UNSUPPORTED", doc(content=[{"type": "web_search_tool_result", "content": []}])
    yield "content block not an object", "INVALID", doc(content=["4"])
    yield "stop_sequence not a string", "INVALID", doc(stop_sequence=5)
    yield "low reported output below the content", "INVALID", doc(content=[{"type": "text", "text": BIG}],
                                                                   usage={**good, "output_tokens": 1})
    yield "low reported output below a tool input", "INVALID", doc(
        content=[{"type": "tool_use", "id": "t", "name": "f", "input": {"x": BIG}}], usage={**good, "output_tokens": 3})
    yield "server tool use reported (unpriced)", "UNSUPPORTED", doc(usage={**good, "server_tool_use": {
        "web_search_requests": 1}})
    yield "unknown non-zero usage count", "UNSUPPORTED", doc(usage={**good, "audio_output_tokens": 5})
    yield "unknown cache_creation count", "UNSUPPORTED", doc(usage={**good, "cache_creation": {
        "ephemeral_24h_input_tokens": 5}})


BAD_JSON = list(_bad_json())


def _books_maximum(tmp_path, run, provider, want=None):
    """Through B's RoutedGateway on a reservation with room for one maximum: the call books exactly its MAXIMUM (the
    partial figures are far below it), basis MAXIMUM, the uncertain part recorded, the reservation's account keeps it
    (settled, nothing in flight, nothing released) and a second call is refused [AGGREGATE] before forwarding."""
    gov = ledger_file(tmp_path / "gov.json", entry(run, CAP))
    g, again = gateway(run, gov, provider), Provider()
    assert g.handle(PATH, {}, req())[0] in (200, 502) or provider.status != 200
    r = g.records[-1]
    assert len(provider.calls) == 1
    assert r.charged_usd == pytest.approx(WORST, abs=1e-12), f"booked {r.charged_usd}, not the maximum {WORST}"
    assert r.usage_status != "COMPLETE" and not r.usage_reported and r.usage_problem and r.basis == "MAXIMUM"
    if want is not None:
        assert r.usage_status == want, r.usage_problem
    shown = actual_usd({k: getattr(r, k) for k in USAGE_FIELDS}, PRICE, unsplit_write_factor=CACHE_WRITE_FACTOR)
    assert shown < WORST / 10                           # the valid partial figures are far below the maximum
    assert 0 < r.uncertain_usd <= r.charged_usd and r.uncertain_usd == pytest.approx(r.charged_usd - shown, abs=1e-12)
    assert not r.over_reservation and r.settlement_problem == ""
    budget = g.gateway.budget
    assert budget.reserved == pytest.approx(0, abs=1e-12) and budget.spent == pytest.approx(WORST)
    acct = RR.account(run)
    assert acct["settled_usd"] == pytest.approx(WORST) and acct["inflight"] == {}
    assert acct["uncertain_calls"] == 1 and acct["uncertain_usd"] == pytest.approx(WORST)
    assert acct["measured_usd"] == 0 and acct["exposure_usd"] == pytest.approx(WORST) and acct["exposure_usd"] <= CAP
    status, _, body = gateway(run, gov, again).handle(PATH, {}, req())
    assert status == 429 and "[AGGREGATE]" in json.loads(body)["error"]["message"] and again.calls == [], body
    return r


@pytest.mark.parametrize("why, want, body", BAD, ids=[b[0] for b in BAD])
def test_a_protocol_violating_stream_books_the_maximum(tmp_path, why, want, body):
    _books_maximum(tmp_path, "r:p24", Provider(body), want)


@pytest.mark.parametrize("why, want, body", BAD_JSON, ids=[b[0] for b in BAD_JSON])
def test_a_protocol_violating_json_answer_books_the_maximum(tmp_path, why, want, body):
    _books_maximum(tmp_path, "r:j24", Provider(body, "application/json"), want)


def test_the_original_start_only_two_call_probe_forwards_once(tmp_path):
    gov = ledger_file(tmp_path / "gov.json", entry("r:two", CAP))
    p1, p2 = Provider(PROBE_SSE), Provider(PROBE_SSE)
    assert gateway("r:two", gov, p1).handle(PATH, {}, req())[0] == 200
    status, _, body = gateway("r:two", gov, p2).handle(PATH, {}, req())
    assert status == 429 and "[AGGREGATE]" in json.loads(body)["error"]["message"]
    assert (len(p1.calls), p2.calls) == (1, [])


# ================================================================== disconnect, timeout, overrun, settlement errors
def _event_ends(body: bytes):
    return [i + 2 for i in range(len(body)) if body[i:i + 2] == b"\n\n"][:-1]


@pytest.mark.parametrize("cut", _event_ends(RICH_SSE))
def test_a_disconnect_after_any_event_of_a_rich_stream_books_the_maximum(tmp_path, cut):
    _books_maximum(tmp_path, "r:cut24", Provider(RICH_SSE[:cut]))


@pytest.mark.parametrize("exc", [TimeoutError("read timed out"), socket.timeout("timed out"),
                                 http.client.IncompleteRead(RICH_SSE[:200]), ConnectionResetError("reset")])
def test_a_timeout_or_disconnect_in_the_transport_books_the_maximum(tmp_path, exc):
    r = _books_maximum(tmp_path, "r:to24", Provider(fail=exc), "TRANSPORT_ERROR")
    assert r.status == 502


def test_a_partial_stream_above_the_reserve_is_charged_as_shown_and_closes_the_account(tmp_path):
    """A cut stream whose valid frames already show more than the reserved maximum: charged as shown (never the
    lower maximum), recorded over the reservation, the account closed [OVERRUN] for every later call."""
    gov = ledger_file(tmp_path / "gov.json", entry("r:over24", 1.0))
    big = start(**{**FULL_START, "input_tokens": 80_000})
    p = Provider(sse(big, *RICH, delta(out=40, stop="tool_use")))               # no message_stop: cut
    g = gateway("r:over24", gov, p, budget=1.0)
    g.handle(PATH, {}, req())
    r = g.records[-1]
    shown = (80_000 * 1.0 + 40 * 5.0) / 1e6
    assert r.usage_status == "INCOMPLETE" and r.basis == "MAXIMUM" and r.over_reservation
    assert r.charged_usd == pytest.approx(shown) and r.charged_usd > WORST and r.uncertain_usd == 0
    acct = RR.account("r:over24")
    assert acct["overruns"] == 1 and acct["blocked"] and acct["exposure_usd"] == pytest.approx(shown)
    nxt = Provider()
    status, _, body = gateway("r:over24", gov, nxt, budget=1.0).handle(PATH, {}, req())
    assert status == 429 and "[OVERRUN]" in json.loads(body)["error"]["message"] and nxt.calls == []


@pytest.mark.parametrize("exc", [PolicyDenied("[REGISTRY] unwritable"), OSError("disk full")])
def test_a_failed_aggregate_settlement_keeps_the_maximum_in_flight_and_is_recorded(tmp_path, monkeypatch, exc):
    """The registry cannot record the settlement: the call stays held at its maximum in the account (never released,
    never counted twice), the record says so, and the next call still cannot use that credit."""
    gov = ledger_file(tmp_path / "gov.json", entry("r:lost24", CAP))
    real = RR.settle

    def fail(*a, **k):
        raise exc

    monkeypatch.setattr(RR, "settle", fail)
    p = Provider(sse(S, ORPHAN, delta(), STOP))
    g = gateway("r:lost24", gov, p)
    assert g.handle(PATH, {}, req())[0] == 200 and len(p.calls) == 1
    r = g.records[-1]
    assert r.basis == "MAXIMUM" and r.charged_usd == pytest.approx(WORST) and type(exc).__name__ in r.settlement_problem
    assert g.gateway.unsettled == 1
    monkeypatch.setattr(RR, "settle", real)
    acct = RR.account("r:lost24")
    assert list(acct["inflight"].values()) == [pytest.approx(WORST)] and acct["settled_usd"] == 0
    assert acct["exposure_usd"] == pytest.approx(WORST)
    again = Provider()
    status, _, _ = gateway("r:lost24", gov, again).handle(PATH, {}, req())
    assert status == 429 and again.calls == []


def test_the_maximum_is_settled_once_and_a_replayed_settlement_is_refused(tmp_path, monkeypatch):
    gov = ledger_file(tmp_path / "gov.json", entry("r:once24", CAP))
    seen = []
    real = RR.settle

    def spy(reservation, ticket, charged, path=None, *, basis=None):
        seen.append((reservation, ticket, charged, path, basis))
        return real(reservation, ticket, charged, path, basis=basis)

    monkeypatch.setattr(RR, "settle", spy)
    g = gateway("r:once24", gov, Provider(sse(S, UNRECOGNIZED, delta(), STOP)))
    g.handle(PATH, {}, req())
    (res, ticket, charged, path, basis), = seen
    assert basis == "MAXIMUM" and charged == pytest.approx(WORST)
    before = RR.account("r:once24")
    for b in ("MEASURED", "MAXIMUM", None):
        with pytest.raises(PolicyDenied, match=r"^\[SETTLEMENT\]"):
            real(res, ticket, 0.0, path, basis=b)                      # a release of the held credit
    assert RR.account("r:once24") == before and before["settled_usd"] == pytest.approx(WORST)
    assert g.gateway.budget.reserved == pytest.approx(0, abs=1e-12) and g.gateway.budget.spent == pytest.approx(WORST)


def test_a_rebuilt_gateway_after_a_restart_sees_the_maximum_booked_and_gets_no_credit_back(tmp_path):
    """Persistence: the account read back from the registry file (a gateway rebuilt on the same store) holds the
    maximum of the malformed call as settled and uncertain; the remaining allowance is what the cap leaves."""
    gov = ledger_file(tmp_path / "gov.json", entry("r:rst24", CAP))
    gateway("r:rst24", gov, Provider(sse(S, *TEXT, delta(stop="billing_complete"), STOP))).handle(PATH, {}, req())
    RR._BOUND.clear()                                             # the process binding table as a fresh start has it
    acct = RR.account("r:rst24")
    assert acct["settled_usd"] == pytest.approx(WORST) and acct["uncertain_usd"] == pytest.approx(WORST)
    p = Provider()
    status, _, _ = gateway("r:rst24", gov, p).handle(PATH, {}, req())
    assert status == 429 and p.calls == []


# ======================================================================== every client, served, run budget, version
def test_every_paid_client_books_the_maximum_on_a_protocol_violation(tmp_path, monkeypatch):
    """The arm runner's per-session gateway, tools/bench_env.benchmark_gateway and a direct RoutedGateway on one
    benchmark reservation of 0.09 (room for two maxima): orphan / unknown-event / invented-stop answers each book
    the maximum, so only two calls reach a provider."""
    gov = ledger_file(tmp_path / "gov.json", entry("r:bench24", 0.09, purpose=BENCH_P))
    p_arm = Provider(sse(S, ORPHAN, delta(), STOP))
    p_tool = Provider(sse(S, UNRECOGNIZED, delta(), STOP))
    p_direct = Provider(sse(S, *TEXT, delta(stop="billing_complete"), STOP))
    s = arm_controls(gov, p_arm, run="r:bench24", cap=0.09).gateway(0.09)
    be = _load("bench_env_cp24", "tools/bench_env.py")
    monkeypatch.setattr(be.EI, "_VERIFIED", ({"stand-in": "verified process"}, {}))
    tool = be.benchmark_gateway(GatewayConfig("api.anthropic.com", {MODEL: PRICE}, 0.09, lambda: "k"), "r:bench24",
                                gov, transport=p_tool)
    direct = gateway("r:bench24", gov, p_direct, purpose=RESERVATION_BENCHMARK, budget=0.09)
    statuses = [s.handle(PATH, {}, req())[0], tool.handle(PATH, {}, req())[0], direct.handle(PATH, {}, req())[0]]
    assert statuses == [200, 200, 429]
    assert (len(p_arm.calls), len(p_tool.calls), p_direct.calls) == (1, 1, [])
    recs = [s.records[-1], tool.records[-1]]
    assert [r.usage_status for r in recs] == ["INVALID", "UNSUPPORTED"] and {r.basis for r in recs} == {"MAXIMUM"}
    assert sum(r.charged_usd for r in recs) == pytest.approx(2 * WORST)
    acct = RR.account("r:bench24")
    assert acct["uncertain_calls"] == 2 and acct["exposure_usd"] <= 0.09


def test_the_served_http_gateway_books_the_maximum_on_a_protocol_violation(tmp_path):
    gov = ledger_file(tmp_path / "gov.json", entry("r:served24", CAP))
    p = Provider(sse(S, ORPHAN, delta(), STOP))
    srv = gateway("r:served24", gov, p).serve("127.0.0.1", 0)
    try:
        out = []
        for _ in range(2):
            c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=30)
            c.request("POST", PATH, body=req(), headers={"content-type": "application/json"})
            out.append(c.getresponse().status)
            c.close()
    finally:
        srv.shutdown()
    assert out == [200, 429] and len(p.calls) == 1
    assert RR.account("r:served24")["uncertain_usd"] == pytest.approx(WORST)


def test_the_run_budget_ledger_books_the_maximum_on_a_protocol_violation(tmp_path):
    settled, released = [], []

    class Ledger:
        def settle(self, rid, figures):
            settled.append((rid, figures))

        def release(self, rid):
            released.append(rid)

    class RunBudget:
        ledger = Ledger()

        def reserve_or_suspend(self, run_id, maximum, purpose, idempotency_key):
            return "rid-1"

    gov = ledger_file(tmp_path / "gov.json", entry("r:runb24", 1.0))
    g = gateway("r:runb24", gov, Provider(sse(S, *block(0, "text", td(BIG)), delta(out=1), STOP)), budget=1.0,
                run_budget=RunBudget(), run_id="run_cp24")
    g.handle(PATH, {}, req())
    (rid, fig), = settled
    assert fig["cost_usd"] == pytest.approx(WORST) and fig["tokens"] == len(req()) + 4096 + 6000 and not released


def test_a_bare_gateway_never_forwards_a_paid_call_without_the_aggregate_account():
    """No unauthorized forwarding: a transport that reaches the provider (here a wrapper around the provider's own
    PinnedHTTPS) behind a bare ModelGateway (no reservation account) is refused before it is called."""
    calls = []
    upstream = PinnedHTTPS("api.anthropic.com", 443, EgressPolicy(["api.anthropic.com:443"]),
                           resolve=lambda h, p: ["203.0.113.9"])

    def wrapper(path, headers, body):
        calls.append(body)
        return upstream(path, headers, body)

    g = ModelGateway(GatewayConfig("api.anthropic.com", {MODEL: PRICE}, 1.0, lambda: "k"), transport=wrapper)
    status, _, body = g.handle(PATH, {}, req())
    assert status == 403 and "[AUTHORITY]" in json.loads(body)["error"]["message"] and calls == []
    assert g.budget.reserved == 0 and g.budget.spent == 0


@pytest.mark.parametrize("version", ["2099-01-01", "", "2023-06-01, 2099-01-01"])
def test_a_request_for_another_protocol_version_is_refused_before_anything_is_reserved(tmp_path, version):
    gov = ledger_file(tmp_path / "gov.json", entry("r:ver24", CAP))
    p = Provider()
    g = gateway("r:ver24", gov, p)
    status, _, body = g.handle(PATH, {"Anthropic-Version": version}, req())
    assert status == 403 and "anthropic-version" in json.loads(body)["error"]["message"] and p.calls == []
    assert g.gateway.budget.reserved == 0 and g.gateway.budget.spent == 0
    acct = RR.account("r:ver24")
    assert not acct or (acct["inflight"] == {} and acct["settled_usd"] == 0)
    assert g.handle(PATH, {"anthropic-version": "2023-06-01"}, req())[0] == 200 and len(p.calls) == 1


def test_the_maximum_used_here_is_the_reviewers():
    assert worst_case_usd(req(), 6000, Price(1.0, 5.0)) == pytest.approx(WORST)


def test_the_scripted_models_stay_provider_plausible_under_the_pinned_bound():
    """The offline scripted models (asmh/adapters/scripted_agent.py, tests/dev/scripted_model.py) report enough
    output tokens for the content they stream, by the same bound the gateway pins, so a scripted turn that writes a
    large file still settles measured (and a too-low count would not)."""
    from asmh.adapters import scripted_agent as SA
    from tests.dev import scripted_model as SM
    for mod in (SA, SM):
        assert mod.OUTPUT_BYTES_PER_TOKEN == PROTOCOL.output_bytes_per_token
        turn = {"tools": [{"name": "write", "input": {"path": "probe.py", "content": "x" * 5000}}], "text": "done"}
        body = mod._sse(mod.turn_events(turn, 1))
        v = assess_usage(200, "text/event-stream", body)
        assert v.complete and v.usage["output_tokens"] > 5, v
        low = body.replace(f'"output_tokens": {v.usage["output_tokens"]}}}'.encode(), b'"output_tokens": 5}')
        assert assess_usage(200, "text/event-stream", low).status == "INVALID"
