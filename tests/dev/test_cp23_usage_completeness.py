"""Checkpoint 23 CP22-01 (P0 before paid; parent CP20-06, CP21-05): incomplete provider usage undercharged the
reservation's aggregate account.

The independent probe: USD 0.05 reservation, maximum per call USD 0.03524875, the provider answers HTTP 200
text/event-stream holding ONLY `message_start` with `input_tokens: 1` (no message_delta output usage, no
message_stop). parse_usage took the partial figures as the call's usage, each call settled at USD 0.000001, and BOTH
calls were forwarded (possible exposure USD 0.0704975 > 0.05).

The rule now (asmh.security.gateway.assess_usage, the ONE place a forwarded call's cost is decided, used by
ModelGateway.handle, which every paid route, arm session, bench tool, smoke, trial generation, served gateway and
resumed process goes through): a call settles BELOW its reserved maximum only when the response is
protocol-complete for the pinned provider (Anthropic Messages API: non-streaming HTTP 200 application/json
`type: "message"` with a `stop_reason`; streaming HTTP 200 text/event-stream with exactly one leading
message_start, content events, one or more message_delta with cumulative usage and a final stop_reason, exactly one
message_stop as the last event, every event terminated) AND every required billing field (input_tokens,
output_tokens, cache_creation_input_tokens, cache_read_input_tokens; the cache_creation TTL split when present) is a
non-negative, non-bool integer and the figures are consistent. Anything else books the FULL reserved maximum (or
more, when valid partial figures already exceed it: the overrun is recorded and closes the account), never less.

Trust anchors (owner standing rule):
* The provider's response bytes, status and content type (written by the provider over the gateway's pinned TLS
  transport; in tests by a provider-shaped double). Trusted for a measured settlement only when complete and valid,
  otherwise the maximum is booked. Probes: ABSENT (no usage / no message_delta / no message_stop / empty body) ->
  maximum; EMPTY (usage {} / empty stream) -> maximum; OLDER COPY (a stale or duplicated frame: second message_start,
  a message_delta whose cumulative figures go DOWN, a frame after message_stop) -> maximum; ALTERED TOGETHER WITH ITS
  OWN METADATA (a forged but fully consistent complete response with low figures) -> NOT detectable at the gateway:
  the provider is the billing authority over TLS; this residual is stated, not claimed fixed (the owner reconciles
  against the provider's own usage report, tools/fr_ev04_reconcile.py); ALTERNATE PATH/ROUTE (direct RoutedGateway,
  arm runner session, tools/bench_env gateway, the served HTTP gateway, threads, a second process, a killed process,
  the run-budget ledger path) -> each test below books the maximum through the same assess_usage.
* The price table and request bound (route configuration composed by code, unchanged here).
* The registry account and its witness (asmh.security.reservation_registry; its own ABSENT/EMPTY/OLDER COPY/forgery/
  alternate-root probes are tests/dev/test_cp22_cold_review_budget.py and test_cp22_aggregate_budget.py, kept).

Every test uses a provider-shaped transport that declares nothing (so it is PAID) and records instead of sending: no
network, no key, no spend. The fixtures' registry and witness root are per test (tests/dev/conftest.py)."""
from __future__ import annotations

import http.client
import json
import os
import signal
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from asmh.core.interfaces import PolicyDenied
from asmh.security import reservation_registry as RR
from asmh.security.api import RESERVATION_BENCHMARK, RESERVATION_TRIAL, ModelRoute, RoutedGateway, RunRequirements
from asmh.security.gateway import GatewayConfig, ModelGateway, Price, worst_case_usd
from tests.dev.test_cp22_aggregate_budget import BENCH_P, _load, arm_controls, entry, ledger_file

ROOT = Path(__file__).resolve().parents[2]
MODEL, PRICE = "claude-haiku-5-5", Price(1.0, 5.0)
SRC = frozenset({"SOURCE_CODE"})
CAP = 0.05
MAX_PER_CALL = 0.03524875


# checkpoint 24 review CP23-06 residual: every paid composition now needs a current $0 replay gate pass; these tests
# exercise the layers below that gate with recording fakes (conftest.replay_gate_stand_in; the gate's own tests:
# test_cp25_paid_composition_gate.py, test_cp24_replay_authority.py, test_cp22d_replay_gate.py)
pytestmark = pytest.mark.usefixtures("replay_gate_stand_in")


def req(max_tokens=6000) -> bytes:
    """The probe's request: 103 bytes, max_tokens 6000 -> maximum USD 0.03524875 at 1/5 per MTok."""
    return json.dumps({"model": MODEL, "max_tokens": max_tokens,
                       "messages": [{"role": "user", "content": "hello!!"}]}).encode()


WORST = worst_case_usd(req(), 6000, PRICE)


def test_the_probe_request_has_the_reviewers_maximum():
    assert WORST == pytest.approx(MAX_PER_CALL, abs=1e-12)
    assert WORST < CAP < 2 * WORST


# ------------------------------------------------------------------------------------------------ provider shapes
def sse(*events, terminated=True) -> bytes:
    out = "".join(f"event: {e.get('type')}\ndata: {json.dumps(e)}\n\n" for e in events)
    return (out if terminated else out.rstrip("\n")).encode()


def start(**usage):
    return {"type": "message_start", "message": {"id": "msg_1", "type": "message", "role": "assistant",
                                                 "model": MODEL, "content": [], "stop_reason": None,
                                                 "stop_sequence": None, "usage": usage}}


FULL_START = dict(input_tokens=20, output_tokens=1, cache_creation_input_tokens=0, cache_read_input_tokens=0)
TEXT = [{"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
        {"type": "ping"},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "4"}},
        {"type": "content_block_stop", "index": 0}]


def delta(out=12, stop="end_turn", **more):
    return {"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None},
            "usage": {"output_tokens": out, **more}}


STOP = {"type": "message_stop"}
COMPLETE_SSE = sse(start(**FULL_START), *TEXT, delta(), STOP)
COMPLETE_SSE_COST = (20 * 1.0 + 12 * 5.0) / 1e6


def message(usage=None, stop="end_turn", **extra) -> bytes:
    u = {"input_tokens": 20, "output_tokens": 12, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0} \
        if usage is None else usage
    return json.dumps({"id": "msg_1", "type": "message", "role": "assistant", "model": MODEL,
                       "content": [{"type": "text", "text": "4"}], "stop_reason": stop, "stop_sequence": None,
                       "usage": u, **extra}).encode()


COMPLETE_JSON = message()


class Provider:
    """Provider-shaped and PAID (declares nothing): records each forwarded call, answers (status, ctype, body)."""

    def __init__(self, body=COMPLETE_SSE, ctype="text/event-stream", status=200, fail=None, gate=None, on_call=None):
        self.body, self.ctype, self.status = body, ctype, status
        self.fail, self.gate, self.on_call = fail, gate, on_call
        self.calls: list[bytes] = []
        self.entered = threading.Event()
        self._lock = threading.Lock()

    def __call__(self, path, headers, body):
        with self._lock:
            self.calls.append(body)
        self.entered.set()
        if self.on_call is not None:
            self.on_call()
        if self.gate is not None:
            assert self.gate.wait(30)
        if self.fail is not None:
            raise self.fail
        return self.status, self.ctype, self.body


def route(budget=CAP) -> ModelRoute:
    return ModelRoute("anthropic", GatewayConfig("api.anthropic.com", {MODEL: PRICE}, budget, lambda: "not-a-key"),
                      SRC, "US", True, 30)


def gateway(run, gov, provider, *, purpose=RESERVATION_TRIAL, budget=CAP, **kw) -> RoutedGateway:
    return RoutedGateway(run, RunRequirements(SRC), (route(budget),), {}, {"anthropic": provider}, ledger_path=gov,
                         reservation_purpose=purpose, **kw)


def booked(*gws) -> float:
    return round(sum(r.charged_usd for g in gws for r in g.records), 9)


# ====================================================================================== the reviewer's exact probe
PROBE_SSE = sse(start(input_tokens=1))                 # message_start with input_tokens=1 only, nothing after it


def test_reviewer_probe_incomplete_sse_books_the_maximum_and_the_second_call_is_refused_before_forwarding(tmp_path):
    """Cap 0.05, maximum 0.03524875, HTTP 200 SSE with only message_start input_tokens=1. Before the fix both calls
    were forwarded at USD 0.000001 each. Now: the first books its maximum (usage incomplete), the second is refused
    [AGGREGATE] before its provider is called; one upstream call in all; exposure never above the cap."""
    gov = ledger_file(tmp_path / "gov.json", entry("r:probe", CAP))
    p1, p2 = Provider(PROBE_SSE), Provider(PROBE_SSE)
    g1, g2 = gateway("r:probe", gov, p1), gateway("r:probe", gov, p2)
    assert g1.handle("/v1/messages", {}, req())[0] == 200 and len(p1.calls) == 1
    r1 = g1.records[-1]
    assert r1.charged_usd == pytest.approx(WORST), "incomplete usage settled below the reserved maximum"
    assert (r1.reserved_usd, r1.usage_reported, r1.usage_status) == (pytest.approx(WORST), False, "INCOMPLETE")
    assert r1.uncertain_usd == pytest.approx(WORST - 1e-6) and "usage lacks" in r1.usage_problem
    status, _, body = g2.handle("/v1/messages", {}, req())
    assert status == 429 and "[AGGREGATE]" in json.loads(body)["error"]["message"], body
    assert len(p1.calls) + len(p2.calls) == 1, "the second call reached the provider"
    acct = RR.account("r:probe")
    assert acct["settled_usd"] == pytest.approx(WORST) and acct["inflight"] == {}
    assert acct["uncertain_usd"] == pytest.approx(WORST) and acct["uncertain_calls"] == 1
    assert acct["measured_usd"] == 0 and acct["exposure_usd"] <= CAP
    assert booked(g1, g2) <= CAP


# ============================================================================================== positive controls
@pytest.mark.parametrize("ctype, body, cost", [("text/event-stream", COMPLETE_SSE, COMPLETE_SSE_COST),
                                               ("application/json", COMPLETE_JSON, COMPLETE_SSE_COST),
                                               ("application/json; charset=utf-8", COMPLETE_JSON, COMPLETE_SSE_COST)])
def test_complete_usage_releases_only_the_unused_amount_and_a_second_affordable_call_is_allowed(tmp_path, ctype,
                                                                                                 body, cost):
    gov = ledger_file(tmp_path / "gov.json", entry("r:ok", CAP))
    p = Provider(body, ctype)
    g1, g2 = gateway("r:ok", gov, p), gateway("r:ok", gov, p)
    assert g1.handle("/v1/messages", {}, req())[0] == 200
    r = g1.records[-1]
    assert (r.usage_status, r.usage_reported, r.uncertain_usd) == ("COMPLETE", True, 0.0)
    assert r.charged_usd == pytest.approx(cost) and r.reserved_usd == pytest.approx(WORST)
    assert g2.handle("/v1/messages", {}, req())[0] == 200 and len(p.calls) == 2
    acct = RR.account("r:ok")
    assert acct["settled_usd"] == pytest.approx(2 * cost) and acct["measured_usd"] == pytest.approx(2 * cost)
    assert acct["uncertain_usd"] == 0 and acct["uncertain_calls"] == 0 and acct["inflight"] == {}


def test_complete_stream_with_cumulative_delta_usage_and_a_duplicate_delta_is_counted_once(tmp_path):
    """message_delta usage is cumulative (provider contract): a repeated identical delta is not double counted, a
    delta that also restates input figures (newer API versions) is accepted when consistent."""
    body = sse(start(**FULL_START), *TEXT, delta(out=7), delta(out=12, input_tokens=20, cache_read_input_tokens=0,
                                                              cache_creation_input_tokens=0), STOP)
    gov = ledger_file(tmp_path / "gov.json", entry("r:cum", CAP))
    g = gateway("r:cum", gov, Provider(body))
    assert g.handle("/v1/messages", {}, req())[0] == 200
    assert g.records[-1].usage_status == "COMPLETE" and g.records[-1].charged_usd == pytest.approx(COMPLETE_SSE_COST)


@pytest.mark.parametrize("split, cost", [
    # TTL split reported: 1000 x 1.25 + 2000 x 2.0 input-rate units
    ({"ephemeral_5m_input_tokens": 1000, "ephemeral_1h_input_tokens": 2000},
     (20 + 1000 * 1.25 + 2000 * 2.0 + 60) / 1e6),
    # unsplit: the request asks the 5-minute default -> its own write factor 1.25
    (None, (20 + 3000 * 1.25 + 60) / 1e6),
])
def test_cache_split_and_unsplit_complete_usage_is_priced_by_category(tmp_path, split, cost):
    usage = {"input_tokens": 20, "output_tokens": 12, "cache_creation_input_tokens": 3000,
             "cache_read_input_tokens": 0}
    if split is not None:
        usage["cache_creation"] = split
    gov = ledger_file(tmp_path / "gov.json", entry("r:cache", CAP))
    g = gateway("r:cache", gov, Provider(message(usage), "application/json"))
    assert g.handle("/v1/messages", {}, req())[0] == 200
    assert g.records[-1].usage_status == "COMPLETE" and g.records[-1].charged_usd == pytest.approx(cost)


# ======================================================================================= the full negative list
def _bad_sse():
    s = start(**FULL_START)
    yield "missing output usage (message_delta without usage)", sse(s, *TEXT, {"type": "message_delta", "delta": {
        "stop_reason": "end_turn"}}, STOP)
    yield "message_delta usage without output_tokens", sse(s, *TEXT, {"type": "message_delta", "delta": {
        "stop_reason": "end_turn"}, "usage": {}}, STOP)
    yield "empty usage in message_start", sse(start(), *TEXT, delta(), STOP)
    yield "message_start without usage", sse({"type": "message_start", "message": {"type": "message"}}, *TEXT,
                                             delta(), STOP)
    yield "no cache fields (not assumed zero)", sse(start(input_tokens=20, output_tokens=1), *TEXT, delta(), STOP)
    for name, v in (("bool", True), ("string", "12"), ("float", 12.0), ("null", None), ("negative", -1),
                    ("list", [12])):
        yield f"output_tokens {name}", sse(s, *TEXT, delta(out=v), STOP)
        yield f"input_tokens {name}", sse(start(**{**FULL_START, "input_tokens": v}), *TEXT, delta(), STOP)
        yield f"cache_read_input_tokens {name}", sse(start(**{**FULL_START, "cache_read_input_tokens": v}), *TEXT,
                                                     delta(), STOP)
    yield "contradictory cache split above cache_creation", sse(start(**{**FULL_START, "cache_creation": {
        "ephemeral_5m_input_tokens": 5, "ephemeral_1h_input_tokens": 0}}), *TEXT, delta(), STOP)
    yield "malformed cache split", sse(start(**{**FULL_START, "cache_creation": "5m"}), *TEXT, delta(), STOP)
    yield "cache split negative", sse(start(**{**FULL_START, "cache_creation_input_tokens": 4, "cache_creation": {
        "ephemeral_5m_input_tokens": -1}}), *TEXT, delta(), STOP)
    yield "delta input below message_start input (contradictory)", sse(s, *TEXT, delta(input_tokens=3), STOP)
    yield "missing terminal marker (no message_stop)", sse(s, *TEXT, delta())
    yield "missing stop_reason", sse(s, *TEXT, delta(stop=None), STOP)
    yield "empty stop_reason", sse(s, *TEXT, delta(stop=""), STOP)
    yield "no message_delta at all", sse(s, *TEXT, STOP)
    yield "no message_start", sse(*TEXT, delta(), STOP)
    yield "duplicate message_start", sse(s, start(**FULL_START), *TEXT, delta(), STOP)
    yield "stale message_delta (cumulative output decreases)", sse(s, *TEXT, delta(out=12), delta(out=3), STOP)
    yield "frame after message_stop", sse(s, *TEXT, delta(), STOP, delta(out=1))
    yield "duplicate message_stop", sse(s, *TEXT, delta(), STOP, STOP)
    yield "content after message_delta", sse(s, delta(), *TEXT, STOP)
    yield "error event mid-stream", sse(s, *TEXT[:2], {"type": "error", "error": {"type": "overloaded_error",
                                                                                   "message": "Overloaded"}})
    yield "error event after a complete-looking stream", sse(s, *TEXT, delta(), {"type": "error", "error": {}}, STOP)
    yield "unrecognised event carrying usage", sse(s, *TEXT, delta(), {"type": "usage_update", "usage": {
        "output_tokens": 1}}, STOP)
    yield "event name contradicts its data", (b"event: message_stop\ndata: " + json.dumps(start(**FULL_START)).encode()
                                              + b"\n\n" + sse(*TEXT, delta(), STOP))
    yield "malformed JSON data line", sse(s, *TEXT, delta()) + b"event: message_stop\ndata: {\"type\": \"message_st\n\n"
    yield "data that is not an object", sse(s, *TEXT, delta()) + b"data: [1, 2]\n\n" + sse(STOP)
    yield "last event not terminated (truncated)", sse(s, *TEXT, delta(), STOP, terminated=False)
    yield "empty stream", b""
    yield "comments only", b": keep-alive\n\n"
    yield "hostile nesting in a stream", sse(start(**FULL_START), *TEXT, delta()) + b"data: " + b"[" * 200_000 + b"\n\n"
    yield "non-UTF-8 stream", COMPLETE_SSE[:-30] + b"\xff" + COMPLETE_SSE[-30:]


BAD_SSE = list(_bad_sse())


def _bad_json():
    good = {"input_tokens": 20, "output_tokens": 12, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}
    yield "usage missing", "application/json", json.dumps({"type": "message", "stop_reason": "end_turn"}).encode()
    yield "usage empty", "application/json", message({})
    yield "usage not an object", "application/json", message([1])
    yield "output_tokens missing", "application/json", message({k: v for k, v in good.items() if k != "output_tokens"})
    yield "cache fields missing (the old fixture shape)", "application/json", json.dumps(
        {"usage": {"input_tokens": 3, "output_tokens": 2}}).encode()
    for name, v in (("bool", False), ("string", "1"), ("float", 1.5), ("null", None), ("negative", -3)):
        for k in good:
            yield f"{k} {name}", "application/json", message({**good, k: v})
    yield "contradictory cache split", "application/json", message(
        {**good, "cache_creation": {"ephemeral_5m_input_tokens": 1, "ephemeral_1h_input_tokens": 1}})
    yield "bool in cache split", "application/json", message(
        {**good, "cache_creation_input_tokens": 3, "cache_creation": {"ephemeral_1h_input_tokens": True}})
    yield "no stop_reason (not a final message)", "application/json", message(stop=None)
    yield "not a message object", "application/json", json.dumps({"type": "completion", "usage": good,
                                                                  "stop_reason": "end_turn"}).encode()
    yield "error object", "application/json", json.dumps({"type": "error", "error": {"type": "api_error"}}).encode()
    yield "malformed JSON", "application/json", COMPLETE_JSON[:-7]
    yield "JSON array", "application/json", b"[]"
    yield "hostile nesting", "application/json", b'{"usage": ' + b"[" * 200_000 + b"]" * 200_000 + b"}"
    yield "non-UTF-8", "application/json", b"\xff\xfe" + COMPLETE_JSON
    yield "empty body", "application/json", b""
    yield "unsupported format text/plain", "text/plain", COMPLETE_JSON
    yield "unsupported format html", "text/html", b"<html>usage</html>"
    yield "no content type", "", COMPLETE_JSON
    yield "ndjson", "application/x-ndjson", COMPLETE_JSON
    yield "SSE body labelled JSON", "application/json", COMPLETE_SSE
    yield "JSON body labelled SSE", "text/event-stream", COMPLETE_JSON


BAD_JSON = list(_bad_json())


def _assert_books_maximum(tmp_path, run, provider):
    gov = ledger_file(tmp_path / "gov.json", entry(run, CAP))
    g, again = gateway(run, gov, provider), Provider()
    g.handle("/v1/messages", {}, req())
    r = g.records[-1]
    assert len(provider.calls) == 1
    assert r.charged_usd >= WORST - 1e-12, f"booked {r.charged_usd} below the maximum {WORST}"
    assert r.usage_status != "COMPLETE" and not r.usage_reported and r.usage_problem
    acct = RR.account(run)
    assert acct["settled_usd"] >= WORST - 1e-12 and acct["inflight"] == {} and acct["uncertain_calls"] == 1
    # the account is then too low for a second call of the same maximum: refused before forwarding
    status, _, body = gateway(run, gov, again).handle("/v1/messages", {}, req())
    assert status == 429 and again.calls == [], body
    return r


@pytest.mark.parametrize("why, body", BAD_SSE, ids=[b[0] for b in BAD_SSE])
def test_incomplete_or_invalid_stream_books_the_maximum(tmp_path, why, body):
    _assert_books_maximum(tmp_path, "r:sse", Provider(body))


@pytest.mark.parametrize("why, ctype, body", BAD_JSON, ids=[b[0] for b in BAD_JSON])
def test_incomplete_invalid_or_unsupported_json_books_the_maximum(tmp_path, why, ctype, body):
    _assert_books_maximum(tmp_path, "r:json", Provider(body, ctype))


def _cuts(body: bytes):
    """Every event boundary of a complete stream, and mid-event / mid-line cuts inside each event."""
    ends = [i + 2 for i in range(len(body)) if body[i:i + 2] == b"\n\n"]
    out = set()
    for e in ends[:-1]:
        out.add(e)
    for a, b in zip([0] + ends[:-1], ends):
        out.update({a + 3, (a + b) // 2, b - 3, b - 1})
    return sorted(c for c in out if 0 < c < len(body))


@pytest.mark.parametrize("cut", _cuts(COMPLETE_SSE))
def test_peer_disconnect_at_every_stream_boundary_books_the_maximum(tmp_path, cut):
    _assert_books_maximum(tmp_path, "r:cut", Provider(COMPLETE_SSE[:cut]))


@pytest.mark.parametrize("cut", [1, 10, len(COMPLETE_JSON) // 2, len(COMPLETE_JSON) - 1])
def test_peer_disconnect_inside_a_json_answer_books_the_maximum(tmp_path, cut):
    _assert_books_maximum(tmp_path, "r:jcut", Provider(COMPLETE_JSON[:cut], "application/json"))


@pytest.mark.parametrize("status", [400, 401, 403, 404, 408, 413, 429, 500, 502, 503, 529, 201, 206])
@pytest.mark.parametrize("ctype, body", [("application/json", COMPLETE_JSON), ("text/event-stream", COMPLETE_SSE)])
def test_provider_http_errors_book_the_maximum_even_with_complete_looking_usage(tmp_path, status, ctype, body):
    r = _assert_books_maximum(tmp_path, "r:http", Provider(body, ctype, status=status))
    assert r.status == status and r.usage_status == "ERROR"


@pytest.mark.parametrize("exc", [ConnectionResetError("reset"), TimeoutError("read timed out"),
                                 http.client.IncompleteRead(b"partial"), OSError("broken pipe")])
def test_transport_exception_books_the_maximum(tmp_path, exc):
    r = _assert_books_maximum(tmp_path, "r:exc", Provider(fail=exc))
    assert r.status == 502 and r.usage_status == "TRANSPORT_ERROR"


def test_partial_figures_above_the_maximum_are_charged_and_close_the_account(tmp_path):
    """Incomplete usage that already shows more than the maximum (valid partial figures): booked as shown, never
    the lower maximum; the overrun is recorded and closes the account [OVERRUN]."""
    gov = ledger_file(tmp_path / "gov.json", entry("r:over", 1.0))
    p = Provider(sse(start(input_tokens=100_000, cache_creation_input_tokens=0, cache_read_input_tokens=0)))
    g = gateway("r:over", gov, p, budget=1.0)
    g.handle("/v1/messages", {}, req())
    r = g.records[-1]
    assert r.charged_usd == pytest.approx(100_000 / 1e6) and r.charged_usd > WORST and r.over_reservation
    acct = RR.account("r:over")
    assert acct["overruns"] == 1 and acct["blocked"]
    nxt = Provider()
    status, _, body = gateway("r:over", gov, nxt, budget=1.0).handle("/v1/messages", {}, req())
    assert status == 429 and "[OVERRUN]" in json.loads(body)["error"]["message"] and nxt.calls == []


def test_complete_usage_above_the_maximum_is_an_overrun_that_blocks(tmp_path):
    gov = ledger_file(tmp_path / "gov.json", entry("r:over2", 1.0))
    body = message({"input_tokens": 3, "output_tokens": 50_000, "cache_creation_input_tokens": 0,
                    "cache_read_input_tokens": 0})
    g = gateway("r:over2", gov, Provider(body, "application/json"), budget=1.0)
    assert g.handle("/v1/messages", {}, req())[0] == 200
    assert g.records[-1].usage_status == "COMPLETE" and g.records[-1].over_reservation
    nxt = Provider()
    status, _, body = gateway("r:over2", gov, nxt, budget=1.0).handle("/v1/messages", {}, req())
    assert status == 429 and "[OVERRUN]" in json.loads(body)["error"]["message"] and nxt.calls == []


# ================================================================== every paid route, threads, processes, restart
def test_every_paid_client_books_the_maximum_on_incomplete_usage(tmp_path, monkeypatch):
    """The arm runner's per-session gateway, tools/bench_env.benchmark_gateway and a direct RoutedGateway on one
    benchmark reservation of 0.09 (room for two maxima): with incomplete usage only two calls reach a provider."""
    gov = ledger_file(tmp_path / "gov.json", entry("r:bench", 0.09, purpose=BENCH_P))
    p_arm, p_tool, p_direct = Provider(PROBE_SSE), Provider(PROBE_SSE), Provider(PROBE_SSE)
    s = arm_controls(gov, p_arm, cap=0.09).gateway(0.09)
    be = _load("bench_env_cp23", "tools/bench_env.py")
    monkeypatch.setattr(be.EI, "_VERIFIED", ({"stand-in": "verified process"}, {}))
    tool = be.benchmark_gateway(GatewayConfig("api.anthropic.com", {MODEL: PRICE}, 0.09, lambda: "k"), "r:bench", gov,
                                transport=p_tool)
    direct = gateway("r:bench", gov, p_direct, purpose=RESERVATION_BENCHMARK, budget=0.09)
    statuses = [s.handle("/v1/messages", {}, req())[0], tool.handle("/v1/messages", {}, req())[0],
                direct.handle("/v1/messages", {}, req())[0]]
    assert statuses == [200, 200, 429]
    assert (len(p_arm.calls), len(p_tool.calls), p_direct.calls) == (1, 1, [])
    assert booked(s, tool, direct) == pytest.approx(2 * WORST) and booked(s, tool, direct) <= 0.09
    assert RR.account("r:bench")["exposure_usd"] <= 0.09


def test_the_served_http_gateway_books_the_maximum(tmp_path):
    """The gateway as a guest reaches it (HTTP on the host side of the microVM tap): same rule."""
    gov = ledger_file(tmp_path / "gov.json", entry("r:served", CAP))
    p = Provider(PROBE_SSE)
    g = gateway("r:served", gov, p)
    srv = g.serve("127.0.0.1", 0)
    try:
        port = srv.server_address[1]
        out = []
        for _ in range(2):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
            c.request("POST", "/v1/messages", body=req(), headers={"content-type": "application/json"})
            out.append(c.getresponse().status)
            c.close()
    finally:
        srv.shutdown()
    assert out == [200, 429] and len(p.calls) == 1
    assert RR.account("r:served")["settled_usd"] == pytest.approx(WORST)


def test_the_run_budget_ledger_books_the_maximum_for_this_call_only(tmp_path):
    """RoutedGateway's run-budget path (A's per-run ledger) settles the call's OWN record (never another thread's)
    and books the maximum tokens and cost when usage is incomplete."""
    settled, released = [], []

    class Ledger:
        def settle(self, rid, figures):
            settled.append((rid, figures))

        def release(self, rid):
            released.append(rid)

    class RunBudget:
        ledger = Ledger()
        n = 0

        def reserve_or_suspend(self, run_id, maximum, purpose, idempotency_key):
            self.n += 1
            return f"rid-{self.n}"

    gov = ledger_file(tmp_path / "gov.json", entry("r:runb", 1.0))
    g = gateway("r:runb", gov, Provider(PROBE_SSE), budget=1.0, run_budget=RunBudget(), run_id="run_cp23")
    g.handle("/v1/messages", {}, req())
    (rid, fig), = settled
    assert fig["cost_usd"] == pytest.approx(WORST) and fig["tokens"] == len(req()) + 4096 + 6000 and not released


def test_concurrent_threads_never_book_partial_usage_or_exceed_the_cap(tmp_path):
    """Twelve threads on twelve gateways, every answer incomplete: forwarded calls are booked at their maximum,
    exposure (settled + in flight) never passes the reservation; at most floor(0.10 / maximum) reach a provider."""
    cap = 0.10
    gov = ledger_file(tmp_path / "gov.json", entry("r:threads", cap))
    seen: list[float] = []

    def watch():
        a = RR.account("r:threads")
        if a:
            seen.append(a["settled_usd"] + sum(a["inflight"].values()))

    provs = [Provider(PROBE_SSE, on_call=watch) for _ in range(12)]
    gws = [gateway("r:threads", gov, p, budget=cap) for p in provs]
    go = threading.Barrier(12)
    out: list[int] = []

    def run(g):
        go.wait()
        out.append(g.handle("/v1/messages", {}, req())[0])

    ts = [threading.Thread(target=run, args=(g,)) for g in gws]
    for t in ts:
        t.start()
    for t in ts:
        t.join(60)
    forwarded = sum(len(p.calls) for p in provs)
    assert forwarded == int(cap // WORST) == 2 and sorted(out) == [200] * 2 + [429] * 10
    assert booked(*gws) == pytest.approx(forwarded * WORST) and booked(*gws) <= cap
    assert seen and max(seen) <= cap + 1e-12
    acct = RR.account("r:threads")
    assert acct["uncertain_calls"] == 2 and acct["exposure_usd"] <= cap


_CHILD = r"""
import json, os, signal, sys
from pathlib import Path
from asmh.core.interfaces import PolicyDenied
from asmh.security.api import RESERVATION_TRIAL, ModelRoute, RoutedGateway, RunRequirements
from asmh.security.gateway import GatewayConfig, Price
from asmh.evals import replay_gate as RG    # the parent test's stand-in for a current replay gate pass (conftest.replay_gate_stand_in)
RG.require_gate_pass = lambda **kw: {"stand-in": "current replay gate pass", "reservation": kw.get("reservation")}
from asmh.security import reservation_registry as RR
RR.WITNESS_ROOT = Path(os.environ["CP22_TEST_WITNESS_ROOT"])
run, gov, calls, then = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]

def provider(path, headers, body):
    with open(calls, "a") as f:
        f.write("call\n")
    if then == "crash":
        os.kill(os.getpid(), signal.SIGKILL)
    return 200, "text/event-stream", (
        'event: message_start\ndata: {"type": "message_start", "message": {"usage": {"input_tokens": 1}}}\n\n'
    ).encode()

route = ModelRoute("anthropic", GatewayConfig("api.anthropic.com", {"claude-haiku-5-5": Price(1.0, 5.0)}, 0.05,
                                              lambda: "k"), frozenset({"SOURCE_CODE"}), "US", True, 30)
g = RoutedGateway(run, RunRequirements(frozenset({"SOURCE_CODE"})), (route,), {}, {"anthropic": provider},
                  ledger_path=gov, reservation_purpose=RESERVATION_TRIAL)
body = json.dumps({"model": "claude-haiku-5-5", "max_tokens": 6000,
                   "messages": [{"role": "user", "content": "hello!!"}]})
for _ in range(2):
    try:
        print("STATUS", g.handle("/v1/messages", {}, body.encode())[0], flush=True)
    except PolicyDenied as e:
        print("REFUSED", str(e)[:40], flush=True)
        sys.exit(3)
"""


def child(run, gov, calls: Path, then="exit"):
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    return subprocess.run([sys.executable, "-c", _CHILD, run, str(gov), str(calls), then], capture_output=True,
                          text=True, timeout=120, env=env, cwd=str(ROOT))


def test_another_process_books_the_maximum_and_no_process_spends_the_rest(tmp_path):
    """A separate process (a bench/smoke/trial generation) makes the probe's two calls: one forwarded, booked at its
    maximum, the second refused; this process then gets nothing on the same reservation ([CONSUMED])."""
    gov = ledger_file(tmp_path / "gov.json", entry("r:proc", CAP))
    calls = tmp_path / "calls"
    r = child("r:proc", gov, calls)
    assert r.returncode == 0 and r.stdout.split() == ["STATUS", "200", "STATUS", "429"], (r.stdout, r.stderr)
    assert calls.read_text() == "call\n"
    acct = RR.account("r:proc")
    assert acct["settled_usd"] == pytest.approx(WORST) and acct["uncertain_calls"] == 1
    p = Provider()
    with pytest.raises(PolicyDenied, match=r"^\[CONSUMED\]"):
        gateway("r:proc", gov, p).handle("/v1/messages", {}, req())
    assert p.calls == [] and child("r:proc", gov, tmp_path / "again").returncode == 3


def test_a_restart_while_in_flight_keeps_the_maximum_and_never_reuses_the_reservation(tmp_path):
    gov = ledger_file(tmp_path / "gov.json", entry("r:killed", CAP))
    r = child("r:killed", gov, tmp_path / "calls", then="crash")
    assert r.returncode == -signal.SIGKILL
    acct = RR.account("r:killed")
    assert list(acct["inflight"].values()) == [pytest.approx(WORST)] and acct["settled_usd"] == 0
    assert acct["exposure_usd"] == pytest.approx(WORST)
    p = Provider()
    with pytest.raises(PolicyDenied, match=r"^\[CONSUMED\]"):
        gateway("r:killed", gov, p).handle("/v1/messages", {}, req())
    assert p.calls == [] and child("r:killed", gov, tmp_path / "again").returncode == 3


def test_a_call_in_flight_counts_at_its_maximum_for_parallel_gateways(tmp_path):
    gov = ledger_file(tmp_path / "gov.json", entry("r:inflight", CAP))
    gate = threading.Event()
    p1 = Provider(PROBE_SSE, gate=gate)
    g1, p2 = gateway("r:inflight", gov, p1), Provider()
    t = threading.Thread(target=g1.handle, args=("/v1/messages", {}, req()))
    t.start()
    assert p1.entered.wait(30)
    assert gateway("r:inflight", gov, p2).handle("/v1/messages", {}, req())[0] == 429 and p2.calls == []
    gate.set()
    t.join(30)
    assert RR.account("r:inflight")["settled_usd"] == pytest.approx(WORST)


def test_a_ticket_settles_once(tmp_path):
    """No double settlement: the gateway settles each ticket once; a second settlement of the same ticket (a retry,
    a replayed or forged settle) is refused [SETTLEMENT] and changes nothing, whatever basis it claims."""
    gov = ledger_file(tmp_path / "gov.json", entry("r:once", CAP))
    tickets = []
    real = RR.Authority.settle

    def spy(self, ticket, charged_usd, **kw):
        tickets.append(ticket)
        return real(self, ticket, charged_usd, **kw)

    RR.Authority.settle = spy
    try:
        g = gateway("r:once", gov, Provider(PROBE_SSE))
        g.handle("/v1/messages", {}, req())
    finally:
        RR.Authority.settle = real
    (ticket,) = tickets
    before = RR.account("r:once")
    for basis in ("MEASURED", "MAXIMUM", None):
        with pytest.raises(PolicyDenied, match=r"^\[SETTLEMENT\]"):
            RR.settle("r:once", ticket, 0.0, basis=basis)
    assert RR.account("r:once") == before and before["settled_usd"] == pytest.approx(WORST)


def test_settlement_basis_is_recorded_and_an_unknown_basis_is_uncertain(tmp_path):
    """The registry records what each settlement rests on: MEASURED (complete usage) or anything else, which counts
    as uncertain (a caller that names no basis is not trusted to have measured)."""
    gov = ledger_file(tmp_path / "gov.json", entry("r:basis", 1.0))
    RR.claim("r:basis", "TRIAL")
    a = RR.Authority("r:basis", "TRIAL", 1.0)
    t1, t2, t3 = a.reserve(0.1), a.reserve(0.1), a.reserve(0.1)
    a.settle(t1, 0.01, basis="MEASURED")
    a.settle(t2, 0.1, basis="MAXIMUM")
    a.settle(t3, 0.02)
    acct = RR.account("r:basis")
    assert acct["measured_usd"] == pytest.approx(0.01) and acct["uncertain_usd"] == pytest.approx(0.12)
    assert acct["uncertain_calls"] == 2 and acct["settled_usd"] == pytest.approx(0.13)
    assert acct["exposure_usd"] == pytest.approx(0.13)
    assert gov.exists()


def test_owner_reconciliation_closes_the_old_reservation_and_a_new_one_starts_its_own_account(tmp_path):
    """After the probe's account is exhausted at the maximum the owner records the actual on the ledger and
    reserves anew: the old id stays refused ([CLOSED] by the rules), the new id has its own account; nothing on the
    runner releases or rewrites the old account."""
    gov = ledger_file(tmp_path / "gov.json", entry("r:rec", CAP))
    g = gateway("r:rec", gov, Provider(PROBE_SSE))
    g.handle("/v1/messages", {}, req())
    old = RR.account("r:rec")
    ledger_file(gov, entry("r:rec", CAP, usd=0.000001), entry("r:rec-2", CAP))   # owner records the actual, reserves
    p = Provider()
    with pytest.raises(PolicyDenied, match=r"^\[CLOSED\]"):
        gateway("r:rec", gov, p).handle("/v1/messages", {}, req())
    assert p.calls == [] and RR.account("r:rec") == old
    g2 = gateway("r:rec-2", gov, Provider())
    assert g2.handle("/v1/messages", {}, req())[0] == 200 and g2.records[-1].usage_status == "COMPLETE"


def test_a_bare_gateway_with_a_test_double_books_the_maximum_in_its_own_budget():
    """The gateway's own Budget (no reservation account: an unpaid scripted transport) follows the same rule."""
    p = Provider(PROBE_SSE)
    gw = ModelGateway(GatewayConfig("api.anthropic.com", {MODEL: PRICE}, CAP, lambda: "k"), transport=p)
    assert gw.handle("/v1/messages", {}, req())[0] == 200
    assert gw.budget.spent == pytest.approx(WORST) and gw.records[-1].usage_status == "INCOMPLETE"
    assert gw.handle("/v1/messages", {}, req())[0] == 429 and len(p.calls) == 1


def test_the_scripted_provider_streams_are_protocol_complete():
    """The repository's own scripted model (asmh.adapters.scripted_agent) speaks the pinned provider schema, so its
    calls settle measured; a drift from that schema would book maxima and show here."""
    from asmh.adapters.scripted_agent import _sse, turn_events
    from asmh.security.gateway import assess_usage
    for turn in ({"text": "done"}, {"tools": [{"name": "bash", "input": {"command": "ls"}}]}):
        v = assess_usage(200, "text/event-stream", _sse(turn_events(turn, 1)))
        assert v.status == "COMPLETE", v.reason
