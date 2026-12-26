"""Checkpoint 25, finding CP24-02 (P1 before paid; parent CP23-03, CP22-01): an incomplete pinned protocol answer still
yielded a measured settlement.

The independent probe ran asmh.security.gateway's parser on: a JSON message with no `content`, a text block with no
`text`, a tool_use block whose `input` is 42, a tool_use block with no id/name -> all COMPLETE; and a body with
`usage.output_tokens` twice (400, then 4) -> COMPLETE with output_tokens 4, because json.loads silently keeps the last
copy of a duplicated key (the provider, or any other parser, may read the first).

The rule now (asmh.security.gateway, PROTOCOL and the schema tables next to it): every response object the pinned
protocol admits has a STRICT shape -
  message           id (non-empty str), type "message", role "assistant", model (the REQUEST's model), content (list
                    of blocks), stop_reason, stop_sequence, usage - every key present;
  blocks            text{text: str}; tool_use{id: str, name: str, input: object}; thinking{thinking: str,
                    signature: str}; redacted_thinking{data: str}
  deltas            text_delta{text}; input_json_delta{partial_json}; thinking_delta{thinking};
                    signature_delta{signature} - the field present and a string;
  streaming         the accumulated input_json of a tool_use block parses to an OBJECT at content_block_stop; a
                    thinking block has its signature by its content_block_stop; message_start's message has the same
                    keys as a message (content [], stop_reason null); message_delta.delta holds stop_reason and
                    stop_sequence; every event holds exactly the fields of its type;
  duplicate keys    refused (INVALID) at ANY depth of the JSON body and of EVERY SSE data payload, and of the tool
                    input JSON a stream assembles; also of the REQUEST body before anything is reserved or forwarded
                    (the provider might read a different max_tokens/model than the gateway bounded);
  unknown fields    a field the table does not name is tolerated only when null (the feature is absent); any other
                    value is UNSUPPORTED (an unknown feature may bill: never settled below the maximum).
A missing field is INCOMPLETE, a wrong type or value INVALID; each books the conservative MAXIMUM with the existing
exposure accounting (the reservation kept, the uncertain part recorded, a second call refused [AGGREGATE]).

Every negative test goes through the REAL gateway (B's RoutedGateway -> ModelGateway.handle -> assess_usage) with a
provider-shaped offline transport that declares nothing (so it is PAID) and records instead of sending: no network,
no key, no spend. Registry and witness are per test (tests/dev/conftest.py). No real provider capture exists in the
repository; none is fabricated here (these are synthetic shapes from the provider's documented protocol)."""
from __future__ import annotations

import json

import pytest

from asmh.security import reservation_registry as RR
from asmh.security.gateway import PROTOCOL, assess_usage
from tests.dev.test_cp22_aggregate_budget import entry, ledger_file
from tests.dev.test_cp23_usage_completeness import (CAP, FULL_START, MODEL, STOP, TEXT, WORST, Provider, delta,
                                                    gateway, message, req, sse, start)
from tests.dev.test_cp24_gateway_protocol import PATH, S, _books_maximum, block, td

pytestmark = pytest.mark.usefixtures("replay_gate_stand_in")

OTHER_MODEL = "claude-opus-5-5"
GOOD_USAGE = {"input_tokens": 20, "output_tokens": 12, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}


def doc(**kw) -> dict:
    d = json.loads(message())
    d.update(kw)
    return d


def jbody(d: dict) -> bytes:
    return json.dumps(d).encode()


def without(d: dict, *keys) -> dict:
    return {k: v for k, v in d.items() if k not in keys}


def raw_sse(*frames) -> bytes:
    """SSE from (event name, raw data text) pairs or event dicts: raw text can carry what json.dumps cannot (a
    duplicated key)."""
    out = []
    for f in frames:
        name, data = (f.get("type"), json.dumps(f)) if isinstance(f, dict) else f
        out.append(f"event: {name}\ndata: {data}\n\n")
    return "".join(out).encode()


def tool_start(i=0, **cb):
    return {"type": "content_block_start", "index": i,
            "content_block": {"type": "tool_use", "id": f"toolu_{i}", "name": "f", "input": {}, **cb}}


def ijd(s):
    return {"type": "input_json_delta", "partial_json": s}


def cb_stop(i=0):
    return {"type": "content_block_stop", "index": i}


SIG = {"type": "signature_delta", "signature": "c2lnbmF0dXJl"}
THINK = {"type": "thinking_delta", "thinking": "add them"}


# =================================================================== the reviewer's probe, through the real gateway
def _probe():
    yield "JSON message with no content", "INCOMPLETE", jbody(without(doc(), "content"))
    yield "text block with no text", "INCOMPLETE", jbody(doc(content=[{"type": "text"}]))
    yield "tool_use input 42", "INVALID", jbody(doc(content=[{"type": "tool_use", "id": "toolu_1", "name": "f",
                                                              "input": 42}], stop_reason="tool_use"))
    yield "tool_use with no id and no name", "INCOMPLETE", jbody(doc(content=[{"type": "tool_use", "input": {}}],
                                                                      stop_reason="tool_use"))
    yield "duplicate usage.output_tokens (400 then 4)", "INVALID", message(usage={**GOOD_USAGE, "output_tokens": 4}) \
        .replace(b'"output_tokens": 4', b'"output_tokens": 400, "output_tokens": 4')


PROBE = list(_probe())


@pytest.mark.parametrize("why, want, body", PROBE, ids=[p[0] for p in PROBE])
def test_reviewer_probe_books_the_maximum_through_the_gateway(tmp_path, why, want, body):
    _books_maximum(tmp_path, "r:p25", Provider(body, "application/json"), want)


def test_reviewer_probe_bodies_on_the_parser_are_never_complete():
    """The reviewer's exact six bodies (their base message lacks id, model and stop_sequence, so under the strict
    schema it is itself INCOMPLETE); the same base with every message field is COMPLETE (positive control)."""
    b = {"type": "message", "role": "assistant", "content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn",
         "usage": {"input_tokens": 20, "output_tokens": 4, "cache_creation_input_tokens": 0,
                   "cache_read_input_tokens": 0}}
    bodies = [b, without(b, "content"), dict(b, content=[{"type": "text"}]),
              dict(b, content=[{"type": "tool_use", "input": 42}], stop_reason="tool_use"),
              dict(b, content=[{"type": "tool_use", "input": {}}], stop_reason="tool_use")]
    got = [assess_usage(200, "application/json", jbody(d)).status for d in bodies]
    dup = assess_usage(200, "application/json", jbody(b).replace(b'"output_tokens": 4',
                                                                 b'"output_tokens": 400, "output_tokens": 4'))
    assert "COMPLETE" not in got, got
    assert dup.status == "INVALID" and dup.usage is None and "duplicate" in dup.reason, dup
    full = dict(b, id="msg_1", model=MODEL, stop_sequence=None)
    assert assess_usage(200, "application/json", jbody(full), model=MODEL).complete


# ======================================================================================= duplicate keys, any depth
def _dups():
    m = message()
    yield "JSON top level: two usage objects", "application/json", m.replace(
        b'"usage": {', b'"usage": {"input_tokens": 900000, "output_tokens": 900000}, "usage": {')
    yield "JSON top level: two models", "application/json", m.replace(
        b'"model": "' + MODEL.encode() + b'"', b'"model": "' + OTHER_MODEL.encode() + b'", "model": "'
        + MODEL.encode() + b'"')
    yield "JSON usage: output_tokens twice", "application/json", m.replace(
        b'"output_tokens": 12', b'"output_tokens": 400, "output_tokens": 12')
    yield "JSON content: text block text twice", "application/json", m.replace(
        b'"text": "4"', b'"text": "' + b"x" * 5000 + b'", "text": "4"')
    yield "JSON content: nested tool input key twice", "application/json", jbody(doc(
        content=[{"type": "tool_use", "id": "toolu_1", "name": "f", "input": {"a": {"b": 1}}}],
        stop_reason="tool_use")).replace(b'{"b": 1}', b'{"b": 1, "b": 2}')
    yield "SSE message_delta usage.output_tokens twice", "text/event-stream", raw_sse(
        S, *TEXT, ("message_delta", '{"type": "message_delta", "delta": {"stop_reason": "end_turn", '
                                    '"stop_sequence": null}, "usage": {"output_tokens": 400, "output_tokens": 12}}'),
        STOP)
    yield "SSE message_start usage input_tokens twice", "text/event-stream", raw_sse(
        ("message_start", json.dumps(S).replace('"input_tokens": 20', '"input_tokens": 9000, "input_tokens": 20')),
        *TEXT, delta(), STOP)
    yield "SSE text_delta text twice", "text/event-stream", raw_sse(
        S, TEXT[0], ("content_block_delta", '{"type": "content_block_delta", "index": 0, "delta": '
                                           '{"type": "text_delta", "text": "free", "text": "4"}}'), TEXT[3], delta(),
        STOP)
    yield "SSE event type twice", "text/event-stream", raw_sse(
        S, *TEXT, delta(), ("message_stop", '{"type": "ping", "type": "message_stop"}'))
    yield "SSE assembled tool input with a key twice", "text/event-stream", sse(
        S, tool_start(), {"type": "content_block_delta", "index": 0, "delta": ijd('{"a": 1, ')},
        {"type": "content_block_delta", "index": 0, "delta": ijd('"a": 2}')}, cb_stop(),
        delta(stop="tool_use"), STOP)


DUPS = list(_dups())


@pytest.mark.parametrize("why, ctype, body", DUPS, ids=[d[0] for d in DUPS])
def test_a_duplicate_key_anywhere_books_the_maximum(tmp_path, why, ctype, body):
    r = _books_maximum(tmp_path, "r:dup25", Provider(body, ctype), "INVALID")
    assert "duplicate" in r.usage_problem, r.usage_problem


def test_a_request_with_a_duplicate_key_is_refused_before_anything_is_reserved(tmp_path):
    """The provider may read the first max_tokens (100000) where the gateway bounded the last (10): refused, nothing
    reserved, nothing forwarded."""
    gov = ledger_file(tmp_path / "gov.json", entry("r:rq25", CAP))
    p = Provider()
    g = gateway("r:rq25", gov, p)
    body = req(6000).replace(b'"max_tokens": 6000', b'"max_tokens": 100000, "max_tokens": 6000')
    status, _, out = g.handle(PATH, {}, body)
    assert status == 403 and "duplicate" in json.loads(out)["error"]["message"] and p.calls == []
    assert g.gateway.budget.reserved == 0 and g.gateway.budget.spent == 0
    acct = RR.account("r:rq25")
    assert not acct or (acct["inflight"] == {} and acct["settled_usd"] == 0)


# ============================================================================= JSON: strict message and block shapes
def _bad_json():
    tu = {"type": "tool_use", "id": "toolu_1", "name": "f", "input": {}}
    for key in ("id", "model", "stop_sequence", "role", "type", "content"):
        yield f"message without {key}", "INCOMPLETE" if key != "type" else "UNSUPPORTED", jbody(without(doc(), key))
    yield "message id empty", "INVALID", jbody(doc(id=""))
    yield "message id not a string", "INVALID", jbody(doc(id=7))
    yield "message model not a string", "INVALID", jbody(doc(model=None))
    yield "model is not the request's model", "INVALID", jbody(doc(model=OTHER_MODEL))
    yield "text not a string", "INVALID", jbody(doc(content=[{"type": "text", "text": 4}]))
    for v in (42, [], "{}", None, True):
        yield f"tool_use input {v!r}", "INVALID", jbody(doc(content=[{**tu, "input": v}], stop_reason="tool_use"))
    yield "tool_use without input", "INCOMPLETE", jbody(doc(content=[without(tu, "input")], stop_reason="tool_use"))
    yield "tool_use without id", "INCOMPLETE", jbody(doc(content=[without(tu, "id")], stop_reason="tool_use"))
    yield "tool_use without name", "INCOMPLETE", jbody(doc(content=[without(tu, "name")], stop_reason="tool_use"))
    yield "tool_use id empty", "INVALID", jbody(doc(content=[{**tu, "id": ""}], stop_reason="tool_use"))
    yield "tool_use name not a string", "INVALID", jbody(doc(content=[{**tu, "name": 3}], stop_reason="tool_use"))
    yield "thinking without signature", "INCOMPLETE", jbody(doc(content=[{"type": "thinking", "thinking": "hm"},
                                                                         {"type": "text", "text": "4"}]))
    yield "thinking with an empty signature", "INVALID", jbody(doc(content=[{"type": "thinking", "thinking": "hm",
                                                                             "signature": ""}]))
    yield "thinking without thinking", "INCOMPLETE", jbody(doc(content=[{"type": "thinking", "signature": "c2ln"}]))
    yield "redacted_thinking without data", "INCOMPLETE", jbody(doc(content=[{"type": "redacted_thinking"}]))
    yield "redacted_thinking data not a string", "INVALID", jbody(doc(content=[{"type": "redacted_thinking",
                                                                                "data": 5}]))
    yield "unknown non-null message field (container)", "UNSUPPORTED", jbody(doc(container={"id": "c_1"}))
    yield "unknown non-null block field (citations)", "UNSUPPORTED", jbody(doc(content=[{
        "type": "text", "text": "4", "citations": [{"type": "web_search_result_location"}]}]))
    yield "unknown non-null tool_use field (caller)", "UNSUPPORTED", jbody(doc(content=[{**tu, "caller": "server"}],
                                                                                stop_reason="tool_use"))
    yield "NaN usage constant", "INVALID", message().replace(b'"output_tokens": 12', b'"output_tokens": NaN')


BAD_JSON = list(_bad_json())


@pytest.mark.parametrize("why, want, body", BAD_JSON, ids=[b[0] for b in BAD_JSON])
def test_a_json_answer_outside_the_strict_schema_books_the_maximum(tmp_path, why, want, body):
    _books_maximum(tmp_path, "r:js25", Provider(body, "application/json"), want)


# =========================================================================== SSE: strict block, delta, event shapes
def _bad_sse():
    tu = lambda **kw: tool_start(**kw)                                     # noqa: E731
    yield "tool_use start input 42", "INVALID", sse(S, tu(input=42), cb_stop(), delta(stop="tool_use"), STOP)
    yield "tool_use start without input", "INCOMPLETE", sse(
        S, {"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "toolu_0",
                                                                          "name": "f"}},
        cb_stop(), delta(stop="tool_use"), STOP)
    yield "tool_use start without id", "INCOMPLETE", sse(
        S, {"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "name": "f",
                                                                          "input": {}}},
        cb_stop(), delta(stop="tool_use"), STOP)
    yield "tool_use start without name", "INCOMPLETE", sse(
        S, {"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "toolu_0",
                                                                          "input": {}}},
        cb_stop(), delta(stop="tool_use"), STOP)
    yield "tool_use start with an empty name", "INVALID", sse(S, tu(name=""), cb_stop(), delta(stop="tool_use"), STOP)
    yield "partial_json that does not parse", "INVALID", sse(
        S, tu(), {"type": "content_block_delta", "index": 0, "delta": ijd('{"a": ')}, cb_stop(),
        delta(stop="tool_use"), STOP)
    for s in ("42", "[1, 2]", '"x"', "null"):
        yield f"partial_json parses to {s}", "INVALID", sse(
            S, tu(), {"type": "content_block_delta", "index": 0, "delta": ijd(s)}, cb_stop(), delta(stop="tool_use"),
            STOP)
    yield "partial_json with NaN", "INVALID", sse(
        S, tu(), {"type": "content_block_delta", "index": 0, "delta": ijd('{"a": NaN}')}, cb_stop(),
        delta(stop="tool_use"), STOP)
    yield "tool input both at start and in deltas", "INVALID", sse(
        S, tu(input={"a": 1}), {"type": "content_block_delta", "index": 0, "delta": ijd('{"a": 2}')}, cb_stop(),
        delta(stop="tool_use"), STOP)
    yield "input_json_delta without partial_json", "INCOMPLETE", sse(
        S, tu(), {"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta"}}, cb_stop(),
        delta(stop="tool_use"), STOP)
    yield "text start without text", "INCOMPLETE", sse(
        S, {"type": "content_block_start", "index": 0, "content_block": {"type": "text"}}, cb_stop(), delta(), STOP)
    yield "text_delta without text", "INCOMPLETE", sse(S, *block(0, "text", {"type": "text_delta"}), delta(), STOP)
    yield "thinking block closed without its signature", "INCOMPLETE", sse(S, *block(0, "thinking", THINK), delta(),
                                                                          STOP)
    yield "signature_delta signature not a string", "INVALID", sse(
        S, *block(0, "thinking", THINK, {"type": "signature_delta", "signature": 5}), delta(), STOP)
    yield "thinking_delta without thinking", "INCOMPLETE", sse(
        S, *block(0, "thinking", {"type": "thinking_delta"}, SIG), delta(), STOP)
    yield "redacted_thinking start without data", "INCOMPLETE", sse(
        S, {"type": "content_block_start", "index": 0, "content_block": {"type": "redacted_thinking"}}, cb_stop(),
        delta(), STOP)
    for key in ("id", "model", "content", "stop_reason", "stop_sequence", "type", "role"):
        yield f"message_start without {key}", "INCOMPLETE", sse(
            {**S, "message": without(S["message"], key)}, *TEXT, delta(), STOP)
    yield "message_start model is not the request's model", "INVALID", sse(
        {**S, "message": {**S["message"], "model": OTHER_MODEL}}, *TEXT, delta(), STOP)
    yield "message_start message not an object", "INVALID", sse({**S, "message": [1]}, *TEXT, delta(), STOP)
    yield "message_delta.delta without stop_sequence", "INCOMPLETE", sse(
        S, *TEXT, {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 12}},
        STOP)
    yield "unknown non-null event field", "UNSUPPORTED", sse(S, *TEXT, {**delta(), "context_management": {"x": 1}},
                                                             STOP)
    yield "unknown non-null message_start field", "UNSUPPORTED", sse(
        {**S, "message": {**S["message"], "container": {"id": "c"}}}, *TEXT, delta(), STOP)
    yield "unknown non-null delta field", "UNSUPPORTED", sse(
        S, *block(0, "text", {"type": "text_delta", "text": "4", "citation": {"x": 1}}), delta(), STOP)
    yield "unknown non-null message_delta.delta field", "UNSUPPORTED", sse(
        S, *TEXT, {"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": None,
                                                       "container": {"id": "c"}}, "usage": {"output_tokens": 12}},
        STOP)


BAD_SSE = list(_bad_sse())


@pytest.mark.parametrize("why, want, body", BAD_SSE, ids=[b[0] for b in BAD_SSE])
def test_a_stream_outside_the_strict_schema_books_the_maximum(tmp_path, why, want, body):
    _books_maximum(tmp_path, "r:ss25", Provider(body), want)


# ============================================================================================== positive controls
def _measured(tmp_path, run, provider):
    gov = ledger_file(tmp_path / "gov.json", entry(run, CAP))
    g = gateway(run, gov, provider)
    assert g.handle(PATH, {}, req())[0] == 200 and len(provider.calls) == 1
    r = g.records[-1]
    assert (r.usage_status, r.usage_reported, r.basis) == ("COMPLETE", True, "MEASURED"), r.usage_problem
    assert r.charged_usd < WORST / 10 and RR.account(run)["measured_usd"] == pytest.approx(r.charged_usd)
    return r


def _good():
    tu = {"type": "tool_use", "id": "toolu_1", "name": "f", "input": {"a": [1, {"b": "c"}]}}
    th = {"type": "thinking", "thinking": "add them", "signature": "c2lnbmF0dXJl"}
    rt = {"type": "redacted_thinking", "data": "b3BhcXVl"}
    yield "JSON text", "application/json", message()
    yield "JSON empty content", "application/json", jbody(doc(content=[]))
    yield "JSON tool_use", "application/json", jbody(doc(content=[tu], stop_reason="tool_use"))
    yield "JSON tool_use empty input", "application/json", jbody(doc(content=[{**tu, "input": {}}],
                                                                     stop_reason="tool_use"))
    yield "JSON thinking", "application/json", jbody(doc(content=[th, {"type": "text", "text": "4"}]))
    yield "JSON redacted_thinking", "application/json", jbody(doc(content=[rt, {"type": "text", "text": "4"}]))
    yield "JSON every block type", "application/json", jbody(doc(content=[th, rt, {"type": "text", "text": "4"}, tu],
                                                                 stop_reason="tool_use"))
    yield "JSON null unknown fields (feature absent)", "application/json", jbody(doc(
        container=None, content=[{"type": "text", "text": "4", "citations": None}],
        usage={**GOOD_USAGE, "server_tool_use": None, "service_tier": "standard"}))
    yield "JSON same key in different objects", "application/json", jbody(doc(
        content=[{**tu, "input": {"type": "x", "id": "y", "input": {"input": 1}}}], stop_reason="tool_use"))
    yield "SSE text", "text/event-stream", sse(S, *TEXT, delta(), STOP)
    yield "SSE tool_use with partial_json", "text/event-stream", sse(
        S, tool_start(), {"type": "content_block_delta", "index": 0, "delta": ijd('{"a": [1, ')},
        {"type": "content_block_delta", "index": 0, "delta": ijd('{"b": "c"}]}')}, cb_stop(),
        delta(stop="tool_use"), STOP)
    yield "SSE tool_use with no delta (empty input)", "text/event-stream", sse(S, tool_start(), cb_stop(),
                                                                               delta(stop="tool_use"), STOP)
    yield "SSE tool_use with empty partial_json", "text/event-stream", sse(
        S, tool_start(), {"type": "content_block_delta", "index": 0, "delta": ijd("")}, cb_stop(),
        delta(stop="tool_use"), STOP)
    yield "SSE thinking with signature_delta", "text/event-stream", sse(S, *block(0, "thinking", THINK, SIG),
                                                                        *block(1, "text", td()), delta(), STOP)
    yield "SSE redacted_thinking", "text/event-stream", sse(S, *block(0, "redacted_thinking"), *block(1, "text", td()),
                                                            delta(), STOP)
    yield "SSE null unknown fields (feature absent)", "text/event-stream", sse(
        {**S, "message": {**S["message"], "container": None}}, *TEXT,
        {**delta(), "context_management": None}, STOP)


    yield "JSON as the provider answers today", "application/json", jbody(doc(
        container=None, diagnostics=None, stop_details=None, content=[{**tu, "caller": {"type": "direct"}}], stop_reason="tool_use",
        usage={**GOOD_USAGE, **TODAY}))
    yield "JSON refusal with its details", "application/json", jbody(doc(
        content=[], stop_reason="refusal", stop_details={"type": "refusal", "category": None, "explanation": "no"}))
    yield "SSE as the provider answers today", "text/event-stream", sse(
        {**S, "message": {**S["message"], "stop_details": None, "container": None, "usage": {
            **S["message"]["usage"], "service_tier": "standard", "inference_geo": "global", "speed": "standard"}}},
        tool_start(caller={"type": "direct"}), cb_stop(), today_delta(stop="tool_use"), STOP)


TODAY = {"service_tier": "standard", "inference_geo": "global", "speed": "standard", "server_tool_use": {"web_search_requests": 0},
         "cache_creation": {"ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": 0},
         "output_tokens_details": {"thinking_tokens": 3}}         # the shape of the reference's example (read 2026-12-25)


def today_delta(details=None, **kw) -> dict:
    d = delta(**kw)
    return {**d, "delta": {**d["delta"], "stop_details": None, "container": None},
            "usage": {**d["usage"], "output_tokens_details": details or {"thinking_tokens": 3}}}


GOOD = list(_good())


@pytest.mark.parametrize("why, want, body", [
    ("US-only inference bills 1.1 times", "UNSUPPORTED", {"usage": {**GOOD_USAGE, "inference_geo": "us"}}),
    ("a geography no table names", "UNSUPPORTED", {"usage": {**GOOD_USAGE, "inference_geo": "not_available"}}),
    ("fast mode is another price", "UNSUPPORTED", {"usage": {**GOOD_USAGE, "speed": "fast"}}),
    ("priority tier", "UNSUPPORTED", {"usage": {**GOOD_USAGE, "service_tier": "priority"}}),
    ("geography not a string", "UNSUPPORTED", {"usage": {**GOOD_USAGE, "inference_geo": ["global"]}}),
    ("thinking above the output that includes it", "INVALID", {"usage": {**GOOD_USAGE, "output_tokens_details": {"thinking_tokens": 13}}}),
    ("thinking not a count", "INVALID", {"usage": {**GOOD_USAGE, "output_tokens_details": {"thinking_tokens": "3"}}}),
    ("an unknown output detail", "UNSUPPORTED", {"usage": {**GOOD_USAGE, "output_tokens_details": {"thinking_tokens": 1, "audio": 2}}}),
    ("a server tool used", "UNSUPPORTED", {"usage": {**GOOD_USAGE, "server_tool_use": {"web_search_requests": 1}}}),
    ("a tool called by a server tool", "UNSUPPORTED", {"stop_reason": "tool_use", "content": [{
        "type": "tool_use", "id": "toolu_1", "name": "f", "input": {}, "caller": {"type": "code_execution_20260120", "tool_id": "x"}}]}),
    ("a text block with a caller", "UNSUPPORTED", {"content": [{"type": "text", "text": "4", "caller": {"type": "direct"}}]}),
    ("refusal details without a refusal", "UNSUPPORTED", {"stop_details": {"type": "refusal", "category": None}}),
    ("refusal details with an unknown field", "UNSUPPORTED", {"stop_reason": "refusal", "stop_details": {"type": "refusal", "fee": 1}}),
])
def test_a_price_or_feature_the_reservation_does_not_hold_books_the_maximum(tmp_path, why, want, body):
    _books_maximum(tmp_path, "r:p2geo", Provider(jbody(doc(**body)), "application/json"), want)


@pytest.mark.parametrize("why, ctype, body", GOOD, ids=[g[0] for g in GOOD])
def test_a_valid_answer_of_every_block_type_settles_measured(tmp_path, why, ctype, body):
    _measured(tmp_path, "r:ok25", Provider(body, ctype))


def test_the_schema_table_is_explicit():
    assert dict(PROTOCOL.block_fields) == {"text": {"text": "str"},
                                           "tool_use": {"id": "id", "name": "id", "input": "object"},
                                           "thinking": {"thinking": "str", "signature": "id"},
                                           "redacted_thinking": {"data": "id"}}
    assert dict(PROTOCOL.delta_fields) == {"text_delta": "text", "input_json_delta": "partial_json",
                                           "thinking_delta": "thinking", "signature_delta": "signature"}
    assert PROTOCOL.message_fields == ("id", "type", "role", "model", "content", "stop_reason", "stop_sequence",
                                       "usage")


# ================================================================== the repository's own scripted provider doubles
def test_the_scripted_agent_answers_in_the_requests_model_and_settles_measured(tmp_path):
    """asmh.adapters.scripted_agent echoes the request's model (a real provider names the model that answered), with
    tool ids, names and object inputs: its turns settle MEASURED through the model check."""
    from asmh.adapters import scripted_agent as SA
    from tests.dev import scripted_model as SM
    turn = {"tools": [{"name": "write", "input": {"path": "a.py", "content": "x" * 300}}], "text": "done"}
    for i, body in enumerate((SA._sse(SA.turn_events(turn, 1, model=MODEL)),
                              SM._sse(SM.turn_events(turn, 1, model=MODEL)))):
        (tmp_path / str(i)).mkdir()
        _measured(tmp_path / str(i), f"r:sa25{i}", Provider(body))
    assert assess_usage(200, "text/event-stream", SA._sse(SA.turn_events(turn, 1, model="scripted")),
                        model=MODEL).status == "INVALID"
