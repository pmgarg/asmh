"""Run 42: the DESIGN run's first model call never settled. The model channel relays the gateway's response whole,
and the gateway answers only after the upstream stream completes, so the runtime's client saw no response headers for
the whole generation. The Anthropic SDK in Pi aborts at 10 minutes without headers and retries (each retry queued
behind the still-running upstream call), so a long generation never completed and the trial stopped for no progress.
Now a streaming call still running after HEAD_WAIT_S gets its 200 event-stream headers and SSE pings at once, then the
gateway's response as is, or one SSE error event when the gateway answered anything else. Fast answers, refusals and
non-streaming calls keep their exact status and bytes."""
import json
import re
import socket
import time

import pytest

from asmh.adapters.pi import model_channel as MC
from asmh.adapters.pi.channel import ModelTap, _UnixConn

SSE = (b'event: message_start\ndata: {"type": "message_start", "message": {"model": "m", "usage": {"input_tokens": 3, '
       b'"output_tokens": 1}}}\n\n'
       b'event: message_delta\ndata: {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, '
       b'"usage": {"output_tokens": 9}}\n\n'
       b'event: message_stop\ndata: {"type": "message_stop"}\n\n')


def serve(tmp_path, answer, delay):
    def handler(path, headers, body):
        time.sleep(delay)
        if isinstance(answer, Exception):
            raise answer
        return answer
    return MC.serve_model_channel(tmp_path / "m.sock", handler, head_wait_s=0.1, ping_s=0.05)


def post(tmp_path, stream=True):
    conn = _UnixConn(str(tmp_path / "m.sock"), 10)
    body = json.dumps({"model": "m", "max_tokens": 10, "stream": stream, "messages": []}).encode()
    t0 = time.monotonic()
    conn.request("POST", "/v1/messages", body=body, headers={"Content-Type": "application/json"})
    r = conn.getresponse()
    t_head = time.monotonic() - t0
    out = r.read()
    conn.close()
    return r.status, r.getheader("Content-Type"), r.getheader("Transfer-Encoding"), out, t_head


def test_a_long_streaming_call_gets_headers_and_pings_at_once_then_the_gateway_stream(tmp_path):
    srv = serve(tmp_path, (200, "text/event-stream", SSE), delay=0.6)
    try:
        status, ctype, te, out, t_head = post(tmp_path)
    finally:
        srv.shutdown()
    assert status == 200 and ctype == "text/event-stream" and te == "chunked"
    assert t_head < 0.5, "headers must not wait for the generation"
    assert out.count(MC.PING) >= 3 and out.endswith(SSE)
    calls = []
    tap = ModelTap(calls.append)
    tap.request(b"x")
    tap.response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                 + b"".join(f"{len(c):x}\r\n".encode() + c + b"\r\n" for c in (MC.PING, SSE)) + b"0\r\n\r\n")
    (c,) = calls
    assert (c["model"], c["output_tokens"], c["stop_reason"], c["error"]) == ("m", 9, "end_turn", None)


@pytest.mark.parametrize("answer,kind", [
    ((502, "application/json", b'{"error": {"type": "gateway_upstream_error", "message": "TimeoutError"}}'),
     "gateway_upstream_error"),
    ((500, "text/plain", b"boom"), "http_500"),
    (RuntimeError("inventory refused"), "gateway_refused")])
def test_a_long_call_that_ends_in_an_error_becomes_one_sse_error_event_the_client_raises(tmp_path, answer, kind):
    srv = serve(tmp_path, answer, delay=0.3)
    try:
        status, ctype, _, out, _ = post(tmp_path)
    finally:
        srv.shutdown()
    assert status == 200 and ctype == "text/event-stream"
    last = out.split(b"\n\n")[-2]
    assert last.startswith(b"event: error\ndata: ")
    err = json.loads(last.split(b"data: ", 1)[1])
    assert err["type"] == "error" and err["error"]["type"] == kind
    calls = []
    tap = ModelTap(calls.append)
    tap.request(b"x")
    tap.response(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(out)).encode() + b"\r\n\r\n" + out)
    assert calls[0]["error"] == kind


@pytest.mark.parametrize("stream,delay", [(True, 0.0), (False, 0.3)])
def test_refusals_fast_answers_and_non_streaming_calls_keep_their_exact_status_and_bytes(tmp_path, stream, delay):
    refusal = (429, "application/json", b'{"error": {"type": "budget_exhausted", "message": "no"}}')
    srv = serve(tmp_path, refusal, delay=delay)
    try:
        status, ctype, te, out, _ = post(tmp_path, stream=stream)
    finally:
        srv.shutdown()
    assert (status, ctype, te, out) == (429, "application/json", None, refusal[2])


def test_the_runtime_going_away_mid_wait_never_breaks_the_channel(tmp_path):
    srv = serve(tmp_path, (200, "text/event-stream", SSE), delay=0.4)
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(str(tmp_path / "m.sock"))
        b = json.dumps({"stream": True}).encode()
        s.sendall(b"POST /v1/messages HTTP/1.1\r\nHost: x\r\nContent-Length: " + str(len(b)).encode() + b"\r\n\r\n" + b)
        s.recv(64)
        s.close()                                        # client gone while the call runs
        time.sleep(0.6)
        status, _, _, out, _ = post(tmp_path)            # the channel still serves the next call
        assert status == 200 and out.endswith(SSE)
    finally:
        srv.shutdown()


def test_only_a_stream_true_body_is_a_streaming_call():
    assert MC.wants_stream(b'{"stream": true}')
    assert not any(MC.wants_stream(b) for b in (b'{"stream": "true"}', b"{}", b"[]", b"not json", b'{"stream": 1}'))


def test_a_body_over_the_limit_is_answered_413_and_the_connection_closed(tmp_path):
    """cp21 scale preflight: the channel answers a body over MAX_BODY before reading it. Kept alive, the connection's
    unread body was read as the next request and answered 414, which Pi saw in place of the 413."""
    called = []
    srv = MC.serve_model_channel(tmp_path / "m.sock", lambda p, h, b: called.append(1) or (200, "x", b"{}"))
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(10)
        s.connect(str(tmp_path / "m.sock"))
        s.sendall(b"POST /v1/messages HTTP/1.1\r\nHost: x\r\n" + f"Content-Length: {MC.MAX_BODY + 1}".encode()
                  + b"\r\n\r\n" + b'{"a": "' + b"x" * 70000)
        raw = b""
        try:
            while chunk := s.recv(65536):
                raw += chunk
        except ConnectionResetError:
            pass
        s.close()
        assert re.findall(rb"HTTP/1\.1 \d{3}", raw) == [b"HTTP/1.1 413"], raw[:400]       # no 414 after it
        assert b"Connection: close" in raw and not called
        assert b"request_too_large" in raw
    finally:
        srv.shutdown()
        srv.server_close()


def test_a_model_call_is_recorded_before_the_runtime_sees_the_last_byte_of_its_response(tmp_path):
    """cp21 scale preflight (model_channel_overflow, intermittent silent COMPLETED): the runtime decides a run from the
    LAST observed model call as soon as Pi exits, and Pi exits as soon as it has read a refused call's response. The
    in-sandbox forwarder's tap therefore records a call before the response's bytes are passed on: a client that has
    read the whole response always finds the call recorded (a slow observer makes the order deterministic)."""
    import threading
    from asmh.adapters.pi.channel import forward_tcp_to_unix
    sock = tmp_path / "m.sock"
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock))
    srv.listen(1)
    body = b'{"type": "error", "error": {"type": "request_too_large", "message": "x"}}'

    def serve():
        c, _ = srv.accept()
        c.recv(65536)
        c.sendall(b"HTTP/1.1 413 Payload Too Large\r\nContent-Type: application/json\r\n"
                  + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
        c.close()
    threading.Thread(target=serve, daemon=True).start()
    calls = []

    def slow(call):
        time.sleep(0.5)
        calls.append(call)
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    stop = forward_tcp_to_unix(port, str(sock), tap_factory=lambda: ModelTap(slow))
    try:
        c = socket.create_connection(("127.0.0.1", port), timeout=10)
        c.sendall(b"POST /v1/messages HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{}")
        raw = b""
        while not raw.endswith(body):
            chunk = c.recv(65536)
            assert chunk, raw
            raw += chunk
        assert raw.startswith(b"HTTP/1.1 413") and [x["status"] for x in calls] == [413]
        assert calls[0]["error"] == "request_too_large"
        c.close()
    finally:
        stop.set()
        srv.close()
