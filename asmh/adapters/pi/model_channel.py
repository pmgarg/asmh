"""The run's model channel (S1.6.2 with S1.3.4 / S1.5.4; FR-CP-07/08, NFR-SE-05; K1 s6 mw.budget; LLD C02.5, C19.2).

Inside the sandbox the runtime reaches a model only through `model.sock`. The adapter serves that socket on the host
with the run's model gateway, which the control plane builds for the run (port `model_gateway_for(start_request)`),
normally B's `RoutedGateway(..., run_budget=BudgetControl, run_id=run_id)`: route per data class, pinned models,
redaction, and for EVERY call a reservation of the call's maximum against the run and project budget before it is
forwarded (refusal: 429 `budget_exhausted`, the task suspended for budget, nothing forwarded), then settlement from
the provider-reported usage. The adapter adds no model logic of its own and has no other model path: there is no
socket relay straight to an upstream any more.

`unix_transport(path)` is a gateway Transport to a model server listening on a Unix socket (a local model, or the
scripted model double used by the plumbing tests).
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Callable, Mapping

from asmh.adapters.pi.channel import MAX_BODY, NOTHING, _UnixConn, _UnixHTTPServer
from asmh.core.api import BodyTooLarge, body_length, cost_nothing, http_post

Handler = Callable[[str, Mapping[str, str], bytes], "tuple[int, str, bytes]"]   # path, headers, body -> status, ctype, body
MAX_LINE, MAX_TRAILERS = 1024, 100


def _read_chunked(rfile) -> bytes:
    def line() -> bytes:                         # a line without an end was kept in memory as long as it came (FR-13-1)
        got = rfile.readline(MAX_LINE)
        if not got.endswith(b"\n"):
            raise ValueError("a line of the chunked body has no end")
        return got.strip()

    out = bytearray()
    while True:
        size = int(line().split(b";")[0].strip(), 16)
        if size < 0:                             # -1 would read until the client closes (SEC-12)
            raise ValueError("a negative chunk size")
        if size == 0:
            if all(line() for _ in range(MAX_TRAILERS)):
                raise ValueError("the chunked body has no end")
            return bytes(out)
        if len(out) + size > MAX_BODY:
            raise BodyTooLarge(f"request body above {MAX_BODY} bytes")
        out += rfile.read(size)
        line()


# Run 42: the gateway returns a call's response only once the upstream stream is complete, so a streaming call that
# generates for longer than the runtime client's time-to-headers limit (Anthropic SDK default: 10 minutes, then up to 2
# retries, each queued behind the still-running upstream call) was aborted and retried in a loop with nothing settled.
# A streaming request still unanswered after HEAD_WAIT_S gets its 200 event-stream headers at once and an SSE `ping`
# event every PING_S (the Anthropic stream's own keep-alive, which clients skip); the gateway's response follows as is,
# or, when the gateway answers anything but a 200 event stream, as one SSE `error` event carrying its status and type.
# Refusals (budget, policy) answer before HEAD_WAIT_S, so they keep their HTTP status.
HEAD_WAIT_S = 20.0
PING_S = 15.0
PING = b'event: ping\ndata: {"type": "ping"}\n\n'


def wants_stream(body: bytes) -> bool:
    try:
        return json.loads(body).get("stream") is True
    except (ValueError, AttributeError):
        return False


def sse_error(status: int, ctype: str, out: bytes) -> bytes:
    """The gateway's non-stream answer as one Anthropic SSE error event, which says when the call was booked at nothing (its status
    and shape, which say it otherwise, do not reach the runtime this way)."""
    try:
        err = json.loads(out).get("error") or {}
    except (ValueError, AttributeError):
        err = {}
    if not isinstance(err, dict):
        err = {}
    data = {"type": "error", "error": {"type": str(err.get("type") or f"http_{status}"),
                                       "message": str(err.get("message") or f"gateway status {status}")[:2000],
                                       "status": status, **({"booked": NOTHING} if cost_nothing(status, ctype, out) else {})}}
    return b"event: error\ndata: " + json.dumps(data).encode() + b"\n\n"


def provider_stream(out: bytes) -> bytes:
    """The provider's event stream as it came, without the word only this channel may say: that a failed call was booked at nothing."""
    lines = out.split(b"\n")
    for n, line in enumerate(lines):
        if line.startswith(b"data:") and b"error" in line:
            try:
                ev = json.loads(line[5:])
            except (ValueError, RecursionError):
                continue
            if isinstance(ev, dict) and isinstance(ev.get("error"), dict) and "booked" in ev["error"]:
                lines[n] = b"data: " + json.dumps({**ev, "error": {k: v for k, v in ev["error"].items() if k != "booked"}}).encode()
    return b"\n".join(lines)


def serve_model_channel(sock_path: str | Path, handler: Handler, *, head_wait_s: float | None = None,
                        ping_s: float | None = None) -> _UnixHTTPServer:
    """Serve `handler` (the run's model gateway) on a Unix socket. A response is relayed whole, except a streaming
    call still running after `head_wait_s`, which gets its headers and keep-alive pings first (run 42)."""
    head_wait = HEAD_WAIT_S if head_wait_s is None else head_wait_s
    ping_every = PING_S if ping_s is None else ping_s

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _reply(self, status: int, ctype: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype or "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):                      # noqa: N802
            try:
                if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
                    body = _read_chunked(self.rfile)
                else:
                    n = body_length(self.headers, MAX_BODY)
                    body = self.rfile.read(n) if n else b""
            except ValueError as e:
                # the body is not read, so the connection is closed after the answer: kept alive, the unread body
                # was parsed as the next request and answered 414, hiding the 413 (cp21 scale preflight)
                self.close_connection = True
                large = isinstance(e, BodyTooLarge)
                self.send_response(413 if large else 400)
                self.send_header("Content-Type", "application/json")
                self.send_header("Connection", "close")
                out = json.dumps({"error": {"type": "request_too_large" if large else "invalid_request_error", "message": str(e)}}).encode()
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)
                return
            headers = {k: v for k, v in self.headers.items()}
            got: list = []
            done = threading.Event()

            def call() -> None:
                try:
                    status, ctype, out = handler(self.path, headers, body)
                    got.append((status, ctype, provider_stream(out) if "text/event-stream" in (ctype or "") else out))
                except Exception as e:          # a refusal raised by the gateway (policy, inventory): never forwarded
                    got.append((403, "application/json", json.dumps({"error": {
                        "type": getattr(e, "extensions", {}).get("gateway_error") or "gateway_refused", "message": f"{type(e).__name__}: {e}"}}).encode()))
                finally:
                    done.set()
            if not wants_stream(body):
                call()
                self._reply(*got[0])
                return
            threading.Thread(target=call, name="asmh-model-call", daemon=True).start()
            if done.wait(head_wait):
                self._reply(*got[0])
                return
            try:                                # long generation: commit to a 200 event stream, keep it alive
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Transfer-Encoding", "chunked")
                self.send_header("Connection", "close")    # as it is: a next request on it would get no answer
                self.end_headers()
                while not done.wait(ping_every):
                    self._chunk(PING)
                status, ctype, out = got[0]
                self._chunk(out if status == 200 and "text/event-stream" in (ctype or "")
                            else sse_error(status, ctype, out))
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
            except OSError:
                pass                            # the runtime went away; the gateway still settles the call
            self.close_connection = True

        def _chunk(self, data: bytes) -> None:
            if data:
                self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
                self.wfile.flush()

    p = Path(sock_path)
    if p.exists():
        p.unlink()
    srv = _UnixHTTPServer(str(p), H)
    p.chmod(0o666)
    threading.Thread(target=srv.serve_forever, name="asmh-model-channel", daemon=True).start()
    return srv


def unix_transport(sock_path: str | Path, *, timeout_s: float = 600.0):
    """A model-gateway Transport to an HTTP model server on a Unix socket."""
    def send(path: str, headers: Mapping[str, str], body: bytes) -> tuple[int, str, bytes]:
        conn = _UnixConn(str(sock_path), timeout_s)
        try:
            r, answer = http_post(conn, path, body, {**dict(headers), "Accept-Encoding": "identity"})
            return r.status, r.getheader("Content-Type", ""), answer
        finally:
            conn.close()
    return send


__all__ = ["HEAD_WAIT_S", "PING_S", "Handler", "serve_model_channel", "sse_error", "unix_transport", "wants_stream"]
