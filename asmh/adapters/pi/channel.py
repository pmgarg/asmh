"""Socket channels between a sandboxed run and the control plane (S1.6.2; LLD C11.2, C19.1).

The sandbox keeps `--network none`. Two Unix sockets, created per run on the host and bind-mounted into the
sandbox, are the only ways out:

* `control.sock`: the B2 run endpoints (heartbeat, events, permission, proposals, result) as HTTP/1.1 JSON over the
  socket. The host side calls `RunEndpoints.handle`, so every K1 check (token, lease, fencing, schema, idempotency,
  250 ms fail-closed permission) applies unchanged.
* `model.sock`: a byte pipe to the model gateway. Inside the sandbox, `forward_tcp_to_unix` listens on loopback only
  and relays to the socket, so the runtime talks plain HTTP to 127.0.0.1 and the gateway still sees every call.

Standard library only: the same file runs inside the sandbox.
"""
from __future__ import annotations

import http.client
import itertools
import json
import os
import re
import socket
import socketserver
import threading
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any, Callable

from asmh.core.api import BodyTooLarge, body_length, cost_nothing, http_post
from asmh.core.interfaces import parse_json

TOKEN_HEADER = "Authorization"
KEY_HEADER = "Idempotency-Key"


class _UnixConn(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self) -> None:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self._path)
        self.sock = s


def unix_post(sock_path: str, path: str, body: Any, *, headers: dict[str, str] | None = None,
              timeout: float = 5.0) -> tuple[int, Any]:
    conn = _UnixConn(sock_path, timeout)
    try:
        data = json.dumps(body).encode()
        r, raw = http_post(conn, path, data, {"Content-Type": "application/json", **(headers or {})})
        return r.status, (json.loads(raw) if raw else None)
    finally:
        conn.close()


def control_transport(sock_path: str, run_id: str, token: str) -> Callable[..., tuple[int, Any]]:
    """The shim's Transport over control.sock: POST /v1/runs/{run_id}/{endpoint}."""
    def send(endpoint: str, key: str, body: Any, timeout: float) -> tuple[int, Any]:
        return unix_post(sock_path, f"/v1/runs/{run_id}/{endpoint}", body, timeout=timeout,
                         headers={TOKEN_HEADER: f"Bearer {token}", KEY_HEADER: key})
    return send


MAX_BODY = 8_000_000      # what a run may send in one request: the largest honest one is an output of 1 MB in base64, or a model call
MAX_CONNECTIONS = 32      # that one run's socket serves at once (V-F3-2); the next one waits until one of them is closed
BODY_S = 60.0             # in which a request's whole body has to arrive


class _UnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """The other end is a sandbox: with MAX_BODY, MAX_CONNECTIONS and BODY_S it cannot fill the control plane's memory (FR-13-1)."""
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128                        # a Unix socket refuses a connection at once when this many wait

    def __init__(self, *a: Any, **kw: Any):
        self._free, self._stopping = threading.BoundedSemaphore(MAX_CONNECTIONS), threading.Event()
        super().__init__(*a, **kw)

    def process_request(self, request: Any, client_address: Any) -> None:
        while not self._free.acquire(timeout=0.2):
            if self._stopping.is_set():
                self.shutdown_request(request)
                return
        try:
            super().process_request(request, client_address)
        except BaseException:                       # no thread was started
            self._free.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._free.release()

    def shutdown(self) -> None:
        self._stopping.set()
        super().shutdown()


def read_in_time(connection: socket.socket, read: Callable[[], bytes]) -> bytes:
    """What `read` takes from `connection`, whose other end may go on sending only for BODY_S; ValueError when that was too short."""
    late = threading.Event()

    def stop() -> None:
        late.set()
        try:
            connection.shutdown(socket.SHUT_RD)     # the read ends here, the answer can still be sent
        except OSError:
            pass
    timer = threading.Timer(BODY_S, stop)
    timer.daemon = True
    timer.start()
    try:
        return read()
    finally:
        timer.cancel()
        if late.is_set():
            raise ValueError(f"the request's body did not arrive in {BODY_S:g} s")


def read_body(handler: BaseHTTPRequestHandler) -> bytes:
    """A request's body of a declared length (`body_length`), all of it: ValueError when the connection ended before."""
    n = body_length(handler.headers, MAX_BODY)
    body = read_in_time(handler.connection, lambda: handler.rfile.read(n)) if n else b""
    if len(body) != n:
        raise ValueError(f"the request's body ended after {len(body)} of {n} bytes")
    return body


def serve_json(sock_path: str | Path, handler: Callable[[str, dict[str, str], Any], tuple[int, Any]]
               ) -> tuple[_UnixHTTPServer, threading.Thread]:
    """Serve POST requests on a Unix socket: handler(path, headers, json_body) -> (status, json_body)."""
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):                  # no request logging to stderr
            pass

        def do_POST(self):                          # noqa: N802
            try:
                raw = read_body(self)
                body = parse_json(raw) if raw else None
            except BodyTooLarge as e:
                self.close_connection = True
                status, out = 413, {"title": str(e)}
            except ValueError as e:                 # not JSON, or no usable length (the body is then unread)
                self.close_connection = True
                status, out = 400, {"title": f"body is not JSON: {e}"}
            else:
                try:
                    status, out = handler(self.path, {k: v for k, v in self.headers.items()}, body)
                except Exception as e:              # a handler failure is a 500, never a hang
                    status, out = 500, {"title": f"{type(e).__name__}: {e}"}
            data = json.dumps(out).encode() if out is not None else b""
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    p = str(sock_path)
    if os.path.exists(p):
        os.unlink(p)
    srv = _UnixHTTPServer(p, H)
    os.chmod(p, 0o666)                                # the sandbox user is not the host user
    t = threading.Thread(target=srv.serve_forever, name="asmh-unix-http", daemon=True)
    t.start()
    return srv, t


def _pipe(a: socket.socket, b: socket.socket, tap: Callable[[bytes], None] | None = None, *, answer: bool = False,
          ended: Callable[[], None] | None = None) -> None:
    """One direction of a relayed connection. The side that answers may refuse a request before it has read all of it and close: the rest
    is then read and dropped, so that the refusal still arrives, and its end is passed on after its last byte (`answer`: this is the
    direction to the side that asked). When the side that asked is gone, both ends are closed."""
    taken = True
    try:
        while data := a.recv(65536):
            # observed BEFORE it is passed on (cp21 scale preflight, model_channel_overflow seen intermittently as a
            # silent COMPLETED): Pi acts on the last byte of a refused call's response at once (it exits 0 with no
            # output), so a tap that ran after sendall could record the call after the runtime had already judged the
            # run from the call before it (failed_last_call)
            if tap is not None:
                try:
                    tap(data)
                except Exception:                  # telemetry never breaks the model traffic
                    tap = None
            if taken:
                try:
                    b.sendall(data)
                except OSError:
                    taken = False
                    if answer:
                        break
    except OSError:
        pass
    finally:
        if ended is not None:
            try:
                ended()                            # before the other end can see it
            except Exception:                      # telemetry never breaks the model traffic
                pass
        for s, how in ((a, socket.SHUT_RDWR), (b, socket.SHUT_WR if answer and taken else socket.SHUT_RDWR)):
            try:
                s.shutdown(how)
            except OSError:
                pass


def _relay(listener: socket.socket, connect: Callable[[], socket.socket], stop: threading.Event,
           tap_factory: Callable[[], Any] | None = None) -> None:
    listener.settimeout(0.5)
    while not stop.is_set():
        try:
            c, _ = listener.accept()
        except (TimeoutError, socket.timeout):
            continue
        except OSError:
            break
        try:
            u = connect()
        except OSError:
            c.close()
            continue
        tap = tap_factory() if tap_factory else None
        threading.Thread(target=_pipe, args=(c, u, tap.request if tap else None), daemon=True).start()
        threading.Thread(target=_pipe, args=(u, c, tap.response if tap else None),
                         kwargs={"answer": True, "ended": tap.closed if tap else None}, daemon=True).start()


INCOMPLETE_ANSWER = "incomplete_answer"
NO_ANSWER = "no_answer"                   # the connection ended after a request and before any byte of its answer
UNREADABLE_ANSWER = "unreadable_answer"   # V-SBB-02: an answer whose shape is none the provider documents; it may have cost its maximum
NOTHING = "nothing"                    # what a failed call was booked at, in the model channel's own error event


def _is_object(raw: str) -> bool:
    """A tool call's streamed input is whole: one JSON object without a key held twice (nothing streamed: no arguments)."""
    def unique(pairs: list) -> dict:
        if len({k for k, _ in pairs}) != len(pairs):
            raise ValueError("a key twice")
        return dict(pairs)
    try:
        return raw == "" or isinstance(json.loads(raw, object_pairs_hook=unique), dict)
    except (ValueError, RecursionError):
        return False


def _error_type(text: str) -> str | None:
    try:
        kind = json.loads(text)["error"]["type"]
    except (ValueError, KeyError, TypeError, RecursionError):
        return None
    return kind[:80] if isinstance(kind, str) else None


def _error_message(text: str) -> str:
    """What the refusal says, for the run's failure detail: the gateway names its reason only here."""
    try:
        said = json.loads(text)["error"]["message"]
    except (ValueError, KeyError, TypeError, RecursionError):
        return ""
    return " ".join(said.split())[:300] if isinstance(said, str) else ""


def _whole_message(text: str) -> bool:
    """An answer without streaming: one JSON message that says why it stopped."""
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        return False
    return isinstance(doc, dict) and doc.get("type") == "message" and bool(doc.get("stop_reason"))


REQUEST_LINE = re.compile(rb"[A-Z]+ \S+ HTTP/1\.")
LENGTH = re.compile(rb"(?im)^content-length:[ \t]*([0-9]{1,18})[ \t]*\r?$")
CHUNKED = re.compile(rb"(?im)^transfer-encoding:.*chunked")


class ModelTap:
    """Observes one model connection (HTTP/1.1, Anthropic Messages streaming) without changing a byte, and reports
    one model call per response: start (first request byte), end (response complete), model, the usage split
    from the `message_start` and `message_delta` events, the stop reason, the error type of a refused call, and per tool call
    id whether its input arrived whole (`tools`: Pi repairs a broken input and would run the call; review finding
    RUN-02), and whether a failed call was `lost`: booked at its maximum by the gateway (V-RA-01; the shared rule
    asmh.core.api.cost_nothing). A 200 answer that is not a whole message is a failed one (V-RA-02). A request whose connection ended
    before its answer did is a failed call too, `lost` when all of it had been sent; the rest of a request that was refused before it
    was read is none. Handles Content-Length and chunked bodies and keep-alive.
    `asked` puts the calls of all connections in the order they were asked in: a clock that is set back does not (V-ZA-09).
    Telemetry only: the gateway books the authoritative usage record."""

    ORDER = itertools.count(1)

    def __init__(self, on_call: Callable[[dict[str, Any]], None], clock: Callable[[], float] = time.time) -> None:
        self.on_call, self.clock = on_call, clock
        self._lock = threading.Lock()
        self._starts: list[tuple[int, float]] = []
        self._buf = b""
        self._state = "head"
        self._need = 0
        self._chunked = False
        self._body = b""
        self._status, self._ctype = 0, ""
        self._head = b""                           # of the request that is being sent, as far as it is here
        self._rest: int | None = 0                 # what is still to come of its body (None: it does not say how much)
        self._ended = False

    def request(self, data: bytes) -> None:
        with self._lock:
            while data:
                if self._rest is None:
                    if self._starts or not REQUEST_LINE.match(data):
                        return
                    self._rest = 0                 # answered, and this is the next one
                if self._rest:
                    data, self._rest = data[self._rest:], max(0, self._rest - len(data))
                    continue
                if not self._head and self._ended:  # Pi may ask again on another connection
                    self._ended_call(self._now(), sent=False)
                elif not self._head:               # first byte of the next request on this connection
                    self._starts.append(self._now())
                self._head += data
                head, whole, data = self._head.partition(b"\r\n\r\n")
                if not whole:
                    return
                self._head, length = b"", LENGTH.search(head)
                self._rest = None if CHUNKED.search(head) else int(length[1]) if length else 0

    def closed(self) -> None:
        """No more of an answer comes on this connection."""
        with self._lock:
            if self._ended:
                return
            self._ended = True
            while self._starts:
                last = len(self._starts) == 1
                self._ended_call(self._starts.pop(0), sent=not last or not (self._rest or self._head))

    def _now(self) -> tuple[int, float]:
        return next(self.ORDER), self.clock()

    def unanswered(self) -> int | None:
        """The place (`asked`) of the oldest request that has no whole answer yet."""
        with self._lock:
            return self._starts[0][0] if self._starts else None

    def _ended_call(self, start: tuple[int, float], *, sent: bool) -> None:
        broke = self._state != "head" or bool(self._buf)
        call = self._call(start)
        call.update(status=self._status if self._state != "head" else None, error=INCOMPLETE_ANSWER if broke else NO_ANSWER,
                    error_message="the connection ended before the answer did" if broke else "the connection ended without an answer",
                    lost=sent)
        self.on_call(call)

    def response(self, data: bytes) -> None:
        with self._lock:
            if self._state == "lost" or self._ended:
                return
            self._buf += data
            try:
                while self._step():
                    pass
            except Exception as e:  # noqa: BLE001 - V-SBB-02: bytes that are no HTTP answer: this connection cannot be read any further
                self._state = "lost"
                self.on_call({**self._call(self._starts.pop(0) if self._starts else self._now()), "error": UNREADABLE_ANSWER,
                              "error_message": f"{type(e).__name__}: {e}"[:300], "lost": True})

    def _step(self) -> bool:
        if self._state == "head":
            i = self._buf.find(b"\r\n\r\n")
            if i < 0:
                return False
            head, self._buf = self._buf[:i].decode("latin-1"), self._buf[i + 4:]
            lines = head.split("\r\n")
            self._status = int(lines[0].split()[1]) if len(lines[0].split()) > 1 else 0
            hdr = {k.strip().lower(): v.strip() for k, _, v in (ln.partition(":") for ln in lines[1:])}
            self._chunked = "chunked" in hdr.get("transfer-encoding", "").lower()
            self._need = int(hdr.get("content-length", "0") or 0)
            self._ctype = hdr.get("content-type", "")
            self._body, self._state = b"", ("chunk-size" if self._chunked else "body")
            return True
        if self._state == "body":
            take = min(self._need, len(self._buf))
            self._body += self._buf[:take]
            self._buf, self._need = self._buf[take:], self._need - take
            if self._need == 0:
                self._finish()
                return True
            return False
        if self._state == "chunk-size":
            i = self._buf.find(b"\r\n")
            if i < 0:
                return False
            size = int(self._buf[:i].split(b";")[0] or b"0", 16)
            self._buf = self._buf[i + 2:]
            if size == 0:
                self._state = "trailer"
            else:
                self._need, self._state = size, "chunk"
            return True
        if self._state == "chunk":
            take = min(self._need, len(self._buf))
            self._body += self._buf[:take]
            self._buf, self._need = self._buf[take:], self._need - take
            if self._need == 0:
                self._state = "chunk-crlf"
                return True
            return False
        if self._state == "chunk-crlf":
            if len(self._buf) < 2:
                return False
            self._buf, self._state = self._buf[2:], "chunk-size"
            return True
        if self._state == "trailer":
            i = self._buf.find(b"\r\n")
            if i < 0:
                return False
            line, self._buf = self._buf[:i], self._buf[i + 2:]
            if not line:
                self._finish()
            return True
        return False

    def _finish(self) -> None:
        start = self._starts.pop(0) if self._starts else self._now()
        call = self._call(start)
        try:
            self._read(call)
        except Exception as e:  # noqa: BLE001 - V-SBB-02: an answer of an unexpected shape is a failed one that may have cost everything
            call.update(error=call["error"] or UNREADABLE_ANSWER, error_message=f"{type(e).__name__}: {e}"[:300], tools={}, lost=True)
        self._state, self._body, self._head = "head", b"", b""
        self.on_call(call)

    def _call(self, start: tuple[int, float]) -> dict[str, Any]:
        return {"asked": start[0], "start": start[1], "end": self.clock(), "status": self._status, "model": None,
                "input_tokens": None, "output_tokens": None, "cache_read_tokens": None,
                "cache_write_tokens": None, "error": None, "stop_reason": None, "tools": {}, "lost": False}

    def _read(self, call: dict[str, Any]) -> None:
        text = self._body.decode("utf-8", errors="replace")
        opened: dict[Any, tuple[str, list[str]]] = {}        # content block index -> (tool call id, its input's fragments)
        free = False
        for line in text.split("\n"):                     # a line of the stream; splitlines() also cuts at U+2028 inside a JSON text (FR-13-10)
            if not line.startswith("data:"):
                continue
            try:
                ev = json.loads(line[5:].strip())
            except ValueError:
                continue
            if not isinstance(ev, dict):
                raise ValueError(f"a stream event that is no object: {line[5:85].strip()}")
            if ev.get("type") == "message_start":
                m = ev.get("message") or {}
                u = m.get("usage") or {}
                call.update(model=m.get("model"), input_tokens=u.get("input_tokens"),
                            cache_read_tokens=u.get("cache_read_input_tokens", 0),
                            cache_write_tokens=u.get("cache_creation_input_tokens", 0),
                            output_tokens=u.get("output_tokens"))
            elif ev.get("type") == "message_delta":
                u = ev.get("usage") or {}
                if "output_tokens" in u:
                    call["output_tokens"] = u["output_tokens"]
                if (ev.get("delta") or {}).get("stop_reason"):      # run 20: max_tokens truncation made visible
                    call["stop_reason"] = ev["delta"]["stop_reason"]
            elif ev.get("type") == "content_block_start" and (ev.get("content_block") or {}).get("type") == "tool_use":
                opened[ev.get("index")] = (str(ev["content_block"].get("id")), [])
            elif ev.get("type") == "content_block_delta" and ev.get("index") in opened:
                opened[ev["index"]][1].append(str((ev.get("delta") or {}).get("partial_json") or ""))
            elif ev.get("type") == "error":
                said = ev.get("error")
                kind = said.get("type") if isinstance(said, dict) else said
                call["error"] = kind[:80] if isinstance(kind, str) and kind else "error"
                call["error_message"] = _error_message(json.dumps(ev))
                free = isinstance(said, dict) and said.get("booked") == NOTHING   # only our own channel says it (sse_error, provider_stream)
        call["tools"] = {tid: _is_object("".join(parts)) for tid, parts in opened.values()}
        if self._status >= 400 and not call["error"]:
            call["error"] = _error_type(text) or f"http_{self._status}"
            call["error_message"] = _error_message(text)
            free = cost_nothing(self._status, self._ctype, self._body)
        elif not call["error"] and not (call["model"] and call["stop_reason"]) and not _whole_message(text):
            # the stream ended before the answer did, or a 200 brought no answer (an error object, nothing at all)
            call["error"] = _error_type(text) or INCOMPLETE_ANSWER
            call["error_message"] = _error_message(text)
        call["lost"] = bool(call["error"]) and not free


def forward_tcp_to_unix(port: int, sock_path: str, tap_factory: Callable[[], Any] | None = None) -> threading.Event:
    """Inside the sandbox: 127.0.0.1:port -> model.sock. Returns a stop event. `tap_factory` makes one observer
    per connection (ModelTap) for model-call telemetry."""
    ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", port))
    ls.listen(16)
    stop = threading.Event()

    def connect():
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(sock_path)
        return s
    threading.Thread(target=_relay, args=(ls, connect, stop, tap_factory), daemon=True).start()
    return stop


def forward_unix_to_tcp(sock_path: str | Path, host: str, port: int) -> threading.Event:
    """On the host: model.sock -> the model gateway at host:port. Returns a stop event."""
    p = str(sock_path)
    if os.path.exists(p):
        os.unlink(p)
    ls = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ls.bind(p)
    os.chmod(p, 0o666)
    ls.listen(16)
    stop = threading.Event()
    threading.Thread(target=_relay, args=(ls, lambda: socket.create_connection((host, port), timeout=30), stop),
                     daemon=True).start()
    return stop
