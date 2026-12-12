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
import json
import os
import socket
import socketserver
import threading
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any, Callable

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
        conn.request("POST", path, body=data, headers={"Content-Type": "application/json", **(headers or {})})
        r = conn.getresponse()
        raw = r.read()
        return r.status, (json.loads(raw) if raw else None)
    finally:
        conn.close()


def control_transport(sock_path: str, run_id: str, token: str) -> Callable[..., tuple[int, Any]]:
    """The shim's Transport over control.sock: POST /v1/runs/{run_id}/{endpoint}."""
    def send(endpoint: str, key: str, body: Any, timeout: float) -> tuple[int, Any]:
        return unix_post(sock_path, f"/v1/runs/{run_id}/{endpoint}", body, timeout=timeout,
                         headers={TOKEN_HEADER: f"Bearer {token}", KEY_HEADER: key})
    return send


class _UnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


def serve_json(sock_path: str | Path, handler: Callable[[str, dict[str, str], Any], tuple[int, Any]]
               ) -> tuple[_UnixHTTPServer, threading.Thread]:
    """Serve POST requests on a Unix socket: handler(path, headers, json_body) -> (status, json_body)."""
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):                  # no request logging to stderr
            pass

        def do_POST(self):                          # noqa: N802
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n) if n else b""
            try:
                body = json.loads(raw) if raw else None
            except ValueError:
                status, out = 400, {"title": "body is not JSON"}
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


def _pipe(a: socket.socket, b: socket.socket) -> None:
    try:
        while True:
            data = a.recv(65536)
            if not data:
                break
            b.sendall(data)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def _relay(listener: socket.socket, connect: Callable[[], socket.socket], stop: threading.Event) -> None:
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
        for x, y in ((c, u), (u, c)):
            threading.Thread(target=_pipe, args=(x, y), daemon=True).start()


def forward_tcp_to_unix(port: int, sock_path: str) -> threading.Event:
    """Inside the sandbox: 127.0.0.1:port -> model.sock. Returns a stop event."""
    ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", port))
    ls.listen(16)
    stop = threading.Event()

    def connect():
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(sock_path)
        return s
    threading.Thread(target=_relay, args=(ls, connect, stop), daemon=True).start()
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
