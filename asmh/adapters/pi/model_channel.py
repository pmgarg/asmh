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

from asmh.adapters.pi.channel import _UnixConn, _UnixHTTPServer

Handler = Callable[[str, Mapping[str, str], bytes], "tuple[int, str, bytes]"]   # path, headers, body -> status, ctype, body
MAX_BODY = 8_000_000


def _read_chunked(rfile) -> bytes:
    out = bytearray()
    while True:
        size = int(rfile.readline().split(b";")[0].strip() or b"0", 16)
        if size == 0:
            while rfile.readline() not in (b"\r\n", b"\n", b""):
                pass
            return bytes(out)
        out += rfile.read(size)
        rfile.readline()
        if len(out) > MAX_BODY:
            raise ValueError("request body too large")


def serve_model_channel(sock_path: str | Path, handler: Handler) -> _UnixHTTPServer:
    """Serve `handler` (the run's model gateway) on a Unix socket; responses are relayed whole."""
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
                    n = int(self.headers.get("Content-Length") or 0)
                    if n > MAX_BODY:
                        raise ValueError("request body too large")
                    body = self.rfile.read(n) if n else b""
            except ValueError as e:
                self._reply(413, "application/json",
                            json.dumps({"error": {"type": "request_too_large", "message": str(e)}}).encode())
                return
            try:
                status, ctype, out = handler(self.path, {k: v for k, v in self.headers.items()}, body)
            except Exception as e:              # a refusal raised by the gateway (policy, inventory): never forwarded
                status, ctype = 403, "application/json"
                out = json.dumps({"error": {"type": "gateway_refused", "message": f"{type(e).__name__}: {e}"}}).encode()
            self._reply(status, ctype, out)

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
            conn.request("POST", path, body=body, headers={**dict(headers), "Accept-Encoding": "identity"})
            r = conn.getresponse()
            return r.status, r.getheader("Content-Type", ""), r.read()
        finally:
            conn.close()
    return send


__all__ = ["Handler", "serve_model_channel", "unix_transport"]
