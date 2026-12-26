"""HTTP transport for the K4 API (S1.14.1): a thin adapter from HTTP/1.1 to `ApiApp.handle`. No routing, no
authorization and no state here: everything is decided in `ApiApp`. Bodies are JSON; errors are problem+json.

Encryption in transit (NFR-PR-04, AT-NFR-PR-04): with `tls` (an SSLContext whose minimum version is TLS 1.3, e.g.
asmh.security tls13_server_context) the port speaks only TLS 1.3: plaintext and TLS 1.2 handshakes are refused. The
handshake runs in the request's own thread, so a client that never completes one cannot stall the accept loop.
Without `tls` the server binds only a loopback address (local development and tests): any other host is refused."""
from __future__ import annotations

import ipaddress
import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from asmh.core.api import content_length

MAX_BODY = 4 * 1024 * 1024


class _TLSServer(ThreadingHTTPServer):
    def __init__(self, address, handler, context: ssl.SSLContext):
        self.context = context
        super().__init__(address, handler)

    def get_request(self):
        sock, addr = self.socket.accept()
        return self.context.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr

    def finish_request(self, request, client_address) -> None:
        request.settimeout(10.0)
        try:
            request.do_handshake()               # plaintext or a pre-1.3 hello fails here: nothing is served
        except (ssl.SSLError, OSError):
            return
        super().finish_request(request, client_address)


def _loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def make_server(app: Any, host: str = "127.0.0.1", port: int = 0, *,
                tls: ssl.SSLContext | None = None) -> ThreadingHTTPServer:
    if tls is None and not _loopback(host):
        raise ValueError(f"the K4 API serves {host} only over TLS 1.3 (NFR-PR-04): no TLS context given")
    if tls is not None and tls.minimum_version < ssl.TLSVersion.TLSv1_3:
        raise ValueError("the K4 API TLS context must refuse anything below TLS 1.3 (NFR-PR-04)")

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a) -> None:      # the API's own telemetry records requests
            pass

        def _go(self) -> None:
            u = urlsplit(self.path)
            try:
                if self.headers.get("Transfer-Encoding"):
                    raise ValueError("a body needs a Content-Length; Transfer-Encoding is not accepted")
                n = content_length(self.headers)
            except ValueError as e:             # the body is not read: the connection ends with the answer
                self.close_connection = True
                return self._send(400, {"type": "urn:asmh:problem:validation", "title": "Validation failed",
                                        "status": 400, "detail": str(e)}, problem=True)
            if n > MAX_BODY:
                self.close_connection = True
                return self._send(413, {"type": "urn:asmh:problem:validation", "title": "Payload too large",
                                        "status": 413, "detail": f"body above {MAX_BODY} bytes"}, problem=True)
            raw = self.rfile.read(n) if n else b""
            try:
                body = json.loads(raw) if raw else None
            except ValueError:
                return self._send(400, {"type": "urn:asmh:problem:validation", "title": "Validation failed",
                                        "status": 400, "detail": "request body is not JSON"}, problem=True)
            resp = app.handle(self.command, u.path, headers=dict(self.headers.items()), body=body,
                              query=dict(parse_qsl(u.query)))
            self._send(resp.status, resp.body, problem=resp.status >= 400, extra=resp.headers)

        def _send(self, status: int, body: Any, *, problem: bool, extra: Any = None) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/problem+json" if problem else "application/json")
            self.send_header("Content-Length", str(len(data)))
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _go

    return _TLSServer((host, port), Handler, tls) if tls is not None else ThreadingHTTPServer((host, port), Handler)


def serve_in_thread(app: Any, host: str = "127.0.0.1", port: int = 0, *,
                    tls: ssl.SSLContext | None = None) -> tuple[ThreadingHTTPServer, str]:
    srv = make_server(app, host, port, tls=tls)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"{'https' if tls is not None else 'http'}://{srv.server_address[0]}:{srv.server_address[1]}"
