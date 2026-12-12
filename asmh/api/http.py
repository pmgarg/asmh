"""HTTP transport for the K4 API (S1.14.1): a thin adapter from HTTP/1.1 to `ApiApp.handle`. No routing, no
authorization and no state here: everything is decided in `ApiApp`. Bodies are JSON; errors are problem+json."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qsl, urlsplit

MAX_BODY = 4 * 1024 * 1024


def make_server(app: Any, host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a) -> None:      # the API's own telemetry records requests
            pass

        def _go(self) -> None:
            u = urlsplit(self.path)
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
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

    return ThreadingHTTPServer((host, port), Handler)


def serve_in_thread(app: Any, host: str = "127.0.0.1", port: int = 0) -> tuple[ThreadingHTTPServer, str]:
    srv = make_server(app, host, port)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://{srv.server_address[0]}:{srv.server_address[1]}"
