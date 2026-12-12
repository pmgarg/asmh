"""Ledger dependency service provided by the validation environment (not part of the product)."""
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

ENTRIES = []


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body):
        d = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(d)))
        self.end_headers()
        self.wfile.write(d)

    def do_GET(self):
        self._send(200, {"status": "UP"}) if self.path == "/health" else self._send(404, {})

    def do_POST(self):
        if self.path != "/entries":
            return self._send(404, {})
        ENTRIES.append(json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0))))
        self._send(201, {"n": len(ENTRIES)})


HTTPServer(("0.0.0.0", 9000), H).serve_forever()
