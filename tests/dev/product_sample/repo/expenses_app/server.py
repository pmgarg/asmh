"""HTTP server of the sample product."""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from expenses_app import logic
from expenses_app.store import Store

STORE = None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print(fmt % args, flush=True)

    def _send(self, code, body, ctype="application/json"):
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        try:
            if self.path == "/ready":
                return self._send(200 if STORE is not None else 503, {"ready": STORE is not None})
            if self.path == "/health":
                return self._send(200, {"status": "UP"})
            if self.path == "/dependencies":
                return self._send(200, logic.dependencies())
            if self.path == "/sitemap":
                return self._send(200, logic.SITEMAP)
            if self.path == "/api/expenses":
                return self._send(200, {"items": STORE.list()})
            if self.path == "/":
                return self._send(200, logic.home_page(STORE.list()), "text/html")
            return self._send(404, {"error": "not found"})
        except Exception as e:          # report, never hide: the product answers 500 with the error class
            return self._send(500, {"error": type(e).__name__})

    def do_POST(self):
        if self.path != "/api/expenses":
            return self._send(404, {"error": "not found"})
        try:
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"null")
        except ValueError:
            return self._send(400, {"error": "invalid JSON"})
        code, out = logic.create(STORE, body)
        return self._send(code, out)


def main():
    global STORE
    STORE = Store(os.path.join(os.environ.get("DATA_DIR", "/tmp/data"), "expenses.db"))
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8080"))), Handler).serve_forever()


if __name__ == "__main__":
    main()
