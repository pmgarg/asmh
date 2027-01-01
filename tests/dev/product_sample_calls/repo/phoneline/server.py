"""HTTP front of phoneline."""
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from phoneline import calc, call

KEY = os.environ.get("ADMIN_KEY", "unset")
PAUSE_S = 0.0
OPERATIONS = {"/sqrt": lambda b: {"result": calc.sqrt(b["x"])}, "/mean": lambda b: {"result": calc.mean(b["values"])},
              "/call": lambda b: call.states(b["events"]), "/session": lambda b: call.session(b["chunks"])}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print(fmt % args, flush=True)

    def _send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path in ("/ready", "/health"):
            return self._send(200, {"status": "UP"})
        if self.path == "/dependencies":
            return self._send(200, {"dependencies": {}})
        if self.path == "/sitemap":
            return self._send(200, {"pages": [], "api": []})
        if self.path == "/settings":
            if self.headers.get("Authorization") != "Bearer " + KEY:
                return self._send(401, {"error": "sign in first"})
            return self._send(200, {"line_key": "lk_live_" + KEY})
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        work = OPERATIONS.get(self.path)
        if work is None:
            return self._send(404, {"error": "not found"})
        time.sleep(PAUSE_S)
        try:
            answer = work(json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"null"))
        except (KeyError, TypeError, ValueError, ZeroDivisionError) as e:
            return self._send(400, {"error": type(e).__name__})
        return self._send(200, answer)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8080"))), Handler).serve_forever()
