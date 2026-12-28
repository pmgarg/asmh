"""The front door of one environment of a container target (asmh/release/targets.py): it gives each request to one revision, by the shares
the target wrote, and counts what came back. It runs in a container of its own, from this one file, with the standard library only.

  router.py serve            the door on port 8080; its counts on 127.0.0.1:8081 (inside the container)
  router.py state            what the door does now: the routes it uses and its counts, as JSON
  router.py ask '[...]'      puts requests to named revisions past the shares, for a health question about one of them

The routes are a file the target replaces whole. A door that cannot read them serves 503 rather than an older route."""
import http.client
import http.server
import json
import sys
import threading
import time
import urllib.request

ROUTES = "/route/route.json"
DOOR, COUNTS = 8080, 8081
MAX_BODY = 32 << 20
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", "content-length"}
LOCK, SEEN, COUNT = threading.Lock(), {"n": 0}, {}


def routes():
    with open(ROUTES, encoding="utf-8") as f:
        return json.load(f)["revisions"]


def chosen(revisions, n):
    """The revision of the n-th request. 37 and 100 have no common divisor: of any 100 requests in a row each gets exactly its share."""
    slot, upto = n * 37 % 100, 0
    for r in revisions:
        upto += r["percent"]
        if slot < upto:
            return r
    return None


def send(revision, method, path, body, headers, timeout):
    c = http.client.HTTPConnection(revision["host"], revision["port"], timeout=timeout)
    try:
        c.request(method, path, body=body, headers=headers)
        r = c.getresponse()
        return r.status, r.getheaders(), r.read(MAX_BODY + 1)
    finally:
        c.close()


class Door(http.server.BaseHTTPRequestHandler):
    def serve(self):
        try:
            with LOCK:
                n, SEEN["n"] = SEEN["n"], SEEN["n"] + 1
            to = chosen(routes(), n)
        except (OSError, ValueError, KeyError, TypeError):
            to = None
        length = self.headers.get("Content-Length") or "0"
        if to is None or self.headers.get("Transfer-Encoding") or not length.isdigit() or int(length) > MAX_BODY:
            return self.answer(503 if to is None else 411, [], b"")
        body = self.rfile.read(int(length)) or None
        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP}
        t0 = time.monotonic()
        try:
            code, back, data = send(to, self.command, self.path, body, headers, 30)
        except (OSError, http.client.HTTPException):
            code, back, data = 502, [], b""
        ms = (time.monotonic() - t0) * 1000
        with LOCK:
            c = COUNT.setdefault(to["key"], {"asked": 0, "failed": 0, "slowest_ms": 0.0})
            c["asked"] += 1
            c["failed"] += code >= 500
            c["slowest_ms"] = max(c["slowest_ms"], round(ms, 3))
        self.answer(code, back, data, to["key"])

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = serve

    def answer(self, code, headers, data, key=None):
        self.send_response_only(code)
        for k, v in headers:
            if k.lower() not in HOP:
                self.send_header(k, v)
        if key:
            self.send_header("X-Release-Revision", key)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def log_message(self, *a):
        pass


class Counts(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        try:
            now = routes()
        except (OSError, ValueError, KeyError):
            now = None
        with LOCK:
            data = json.dumps({"revisions": now, "counts": COUNT}).encode()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


def ask(requests):
    out = []
    for q in requests:
        t0 = time.monotonic()
        try:
            body = None if q.get("body") is None else json.dumps(q["body"]).encode()
            code, back, data = send(q, q.get("method", "GET"), q["path"], body, {"Content-Type": "application/json"} if body else {}, q.get("timeout", 5))
            answer = {"code": code, "text": data[:q.get("keep", 2000)].decode("utf-8", "replace"),
                      "to": next((v for k, v in back if k.lower() == "location"), None) if 300 <= code < 400 else None}
        except (OSError, http.client.HTTPException) as e:
            answer = {"code": None, "error": type(e).__name__}
        out.append({**answer, "ms": round((time.monotonic() - t0) * 1000, 3)})
    return out


def main(argv):
    if argv[0] == "serve":
        threading.Thread(target=http.server.ThreadingHTTPServer(("127.0.0.1", COUNTS), Counts).serve_forever, daemon=True).start()
        http.server.ThreadingHTTPServer(("0.0.0.0", DOOR), Door).serve_forever()
    elif argv[0] == "state":
        with urllib.request.urlopen(f"http://127.0.0.1:{COUNTS}/", timeout=5) as r:
            print(r.read().decode())
    elif argv[0] == "ask":
        print(json.dumps(ask(json.loads(argv[1]))))


if __name__ == "__main__":
    main(sys.argv[1:])
