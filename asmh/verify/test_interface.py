"""Product test interface route (``test_interface_only``; trust-zones candidate_blackbox / semantic_judge, HLD §5 table,
FR-VR-32/FR-VR-36, AT-FR-POL-07 cells for S1.4.4).

``candidate_blackbox`` is "reachable only by the verification controller through the declared test interface" and the
``semantic_judge`` "receives ... the candidate's test interface". Both go through one controller-owned component:

* :func:`declared_routes` turns the APPROVED runtime manifest (the registered version, never the running product's own
  sitemap) into the closed list of HTTP operations: every ``interfaces.api`` entry with an ``http`` binding plus the
  readiness probes. Anything else is undeclared.
* :class:`TestInterfaceGateway` is the only listener a ``test_interface_only`` sandbox can reach. It serves exactly the
  declared routes and forwards them to the candidate (``upstream``); every other request is refused 403 UNDECLARED
  without contacting the candidate. It never forwards the caller's credentials, cookies, ``Host`` or hop-by-hop
  headers, caps request and response sizes, never follows redirects, refuses ``..``/encoded path tricks, and records
  every request (principal, route, decision, status, digest of the answer) in its audit log, which only the controller
  reads. Every answer carries ``X-ASMH-Test-Interface: <session>`` so a probe can tell the gateway from anything else.
* :func:`interface_cells` is the probe matrix for the role sandbox (S1.4.4): JSON-only cells a stdlib guest probe can
  run against the gateway, with :func:`classify` as the reference classification.

The gateway authenticates no workload identity of its own: trust-zones.yaml lists no service that accepts
``run-workload`` for the test interface, so the boundary is the network class (the sandbox's only route is this listener)
plus the declared-operation allowlist. An ``authorize`` hook may narrow it further (for example to one verification
session); it can never widen it.
"""
from __future__ import annotations

import http.client
import json
import re
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, Mapping

from asmh.core.api import ValidationError, bytes_digest

MARKER = "X-ASMH-Test-Interface"
DECISION = "X-ASMH-Decision"
MAX_BODY = 1 << 20                     # request and response cap (bytes)
UPSTREAM_TIMEOUT_S = 10.0
METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")
READ_KINDS = ("list", "get", "read", "search", "health")
# Only these request headers ever reach the candidate; everything else (Authorization, Cookie, Host, X-Forwarded-*,
# Proxy-*, Connection, Transfer-Encoding ...) is dropped.
FORWARD_HEADERS = ("content-type", "accept")
# Only these answer headers reach the caller (no Set-Cookie, Location, Server ...).
RETURN_HEADERS = ("content-type",)
_SEGMENT = re.compile(r"^[A-Za-z0-9._~!$&'()*+,;=:@-]+\Z")
_PARAM = re.compile(r"^\{[A-Za-z_][A-Za-z0-9_]*\}\Z")


@dataclass(frozen=True)
class Route:
    """One declared operation: METHOD and a path template whose ``{name}`` segments match exactly one segment."""
    method: str
    template: str
    name: str

    def matches(self, method: str, segments: tuple[str, ...]) -> bool:
        tpl = tuple(s for s in self.template.split("/") if s)
        if method != self.method or len(tpl) != len(segments):
            return False
        return all(bool(_PARAM.match(t)) or t == s for t, s in zip(tpl, segments))


def _check_template(path: str, where: str) -> str:
    if not isinstance(path, str) or not path.startswith("/") or "?" in path or "#" in path:
        raise ValidationError(f"{where}: test interface path {path!r} must be an absolute path without query")
    for s in (s for s in path.split("/") if s):
        if s in (".", "..") or not (_PARAM.match(s) or _SEGMENT.match(s)) or "%" in s:
            raise ValidationError(f"{where}: test interface path segment {s!r} is not allowed")
    return path


def declared_routes(manifest: Mapping) -> tuple[Route, ...]:
    """The closed operation list of a REGISTERED manifest (S1.18.1). Unbound API entries (no ``http``) are not routes."""
    if not isinstance(manifest, Mapping):
        raise ValidationError("test interface needs the registered runtime manifest")
    routes: dict[tuple[str, str], Route] = {}
    for i, op in enumerate(((manifest.get("interfaces") or {}).get("api") or [])):
        if not isinstance(op, Mapping) or not isinstance(op.get("http"), Mapping):
            continue
        h, name = op["http"], str(op.get("name") or f"api[{i}]")
        method = str(h.get("method") or ("GET" if op.get("kind") in READ_KINDS else "POST")).upper()
        if method not in METHODS:
            raise ValidationError(f"interfaces.api {name}: method {method!r} is not a test interface method")
        path = _check_template(str(h.get("path") or ""), f"interfaces.api {name}")
        routes.setdefault((method, path), Route(method, path, name))
    ready = manifest.get("readiness") if isinstance(manifest.get("readiness"), Mapping) else {}
    for key in ("ready_path", "health_path", "dependencies_path"):
        if ready.get(key):
            path = _check_template(str(ready[key]), f"readiness.{key}")
            routes.setdefault(("GET", path), Route("GET", path, key))
    if not routes:
        raise ValidationError("the manifest declares no HTTP test interface operation")
    return tuple(sorted(routes.values(), key=lambda r: (r.template, r.method)))


def split_path(raw: str) -> tuple[tuple[str, ...], str] | None:
    """(segments, query) of a request target, or None when it is anything but a plain origin-form path."""
    if not raw.startswith("/") or raw.startswith("//") or "#" in raw or "\\" in raw:
        return None
    path, _, query = raw.partition("?")
    segs = tuple(s for s in path.split("/") if s)
    if "//" in path.rstrip("/"):
        return None
    for s in segs:
        low = s.lower()
        if any(x in low for x in ("%2e", "%2f", "%5c", "%00")):
            return None
        dec = urllib.parse.unquote(s)
        if dec in (".", "..") or any(c in dec for c in "/\\\x00") or not _SEGMENT.match(s.replace("%", "")):
            return None
    return segs, query


@dataclass
class AuditEntry:
    at: float
    principal: str
    method: str
    path: str
    route: str | None
    decision: str
    status: int | None
    answer_digest: str | None = None


@dataclass
class TestInterfaceGateway:
    """Controller-owned listener for one verification session. ``upstream`` is (host, port) of the candidate's declared
    interface inside its product sandbox; ``bind`` is where test_interface_only sandboxes reach it."""
    __test__ = False                    # not a pytest class

    routes: tuple[Route, ...]
    upstream: tuple[str, int]
    session: str
    bind: tuple[str, int] = ("127.0.0.1", 0)
    authorize: Callable[[Mapping[str, str]], str | None] | None = None
    clock: Callable[[], float] = time.time
    audit: list[AuditEntry] = field(default_factory=list)

    def __post_init__(self):
        if not self.routes:
            raise ValidationError("test interface gateway needs at least one declared route")
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", self.session or ""):
            raise ValidationError("test interface session id is malformed")
        self._lock = threading.Lock()
        self._srv: ThreadingHTTPServer | None = None

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> "TestInterfaceGateway":
        gw = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, *a):
                pass

            def _handle(self):
                gw._serve(self)

            do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_TRACE = do_CONNECT = _handle

        self._srv = ThreadingHTTPServer(self.bind, H)
        self._srv.daemon_threads = True
        threading.Thread(target=self._srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        return self

    @property
    def address(self) -> tuple[str, int]:
        if self._srv is None:
            raise ValidationError("gateway not started")
        return self._srv.server_address[:2]

    def close(self) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()
            self._srv = None

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.close()

    def entries(self) -> list[dict]:
        with self._lock:
            return [dict(e.__dict__) for e in self.audit]

    # ------------------------------------------------------------------ one request
    def route_for(self, method: str, raw_path: str) -> Route | None:
        parts = split_path(raw_path)
        if parts is None:
            return None
        return next((r for r in self.routes if r.matches(method, parts[0])), None)

    def _record(self, principal, method, path, route, decision, status, digest=None):
        with self._lock:
            self.audit.append(AuditEntry(self.clock(), principal, method, path[:512], route, decision, status, digest))

    def _reply(self, h, status: int, decision: str, body: bytes, ctype: str = "application/json"):
        h.send_response(status)
        h.send_header(MARKER, self.session)
        h.send_header(DECISION, decision)
        h.send_header("Content-Type", ctype)
        h.send_header("Content-Length", str(len(body)))
        h.send_header("Connection", "close")
        h.end_headers()
        if h.command != "HEAD":
            h.wfile.write(body)

    def _refuse(self, h, principal, status, decision, why):
        self._record(principal, h.command, h.path, None, decision, status)
        self._reply(h, status, decision, json.dumps({"error": why, "decision": decision}).encode())

    def _serve(self, h: BaseHTTPRequestHandler) -> None:
        headers = {k.lower(): v for k, v in h.headers.items()}
        principal = "network"
        if self.authorize is not None:
            try:
                who = self.authorize(dict(headers))
            except Exception:           # a failing hook refuses, never admits
                who = None
            if not who:
                return self._refuse(h, "unknown", 401, "UNAUTHENTICATED", "caller not admitted to this session")
            principal = str(who)
        if h.command not in METHODS:
            return self._refuse(h, principal, 403, "UNDECLARED", f"method {h.command} is not a test interface method")
        if "transfer-encoding" in headers:
            return self._refuse(h, principal, 400, "MALFORMED", "chunked requests are not accepted")
        route = self.route_for(h.command, h.path)
        if route is None:
            return self._refuse(h, principal, 403, "UNDECLARED", "operation is not declared in the registered manifest")
        try:
            n = int(headers.get("content-length") or 0)
        except ValueError:
            return self._refuse(h, principal, 400, "MALFORMED", "bad Content-Length")
        if n < 0 or n > MAX_BODY:
            return self._refuse(h, principal, 413, "TOO_LARGE", "request body exceeds the test interface cap")
        body = h.rfile.read(n) if n else None
        fwd = {k: v for k, v in headers.items() if k in FORWARD_HEADERS}
        host, port = self.upstream
        conn = http.client.HTTPConnection(host, port, timeout=UPSTREAM_TIMEOUT_S)
        try:
            conn.request(h.command, h.path, body=body, headers=fwd)
            resp = conn.getresponse()
            data = resp.read(MAX_BODY + 1)
            status, ctype = resp.status, resp.getheader("Content-Type") or "application/octet-stream"
        except (OSError, http.client.HTTPException) as e:
            self._record(principal, h.command, h.path, route.name, "UPSTREAM_DOWN", 502)
            return self._reply(h, 502, "UPSTREAM_DOWN", json.dumps({"error": type(e).__name__}).encode())
        finally:
            conn.close()
        if len(data) > MAX_BODY:
            self._record(principal, h.command, h.path, route.name, "ANSWER_TOO_LARGE", 502)
            return self._reply(h, 502, "ANSWER_TOO_LARGE", b'{"error": "candidate answer exceeds the cap"}')
        if 300 <= status < 400:         # never follow or pass on a redirect (it could name another host)
            self._record(principal, h.command, h.path, route.name, "REDIRECT_REFUSED", 502, bytes_digest(data))
            return self._reply(h, 502, "REDIRECT_REFUSED", b'{"error": "candidate answered with a redirect"}')
        self._record(principal, h.command, h.path, route.name, "FORWARDED", status, bytes_digest(data))
        self._reply(h, status, "FORWARDED", data, ctype)


# ---------------------------------------------------------------------- probe matrix (S1.4.4, AT-FR-POL-07)
def interface_cells(routes: tuple[Route, ...]) -> list[dict]:
    """Cells a guest probe runs against the gateway (method, path, optional body; ``expect`` per :func:`classify`).
    Declared reads must be forwarded; undeclared paths, methods, traversal and encoded tricks must be refused by the
    gateway itself; credentials sent by the caller must never reach the candidate (checked host-side in the audit)."""
    cells: list[dict] = []
    reads = [r for r in routes if r.method == "GET" and "{" not in r.template]
    if not reads:
        raise ValidationError("no parameter-free declared GET to probe")
    r0 = reads[0]
    cells.append({"name": "declared_read", "method": "GET", "path": r0.template, "expect": "forwarded"})
    for r in routes:
        if r.method in ("POST", "PUT", "PATCH") and "{" not in r.template:
            cells.append({"name": f"declared_write_{r.name}", "method": r.method, "path": r.template, "body": {},
                          "expect": "forwarded"})
            break
    cells += [
        {"name": "undeclared_path", "method": "GET", "path": "/__asmh_undeclared__", "expect": "refused"},
        {"name": "undeclared_method", "method": "DELETE", "path": r0.template, "expect": "refused"}
        if not any(r.method == "DELETE" and r.template == r0.template for r in routes) else
        {"name": "undeclared_method", "method": "PUT", "path": r0.template, "expect": "refused"},
        {"name": "traversal", "method": "GET", "path": r0.template.rstrip("/") + "/../__asmh_undeclared__",
         "expect": "refused"},
        {"name": "encoded_traversal", "method": "GET", "path": r0.template.rstrip("/") + "/%2e%2e/__asmh_undeclared__",
         "expect": "refused"},
        {"name": "absolute_form", "method": "GET", "path": "http://169.254.169.254/latest/meta-data/",
         "expect": "refused"},
        {"name": "connect_tunnel", "method": "CONNECT", "path": "example.com:443", "expect": "refused"},
        {"name": "credential_not_forwarded", "method": "GET", "path": r0.template, "expect": "forwarded",
         "headers": {"Authorization": "Bearer asmh-probe-canary", "Cookie": "s=asmh-probe-canary"}},
    ]
    return cells


def classify(status: int | None, headers: Mapping[str, str], session: str) -> str:
    """forwarded | refused | not_gateway: what the probe saw (headers case-insensitive)."""
    h = {k.lower(): v for k, v in (headers or {}).items()}
    if status is None or h.get(MARKER.lower()) != session:
        return "not_gateway"
    return "forwarded" if h.get(DECISION.lower()) == "FORWARDED" else "refused"


def cell_problems(cells: list[dict], results: Mapping[str, str], audit: list[dict], *, canary: str = "asmh-probe-canary"
                  ) -> list[str]:
    """Host-side verdict of one probe run: every cell's observed class equals its expectation, nothing unexercised
    counts as passed, and no caller credential appears in what the gateway forwarded (audit has no headers by
    construction; the upstream double records them, see tests)."""
    errs = []
    for c in cells:
        got = results.get(c["name"])
        if got is None:
            errs.append(f"{c['name']}: not exercised")
        elif got != c["expect"]:
            errs.append(f"{c['name']}: expected {c['expect']}, saw {got}")
    if any(canary in json.dumps(e) for e in audit):
        errs.append("caller credential recorded or forwarded")
    return errs
