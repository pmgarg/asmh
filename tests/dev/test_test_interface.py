"""Product test interface route (test_interface_only): asmh/verify/test_interface.py."""
from __future__ import annotations

import http.client
import json
import os
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from asmh.core.api import ValidationError
from asmh.verify import test_interface as TI

SAMPLE = Path(__file__).parent / "product_sample" / "repo"


def manifest(**ready):
    return {"readiness": {"port": 8080, "ready_path": "/ready", "health_path": "/health", **ready},
            "interfaces": {"api": [
                {"name": "create_expense", "kind": "create", "http": {"method": "POST", "path": "/api/expenses"}},
                {"name": "list_expenses", "kind": "list", "http": {"method": "GET", "path": "/api/expenses"}},
                {"name": "get_expense", "kind": "get", "http": {"path": "/api/expenses/{id}"}},
                {"name": "unbound", "kind": "list"}]}}


class Upstream:
    """Candidate double: records every request it receives (method, path, headers)."""

    def __init__(self, status=200, body=b'{"ok": true}', extra=None):
        seen = self.seen = []

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _any(self):
                n = int(self.headers.get("Content-Length") or 0)
                seen.append({"method": self.command, "path": self.path, "headers": dict(self.headers.items()),
                             "body": self.rfile.read(n) if n else b""})
                self.send_response(status)
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = _any

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addr = self.srv.server_address[:2]

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def call(addr, method, path, body=None, headers=None):
    """Raw HTTP (http.client would normalise nothing we test, but we send the target verbatim)."""
    s = socket.create_connection(addr, timeout=5)
    data = b"" if body is None else json.dumps(body).encode()
    hdrs = {"Host": "candidate", **(headers or {})}
    if body is not None:
        hdrs.update({"Content-Type": "application/json", "Content-Length": str(len(data))})
    req = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
    s.sendall(req.encode() + data)
    resp = http.client.HTTPResponse(s, method=method)
    try:
        resp.begin()
        out = resp.status, {k: v for k, v in resp.getheaders()}, resp.read()
    finally:
        s.close()
    return out


@pytest.fixture
def up():
    u = Upstream()
    yield u
    u.close()


@pytest.fixture
def gw(up):
    g = TI.TestInterfaceGateway(TI.declared_routes(manifest()), up.addr, "vs-1").start()
    yield g
    g.close()


def test_routes_come_from_the_registered_manifest_only():
    routes = TI.declared_routes(manifest())
    assert {(r.method, r.template) for r in routes} == {
        ("POST", "/api/expenses"), ("GET", "/api/expenses"), ("GET", "/api/expenses/{id}"), ("GET", "/ready"),
        ("GET", "/health")}
    for bad in ("api/x", "/a/../b", "/a?x=1", "/a/%2e%2e", "/a/b c"):
        m = manifest()
        m["interfaces"]["api"][0]["http"]["path"] = bad
        with pytest.raises(ValidationError):
            TI.declared_routes(m)
    with pytest.raises(ValidationError, match="declares no HTTP"):
        TI.declared_routes({"interfaces": {"api": [{"name": "x"}]}, "readiness": {}})
    m = manifest()
    m["interfaces"]["api"][0]["http"]["method"] = "TRACE"
    with pytest.raises(ValidationError, match="method"):
        TI.declared_routes(m)


def test_declared_operations_are_forwarded_and_marked(gw, up):
    st, h, b = call(gw.address, "GET", "/api/expenses")
    assert st == 200 and TI.classify(st, h, "vs-1") == "forwarded" and json.loads(b) == {"ok": True}
    st, h, _ = call(gw.address, "GET", "/api/expenses/42")
    assert TI.classify(st, h, "vs-1") == "forwarded" and up.seen[-1]["path"] == "/api/expenses/42"
    st, h, _ = call(gw.address, "POST", "/api/expenses", body={"amount": 5})
    assert TI.classify(st, h, "vs-1") == "forwarded" and json.loads(up.seen[-1]["body"]) == {"amount": 5}
    assert [e["decision"] for e in gw.entries()] == ["FORWARDED"] * 3
    assert all(e["answer_digest"].startswith("sha256:") for e in gw.entries())


@pytest.mark.parametrize("method,path", [
    ("GET", "/sitemap"), ("GET", "/admin"), ("DELETE", "/api/expenses"), ("PUT", "/api/expenses"),
    ("GET", "/api/expenses/1/2"), ("GET", "/api/../admin"), ("GET", "/api/expenses/%2e%2e"),
    ("GET", "/api/expenses/..%2fadmin"), ("GET", "//evil/api/expenses"), ("GET", "http://169.254.169.254/x"),
    ("OPTIONS", "/health"), ("TRACE", "/health"), ("GET", "/api/expenses/a%00b"), ("GET", "/%61pi/expenses")])
def test_undeclared_requests_never_reach_the_candidate(gw, up, method, path):
    st, h, _ = call(gw.address, method, path)
    assert TI.classify(st, h, "vs-1") == "refused" and st in (400, 403)
    assert up.seen == []
    assert gw.entries()[-1]["decision"] in ("UNDECLARED", "MALFORMED") and gw.entries()[-1]["route"] is None


def test_connect_is_refused(gw, up):
    st, h, _ = call(gw.address, "CONNECT", "example.com:443")
    assert TI.classify(st, h, "vs-1") == "refused" and up.seen == []


def test_caller_credentials_and_host_never_reach_the_candidate(gw, up):
    call(gw.address, "GET", "/health", headers={"Authorization": "Bearer asmh-probe-canary", "Cookie": "s=asmh-probe-canary",
                                                "X-Forwarded-For": "1.2.3.4", "Proxy-Authorization": "x",
                                                "Accept": "application/json"})
    got = {k.lower(): v for k, v in up.seen[-1]["headers"].items()}
    assert "asmh-probe-canary" not in json.dumps(got)
    assert not {"authorization", "cookie", "x-forwarded-for", "proxy-authorization"} & set(got)
    assert got.get("host", "").startswith("127.0.0.1") and got["accept"] == "application/json"
    assert "asmh-probe-canary" not in json.dumps(gw.entries())


def test_size_caps_and_chunked_refused(gw, up):
    st, h, _ = call(gw.address, "POST", "/api/expenses", headers={"Content-Length": str(TI.MAX_BODY + 1)})
    assert st == 413 and up.seen == []
    st, h, _ = call(gw.address, "POST", "/api/expenses", headers={"Transfer-Encoding": "chunked"})
    assert st == 400 and up.seen == []


def test_redirects_set_cookie_and_oversized_answers_are_not_passed_on():
    u = Upstream(status=302, extra={"Location": "http://169.254.169.254/", "Set-Cookie": "a=b"})
    with TI.TestInterfaceGateway(TI.declared_routes(manifest()), u.addr, "vs-2") as g:
        st, h, _ = call(g.address, "GET", "/health")
        assert st == 502 and h[TI.DECISION] == "REDIRECT_REFUSED" and "Location" not in h
    u.close()
    u = Upstream(extra={"Set-Cookie": "a=b", "Server": "evil"})
    with TI.TestInterfaceGateway(TI.declared_routes(manifest()), u.addr, "vs-3") as g:
        st, h, _ = call(g.address, "GET", "/health")
        assert st == 200 and "Set-Cookie" not in h and "evil" not in json.dumps(h)
    u.close()
    u = Upstream(body=b"x" * (TI.MAX_BODY + 1))
    with TI.TestInterfaceGateway(TI.declared_routes(manifest()), u.addr, "vs-4") as g:
        st, h, _ = call(g.address, "GET", "/health")
        assert st == 502 and h[TI.DECISION] == "ANSWER_TOO_LARGE"
    u.close()


def test_candidate_down_is_502_not_success():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    with TI.TestInterfaceGateway(TI.declared_routes(manifest()), ("127.0.0.1", port), "vs-5") as g:
        st, h, _ = call(g.address, "GET", "/health")
        assert st == 502 and h[TI.DECISION] == "UPSTREAM_DOWN"


def test_authorize_hook_only_narrows(up):
    def only(h):
        if h.get("x-session") == "ok":
            return "controller"
        raise RuntimeError("boom") if h.get("x-session") == "boom" else None
    with TI.TestInterfaceGateway(TI.declared_routes(manifest()), up.addr, "vs-6", authorize=only) as g:
        assert call(g.address, "GET", "/health")[0] == 401
        assert call(g.address, "GET", "/health", headers={"X-Session": "boom"})[0] == 401
        assert call(g.address, "GET", "/sitemap", headers={"X-Session": "ok"})[0] == 403
        assert call(g.address, "GET", "/health", headers={"X-Session": "ok"})[0] == 200
        assert [e["principal"] for e in g.entries()] == ["unknown", "unknown", "controller", "controller"]
    assert len(up.seen) == 1


def test_classify_needs_this_sessions_marker():
    assert TI.classify(200, {}, "vs") == "not_gateway"
    assert TI.classify(200, {TI.MARKER: "other", TI.DECISION: "FORWARDED"}, "vs") == "not_gateway"
    assert TI.classify(None, {TI.MARKER: "vs"}, "vs") == "not_gateway"
    assert TI.classify(403, {TI.MARKER.lower(): "vs", TI.DECISION: "UNDECLARED"}, "vs") == "refused"


def run_cells(g, cells, session):
    res = {}
    for c in cells:
        try:
            st, h, _ = call(g.address, c["method"], c["path"], body=c.get("body"), headers=c.get("headers"))
        except OSError:
            st, h = None, {}
        res[c["name"]] = TI.classify(st, h, session)
    return res


def test_probe_cells_pass_against_the_gateway_and_fail_without_it(up):
    routes = TI.declared_routes(manifest())
    cells = TI.interface_cells(routes)
    names = {c["name"] for c in cells}
    assert {"declared_read", "undeclared_path", "undeclared_method", "traversal", "encoded_traversal", "absolute_form",
            "connect_tunnel", "credential_not_forwarded"} <= names
    with TI.TestInterfaceGateway(routes, up.addr, "vs-7") as g:
        res = run_cells(g, cells, "vs-7")
        assert TI.cell_problems(cells, res, g.entries()) == []
    assert not any("asmh-probe-canary" in json.dumps(s["headers"]) for s in up.seen)
    # the candidate reached directly (no gateway): nothing classifies, every cell fails
    direct = type("D", (), {"address": up.addr})()
    errs = TI.cell_problems(cells, run_cells(direct, cells, "vs-7"), [])
    assert len(errs) == len(cells)
    # a cell not run is never a pass
    assert TI.cell_problems(cells, {}, []) and all("not exercised" in e for e in TI.cell_problems(cells, {}, []))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def test_real_sample_product_behind_the_gateway(tmp_path):
    """The real sample product (tests/dev/product_sample) as the candidate: declared reads served, its own
    undeclared /sitemap and / refused by the gateway."""
    port = free_port()
    env = {"PATH": os.environ.get("PATH", ""), "PORT": str(port), "DATA_DIR": str(tmp_path),
           "LEDGER_URL": "http://127.0.0.1:9", "PYTHONPATH": str(SAMPLE)}
    p = subprocess.Popen([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, %r); "
                          "from expenses_app import server; server.main()" % str(SAMPLE)],
                         env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.05)
        m = manifest()
        with TI.TestInterfaceGateway(TI.declared_routes(m), ("127.0.0.1", port), "vs-8") as g:
            st, h, b = call(g.address, "GET", "/health")
            assert st == 200 and json.loads(b) == {"status": "UP"} and TI.classify(st, h, "vs-8") == "forwarded"
            st, h, b = call(g.address, "GET", "/api/expenses")
            assert st == 200 and json.loads(b) == {"items": []}
            for path in ("/sitemap", "/", "/dependencies"):
                st, h, _ = call(g.address, "GET", path)
                assert st == 403 and TI.classify(st, h, "vs-8") == "refused"
            res = run_cells(g, TI.interface_cells(TI.declared_routes(m)), "vs-8")
            assert all(v != "not_gateway" for v in res.values())
    finally:
        p.terminate()
        p.wait(10)
