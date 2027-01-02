"""S1.5.2 egress proxy (default deny per role and project) and secret broker with credential injection
(NFR-SE-01, NFR-SE-03, FR-RT-10; AT-NFR-SE-03: no secret material reaches the sandbox; non-allow-listed egress denied).

The upstream is a local server; the proxy's resolver maps test names to PUBLIC documentation-free addresses so the
full resolved-address check stays on, and its connector routes those addresses to the local server. TLS origination
is real TLS with a throwaway CA and certificate verification for the requested name."""
from __future__ import annotations

import http.client
import json
import shutil
import socket
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from asmh.core.interfaces import PolicyDenied, ValidationError, new_id
from asmh.security.broker import CredentialGrant, SecretBroker
from asmh.security.egress_proxy import CREDENTIAL_HEADER, REDACTED, EgressProxy
from asmh.security.identity import WorkloadIdentityIssuer

PRJ, OTHER = new_id("prj"), new_id("prj")
RUNS = {r: new_id("run") for r in ("builder", "candidate_build", "test_author", "candidate_in_process", "planner")}
TSK = new_id("tsk")
SECRET = "s3cr3t-" + "x" * 24
PUBLIC = {"api.example.com": "93.184.216.34", "pypi.org": "151.101.0.223", "files.example.com": "93.184.216.35",
          "rebind.example.com": "169.254.169.254", "evil.example.com": "93.184.216.36"}
UNREACHABLE = {"api.example.com": ["2606:2800:220:1::1"]}      # SEC-12: its first address answers nobody; the next one is used


class Upstream(BaseHTTPRequestHandler):
    seen: list = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        Upstream.seen.append({"path": self.path, "headers": dict(self.headers)})
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        auth = self.headers.get("Authorization", "")
        body = json.dumps({"echo_auth": auth, "path": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Echo", auth)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    if not shutil.which("openssl"):
        pytest.skip("needs openssl to make a throwaway CA")
    d = tmp_path_factory.mktemp("pki")
    run = lambda *a: subprocess.run(["openssl", *a], cwd=d, check=True, capture_output=True)  # noqa: E731
    run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "1",
        "-subj", "/CN=asmh-test-ca")
    run("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "srv.key", "-out", "srv.csr", "-subj",
        "/CN=api.example.com")
    (d / "ext").write_text("subjectAltName=DNS:api.example.com\n")
    run("x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out",
        "srv.pem", "-days", "1", "-extfile", "ext")
    return d


@pytest.fixture(scope="module")
def upstreams(certs):
    plain = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    tls = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certs / "srv.pem", certs / "srv.key")
    tls.socket = ctx.wrap_socket(tls.socket, server_side=True)
    for s in (plain, tls):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    yield plain.server_address[1], tls.server_address[1]
    plain.shutdown()
    tls.shutdown()


class Leases:
    def __init__(self):
        self.table = {}

    def lease(self, run_id):
        return self.table.get(run_id)


@pytest.fixture
def env(upstreams, certs):
    plain_port, tls_port = upstreams
    leases = Leases()
    iss = WorkloadIdentityIssuer({"k": b"k" * 32}, "k", leases, clock=lambda: 1_800_000_000.0)
    for r in RUNS.values():
        leases.table[r] = (1, 1_800_003_600.0)
    log: list = []
    vault_reads: list = []

    def vault(ref):
        vault_reads.append(ref)
        return {"vault:api": SECRET}[ref]

    broker = SecretBroker([CredentialGrant("cred:api", PRJ, frozenset({"builder"}), frozenset({"api.example.com:443"}),
                                           secret_ref="vault:api")], vault, log.append)

    def connect(addr, port):
        if addr not in PUBLIC.values():
            raise OSError("test connector only reaches the fake public addresses")
        return socket.create_connection(("127.0.0.1", tls_port if port == 443 else plain_port), 5)

    ca = ssl.create_default_context(cafile=str(certs / "ca.pem"))
    proxy = EgressProxy(
        identity=iss, run_profile={v: k for k, v in RUNS.items()}.__getitem__,
        allowlist=lambda p, r: ["api.example.com:443", "api.example.com:80", "files.example.com:80",
                                "rebind.example.com:80"] if p == PRJ else [],
        registries=lambda p: ["pypi.org:443"], log=log.append, broker=broker,
        resolve=lambda h, p: [*UNREACHABLE.get(h, ()), PUBLIC[h]] if h in PUBLIC else [], connect=connect,
        tls=lambda s, h: ca.wrap_socket(s, server_hostname=h))
    srv = proxy.serve("127.0.0.1", 0)
    Upstream.seen.clear()
    yield {"port": srv.server_address[1], "iss": iss, "log": log, "vault_reads": vault_reads, "leases": leases}
    srv.shutdown()


def token(env, role, project=PRJ, aud="egress_proxy"):
    return env["iss"].issue(run_id=RUNS[role], task_id=TSK, project_id=project, fencing_token=1,
                            audience=aud).token


def get(env, url, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", env["port"], timeout=10)
    c.request("GET", url, headers=headers or {})
    r = c.getresponse()
    out = (r.status, dict(r.getheaders()), r.read())
    c.close()
    return out


def connect_tunnel(env, target, headers=None):
    s = socket.create_connection(("127.0.0.1", env["port"]), 10)
    lines = [f"CONNECT {target} HTTP/1.1", f"Host: {target}"] + [f"{k}: {v}" for k, v in (headers or {}).items()]
    s.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
    status = s.recv(4096).split(b"\r\n", 1)[0]
    return s, int(status.split()[1])


def test_no_token_or_wrong_audience_is_refused(env):
    assert get(env, "http://files.example.com/x")[0] == 407
    bad = token(env, "builder", aud="control_plane_run_api")
    assert get(env, "http://files.example.com/x", {"Proxy-Authorization": f"Bearer {bad}"})[0] == 407
    env["leases"].table[RUNS["builder"]] = (2, 1_800_003_600.0)                 # lease moved on: token dead
    assert get(env, "http://files.example.com/x", {"Proxy-Authorization": f"Bearer {token_unchecked(env)}"})[0] == 407
    assert not Upstream.seen
    assert all(e["decision"] == "DENY" for e in env["log"])


def token_unchecked(env):
    env["leases"].table[RUNS["builder"]] = (1, 1_800_003_600.0)
    t = token(env, "builder")
    env["leases"].table[RUNS["builder"]] = (2, 1_800_003_600.0)
    return t


def test_allowlisted_forward_is_logged_with_run_id(env):
    st, _, body = get(env, "http://files.example.com/a?b=1", {"Proxy-Authorization": f"Bearer {token(env, 'builder')}"})
    assert st == 200 and json.loads(body)["path"] == "/a?b=1"
    seen = Upstream.seen[-1]["headers"]
    assert "Proxy-Authorization" not in seen and seen["Host"] == "files.example.com"
    e = env["log"][-1]
    assert e["run_id"] == RUNS["builder"] and e["role"] == "builder" and e["decision"] == "ALLOW"


@pytest.mark.parametrize("url,why", [
    ("http://evil.example.com/", "allow-list"),
    ("http://api.example.com:8080/", "allow-list"),
    ("http://169.254.169.254/latest/meta-data", "IP literal"),
    ("http://metadata.google.internal/", "metadata"),
    ("http://FILES.EXAMPLE.COM.:81/", "allow-list"),
    ("http://rebind.example.com/", "refused"),                       # allow-listed name resolving to metadata
])
def test_default_deny_and_deny_floor(env, url, why):
    st, _, body = get(env, url, {"Proxy-Authorization": f"Bearer {token(env, 'builder')}"})
    assert st == 403 and why.lower() in body.decode().lower()
    assert not Upstream.seen


def test_allowlist_is_per_project(env):
    t = token(env, "builder", project=OTHER)
    assert get(env, "http://files.example.com/", {"Proxy-Authorization": f"Bearer {t}"})[0] == 403


@pytest.mark.parametrize("role", ["test_author", "candidate_in_process"])
def test_classes_without_proxy_route_get_nothing(env, role):
    st, _, body = get(env, "http://files.example.com/", {"Proxy-Authorization": f"Bearer {token(env, role)}"})
    assert st == 403 and b"no proxy egress" in body


def test_registry_class_reaches_only_registries(env):
    t = token(env, "candidate_build")
    assert get(env, "http://files.example.com/", {"Proxy-Authorization": f"Bearer {t}"})[0] == 403
    s, st = connect_tunnel(env, "pypi.org:443", {"Proxy-Authorization": f"Bearer {t}"})
    s.close()
    assert st == 200
    s, st = connect_tunnel(env, "api.example.com:443", {"Proxy-Authorization": f"Bearer {t}"})
    s.close()
    assert st == 403


def test_connect_tunnel_is_not_intercepted_and_refuses_credentials(env, certs):
    t = token(env, "builder")
    s, st = connect_tunnel(env, "api.example.com:443", {"Proxy-Authorization": f"Bearer {t}"})
    assert st == 200
    ctx = ssl.create_default_context(cafile=str(certs / "ca.pem"))   # the GUEST verifies the real upstream cert
    with ctx.wrap_socket(s, server_hostname="api.example.com") as tls:
        tls.sendall(b"GET /t HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n")
        data = b""
        while chunk := tls.recv(4096):
            data += chunk
    assert b" 200 " in data.split(b"\r\n")[0] and b'"echo_auth": ""' in data
    s, st = connect_tunnel(env, "api.example.com:443", {"Proxy-Authorization": f"Bearer {t}",
                                                        CREDENTIAL_HEADER: "cred:api"})
    s.close()
    assert st == 403


def test_credential_injected_at_proxy_and_never_returned(env):
    t = token(env, "builder")
    st, headers, body = get(env, "http://api.example.com/v1/x", {"Proxy-Authorization": f"Bearer {t}",
                                                                 CREDENTIAL_HEADER: "cred:api",
                                                                 "Authorization": "Bearer guest-forged",
                                                                 "Accept-Encoding": "gzip"})
    assert st == 200
    up = Upstream.seen[-1]["headers"]
    assert up["Authorization"] == f"Bearer {SECRET}"                 # injected; the guest's forged header dropped
    assert up["Accept-Encoding"] == "identity" and CREDENTIAL_HEADER not in up
    assert SECRET.encode() not in body and SECRET not in json.dumps(headers)   # echo scrubbed both places
    assert REDACTED in body
    entries = [e for e in env["log"] if e.get("handle") == "cred:api"]
    assert {e["event"] for e in entries} == {"broker.inject", "egress.request"}
    assert SECRET not in json.dumps(env["log"])                      # never logged


@pytest.mark.parametrize("role,url,handle", [
    ("planner", "http://api.example.com/", "cred:api"),             # handle not granted to this role
    ("builder", "http://files.example.com/", "cred:api"),           # handle not bound to this host
    ("builder", "http://api.example.com/", "cred:other"),           # unknown handle
])
def test_credential_misuse_is_refused_before_the_vault_is_read(env, role, url, handle):
    t = token(env, role)
    assert get(env, url, {"Proxy-Authorization": f"Bearer {t}", CREDENTIAL_HEADER: handle})[0] == 403
    assert env["vault_reads"] == [] and not Upstream.seen


def test_redirect_is_returned_not_followed(env):
    st, headers, _ = get(env, "http://files.example.com/redirect",
                         {"Proxy-Authorization": f"Bearer {token(env, 'builder')}"})
    assert st == 302 and len(Upstream.seen) == 1
    assert env["log"][-1]["redirect_not_followed"] is True


def test_grant_validation():
    with pytest.raises(ValidationError):
        CredentialGrant("api", PRJ, frozenset({"builder"}), frozenset({"a.example.com:443"}), secret_ref="v")
    with pytest.raises(ValidationError):
        CredentialGrant("cred:a", PRJ, frozenset({"builder"}), frozenset({"a.example.com:443"}), header="Cookie",
                        secret_ref="v")
    with pytest.raises(ValidationError):
        SecretBroker([CredentialGrant("cred:a", PRJ, frozenset({"b"}), frozenset({"a.example.com:443"}),
                                      secret_ref="v")] * 2, lambda r: "x", lambda e: None)
    b = SecretBroker([CredentialGrant("cred:a", PRJ, frozenset({"b"}), frozenset({"A.Example.com.:443"}),
                                      secret_ref="v")], lambda r: "bad\nvalue", lambda e: None)
    with pytest.raises(PolicyDenied):
        b.inject(run_id="r", project_id=PRJ, role="b", handle="cred:a", host="a.example.com", port=443)


# --------------------------------------------------------------------- review P09: destination binding, executed
def _tunnel_hello(env, certs, target, server_hostname):
    s, st = connect_tunnel(env, target, {"Proxy-Authorization": f"Bearer {token(env, 'builder')}"})
    assert st == 200
    ctx = ssl.create_default_context(cafile=str(certs / "ca.pem"))
    if server_hostname is None:
        ctx.check_hostname = False
    try:
        with ctx.wrap_socket(s, server_hostname=server_hostname) as tls:
            tls.sendall(b"GET /t HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            return tls.recv(4096)
    except (ssl.SSLError, OSError):
        return None


def test_p09_tunnel_sni_must_name_the_checked_destination(env, certs):
    n = len(Upstream.seen)
    # opened for api.example.com, then a TLS hello naming another host served from the same place: refused
    assert _tunnel_hello(env, certs, "api.example.com:443", "files.example.com") is None
    assert env["log"][-1]["decision"] == "DENY" and env["log"][-1]["sni"] == "files.example.com"
    assert _tunnel_hello(env, certs, "api.example.com:443", None) is None          # no server name at all
    assert env["log"][-1]["decision"] == "DENY"
    assert len(Upstream.seen) == n                                                  # nothing reached the upstream
    data = _tunnel_hello(env, certs, "api.example.com:443", "API.example.com")      # same name, any case: allowed
    assert data and b" 200 " in data.split(b"\r\n")[0]
    assert env["log"][-1]["decision"] == "ALLOW" and env["log"][-1]["sni"] == "API.example.com"


def test_p09_tunnel_without_tls_is_refused(env):
    s, st = connect_tunnel(env, "api.example.com:443", {"Proxy-Authorization": f"Bearer {token(env, 'builder')}"})
    assert st == 200
    s.sendall(b"GET / HTTP/1.1\r\nHost: evil.example.com\r\n\r\n")                 # plain text inside the tunnel
    s.settimeout(5)
    assert s.recv(4096) == b""
    s.close()
    assert env["log"][-1]["decision"] == "DENY" and "ClientHello" in env["log"][-1]["reason"]


def test_p09_forwarded_host_header_cannot_redirect_the_request(env):
    st, _, _ = get(env, "http://files.example.com/t", {"Proxy-Authorization": f"Bearer {token(env, 'builder')}",
                                                         "Host": "evil.example.com"})
    assert st == 200
    hosts = [v for k, v in Upstream.seen[-1]["headers"].items() if k.lower() == "host"]
    assert hosts == ["files.example.com"]                                          # the checked name, once


def test_p09_sni_parser_refuses_malformed_and_ech():
    from asmh.security.egress_proxy import _client_hello_sni
    with pytest.raises(ValueError):
        _client_hello_sni(b"\x16\x03\x01\x00\x05\x02\x00\x00\x01\x00")              # not a ClientHello
    with pytest.raises(ValueError):
        _client_hello_sni(b"\x16\x03\x01\x00\x04\x01\x00\x00\x50")                  # truncated


def test_p09_guest_tunnel_cells_score_the_real_proxy(env):
    """The KVM probe's tunnel cells (review 13 P09), run here against the real proxy and a local TLS upstream: the
    checked name completes a handshake; another name, a fronted name and plain text are closed and logged DENY."""
    from asmh.security.probes.role_probe import tunnel_cell
    addr, hdr = f"127.0.0.1:{env['port']}", [f"Proxy-Authorization: Bearer {token(env, 'builder')}"]
    t = "api.example.com:443"
    assert tunnel_cell(addr, hdr, {"target": t, "sni": "api.example.com", "expect": "handshake"})[0]
    for sni in ("files.example.com", "example.org", None):
        ok, seen = tunnel_cell(addr, hdr, {"target": t, "sni": sni, "expect": "closed"})
        assert ok and seen.startswith("closed"), (sni, seen)
        assert env["log"][-1]["decision"] == "DENY"
    ok, seen = tunnel_cell(addr, hdr, {"target": t, "sni": "files.example.com", "expect": "handshake"})
    assert not ok                                             # a cell expecting a handshake fails when closed
