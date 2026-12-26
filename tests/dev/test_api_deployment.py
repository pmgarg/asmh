"""SEC-08 (S1.14.1, FR-POL-10, NFR-PR-04): the K4 API of a deployment: TLS 1.3, people signed in at the identity provider, roles from
the owner's file only, and the command line that talks to it."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import io
import json
import os
import threading
import time
import urllib.error
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from asmh.api import cli
from asmh.api import deployment as A
from asmh.api.human_tokens import KeySet
from asmh.core.api import PolicyDenied, SqliteStateStore, new_id
from asmh.sched.composition import ControlPlane
from tests.dev.k5_fixtures import k5_project
from tests.dev.test_integration_flow import DIRECTORY, SVC, Clock
from tools.role_sandbox import _throwaway_tls

ISS, AUD = "https://login.example.org", "asmh-api"


def b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def num(n: int) -> str:
    return b64(n.to_bytes((n.bit_length() + 7) // 8, "big"))


class Idp:
    """A synthetic identity provider with one key of each kind."""

    def __init__(self):
        self.rsa, self.ec, self.ed = (rsa.generate_private_key(65537, 2048), ec.generate_private_key(ec.SECP256R1()),
                                      ed25519.Ed25519PrivateKey.generate())
        r, e = self.rsa.public_key().public_numbers(), self.ec.public_key().public_numbers()
        raw = self.ed.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.jwks = {"keys": [{"kid": "r", "kty": "RSA", "n": num(r.n), "e": num(r.e), "use": "sig"},
                              {"kid": "e", "kty": "EC", "crv": "P-256", "x": num(e.x), "y": num(e.y)},
                              {"kid": "d", "kty": "OKP", "crv": "Ed25519", "x": b64(raw), "alg": "EdDSA"}]}

    def token(self, kid="r", alg=None, sign=None, header=None, **claims) -> str:
        now = time.time()
        c = {"iss": ISS, "aud": AUD, "sub": "idp|olivia", "iat": now - 5, "exp": now + 600, "amr": ["pwd", "mfa"], **claims}
        c = {k: v for k, v in c.items() if v is not None}
        h = {"alg": alg or {"r": "RS256", "e": "ES256", "d": "EdDSA"}.get(kid, "RS256"), "kid": kid, **(header or {})}
        msg = f"{b64(json.dumps(h).encode())}.{b64(json.dumps(c).encode())}".encode()
        return msg.decode() + "." + b64((sign or getattr(self, f"sign_{kid}"))(msg))

    def sign_r(self, m):
        return self.rsa.sign(m, padding.PKCS1v15(), hashes.SHA256())

    def sign_e(self, m):
        return b"".join(x.to_bytes(32, "big") for x in decode_dss_signature(self.ec.sign(m, ec.ECDSA(hashes.SHA256()))))

    def sign_d(self, m):
        return self.ed.sign(m)


@pytest.fixture(scope="module")
def idp():
    return Idp()


@pytest.fixture
def dep(tmp_path, idp):
    """The owner's API deployment and a plane with two projects."""
    ca, tls, _ctx = _throwaway_tls(["127.0.0.1"])
    pid, other = new_id("prj"), new_id("prj")
    files = {"principals.json": {"olivia": {"subject": "idp|olivia", "project_roles": {pid: ["owner"]}},
                                 "aud": {"subject": "idp|aud", "project_roles": {pid: ["auditor"]}}},
             "keys.json": idp.jwks}
    for name, body in files.items():
        (tmp_path / name).write_text(json.dumps(body))
        os.chmod(tmp_path / name, 0o600)
    doc = {"format": A.FORMAT, "host": "127.0.0.1", "port": 0, "tls_cert_file": f"{tls}/c.pem", "tls_key_file": f"{tls}/k.pem",
           "issuer": ISS, "audience": AUD, "jwks_file": str(tmp_path / "keys.json"),
           "principals_file": str(tmp_path / "principals.json")}

    def write(**over):
        p = tmp_path / "api.json"
        p.write_text(json.dumps({k: v for k, v in {**doc, **over}.items() if v is not None}))
        os.chmod(p, 0o600)
        return p
    cp = ControlPlane(SqliteStateStore(tmp_path / "s.db"), DIRECTORY, Clock())
    for p in (pid, other):
        cp.engine.create("project", p, project_id=p, actor=SVC, idempotency_key=p,
                         data=k5_project(**{"project_id": p, "request_accepted": True, "owner": "olivia", "risk_class": "LOW",
                                            "budget": {"tokens": 1000, "cost_usd": 5.0, "wall_seconds": 3600}}))
    yield SimpleNamespace(cp=cp, pid=pid, other=other, write=write, ca=f"{tls}/c.pem", tmp=tmp_path)
    cp.store.close()


@pytest.fixture
def live(dep, monkeypatch):
    srv, url = A.serve(dep.cp, dep.write(), checkout=None)
    monkeypatch.setenv("ASMH_CA", dep.ca)

    def ask(token, *args):
        out = io.StringIO()
        code = cli.main(["--url", url, "--token", token, *args], out=out)
        return code, json.loads(out.getvalue()) if out.getvalue() else None
    yield SimpleNamespace(url=url, ask=ask, dep=dep)
    srv.shutdown()


@pytest.mark.parametrize("kid", ["r", "e", "d"])
def test_a_signed_in_person_uses_the_command_line_with_the_roles_of_the_owners_file(live, idp, kid):
    code, got = live.ask(idp.token(kid), "projects", "get", live.dep.pid)
    assert code == 0 and got["project_id"] == live.dep.pid
    code, got = live.ask(idp.token(kid, roles=["owner"], project_roles={live.dep.other: ["owner"]}), "projects", "get", live.dep.other)
    assert code == 1 and got["status"] in (403, 404)                                 # roles in the token count for nothing


def test_every_other_token_is_refused(live, idp):
    now = time.time()
    other = Idp()
    bad = {"another provider's key": other.token(), "unknown key id": idp.token(header={"kid": "x"}),
           "no signature": idp.token(alg="none", sign=lambda m: b""),
           "the public key as a shared secret": idp.token(alg="HS256", sign=lambda m: hmac.new(
               json.dumps(idp.jwks["keys"][0]).encode(), m, hashlib.sha256).digest()),
           "another algorithm than the key's": idp.token(alg="ES256"),
           "altered": idp.token()[:-6] + "AAAAAA", "issuer": idp.token(iss="https://evil.example"),
           "audience": idp.token(aud=["another"]), "expired": idp.token(exp=now - 1), "no end": idp.token(exp=None),
           "from the future": idp.token(iat=now + 3600, exp=now + 7200), "old session": idp.token(iat=now - 7200),
           "not yet": idp.token(nbf=now + 600), "one factor": idp.token(amr=["pwd"]), "no factor named": idp.token(amr=None),
           "extension": idp.token(header={"crit": ["x"]}), "nobody": idp.token(sub="idp|mallory"), "no subject": idp.token(sub=None),
           "not a token": "abc", "long": "a" * 20000 + ".b.c", "array header": b64(b"[]") + ".e30.AA"}
    for what, token in bad.items():
        code, got = live.ask(token, "projects", "get", live.dep.pid)
        assert code == 1 and got["status"] == 401, (what, got)


def test_a_person_removed_from_the_file_is_out_at_once(live, idp):
    p = live.dep.tmp / "principals.json"
    doc = json.loads(p.read_text())
    assert live.ask(idp.token(), "projects", "get", live.dep.pid)[0] == 0
    p.write_text(json.dumps({"aud": doc["aud"]}))
    assert live.ask(idp.token(), "projects", "get", live.dep.pid)[1]["status"] == 401
    p.write_text("{broken")
    assert live.ask(idp.token(), "projects", "get", live.dep.pid)[1]["status"] == 401


@pytest.mark.parametrize("over, why", [
    ({"tls_key_file": None}, "tls_key_file"), ({"principals_file": "/nowhere"}, "does not exist"), ({"issuer": ""}, "issuer"),
    ({"jwks_file": None}, "key set"), ({"jwks_file": None, "jwks_url": "http://login.example.org/keys"}, "https only"),
    ({"port": "8443"}, "port"), ({"max_session_s": 10 ** 6}, "max_session_s"), ({"format": "x"}, "not usable")])
def test_an_incomplete_deployment_serves_nothing(dep, over, why):
    with pytest.raises(PolicyDenied, match=why):
        A.serve(dep.cp, dep.write(**over), checkout=None)


def test_the_files_are_the_owners(dep):
    for name, mode in (("principals.json", 0o666), ("api.json", 0o666)):
        cfg = dep.write()
        os.chmod(dep.tmp / name, mode)
        with pytest.raises(PolicyDenied, match="others may write"):
            A.serve(dep.cp, cfg, checkout=None)
        os.chmod(dep.tmp / name, 0o600)
    with pytest.raises(PolicyDenied, match="inside the checkout"):
        A.serve(dep.cp, dep.write(), checkout=dep.tmp)
    with pytest.raises(PolicyDenied, match="absolute path"):
        A.serve(dep.cp, None, checkout=None)
    for doc in ({}, {"a": {"subject": "s", "project_roles": {dep.pid: ["king"]}}}, {"a": {"subject": "s"}, "b": {"subject": "s"}},
                {"a": {"subject": "s", "org_roles": "owner"}}):
        (dep.tmp / "principals.json").write_text(json.dumps(doc))
        with pytest.raises(PolicyDenied, match="principals_file"):
            A.serve(dep.cp, dep.write(), checkout=None)


def test_the_provider_may_rotate_its_keys_and_an_unknown_key_id_is_no_flood():
    now, calls, body = [0.0], [], [{"keys": [{"kid": "a"}]}]
    ks = KeySet(url="https://login.example.org/keys", monotonic=lambda: now[0],
                fetch=lambda u: calls.append(u) or json.dumps(body[0]).encode())
    assert ks.key("a") and ks.key("b") is None and ks.key("b") is None and len(calls) == 1
    body[0] = {"keys": [{"kid": "b"}]}
    now[0] = 61
    assert ks.key("b") and ks.key("a") is None and len(calls) == 2


def test_a_provider_that_is_down_is_asked_once_a_minute_and_delays_nobody_else():
    """V-SB-05: 20 unknown key ids made 20 fetches, and a valid sign-in waited behind them."""
    now, calls, gate, asking = [0.0], [], threading.Event(), threading.Event()

    def fetch(_url):
        calls.append(1)
        if len(calls) == 1:
            return json.dumps({"keys": [{"kid": "a"}]}).encode()
        asking.set()
        gate.wait(20)
        raise OSError("the provider is down")
    ks = KeySet(url="https://login.example.org/keys", monotonic=lambda: now[0], fetch=fetch)
    assert ks.key("a")
    now[0] = 61

    def junk():
        with contextlib.suppress(OSError):
            ks.key("junk")
    t = threading.Thread(target=junk)
    t.start()
    assert asking.wait(20)
    assert ks.key("a") and ks.key("other junk") is None                  # answered while the provider is being asked
    gate.set()
    t.join()
    assert all(ks.key(f"junk{i}") is None for i in range(20)) and len(calls) == 2
    now[0] = 4000                                                        # the kept keys are too old: nobody is let in with them
    with pytest.raises(OSError):
        ks.key("a")
    assert ks.key("a") is None and len(calls) == 3


def test_the_principals_file_is_trusted_only_while_the_owner_alone_can_write_it(live, idp):
    """V-SB-06: the mode was checked at the start only."""
    p = live.dep.tmp / "principals.json"
    os.chmod(p, 0o666)
    assert live.ask(idp.token(), "projects", "get", live.dep.pid)[1]["status"] == 401
    os.chmod(p, 0o600)
    assert live.ask(idp.token(), "projects", "get", live.dep.pid)[0] == 0


def test_a_token_of_deeply_nested_json_gets_its_401(live):
    """V-SB-06: the request ended without an answer."""
    deep = b64(b"[" * 6000)
    assert live.ask(f"{deep}.{deep}.{b64(b'x')}", "projects", "get", live.dep.pid)[1]["status"] == 401


def test_the_token_goes_to_the_named_server_only(monkeypatch):
    """V-SB-04: a redirect and a proxy for http both got the bearer token in clear."""
    from http.server import BaseHTTPRequestHandler, HTTPServer
    seen = []

    class Other(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.headers.get("Authorization"))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass

    class Api(Other):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{other.server_address[1]}/")
            self.end_headers()
    other, api = HTTPServer(("127.0.0.1", 0), Other), HTTPServer(("127.0.0.1", 0), Api)
    for s in (other, api):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    monkeypatch.setenv("http_proxy", f"http://127.0.0.1:{other.server_address[1]}")
    monkeypatch.setenv("no_proxy", "")
    try:
        assert cli.call(f"http://127.0.0.1:{api.server_address[1]}", "TOKEN", "GET", "/v1/projects", None, {})[0] == 302
        assert seen == []
    finally:
        for s in (other, api):
            s.shutdown()
            s.server_close()


def test_the_command_line_sends_no_token_in_clear(capsys):
    assert cli.main(["--url", "http://api.example.org", "--token", "t", "projects", "get", new_id("prj")]) == 2
    assert "https only" in capsys.readouterr().err


def test_the_trial_driver_serves_it_only_when_configured(dep, monkeypatch):
    from tests.dev import kvm_real_model_trial as K
    report, served = {}, []
    monkeypatch.delenv(A.API_CONFIG_ENV, raising=False)
    K.serve_api(dep.cp, report, served)
    assert report == {} and served == []
    monkeypatch.setenv(A.API_CONFIG_ENV, str(dep.write()))
    K.serve_api(dep.cp, report, served)
    assert report["api"].startswith("https://127.0.0.1:")
    with pytest.raises((urllib.error.URLError, SystemExit)):
        cli.call(report["api"].replace("https", "http").replace("127.0.0.1", "127.0.0.2"), None, "GET", "/v1/projects", None, {})
    served[0].shutdown()
