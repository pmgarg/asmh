"""SEC-12 (and the small points of SEC-04 and SEC-09): every checked address of a host is tried; a dependency manifest is one whatever its
case or prefix; a request without a readable length is answered, never waited for; an approver is excluded also where the record writes the
id with `human:`; a record key destroyed after a custodian backup stays destroyed when a KMS is restored from it."""
from __future__ import annotations

import io
import socket
from types import SimpleNamespace as NS

import pytest

from asmh.adapters.pi import model_channel as MC
from asmh.api.http import serve_in_thread
from asmh.core.api import PolicyDenied, content_length
from asmh.sched.integration.controller import is_dependency_manifest
from asmh.security import egress
from asmh.security.dep_controller import is_foreign_manifest
from asmh.security.privacy import Kms, KmsCustody, ProtectedStore, restored_sample_problems
from tests.dev import test_egress_proxy as EP
from tests.dev.test_approvals import World, store  # noqa: F401 - fixture
from tests.dev.test_dep_controller import API_HOST, LOCK, PUBLIC, env as dep_env, publish  # noqa: F401 - fixture
from tests.dev.test_egress_proxy import certs, env as proxy_env, upstreams  # noqa: F401 - fixtures
from tests.dev.policy_fixtures import AGENT

V6 = "2606:4700::1111"                   # public, and unreachable for the tests' connector


# ---------------------------------------------------------------------------------------------------- addresses
def test_the_proxy_and_the_fetcher_try_every_checked_address(proxy_env, monkeypatch, dep_env):  # noqa: F811
    real = socket.getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, p, *a, **k: [(0, 0, 0, "", (x, p)) for x in ("9.9.9.9", V6, "9.9.9.9", "1.1.1.1")]
                        if h == "multi.example.com" else real(h, p, *a, **k))
    assert egress.resolve_all("multi.example.com", 443) == ["9.9.9.9", V6, "1.1.1.1"]             # the resolver's order, each once
    monkeypatch.undo()
    calls = []

    def connect(a, _p):
        calls.append(a)
        if a == V6:
            raise OSError("network is unreachable")
        return "socket"
    assert egress.connect_first(connect, [V6, PUBLIC], 443) == ("socket", PUBLIC) and calls == [V6, PUBLIC]
    with pytest.raises(OSError, match="unreachable"):                       # none answers: the failure is said
        egress.connect_first(connect, [V6], 443)
    ctl, reg, _w, _ = dep_env
    publish(reg)
    reg.dns[API_HOST] = [V6, PUBLIC]
    inner = reg.connect
    monkeypatch.setattr(ctl.registry.fetcher, "connect", lambda a, p: connect(a, p) if a == V6 else inner(a, p))
    ctl.request(LOCK, root="asmhdemo", subject=AGENT)
    assert V6 in calls and reg.connects                                     # the admission went through
    f = ctl.registry.fetcher
    status, _body, _url = f.get(f"{ctl.registry.source.api}/pypi/asmhdep/json", api=True)
    assert f.trail[-1]["address"] == PUBLIC and f.trail[-1]["status"] == status
    reg.dns[API_HOST] = ["10.0.0.7", PUBLIC]                                # one refused address still refuses the host
    with pytest.raises(PolicyDenied):
        ctl.registry.fetcher.get(f"https://{API_HOST}/simple/", api=True)


def test_a_request_through_the_proxy_reaches_a_host_whose_first_address_does_not_answer(proxy_env, monkeypatch):  # noqa: F811
    real = EP.PUBLIC["api.example.com"]

    from asmh.security.egress_proxy import EgressProxy
    route = EgressProxy.route
    monkeypatch.setattr(EgressProxy, "route", lambda self, *a: (r := route(self, *a)).__class__(**{**r.__dict__, "addresses": (V6, real)}))
    status, _h, _b = EP.get(proxy_env, "http://api.example.com/x", {"Proxy-Authorization": "Bearer " + EP.token(proxy_env, "builder")})
    assert status == 200 and proxy_env["log"][-1]["address"] == real


# ---------------------------------------------------------------------------------------------------- manifests
@pytest.mark.parametrize("name", ["Requirements.txt", "dev-requirements.txt", "test_requirements.in", "PIPFILE", "Package.JSON", "App.CSPROJ",
                                  "requirements-dev.txt", "constraints.txt"])
def test_a_dependency_manifest_is_one_whatever_its_case_or_prefix(name):
    assert is_foreign_manifest(name) and is_dependency_manifest("svc/" + name)


@pytest.mark.parametrize("name", ["requirements.md", "myrequirements.txt", "notes.txt", "requirements.py", "package.py", "requirements_test.py"])
def test_other_files_are_not_manifests(name):
    assert not is_foreign_manifest(name) and not is_dependency_manifest("svc/" + name)


# ---------------------------------------------------------------------------------------------------- lengths
def _raw(port, head: str) -> bytes:
    with socket.create_connection(("127.0.0.1", port), 5) as s:
        s.settimeout(5)
        s.sendall(head.encode() + b"\r\n\r\n")
        out = b""
        while chunk := s.recv(65536):
            out += chunk
        return out


@pytest.mark.parametrize("header", ["Content-Length: -1", "Content-Length: ten", "Content-Length: 1_0", "Content-Length: \u00b2",
                                    "Content-Length: " + "9" * 5000, "Transfer-Encoding: chunked"])
def test_the_api_answers_a_request_whose_length_it_cannot_read(header):
    called = []
    app = NS(handle=lambda *a, **k: called.append(a) or NS(status=200, body={}, headers={}))
    srv, url = serve_in_thread(app)
    try:
        port = int(url.rsplit(":", 1)[1])
        out = _raw(port, f"POST /v1/x HTTP/1.1\r\nHost: x\r\n{header}")
        assert out.startswith(b"HTTP/1.1 400") and called == []
        assert _raw(port, "GET /v1/x HTTP/1.1\r\nHost: x\r\nConnection: close").startswith(b"HTTP/1.1 200") and len(called) == 1
    finally:
        srv.shutdown()
        srv.server_close()


def test_the_proxy_and_the_model_channel_never_wait_for_a_negative_length(proxy_env):  # noqa: F811
    tok = EP.token(proxy_env, "builder")
    out = _raw(proxy_env["port"], "POST http://api.example.com/x HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: -1\r\n"
                                  f"Proxy-Authorization: Bearer {tok}")
    assert out.startswith(b"HTTP/1.1 400")
    for body in (b"-1\r\n", b"ffffffff\r\n"):                              # a chunk size is checked before it is read
        with pytest.raises(ValueError):
            MC._read_chunked(NS(readline=io.BytesIO(body).readline, read=lambda n: pytest.fail(f"read {n}")))
    assert MC._read_chunked(io.BytesIO(b"3\r\nabc\r\n0\r\n\r\n")) == b"abc"
    assert content_length({"Content-Length": " 12 "}) == 12 and content_length({}) == 0


# ---------------------------------------------------------------------------------------------------- separation of duties
@pytest.mark.parametrize("data,allowed", [({"created_by": {"id": "human:olivia"}}, False), ({"authors": ["human:olivia"]}, False),
                                          ({"authors": ["olivia"]}, False), ({"authors": ["human:pat"]}, True),
                                          ({"kind": "RELEASE", "reviewers": ["human:olivia"]}, False),
                                          ({"kind": "RELEASE", "reviewers": ["human:rita"]}, True)])
def test_an_author_written_with_the_human_prefix_is_still_the_same_person(store, data, allowed):  # noqa: F811
    w = World(store)
    rec = {"kind": "SPEC", "required_role": "owner", "created_by": {"id": "pat", "kind": "human"}, "authors": [], **data}
    ctx = NS(entity=NS(data=rec, entity_id="apr_x"), machine="approval", transition=NS(id="A01"),
             command=NS(guard_inputs={"approver": "olivia"}, actor={"id": "olivia", "kind": "human"}))
    assert w.g.separation_of_duties(ctx)[0] is allowed


# ---------------------------------------------------------------------------------------------------- destroyed keys
def test_a_key_destroyed_after_a_custodian_backup_is_not_restored_from_it(tmp_path):
    now = [1_800_000_000.0]
    kms = Kms(tmp_path / "kms.db", clock=lambda: now[0])
    data = ProtectedStore(tmp_path / "data.db", kms, clock=lambda: now[0])
    custody = KmsCustody(tmp_path / "custody", bytes(range(32)), clock=lambda: now[0])
    gone, keep = data.write("prj_a", "SPEC", b"gone"), data.write("prj_a", "SPEC", b"keep")
    old = custody.export(kms)
    assert kms.destroy(gone)
    now[0] += 60
    custody.export(kms)
    back = custody.restore(old, tmp_path / "restored.db")
    assert back.data_key("prj_a", gone) is None and back.was_destroyed(gone) and back.data_key("prj_a", keep) is not None
    assert restored_sample_problems(back, data.path) == []                   # known as destroyed: no lost key
    lost = Kms(tmp_path / "lost.db")
    assert len(restored_sample_problems(lost, data.path)) == 2               # a KMS that never held them: still a problem
