"""Owner decision 12 of 2026-12-27 (SEC-12, HLD section 8, NFR-SE-03, LLD C19.2, C19.3): the sessions of the signer and the broker
services. That their users really are others is tests/dev/test_zones_users.py's.

Trusts: the deployment file, the kernel's word on who is connected, each service's own state. Probes: a second program beside an open
session, a certificate after its session, another user, other code, a caller's own price, budget or credential, a spent limit, a service
that was killed during a call, a provider that never answers."""
from __future__ import annotations

import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, Unavailable, ValidationError, new_id
from asmh.security import gateway as G
from asmh.security import zones
from asmh.security.broker_zone import LOOK, BrokerTransport, SpendBook, open_broker
from asmh.security.project_signer import RemoteSigner
from asmh.security.zones import Credential, ServiceSession
from tests.dev import zone_services as Z

PRJ, OPS = new_id("prj"), new_id("prj")
CONTROLLER = "asmh-verification-controller"
STATEMENT = "application/vnd.in-toto+json"
PRICES = {Z.MODEL: G.Price(**Z.PRICE)}
RES = "reservation:zones-1"


@pytest.fixture
def root():
    d = Path(tempfile.mkdtemp(prefix="zn-"))                 # short: Unix sockets
    yield d
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture
def signer(root):
    from tests.dev.policy_fixtures import ensure_tools
    ensure_tools()
    path = Z.deployment(root)
    s = Z.start_signer(path)
    yield path, s
    s.close()


def _signs(answer: dict, project: str = PRJ) -> dict:
    c = answer["clients"][CONTROLLER]
    client = RemoteSigner(tuple(answer["address"]), credential=Credential(answer["ca_pem"], c["cert"], c["key"]),
                          server_name=answer["server_name"], identity=CONTROLLER, project_id=project)
    from tests.dev.test_evidence import record
    from asmh.thread.api import EvidenceProducer
    return EvidenceProducer(client).produce(record(project_id=project))


def _ends(check, seconds: float = 10.0) -> bool:
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if check():
            return True
        time.sleep(0.05)
    return False


def test_a_project_has_one_session_and_its_certificates_end_with_it(signer):
    path, service = signer
    doc = zones.deployment(path)
    ask = {"project": PRJ, "lifecycle": [OPS]}
    s = ServiceSession("signer", ask, doc=doc)
    assert s.uid == os.geteuid() and s.status() == {"signed": {}}
    _signs(s.answer)
    assert list(s.status()["signed"].values()) == [1]
    with pytest.raises(PolicyDenied, match="another session signs"):
        ServiceSession("signer", ask, doc=doc)
    other = ServiceSession("signer", {"project": new_id("prj"), "lifecycle": [OPS]}, doc=doc)       # another trial is not in the way
    with pytest.raises(PolicyDenied):
        _signs(other.answer)                                                                       # and signs nothing of this one
    other.close()
    s.close()
    assert _ends(lambda: not service._live)
    with pytest.raises((PolicyDenied, Unavailable, OSError)):
        _signs(s.answer)
    with pytest.raises(Unavailable):
        s.status()
    again = ServiceSession("signer", ask, doc=doc)
    assert list(again.status()["signed"].values()) == [1]                                          # what was signed before is told
    again.close()


@pytest.mark.parametrize("ask", [{"project": PRJ}, {"project": PRJ, "lifecycle": []}, {"project": "x", "lifecycle": [OPS]},
                                 {"project": PRJ, "lifecycle": [OPS], "identity": "asmh-build-service"}, {"project": ["a"], "lifecycle": [OPS]}])
def test_a_session_asks_for_these_two_scopes_only(signer, ask):
    path, service = signer
    with pytest.raises((PolicyDenied, ValidationError)):
        ServiceSession("signer", ask, doc=zones.deployment(path))
    ServiceSession("signer", {"project": PRJ, "lifecycle": [OPS]}, doc=zones.deployment(path)).close()     # and nothing is left held


def test_a_revoked_project_key_opens_no_session(signer):
    path, _ = signer
    doc = zones.deployment(path)
    from asmh.security.signer_deploy import keyring
    s = ServiceSession("signer", {"project": PRJ, "lifecycle": [OPS]}, doc=doc)
    keyring(Path(doc["signer"]["state"])).revoke(PRJ, CONTROLLER, 1, reason="test")
    s.close()
    with pytest.raises(Unavailable, match="no active key"):
        ServiceSession("signer", {"project": PRJ, "lifecycle": [OPS]}, doc=doc)
    told = json.loads(Path(doc["signer"]["register"]).read_text())
    assert "REVOKED" in json.dumps(told), "the published register follows the service's own"


def test_the_next_session_opens_as_soon_as_the_last_is_closed(signer, monkeypatch):
    """However slow the service is to end one: found by a test that failed once in a while (Dec 27 2026)."""
    path, service = signer
    doc, ask, real = zones.deployment(path), {"project": PRJ, "lifecycle": [OPS]}, service.desk._open

    def slow(request, pid):
        answer, status, end = real(request, pid)
        return answer, status, lambda: (time.sleep(0.3), end())
    monkeypatch.setattr(service.desk, "_open", slow)
    for _ in range(3):
        s = ServiceSession("signer", ask, doc=doc)
        s.close()
        assert not service._live and not service._held


def test_a_session_ends_with_a_program_that_is_killed(signer):
    path, service = signer
    code = (f"import json, sys, time; from asmh.security import zones\nd = zones.deployment({str(path)!r})\n"
            f"s = zones.ServiceSession('signer', {{'project': {PRJ!r}, 'lifecycle': [{OPS!r}]}}, doc=d)\nprint('open', flush=True); time.sleep(600)")
    p = subprocess.Popen([sys.executable, "-c", code], cwd=zones.SOURCE, stdout=subprocess.PIPE, text=True)
    assert p.stdout.readline() == "open\n" and service._live
    p.kill()
    p.wait()
    assert _ends(lambda: not service._live and not service._held)


def test_another_user_other_code_and_a_stand_in_are_refused(signer, tmp_path, monkeypatch):
    path, service = signer
    doc, ask = zones.deployment(path), {"project": PRJ, "lifecycle": [OPS]}
    service.desk.uid = os.geteuid() + 1
    with pytest.raises(PolicyDenied, match="opens no session here"):
        ServiceSession("signer", ask, doc=doc)
    with monkeypatch.context() as m:                    # the service has refused and closed before the caller asks: it still hears why
        m.setattr(zones, "private_memory", lambda: time.sleep(0.5))
        with pytest.raises(PolicyDenied, match="opens no session here"):
            ServiceSession("signer", ask, doc=doc)
    service.desk.uid = os.geteuid()
    with pytest.raises(PolicyDenied, match="runs other code"):
        ServiceSession("signer", ask, doc=doc, checkout=tmp_path)
    nobody = {**doc, "signer": {**doc["signer"], "user": "nobody"}}
    with pytest.raises(PolicyDenied, match="answers in the place of"):
        ServiceSession("signer", ask, doc=nobody)
    with pytest.raises(Unavailable, match="OWNER"):
        ServiceSession("signer", ask, doc={**doc, "signer": {**doc["signer"], "socket": str(tmp_path / "none")}})


# ---------------------------------------------------------------------------------------------------------------- the broker
def _answer(path, headers, body):
    return 200, "application/json", json.dumps({
        "id": "msg_1", "type": "message", "role": "assistant", "model": Z.MODEL, "content": [{"type": "text", "text": "4"}],
        "stop_reason": "end_turn", "stop_sequence": None,
        "usage": {"input_tokens": 1000, "output_tokens": 100, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}}).encode()


class Provider:
    paid = False

    def __init__(self, fn=_answer):
        self.fn, self.calls = fn, []

    def __call__(self, path, headers, body):
        self.calls.append((path, dict(headers), body))
        return self.fn(path, headers, body)


@pytest.fixture
def broker(root):
    provider = Provider()
    path = Z.deployment(root)
    b = Z.start_broker(path, provider)
    yield path, b, provider
    b.close()


class Account:
    """The trial's own reservation account."""
    def __init__(self):
        self.settled = []

    def reserve(self, amount_usd):
        return "t"

    def settle(self, ticket, charged_usd, *, basis=None):
        self.settled.append(charged_usd)


def _gateway(session, budget=5.0):
    return G.ModelGateway(G.GatewayConfig("api.anthropic.com", PRICES, budget, lambda: ""), transport=BrokerTransport(session))


def _body(max_tokens=1000, text="2 + 2?"):
    return json.dumps({"model": Z.MODEL, "max_tokens": max_tokens, "messages": [{"role": "user", "content": text}]}).encode()


def _open(path, **kw):
    return open_broker(zones.deployment(path), **{"reservation": RES, "budget_usd": 1.0, "prices": PRICES, **kw})


def test_a_call_goes_through_the_broker_with_its_key_and_both_books_agree(broker):
    path, service, provider = broker
    s, account = _open(path), Account()
    g = _gateway(s)
    status, _, body = g.handle("/v1/messages", {"content-type": "application/json", "x-api-key": "the caller's own"}, _body(), authority=account)
    assert status == 200 and json.loads(body)["content"][0]["text"] == "4"
    (sent,) = provider.calls
    assert sent[1]["x-api-key"] == "test-provider-key-0123456789"
    assert "test-provider-key" not in repr(vars(g.cfg)) + repr(s.answer) and b"test-provider-key" not in body
    assert s.status() == {"calls": 1, "spent_usd": pytest.approx(0.003), "before_usd": 0} and account.settled == [pytest.approx(0.003)]
    log = (service.state / "calls.jsonl").read_text()
    assert "2 + 2" not in log and '"charged_usd"' in log
    s.close()


def test_only_the_sessions_own_certificate_calls_and_only_with_a_ticket(broker):
    path, service, provider = broker
    s = _open(path)
    with pytest.raises(PolicyDenied, match="another session calls"):
        _open(path, reservation="reservation:other")
    direct = BrokerTransport(s)
    with pytest.raises(PolicyDenied, match="ticket"):
        direct("/v1/messages", {}, _body())
    old = s
    s.close()
    assert _ends(lambda: service._session is None)
    new = _open(path)
    a = Account()
    status, _, body = _gateway(old).handle("/v1/messages", {}, _body(), authority=a)
    assert status == 502 and a.settled == [0.0] and not provider.calls                    # refused before it was sent: it cost nothing
    from asmh.security.signer_server import SignerCa
    foreign = SignerCa(path.parent / "ca2", clients=[service.identity]).credential("x", identity=service.identity)[0]
    t = BrokerTransport(new)
    t.credential = Credential(new.answer["ca_pem"], foreign["cert"], foreign["key"])
    with G._ticket_bound("t"), pytest.raises((G.NotSent, ssl.SSLError, OSError)):
        t("/v1/messages", {}, _body())
    assert not provider.calls
    new.close()


def test_the_owners_limits_hold_against_the_caller(broker):
    path, service, provider = broker
    for kw, why in (({"budget_usd": 5.01}, "above the owner's limit"), ({"budget_usd": float("inf")}, "positive amount"),
                    ({"prices": {Z.MODEL: G.Price(0.01, 0.01)}}, "another price"), ({"prices": {"claude-other": G.Price(2.0, 10.0)}}, "another price"),
                    ({"prices": {}}, "names its reservation"), ({"reservation": "a b"}, "names its reservation")):
        with pytest.raises((PolicyDenied, ValidationError), match=why):
            _open(path, **kw)
    look = _open(path, reservation=LOOK)
    assert look.answer["upstream"] is None and "address" not in look.answer                # a stand-in is never called the provider
    look.close()
    s = _open(path, budget_usd=0.02)
    a = Account()
    status, _, body = _gateway(s).handle("/v1/messages", {}, _body(max_tokens=4000), authority=a)        # the caller's own books would allow it
    assert status == 502 and not provider.calls and a.settled == [0.0]
    s.close()
    assert _ends(lambda: service._session is None)
    s = _open(path, budget_usd=5.0)                                                       # a later session of the trial raises nothing
    assert s.answer["limit_usd"] == 0.02
    s.close()


def test_the_total_of_all_trials_and_a_call_nobody_saw_the_end_of(tmp_path):
    book = SpendBook(tmp_path / "spend.json", total_usd=8.0)
    book.open("a", 5.0)
    book.settle("a", book.reserve("a", 5.0), 4.0)
    book.reserve("a", 1.0)                                                                # the service is killed now
    book = SpendBook(tmp_path / "spend.json", total_usd=8.0)
    assert book.open("a", 5.0) == {"limit_usd": 5.0, "spent_usd": 5.0}
    book.open("b", 5.0)
    with pytest.raises(PolicyDenied, match="total limit"):
        book.reserve("b", 3.5)
    book.settle("b", book.reserve("b", 3.0), 0.0)
    with pytest.raises(PolicyDenied, match="this trial"):
        book.reserve("a", 0.01)


@pytest.mark.parametrize("error, trial, brokers", [(G.NotSent("no route"), 0.0, 0.0), (TimeoutError(), None, None)])
def test_a_call_that_was_not_sent_costs_nothing_and_a_lost_answer_its_maximum(broker, error, trial, brokers):
    path, service, provider = broker

    def fails(*a):
        raise error
    provider.fn = fails
    s, a = _open(path), Account()
    g = _gateway(s)
    assert g.handle("/v1/messages", {}, _body(), authority=a)[0] == 502
    most = G.worst_case_usd(_body(), 1000, PRICES[Z.MODEL])
    assert a.settled == [pytest.approx(most if trial is None else trial)]
    assert s.status()["spent_usd"] == pytest.approx(most if brokers is None else brokers)
    s.close()


def test_the_trials_report_calls_only_the_brokers_own_connection_the_provider(broker):
    from types import SimpleNamespace
    from asmh.adapters.pi.adapter import model_provenance
    from asmh.security.model_routes import transport_paid
    path, service, _ = broker
    s = _open(path)
    g = _gateway(s)
    assert transport_paid(g.transport) and model_provenance(SimpleNamespace(gateway=g))["model_source"] == "TEST_DOUBLE"
    s.close()
    assert _ends(lambda: service._session is None)
    service.upstream = "api.anthropic.com:443"
    s = _open(path)
    assert model_provenance(SimpleNamespace(gateway=_gateway(s)))["model_source"] == "PROVIDER"
    s.close()


def test_a_silent_connection_delays_no_call(broker):
    import socket
    path, _, _ = broker
    s = _open(path)
    with socket.create_connection(tuple(s.answer["address"])):
        t = time.monotonic()
        done = []
        w = threading.Thread(target=lambda: done.append(_gateway(s).handle("/v1/messages", {}, _body(), authority=Account())[0]))
        w.start()
        w.join(20)
        assert done == [200] and time.monotonic() - t < 15
    s.close()


# ----------------------------------------------------------------------------------------------- is the separation real here?
def test_the_same_user_is_no_separation(root):
    path = Z.deployment(root)
    problems = zones.separation_problems(path)
    assert problems and (os.geteuid() == 0 or any("own or root" in p for p in problems))
    assert zones.separation_problems(root / "none")


@pytest.mark.parametrize("sudo, interop, mounts, found", [
    ("User x may run the following commands:\n    (root) NOPASSWD: /usr/local/sbin/asmh-bench-net\n", "", "", None),
    ("    (ALL) NOPASSWD: ALL\n", "", "", "sudo runs"), ("    (root) NOPASSWD: /usr/local/sbin/asmh-bench-net, /bin/tee\n", "", "", "/bin/tee"),
    ("", "enabled\ninterpreter /init", "", "WSL interop"), ("", "disabled", "", None),
    ("", "", "C:\\134 {dir} 9p rw 0 0", "Windows drive"), ("", "", "/dev/sda {dir} ext4 rw 0 0", None)])
def test_ways_to_root_without_a_password_are_found(tmp_path, monkeypatch, sudo, interop, mounts, found):
    (tmp_path / "WSLInterop").write_text(interop)
    (tmp_path / "mounts").write_text(mounts.replace("{dir}", str(tmp_path)))
    monkeypatch.setattr(zones, "_said", lambda *a: (0, sudo) if a[0] == "sudo" and sudo else (1, ""))
    monkeypatch.setattr(zones, "_writable", lambda *a: [])
    got = zones.root_ways(sockets=(), interop=str(tmp_path), mounts=str(tmp_path / "mounts"))
    assert (got == []) if found is None else (len(got) == 1 and found in got[0]), got


@pytest.mark.parametrize(("code", "says", "found"), [
    (0, "true true true\n", None), (1, "", None), (0, "false false false\n", "memory, number of processes, processor time"),
    (0, "true true false\n", "processor time"), (0, "\n", "does not say")])
def test_an_engine_that_drops_a_containers_limits_is_named(monkeypatch, code, says, found):
    monkeypatch.setattr(zones, "_said", lambda *a: (code, says))
    got = zones.lost_limits()
    assert (got == []) if found is None else (len(got) == 1 and found in got[0]), got


def test_a_docker_daemon_of_root_is_a_way_to_root(tmp_path, monkeypatch):
    sock = tmp_path / "docker.sock"
    sock.touch()
    for info, problems in (('["name=seccomp,profile=builtin"]', 1), ('["name=seccomp,profile=builtin","name=rootless"]', 0)):
        monkeypatch.setattr(zones, "_said", lambda *a: (0, info) if a[0] == "docker" else (1, ""))
        got = zones.root_ways(sockets=(), interop=str(tmp_path), mounts=str(tmp_path / "none"))
        assert len(got) == problems, got
    assert len(zones.root_ways(sockets=(str(sock),), interop=str(tmp_path), mounts=str(tmp_path / "none"))) == 1
