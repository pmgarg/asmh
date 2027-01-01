"""Owner decision 12 of 2026-12-27 (SEC-12, HLD section 8, NFR-SE-03, LLD C19.2, C19.3): the sessions of the signer and the broker
services. That their users really are others is tests/dev/test_zones_users.py's.

Trusts: the deployment file, the kernel's word on who is connected, each service's own state. Probes: a second program beside an open
session, a certificate after its session, another user, other code, a caller's own price, budget or credential, a spent limit, a service
that was killed during a call, a provider that never answers."""
from __future__ import annotations

import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, Unavailable, ValidationError, line_log, new_id
from asmh.evals.protocol import project_of
from asmh.security import gateway as G
from asmh.security import zones
from asmh.security.broker_zone import BrokerTransport, SpendBook, open_broker
from asmh.security.project_signer import RemoteSigner
from asmh.security.zones import Credential, ServiceSession
from tests.dev import zone_services as Z

PRJ, OPS = new_id("prj"), new_id("prj")
CONTROLLER = "asmh-verification-controller"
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


def _counts(session) -> dict[str, int]:
    return {s: sum(n.values()) for s, n in session.status()["signed"].items()}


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
    ask = {"project": PRJ, "lifecycle": []}
    s = ServiceSession("signer", ask, doc=doc)
    assert s.uid == os.geteuid() and s.status() == {"signed": {}}
    _signs(s.answer)
    assert _counts(s) == {s.answer["session"]: 1}
    with pytest.raises(PolicyDenied, match="another session signs"):
        ServiceSession("signer", ask, doc=doc)
    other = ServiceSession("signer", {"project": new_id("prj"), "lifecycle": []}, doc=doc)       # another trial is not in the way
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
    assert _counts(again) == {s.answer["session"]: 1} and again.answer["session"] != s.answer["session"]      # what was signed before is told
    again.close()


@pytest.mark.parametrize("ask", [{"project": PRJ}, {"project": None, "lifecycle": []}, {"project": "x", "lifecycle": [OPS]},
                                 {"project": PRJ, "lifecycle": [OPS], "identity": "asmh-build-service"}, {"project": ["a"], "lifecycle": [OPS]}])
def test_a_session_asks_for_these_two_scopes_only(signer, ask):
    path, service = signer
    with pytest.raises((PolicyDenied, ValidationError)):
        ServiceSession("signer", ask, doc=zones.deployment(path))
    ServiceSession("signer", {"project": PRJ, "lifecycle": []}, doc=zones.deployment(path)).close()     # and nothing is left held


@pytest.mark.parametrize("theirs, ask, who", [("_uid", {"project": PRJ, "lifecycle": []}, "asmh-verification-controller"),
                                             ("_controller_uid", {"project": PRJ, "lifecycle": [OPS, PRJ]}, "asmh-lifecycle-manager")])
def test_the_runner_never_signs_as_the_controller_nor_the_controller_as_the_lifecycle_manager(signer, theirs, ask, who):
    """Owner decision I: this process is the one user; the other of the two is somebody else."""
    path, service = signer
    setattr(service, "_controller_uid" if theirs == "_uid" else "_uid", os.geteuid() + 1)
    with pytest.raises(PolicyDenied, match=f"does not sign as {who}"):
        ServiceSession("signer", ask, doc=zones.deployment(path))
    mine = ServiceSession("signer", {"project": PRJ, "lifecycle": [OPS] if theirs == "_uid" else []}, doc=zones.deployment(path))
    assert list(mine.answer["clients"]) == ["asmh-lifecycle-manager" if theirs == "_uid" else CONTROLLER]
    mine.close()


def test_a_revoked_project_key_opens_no_session(signer):
    path, _ = signer
    doc = zones.deployment(path)
    from asmh.security.signer_deploy import keyring
    s = ServiceSession("signer", {"project": PRJ, "lifecycle": []}, doc=doc)
    keyring(Path(doc["signer"]["state"])).revoke(PRJ, CONTROLLER, 1, reason="test")
    s.close()
    with pytest.raises(Unavailable, match="no active key"):
        ServiceSession("signer", {"project": PRJ, "lifecycle": []}, doc=doc)
    told = json.loads(Path(doc["signer"]["register"]).read_text())
    assert "REVOKED" in json.dumps(told), "the published register follows the service's own"


def test_the_next_session_opens_as_soon_as_the_last_is_closed(signer, monkeypatch):
    """However slow the service is to end one: found by a test that failed once in a while (Dec 27 2026)."""
    path, service = signer
    doc, ask, real = zones.deployment(path), {"project": PRJ, "lifecycle": []}, service.desk._open

    def slow(*a):
        answer, status, end = real(*a)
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
    doc, ask = zones.deployment(path), {"project": PRJ, "lifecycle": []}
    service.desk.uids = {os.geteuid() + 1}
    with pytest.raises(PolicyDenied, match="opens no session here"):
        ServiceSession("signer", ask, doc=doc)
    with monkeypatch.context() as m:                    # the service has refused and closed before the caller asks: it still hears why
        m.setattr(zones, "private_memory", lambda: time.sleep(0.5))
        with pytest.raises(PolicyDenied, match="opens no session here"):
            ServiceSession("signer", ask, doc=doc)
    service.desk.uids = {os.geteuid()}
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
    return open_broker(zones.deployment(path), **{"reservation": RES, "project": project_of(kw.get("reservation", RES)), "budget_usd": 1.0, "prices": PRICES,
                                              "protocol_review": Z.signed_for(kw.get("reservation", RES)), **kw})


def test_a_call_goes_through_the_broker_with_its_key_and_both_books_agree(broker):
    path, service, provider = broker
    s, account = _open(path), Account()
    g = _gateway(s)
    status, _, body = g.handle("/v1/messages", {"content-type": "application/json", "x-api-key": "the caller's own"}, _body(), authority=account)
    assert status == 200 and json.loads(body)["content"][0]["text"] == "4"
    (sent,) = provider.calls
    assert sent[1]["x-api-key"] == "test-provider-key-0123456789"
    assert "test-provider-key" not in repr(vars(g.cfg)) + repr(s.answer) and b"test-provider-key" not in body
    assert s.status() == {"calls": 1, "spent_by_session": {s.answer["session"]: pytest.approx(0.003)}, "sessions": [s.answer["session"]]}
    assert account.settled == [pytest.approx(0.003)]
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
    other = {"prices": {"claude-other": G.Price(2.0, 10.0)}, "protocol_review": Z.signed_for(RES, model="claude-other")}
    for kw, why in (({"budget_usd": 5.01}, "above the owner's limit"), ({"budget_usd": float("inf")}, "positive amount"),
                    ({"prices": {Z.MODEL: G.Price(0.01, 0.01)}}, "another price"), (other, "another price"),
                    ({"prices": {}}, "names its reservation"), ({"reservation": "a b"}, "names its reservation")):
        with pytest.raises((PolicyDenied, ValidationError), match=why):
            _open(path, **kw)
    full = {"reservation": "reservation:full", "budget_usd": 1.0}
    for kw in ({"beside": full}, {"look": True, "beside": {**full, "reservation": RES}}, {"look": True, "beside": {**full, "more": 1}}, {"look": True, "beside": [1]}):
        with pytest.raises(ValidationError, match="names its reservation"):
            _open(path, **kw)
    _open(path, look=True, beside=full).close()
    with pytest.raises(PolicyDenied, match="after what reservation:full may still spend"):
        _open(path, look=True, beside={**full, "budget_usd": 1000.0})
    look = _open(path, look=True)
    assert look.answer["upstream"] is None and "session" not in look.answer                # a stand-in is never called the provider
    with G._ticket_bound("t"), pytest.raises(G.NotSent):                                   # what it may reach, it may not use
        BrokerTransport(look)("/v1/messages", {}, _body())
    assert not provider.calls and not service.book._rows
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
    book.settle("a", book.reserve("a", 5.0, "s1"), 4.0)
    book.reserve("a", 1.0, "s2")                                                          # the service is killed now
    book = SpendBook(tmp_path / "spend.json", total_usd=8.0)
    assert book.sessions("a") == {"s1": 4.0, "s2": 1.0}
    for look in (True, False):                                                            # V-XA-06: a trial is not begun that must stop half way
        with pytest.raises(PolicyDenied, match="has spent its limit"):
            book.open("a", 5.0, look=look)
        with pytest.raises(PolicyDenied, match=r"has USD 3.0000 left, and b may still spend USD 5.0000"):
            book.open("b", 5.0, look=look)
    assert "b" not in book._rows
    assert book.open("b", 3.0, look=True) == book.open("b", 3.0) == {"limit_usd": 3.0, "spent_usd": 0.0}
    # V-QBC-04: the trial that spends first needs its whole rest too, and only its rest
    with pytest.raises(PolicyDenied, match=r"has USD 1.0000 left after what c may still spend, and b may still spend USD 3.0000"):
        book.open("b", 3.0, look=True, beside={"reservation": "c", "budget_usd": 2.0})
    for first in ({"reservation": "a", "budget_usd": 5.0}, {"reservation": "a", "budget_usd": 50.0}):      # it has spent all it may
        assert book.open("b", 3.0, look=True, beside=first)["limit_usd"] == 3.0
    book.reserve("b", 1.0, "s3")
    assert book.open("b", 3.0)["spent_usd"] == 1.0                                        # its own part is not asked for twice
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
    assert sum(s.status()["spent_by_session"].values()) == pytest.approx(most if brokers is None else brokers)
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


# --------------------------------------------------------------------------- what a long life, a crash or a full volume does
def _ends_at(address, context, server_name):
    import datetime as dt
    import socket

    from cryptography import x509
    with socket.create_connection(tuple(address)) as raw, context.wrap_socket(raw, server_hostname=server_name) as tls:
        cert = x509.load_der_x509_certificate(tls.getpeercert(binary_form=True))
    return cert.not_valid_after_utc - dt.datetime.now(dt.timezone.utc)


def test_a_service_that_runs_for_weeks_still_serves(signer, broker_beside, monkeypatch):
    """V-XA-01: the server's own certificate ended after 7 days and nothing issued it again; its CA after 30."""
    import datetime as dt
    from types import SimpleNamespace
    path, service = signer
    doc, then = zones.deployment(path), dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=8)
    old = SimpleNamespace(timezone=dt.timezone, timedelta=dt.timedelta, datetime=SimpleNamespace(now=lambda tz: then))
    for ca, name, use in ((service.ca, "signer-server", service.tls.renew), (broker_beside.ca, "broker-server", broker_beside._tls.load_cert_chain)):
        monkeypatch.setattr(ca, "_dt", old)                                                # the certificate it has had for 8 days
        use(*map(str, ca.issue(name, server_host="127.0.0.1")))
        monkeypatch.setattr(ca, "_dt", dt)
    s = ServiceSession("signer", {"project": PRJ, "lifecycle": []}, doc=doc)
    _signs(s.answer)
    b = _open(path)
    assert _gateway(b).handle("/v1/messages", {}, _body(), authority=Account())[0] == 200
    for a, c in ((s.answer, s.answer["clients"][CONTROLLER]), (b.answer, b.answer["client"])):
        assert _ends_at(a["address"], Credential(a["ca_pem"], c["cert"], c["key"]).context, a["server_name"]) > dt.timedelta(days=6)
    for ca in (service.ca, broker_beside.ca):
        from cryptography import x509
        assert x509.load_pem_x509_certificate(ca.ca_pem.read_bytes()).not_valid_after_utc > dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=3000)
    s.close()
    b.close()


@pytest.fixture
def broker_beside(signer):
    b = Z.start_broker(signer[0], Provider())
    yield b
    b.close()


def test_nobody_else_signs_for_a_running_trials_project(signer):
    """V-XA-04: a second session as lifecycle manager got a deletion proof signed for the trial's project, and nobody counted it."""
    from asmh.thread.evidence import sign_revocation
    path, _ = signer
    doc = zones.deployment(path)

    def proves(answer, project):
        c = answer["clients"]["asmh-lifecycle-manager"]
        client = RemoteSigner(tuple(answer["address"]), credential=Credential(answer["ca_pem"], c["cert"], c["key"]),
                              server_name=answer["server_name"], identity="asmh-lifecycle-manager", project_id=project)
        sign_revocation(client, "asmh-lifecycle-manager", new_id("evd"), "TAMPERING", {"id": "x", "kind": "human"})
    before = ServiceSession("signer", {"project": None, "lifecycle": [OPS, PRJ]}, doc=doc)            # opened first: no matter
    trial = ServiceSession("signer", {"project": PRJ, "lifecycle": [OPS, PRJ]}, doc=doc)
    beside = ServiceSession("signer", {"project": None, "lifecycle": [OPS, PRJ]}, doc=doc)
    for s in (before, beside):
        with pytest.raises(PolicyDenied, match="another session signs as asmh-lifecycle-manager for"):
            proves(s.answer, PRJ)
        proves(s.answer, OPS)                                                                         # its other projects are not in the way
    proves(trial.answer, PRJ)
    assert _counts(trial) == {trial.answer["session"]: 1}
    trial.close()
    proves(before.answer, PRJ)                                                                        # and after the trial it shows
    trial = ServiceSession("signer", {"project": PRJ, "lifecycle": [OPS, PRJ]}, doc=doc)
    assert _counts(trial)[before.answer["session"]] == 1
    for s in (before, beside, trial):
        s.close()


def test_a_refusal_is_read_although_the_service_has_closed(signer, monkeypatch):
    """V-XA-05: the service refuses another user and closes; the caller's own line then met a closed connection."""
    path, service = signer
    service.desk.uids = {os.geteuid() + 1}
    real = zones.private_memory
    monkeypatch.setattr(zones, "private_memory", lambda: (time.sleep(0.2), real()))                    # the service is always first
    with pytest.raises(PolicyDenied, match="opens no session here"):
        ServiceSession("signer", {"project": PRJ, "lifecycle": []}, doc=zones.deployment(path))


def test_a_service_tells_the_code_it_loaded(signer, monkeypatch):
    """V-XA-09: files changed under a running service, which still runs the old ones."""
    path, _ = signer
    monkeypatch.setattr(zones, "code_facts", lambda *a: pytest.fail("the files are read once, at the start"))
    ServiceSession("signer", {"project": PRJ, "lifecycle": []}, doc=zones.deployment(path)).close()


def test_a_log_line_cut_by_a_crash_does_not_stop_the_signer(root):
    """V-XA-10: a torn last line is taken off, since its signature was never handed out; any other unreadable line is named."""
    from tests.dev.policy_fixtures import ensure_tools
    ensure_tools()
    path = Z.deployment(root)
    s, log = Z.start_signer(path), root / "s" / "signature-log.jsonl"
    ask, doc = {"project": PRJ, "lifecycle": []}, zones.deployment(path)
    one = ServiceSession("signer", ask, doc=doc)
    _signs(one.answer)
    s.close()
    whole = log.read_bytes()
    log.write_bytes(whole + whole[:40])
    s = Z.start_signer(path)
    two = ServiceSession("signer", ask, doc=doc)
    _signs(two.answer)
    assert _counts(two) == {one.answer["session"]: 1, two.answer["session"]: 1} and len(log.read_text().splitlines()) == 2
    s.close()
    s = Z.start_signer(path)                                              # and the next start finds nothing torn in the middle
    three = ServiceSession("signer", ask, doc=doc)
    assert _counts(three) == {one.answer["session"]: 1, two.answer["session"]: 1}
    s.close()
    log.write_bytes(whole[:40] + b"\n" + whole)
    line_log.CountedLines(log).recount()                                  # the operator says that it is right, and it is not
    with pytest.raises(Unavailable, match="line 1 of the signature log"):
        Z.start_signer(path)


@pytest.mark.parametrize("how, why", [("emptied", "0 whole lines, but 3"), ("shortened", "2 whole lines, but 3"), ("altered", "were changed"),
                                      ("gone", "0 whole lines, but 3"), ("without its count", "count beside it is gone|count beside .* is gone"),
                                      ("both gone", "count beside it is gone"), ("count cut off", "cannot be read")])
def test_a_shorter_signature_log_is_a_loss(root, how, why):
    """V-YCC-05: the signer counted what was left and said nothing, so a foreign signature could be taken out of the count."""
    from tests.dev.policy_fixtures import ensure_tools
    ensure_tools()
    path = Z.deployment(root)
    s, log = Z.start_signer(path), root / "s" / "signature-log.jsonl"
    count, doc = log.with_name(log.name + ".count"), zones.deployment(path)
    one = ServiceSession("signer", {"project": PRJ, "lifecycle": []}, doc=doc)
    for _ in range(3):
        _signs(one.answer)
    s.close()
    kept, said = log.read_bytes(), count.read_bytes()
    lines = kept.splitlines(keepends=True)
    {"emptied": lambda: log.write_bytes(b""), "shortened": lambda: log.write_bytes(b"".join(lines[1:])),
     "altered": lambda: log.write_bytes(kept.replace(b"SIGNED", b"REFUSE", 1)), "gone": log.unlink, "without its count": count.unlink,
     "both gone": lambda: (log.unlink(), count.unlink()), "count cut off": lambda: count.write_bytes(said[:9])}[how]()
    for _ in range(2):                                                    # and nothing begins anew
        with pytest.raises(Unavailable, match=f"OWNER: .*({why}).*backup"):
            Z.start_signer(path)
    log.write_bytes(kept)
    count.write_bytes(said)
    s = Z.start_signer(path)
    assert _counts(ServiceSession("signer", {"project": PRJ, "lifecycle": []}, doc=doc)) == {one.answer["session"]: 3}
    s.close()


def test_the_books_name_every_reservation_that_had_a_session(tmp_path):
    """The same for the broker: books without a reservation that calls.jsonl names count its spending as nothing."""
    from asmh.security.broker_zone import CALL_LOG, SpendBook
    (tmp_path / CALL_LOG).write_text('{"event": "session", "reservation": "r-1"}\n{"event": "end", "reservation": "r-1"}\n{"event": "sess')
    books = tmp_path / "spend.json"
    for rows in ({}, {"r-2": {"limit": 5.0, "spent": {}, "held": {}}}):
        books.write_text(json.dumps(rows))
        with pytest.raises(Unavailable, match="do not name r-1.*put the books back"):
            SpendBook(books, total_usd=8.0)
        assert json.loads(books.read_text()) == rows
    books.write_text(json.dumps({"r-1": {"limit": 5.0, "spent": {"by hand": 1.0}, "held": {}}}))
    SpendBook(books, total_usd=8.0)


def test_a_full_volume_gives_no_signature_and_leaves_no_half_line(signer, monkeypatch):
    path, service = signer
    s = ServiceSession("signer", {"project": PRJ, "lifecycle": []}, doc=zones.deployment(path))
    _signs(s.answer)
    log = service.state / "signature-log.jsonl"
    whole, real = log.read_bytes(), os.fsync

    def full(fd):
        if os.path.samestat(os.fstat(fd), log.stat()):
            raise OSError(28, "No space left on device")
        real(fd)
    monkeypatch.setattr(os, "fsync", full)
    with pytest.raises((Unavailable, OSError)) as got:
        _signs(s.answer)
    assert not isinstance(got.value, json.JSONDecodeError) and log.read_bytes() == whole
    monkeypatch.setattr(os, "fsync", real)
    _signs(s.answer)
    assert _counts(s) == {s.answer["session"]: 2}
    s.close()


def test_a_lost_key_register_is_a_loss_and_never_a_new_beginning(root):
    """V-XE-06: without keyring.json the signer made new keys and forgot which old ones were revoked."""
    from asmh.security.signer_deploy import keyring
    from tests.dev.policy_fixtures import ensure_tools
    ensure_tools()
    k = keyring(root / "s")
    assert k.records() == [] and not k.register_path.exists()
    k.ensure(PRJ, CONTROLLER)
    k.revoke(PRJ, CONTROLLER, 1, reason="test")
    kept = k.register_path.read_bytes()
    k.register_path.unlink()
    for ask in (k.records, lambda: k.ensure(PRJ, CONTROLLER), lambda: k.ensure(OPS, CONTROLLER), lambda: keyring(root / "s").records()):
        with pytest.raises(Unavailable, match="restores it from a backup"):
            ask()
    k.register_path.write_bytes(kept)
    assert [r["status"] for r in k.records()] == ["REVOKED"]
    k.ensure(OPS, CONTROLLER)
    k.register_path.write_bytes(kept)                                                                  # an older register put back
    old = next(k.dir.glob(f"{OPS}/*/v1/cosign.pub")).read_bytes()
    assert k.ensure(OPS, CONTROLLER) and [r["version"] for r in k.records() if r["project_id"] == OPS] == [2]
    assert next(k.dir.glob(f"{OPS}/*/v1/cosign.pub")).read_bytes() == old


@pytest.mark.parametrize("how", ["gone", "empty"])
def test_a_lost_kms_file_of_the_signer_is_named_and_no_key_is_made(root, how):
    """V-ZF-01, the signer's own: the signer started with a new KMS file, and a rotation retired the key it could not open any more."""
    from asmh.security.signer_deploy import keyring
    from tests.dev.policy_fixtures import ensure_tools
    ensure_tools()
    k = keyring(root / "s")
    k.ensure(PRJ, CONTROLLER)
    file, register = root / "s/kms/kms.sqlite", k.register_path.read_bytes()
    kept = file.read_bytes()
    file.unlink()
    if how == "empty":
        file.touch(mode=0o600)
    for ask in (lambda: keyring(root / "s"), lambda: Z.start_signer(Z.deployment(root))):
        with pytest.raises(Unavailable, match="kms.sqlite.*gone or empty.*backup"):
            ask()
    assert not (file.exists() and file.stat().st_size) and k.register_path.read_bytes() == register
    file.write_bytes(kept)
    assert [r["status"] for r in keyring(root / "s").records()] == ["ACTIVE"]


def test_the_list_of_retired_projects_is_written_after_the_first_start(root):
    """V-XBB-05: the order that tools/setup_zones.md gives for a signer which begins anew."""
    from asmh.security.signer_deploy import keyring
    path, keys = Z.deployment(root), root / "s/keys"
    Z.start_signer(path).close()
    assert json.loads((keys / "retired-projects.json").read_text()) == []
    (keys / "retired-projects.json").write_text(json.dumps([PRJ]))
    Z.start_signer(path).close()
    with pytest.raises(Unavailable, match="is retired"):
        keyring(root / "s").ensure(PRJ, CONTROLLER)
    guide = (Path(__file__).parents[2] / "tools/setup_zones.md").read_text()
    order = [guide.index(x) for x in ("in this order: install and start again", "`setup_zones.py stop`; write the projects", "has made; start again")]
    assert order == sorted(order)


def test_a_cut_off_kms_file_or_a_lost_keys_folder_of_the_signer_is_named_and_no_key_is_made(signer):
    """V-XBB-05: a raw DatabaseError without a file's name; and new keys without a word, though the log counts what the old ones signed."""
    path, service = signer
    s = ServiceSession("signer", {"project": PRJ, "lifecycle": []}, doc=zones.deployment(path))
    _signs(s.answer)
    s.close()
    service.close()
    kms, keys = service.state / "kms/kms.sqlite", service.state / "keys"
    good = kms.read_bytes()
    for less in (good[:len(good) // 2], b"x" * len(good)):
        kms.write_bytes(less)
        with pytest.raises(Unavailable, match=f"OWNER: the key file {kms} is damaged.*backup.*setup_zones"):
            Z.start_signer(path)
    kms.write_bytes(good)
    away = keys.rename(service.state / "away")
    with pytest.raises(Unavailable, match=f"names signatures, but {keys} holds no key.*backup"):
        Z.start_signer(path)
    assert not list(keys.glob("prj_*"))
    shutil.rmtree(keys)
    away.rename(keys)
    again = Z.start_signer(path)
    s = ServiceSession("signer", {"project": PRJ, "lifecycle": []}, doc=zones.deployment(path))
    assert sum(_counts(s).values()) == 1
    s.close()
    again.close()


@pytest.mark.parametrize("kw, why", [
    ({"protocol_review": None}, "protocol review"), ({"protocol_review": Z.signed_for("reservation:other")}, "is not for reservation:zones-1"),
    ({"protocol_review": Z.signed_for(RES, decision="CHANGES_REQUESTED")}, "decision"),
    ({"protocol_review": Z.signed_for(RES, protocol={"version": 99})}, "another version"),
    ({"protocol_review": Z.signed_for(RES, key=__import__("tests.dev.owner_signing", fromlist=["x"]).owner_key("mallory-owner"))}, "refused")])
def test_the_broker_opens_no_session_without_the_owners_protocol_for_it(broker, kw, why):
    """r9 on CR-0093, 5: a program without a trial, reservation or admission could spend the owner's money within the limits."""
    path, service, _ = broker
    for look in (True, False):
        with pytest.raises(PolicyDenied, match=why):
            _open(path, look=look, **kw)
    assert service._session is None and not service.book._rows


def test_the_broker_holds_the_owners_budget_and_model_of_the_run(broker):
    """CR-0098: the parts of the approved run that this service can know; a look has no model to call."""
    path, service, _ = broker
    with pytest.raises(PolicyDenied, match="at most USD 0.5, not for USD"):
        _open(path, protocol_review=Z.signed_for(RES, usd=0.5))
    other = Z.signed_for(RES, model="claude-other")
    with pytest.raises(PolicyDenied, match="for the model claude-other, not for"):
        _open(path, protocol_review=other)
    assert service._session is None and not service.book._rows
    _open(path, look=True, protocol_review=other).close()


OTHER = "claude-other"


@pytest.fixture
def two_models(root):
    """A deployment whose owner has set prices for two models."""
    provider = Provider()
    path = Z.deployment(root, prices={Z.MODEL: Z.PRICE, OTHER: Z.PRICE})
    b = Z.start_broker(path, provider)
    yield path, b, provider
    b.close()


@pytest.mark.parametrize("asked", [OTHER, Z.MODEL + " ", Z.MODEL.upper(), [Z.MODEL], None])
def test_a_session_calls_only_the_model_the_owner_approved_for_its_reservation(two_models, asked):
    """DEC28-03: the deployment knows both models, the owner's review of this reservation names one: no call for the other leaves the broker,
    whatever the caller's own gateway would let through, and nothing is held or charged for it. The approved model is still served."""
    path, service, provider = two_models
    s, request = _open(path), json.loads(_body())
    with G._ticket_bound("t"), pytest.raises(G.NotSent, match="not in the price table|the broker refused"):
        BrokerTransport(s)("/v1/messages", {}, json.dumps({**request, "model": asked}).encode())
    assert not provider.calls and s.status()["spent_by_session"] == {} and not service.book._rows[RES]["held"]
    assert _gateway(s).handle("/v1/messages", {}, _body(), authority=Account())[0] == 200 and len(provider.calls) == 1
    s.close()
    assert _ends(lambda: service._session is None)
    s = _open(path, reservation="reservation:zones-2", prices={OTHER: G.Price(**Z.PRICE)},                    # and the other way round
              protocol_review=Z.signed_for("reservation:zones-2", model=OTHER))
    with G._ticket_bound("t"), pytest.raises(G.NotSent):
        BrokerTransport(s)("/v1/messages", {}, _body())
    assert len(provider.calls) == 1
    with pytest.raises(PolicyDenied, match="for the model claude-test-1, not for"):                          # nor by naming both at the opening
        _open(path, prices={**PRICES, OTHER: G.Price(**Z.PRICE)})
    s.close()


def _changed(path, change):
    """Root changes the deployment file, as the owner's setup does: a new file takes its place."""
    doc = json.loads(path.read_text())
    change(doc)
    new = path.with_suffix(".new")
    new.write_text(json.dumps(doc))
    new.replace(path)


def _revoke(path, kind, name):
    _changed(path, lambda d: d.setdefault("revocations", {"keys": {}, "reservations": {}})[kind].update({name: {"at": "now", "reason": "lost"}}))


def _refused(gateway, provider, why):
    """The next call is not sent, costs nothing and says why."""
    a, before = Account(), len(provider.calls)
    assert gateway.handle("/v1/messages", {}, _body(), authority=a)[0] == 502
    assert len(provider.calls) == before and a.settled == [0.0]
    said = gateway.records[-1].refused + (gateway.records[-1].usage_problem or "")
    assert re.search(why, said), said


KEY = Z.owners()[0]["key_id"]


@pytest.mark.parametrize("ends", [{"status": "REVOKED"}, {"expires_at": "2026-01-01T00:00:00Z"}, None])
def test_an_approval_that_ends_during_the_session_ends_its_calls(broker, ends):
    """DEC28-03, CR-0098: the register on this computer names the owner's key as revoked, as ended or not at all. The caller pays nothing for the
    refused call and is told why, and the session does not come back with the key: only a new one asks again."""
    path, service, provider = broker
    s, before = _open(path), path.read_bytes()
    g = _gateway(s)
    assert g.handle("/v1/messages", {}, _body(), authority=Account())[0] == 200
    _changed(path, lambda d: d["broker"].update(owners=[{**e, **ends} for e in d["broker"]["owners"]] if ends else []))
    _refused(g, provider, "owner's signed review")
    path.write_bytes(before)
    _refused(g, provider, "owner's signed review")
    s.close()
    assert _ends(lambda: service._session is None)
    s = _open(path)
    assert _gateway(s).handle("/v1/messages", {}, _body(), authority=Account())[0] == 200
    s.close()


def test_a_revoked_key_stops_every_call_until_the_updated_register_is_installed(broker):
    """CR-0098, the procedure from its first step to its last (tools/setup_zones.md, "Revoke"): the owner's word on this computer ends the open
    session at the next call; a restart, a new session, another reservation and another owner's key change nothing while the installed register still
    names the key as in use; the updated register lets the others go on, and never the revoked key."""
    from tests.dev.owner_signing import owner_key
    path, service, provider = broker
    other = owner_key("mallory-owner")
    _changed(path, lambda d: d["broker"]["owners"].append(other[0]))
    s = _open(path)
    g = _gateway(s)
    assert g.handle("/v1/messages", {}, _body(), authority=Account())[0] == 200
    _revoke(path, "keys", KEY)
    waits = f"the key {re.escape(KEY)} was revoked, and the reviewer register installed here still names it as in use"
    _refused(g, provider, waits)
    s.close()
    service.close()
    service = Z.start_broker(path, provider)                                                # the same after a restart
    second = {"reservation": "reservation:zones-2", "protocol_review": Z.signed_for("reservation:zones-2", key=other)}
    try:
        for kw in ({}, {"look": True}, second):
            with pytest.raises(PolicyDenied, match=waits):
                _open(path, **kw)
        _changed(path, lambda d: [d[x].update(owners=[{**e, "status": "REVOKED"} if e["key_id"] == KEY else e for e in d["broker"]["owners"]],
                                              reviewers=[]) for x in ("broker", "controller")])
        with pytest.raises(PolicyDenied, match="owner's signed review"):
            _open(path)
        s = _open(path, **second)
        assert _gateway(s).handle("/v1/messages", {}, _body(), authority=Account())[0] == 200 and len(provider.calls) == 2
        s.close()
        _changed(path, lambda d: d["broker"].update(owners=[{**e, "status": "ACTIVE"} for e in d["broker"]["owners"]]))
        with pytest.raises(PolicyDenied, match=waits):                                      # an OLDER COPY of the register brings nothing back
            _open(path, **second)
    finally:
        service.close()


def test_a_revoked_reservation_ends_its_session_and_no_other(broker):
    path, service, provider = broker
    s = _open(path)
    g = _gateway(s)
    _revoke(path, "reservations", RES)
    _refused(g, provider, f"{RES} was revoked")
    s.close()
    assert _ends(lambda: service._session is None)
    for look in (True, False):
        with pytest.raises(PolicyDenied, match=f"{RES} was revoked"):
            _open(path, look=look)
    s = _open(path, reservation="reservation:zones-2")
    assert _gateway(s).handle("/v1/messages", {}, _body(), authority=Account())[0] == 200
    s.close()


@pytest.mark.parametrize("content", [None, "", "[]", "revocations: a list", "revocations: a key left out"])
def test_no_call_while_the_owners_word_cannot_be_read(broker, content):
    """ABSENT, EMPTY, ALTERED: what cannot be read is no permission."""
    path, service, provider = broker
    s, before = _open(path), path.read_bytes()
    g = _gateway(s)
    if content is None:
        path.unlink()
    elif content.startswith("revocations"):
        _changed(path, lambda d: d.update(revocations=[] if "list" in content else {"keys": {}}))
    else:
        path.write_text(content)
    _refused(g, provider, "OWNER|not an asmh-zones")
    path.write_bytes(before)
    s.close()


@pytest.mark.parametrize("kw, why", [
    ({"project": new_id("prj")}, "for another project"), ({"project": None}, "for another project"), ({"project": project_of("reservation:other")}, "for another project"),
    ({"protocol_review": Z.signed_for(RES, commit="d" * 40)}, "for candidate dddddddddddd, and cccccccccccc is installed here")])
def test_a_reservation_holds_for_its_own_project_and_candidate(broker, kw, why):
    """CR-0098, DEC28-18: refused before anything is held or sent, for the question before a trial too."""
    path, service, provider = broker
    for look in (True, False):
        with pytest.raises(PolicyDenied, match=why):
            _open(path, look=look, **kw)
    assert service._session is None and not service.book._rows and not provider.calls


def _signed_execution(**settings):
    from tests.dev.test_owner_protocol import TREE, paid, protocol_record, scope_of
    run = paid(RES, 100.0, model=Z.MODEL, **settings)
    return protocol_record(scope=[scope_of(run, policy_digest=Z.BUNDLE["digest"], candidate={"commit": Z.COMMIT, "tree": TREE})])


def test_the_books_keep_a_reservation_for_the_scope_it_was_first_used_for(broker):
    """CR-0098: a second signature gives a used reservation no other execution, also after a restart; the same one goes on. Books from before
    the scope was written down name none, so their trials do not go on."""
    path, service, provider = broker
    _open(path).close()
    assert _ends(lambda: service._session is None)
    service.close()
    service = Z.start_broker(path, provider)
    try:
        for look in (True, False):
            with pytest.raises(PolicyDenied, match=f"books have {RES} for .*begin a new trial"):
                _open(path, look=look, protocol_review=_signed_execution(request="another"))
        _open(path, protocol_review=_signed_execution()).close()
        assert _ends(lambda: service._session is None)
        del service.book._rows[RES]["scope"]
        with pytest.raises(PolicyDenied, match=f"books have {RES} for null"):
            _open(path)
    finally:
        service.close()


# ----------------------------------------------------------------------------------------------- is the separation real here?
def test_the_same_user_is_no_separation(root):
    path = Z.deployment(root)
    problems = zones.separation_problems(path)
    assert problems and (os.geteuid() == 0 or any("own or root" in p for p in problems))
    assert zones.separation_problems(root / "none")


@pytest.mark.parametrize("sudo, interop, mounts, found", [
    ("User x may run the following commands:\n    (root) NOPASSWD: /usr/local/sbin/asmh-bench-net\n", "", "", None),
    ("    (ALL) NOPASSWD: ALL\n", "", "", "sudo runs"), ("    (root) NOPASSWD: /usr/local/sbin/asmh-bench-net, /bin/tee\n", "", "", "/bin/tee"),
    ("Defaults entries for x on h:\n    env_reset, !authenticate\n\nUser x may run the following commands on h:\n    (ALL) ALL\n", "", "", "authenticate"),
    ("Defaults entries for x on h:\n    env_reset, env_keep+=\"A BASH_ENV\", mail_badpass\n\nUser x may run the following commands on h:\n"
     "    (root) NOPASSWD: /usr/local/sbin/asmh-bench-net\n", "", "", "env_keep"),
    ("Defaults entries for x on h:\n    env_reset, use_pty\n\nUser x may run the following commands on h:\n    (ALL : ALL) ALL\n"
     "    (root) NOPASSWD: /usr/local/sbin/asmh-bench-net\n", "", "", None),
    ("    (root) SETENV: NOPASSWD: /usr/local/sbin/asmh-bench-net\n", "", "", "an environment of its choice"),
    ("", "enabled\ninterpreter /init", "", "WSL interop"), ("", "disabled", "", None),
    ("", "", "C:\\134 {dir} 9p rw 0 0", "Windows drive"), ("", "", "/dev/sda {dir} ext4 rw 0 0", None)])
def test_ways_to_root_without_a_password_are_found(tmp_path, monkeypatch, sudo, interop, mounts, found):
    (tmp_path / "WSLInterop").write_text(interop)
    (tmp_path / "mounts").write_text(mounts.replace("{dir}", str(tmp_path)))
    monkeypatch.setattr(zones, "_said", lambda *a: (0, sudo) if a == ("sudo", "-n", "-l") and sudo else (1, ""))
    monkeypatch.setattr(zones, "_groups", lambda: set())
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


def test_sudo_that_asks_nothing_and_a_group_with_roots_files_are_found(tmp_path, monkeypatch):
    """V-XA-08: a rule text this check does not understand still shows when a command simply works."""
    monkeypatch.setattr(zones, "_said", lambda *a: (0, "") if a == ("sudo", "-n", "true") else (1, ""))
    monkeypatch.setattr(zones, "_groups", lambda: {"disk", "adm"})
    got = zones.root_ways(sockets=(), interop=str(tmp_path), mounts=str(tmp_path / "none"))
    assert len(got) == 2 and "group disk" in got[0] and "sudo runs 'true'" in got[1], got


def test_a_file_of_somebody_else_in_the_services_code_is_found(tmp_path, monkeypatch):
    if os.geteuid() != 0:
        assert zones._tree_writable(tmp_path.parent, "code") != []
        return
    monkeypatch.setattr(zones.os, "access", lambda *a: False)              # root may write everything: only the owner counts here
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "x.py").touch()
    assert zones._tree_writable(tmp_path, "code") == []
    os.chown(tmp_path / "a" / "x.py", 64103, 0)
    assert "x.py" in zones._tree_writable(tmp_path, "code")[0]


def test_a_docker_daemon_of_root_is_a_way_to_root(tmp_path, monkeypatch):
    sock = tmp_path / "docker.sock"
    sock.touch()
    for info, problems in (('["name=seccomp,profile=builtin"]', 1), ('["name=seccomp,profile=builtin","name=rootless"]', 0)):
        monkeypatch.setattr(zones, "_said", lambda *a: (0, info) if a[0] == "docker" else (1, ""))
        got = zones.root_ways(sockets=(), interop=str(tmp_path), mounts=str(tmp_path / "none"))
        assert len(got) == problems, got
    assert len(zones.root_ways(sockets=(str(sock),), interop=str(tmp_path), mounts=str(tmp_path / "none"))) == 1
