"""Checkpoint 22 cold review 1, findings C1-01, C1-06 and C1-09 on the CP21-05 aggregate budget authority.

C1-01 (P1). The aggregate account lived only in the registry file the process resolved, and a missing file read as
"nothing claimed": a second registry location (another $ASMH_RESERVATION_REGISTRY, HOME or XDG_STATE_HOME), a deleted
registry or a replaced (older, edited) registry each opened a fresh full account on a reservation already spent from.
Now every claim leaves an existence WITNESS outside the registry directory, at a location no environment variable
moves (the runner account's home from the password database), MACed with a runner key kept beside it and bound to
the registry file and to the digest of the claim's current account (a hash chain). A witness without its claim, a
claim whose account is not the witnessed one, a witness naming another registry, or witnesses without their key:
refused `[REGISTRY]`, fail closed, with what to do. A reservation never used on this runner still starts.

C1-06 (P2). "Unpaid" was the outermost transport's own declaration (`paid = False`): a wrapper forwarding to the
provider's PinnedHTTPS reached the provider with no ledger, claim or account. Now (1) the provider's PinnedHTTPS
refuses to connect unless the call holds a ticket of a reservation account (bound by ModelGateway for that call
only); (2) a transport is unpaid only if, besides declaring it, nothing reachable from it is the provider's transport
or a network client (`transport_paid` walks the chain: wrapped callables, closures, the globals its code names,
bound objects, partials, attributes); (3) a call without an account runs with no network: a TCP/IP connection made
during it is refused. Test doubles (ScriptedTransport over an in-process function or a unix socket) stay unpaid.

C1-09 (P3). The account settled a call above its held maximum (a provider that ignores max_tokens) and kept admitting
calls. Now the first overrun closes the account: every later call on the reservation, by any gateway, is refused
`[OVERRUN]` before it is forwarded, and the overrun is recorded in the account (overrun_events, blocked) and in its
witness, for the owner's reconciliation.

Zero network and zero spend: provider-shaped transports record instead of sending; a TCP connection is only ever to
a loopback listener this test opens, and PinnedHTTPS's socket factory is replaced by a recorder."""
from __future__ import annotations

import functools
import json
import os
import socket
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from asmh.core.interfaces import PolicyDenied
from asmh.security import gateway as G
from asmh.security import reservation_registry as RR
from asmh.security.api import (RESERVATION_TRIAL, GatewayConfig, ModelGateway, ModelRoute, PinnedHTTPS, Price,
                               RoutedGateway, RunRequirements, ScriptedTransport, transport_paid)
from asmh.security.egress import EgressPolicy

ROOT = Path(__file__).resolve().parents[2]
MODEL, PRICE = "claude-haiku-5-5", Price(1.0, 5.0)
TRIAL_P = "real-model composed development run (tests/dev/kvm_real_model_trial.py, workflow real-model-trial.yml)"
SRC = frozenset({"SOURCE_CODE"})
HOST = "api.anthropic.com"


# checkpoint 24 review CP23-06 residual: every paid composition now needs a current $0 replay gate pass; these tests
# exercise the layers below that gate with recording fakes (conftest.replay_gate_stand_in; the gate's own tests:
# test_cp25_paid_composition_gate.py, test_cp24_replay_authority.py, test_cp22d_replay_gate.py)
pytestmark = pytest.mark.usefixtures("replay_gate_stand_in")


@pytest.fixture(autouse=True)
def _witness(tmp_path, monkeypatch):
    """Each test's own witness root (in-process only: production reads no environment variable for it)."""
    root = tmp_path / "witness-root"
    monkeypatch.setattr(RR, "WITNESS_ROOT", root, raising=False)
    return root


def ledger_file(path: Path, run: str, reserved: float) -> Path:
    path.write_text(json.dumps({"cap_usd": 60.0, "cap_decision": "owner card (test)", "entries": [
        {"run": run, "purpose": TRIAL_P, "workstream": "A", "reserved_usd": reserved, "usd": None}]}))
    return path


class Provider:
    """Provider-shaped, PAID (declares nothing): records each call; usage 3 in + `out` out = USD 0.030003 at 6000."""

    def __init__(self, out=6000):
        self.out, self.calls = out, []

    def __call__(self, path, headers, body):
        self.calls.append(body)
        return 200, "application/json", json.dumps({"usage": {"input_tokens": 3, "output_tokens": self.out}}).encode()


def cfg(budget=0.05) -> GatewayConfig:
    return GatewayConfig(HOST, {MODEL: PRICE}, budget, lambda: "not-a-key")


def route(budget=0.05) -> ModelRoute:
    return ModelRoute("anthropic", cfg(budget), SRC, "US", True, 30)


def gateway(run, ledger_path, transport, budget=0.05) -> RoutedGateway:
    return RoutedGateway(run, RunRequirements(SRC), (route(budget),), {}, {"anthropic": transport},
                         ledger_path=ledger_path, reservation_purpose=RESERVATION_TRIAL)


def req(max_tokens=6000) -> bytes:
    return json.dumps({"model": MODEL, "max_tokens": max_tokens,
                       "messages": [{"role": "user", "content": "hi"}]}).encode()


# ===================================================================================== C1-01: one account per runner
_CHILD = r"""
import json, os, sys
from pathlib import Path
from asmh.core.interfaces import PolicyDenied
from asmh.security import reservation_registry as RR
from asmh.security.api import RESERVATION_TRIAL, ModelRoute, RoutedGateway, RunRequirements
from asmh.security.gateway import GatewayConfig, Price
run, gov, calls, witness = sys.argv[1:5]
from asmh.evals import replay_gate as RG    # the parent test's stand-in for a current replay gate pass (conftest.replay_gate_stand_in)
RG.require_gate_pass = lambda **kw: {"stand-in": "current replay gate pass", "reservation": kw.get("reservation")}
RR.WITNESS_ROOT = Path(witness)     # the test's witness root (production: the runner account's home, no env variable)

def provider(path, headers, body):
    with open(calls, "a") as f:
        f.write("call\n")
    return 200, "application/json", json.dumps({"usage": {"input_tokens": 3, "output_tokens": 6000}}).encode()

route = ModelRoute("anthropic", GatewayConfig("api.anthropic.com", {"claude-haiku-5-5": Price(1.0, 5.0)}, 0.05,
                                              lambda: "k"), frozenset({"SOURCE_CODE"}), "US", True, 30)
g = RoutedGateway(run, RunRequirements(frozenset({"SOURCE_CODE"})), (route,), {}, {"anthropic": provider},
                  ledger_path=gov, reservation_purpose=RESERVATION_TRIAL)
body = json.dumps({"model": "claude-haiku-5-5", "max_tokens": 6000, "messages": [{"role": "user", "content": "hi"}]})
try:
    print("STATUS", [g.handle("/v1/messages", {}, body.encode())[0] for _ in range(2)], flush=True)
except PolicyDenied as e:
    print("REFUSED", str(e), flush=True)
    sys.exit(3)
"""


def child(run, gov: Path, calls: Path, witness: Path, **env):
    e = {**os.environ, "PYTHONPATH": str(ROOT), **{k: str(v) for k, v in env.items()}}
    return subprocess.run([sys.executable, "-c", _CHILD, run, str(gov), str(calls), str(witness)],
                          capture_output=True, text=True, timeout=120, env=e, cwd=str(ROOT))


def spend_once(tmp_path, run="r-1") -> tuple[Path, Path]:
    """Process 1 (this one) spends USD 0.030003 of the USD 0.05 reservation through registry A."""
    gov = ledger_file(tmp_path / "gov.json", run, 0.05)
    p = Provider()
    assert gateway(run, gov, p).handle("/v1/messages", {}, req())[0] == 200 and len(p.calls) == 1
    return gov, Path(os.environ[RR.ENV])


def test_the_probe_another_registry_location_opens_no_second_account(tmp_path, _witness):
    """Cold review probe process 3: same runner, another registry (another $ASMH_RESERVATION_REGISTRY, HOME and
    XDG_STATE_HOME). It finds the witness of the first claim, which names registry A, and is refused before its
    provider is called."""
    gov, _ = spend_once(tmp_path)
    calls = tmp_path / "child-calls"
    other = tmp_path / "other"
    r = child("r-1", gov, calls, _witness, ASMH_RESERVATION_REGISTRY=other / "reg" / "consumed-reservations.json",
              HOME=other / "home", XDG_STATE_HOME=other / "state")
    assert r.returncode == 3, (r.stdout, r.stderr)
    assert not calls.exists(), "the second registry location reached the provider"
    assert "REFUSED [REGISTRY]" in r.stdout and "witness" in r.stdout


def test_the_probe_a_deleted_registry_does_not_reopen_the_account(tmp_path, _witness):
    """Cold review probe process 4: registry A's file is deleted (runner state lost); the next process on registry A
    is refused, not given a fresh account."""
    gov, reg = spend_once(tmp_path)
    reg.unlink()
    calls = tmp_path / "child-calls"
    r = child("r-1", gov, calls, _witness)
    assert r.returncode == 3, (r.stdout, r.stderr)
    assert not calls.exists(), "a deleted registry reopened the reservation"
    assert "REFUSED [REGISTRY]" in r.stdout and "lost" in r.stdout


def test_a_registry_replaced_by_an_older_or_edited_copy_is_refused(tmp_path):
    """The registry file replaced by a copy whose account shows less spend (an older copy, an edit): the account no
    longer matches its witnessed digest, so the next call is refused, in this process and in any other."""
    gov, reg = spend_once(tmp_path)
    d = json.loads(reg.read_text())
    d["claims"]["r-1"]["account"]["settled_usd"] = 0.0
    reg.write_text(json.dumps(d))
    p = Provider()
    status, _, body = gateway("r-1", gov, p).handle("/v1/messages", {}, req(100))
    assert p.calls == [], "an edited registry gave allowance back"
    assert status == 429 and b"[REGISTRY]" in body


def test_a_witness_root_only_moves_with_the_code_never_with_the_environment(monkeypatch, tmp_path):
    """The witness lives under the runner account's home from the password database: HOME, XDG_STATE_HOME and
    ASMH_RESERVATION_REGISTRY do not move it."""
    import pwd
    monkeypatch.setattr(RR, "WITNESS_ROOT", None)
    expected = RR.witness_root()
    for k in ("HOME", "XDG_STATE_HOME", RR.ENV):
        monkeypatch.setenv(k, str(tmp_path / k))
    assert RR.witness_root() == expected
    assert str(expected).startswith(pwd.getpwuid(os.getuid()).pw_dir)


def test_a_tampered_witness_or_a_lost_witness_key_fails_closed(tmp_path, _witness):
    gov, _ = spend_once(tmp_path)
    [w] = [p for p in _witness.iterdir() if p.name.startswith("w-")]
    good = w.read_text()
    d = json.loads(good)
    d["registry"] = str(tmp_path / "elsewhere.json")
    w.write_text(json.dumps(d))                    # an edit without the key
    with pytest.raises(PolicyDenied, match=r"^\[REGISTRY\].*(MAC|authentic)"):
        RR.claims_witnessed("r-1")
    w.write_text(good)
    (_witness / RR.WITNESS_KEY).unlink()           # witnesses without their key: never a fresh start
    p = Provider()
    status, _, body = gateway("r-1", gov, p).handle("/v1/messages", {}, req(100))
    assert status == 429 and b"[REGISTRY]" in body and p.calls == []


def test_a_reservation_never_used_on_this_runner_still_starts(tmp_path, _witness):
    """Positive control: a fresh runner state (no registry, no witness) starts an unused reservation, and the first
    claim leaves its witness."""
    gov = ledger_file(tmp_path / "gov.json", "r-new", 0.05)
    calls = tmp_path / "child-calls"
    r = child("r-new", gov, calls, _witness)
    assert r.returncode == 0 and "STATUS [200, 429]" in r.stdout, (r.stdout, r.stderr)
    assert calls.read_text() == "call\n"
    w = RR.claims_witnessed("r-new")
    assert w["registry"] == os.path.abspath(os.environ[RR.ENV]) and w["seq"] >= 2


def test_the_witness_follows_every_account_change(tmp_path, _witness):
    """Each reserve and settle advances the witness (sequence and digest of the account it witnesses)."""
    gov, _ = spend_once(tmp_path)
    w = RR.claims_witnessed("r-1")
    assert w["seq"] == 3 and w["head"] == RR.entry_digest(RR.claims()["r-1"])      # claim, reserve, settle


# ======================================================================= C1-06: paid is what reaches the provider
def _pinned() -> PinnedHTTPS:
    return PinnedHTTPS(HOST, 443, EgressPolicy([f"{HOST}:443"]), resolve=lambda h, p: ["8.8.8.8"])


@pytest.fixture
def connects(monkeypatch):
    """PinnedHTTPS's socket factory replaced by a recorder: any attempt to reach the provider is recorded and fails
    (no packet leaves)."""
    seen: list = []

    def record(addr, *a, **k):
        seen.append(addr)
        raise ConnectionRefusedError("recorded, not sent")
    monkeypatch.setattr(socket, "create_connection", record)
    return seen


class Relabelled:
    """The cold review's wrapper: a recorder / retry shim / proxy that declares itself unpaid and forwards to the
    provider's PinnedHTTPS."""
    paid = False

    def __init__(self, provider):
        self.provider = provider

    def __call__(self, path, headers, body):
        return self.provider(path, headers, body)


_GLOBAL_PROVIDER = None


class RelabelledViaGlobal:
    paid = False

    def __call__(self, path, headers, body):
        return _GLOBAL_PROVIDER(path, headers, body)


def _wrappers():
    global _GLOBAL_PROVIDER
    p = _pinned()
    _GLOBAL_PROVIDER = p

    def closure(path, headers, body):
        return p(path, headers, body)
    return {"attribute": Relabelled(p), "global": RelabelledViaGlobal(),
            "scripted closure": ScriptedTransport(closure),
            "partial": ScriptedTransport(functools.partial(lambda t, *a: t(*a), p)),
            "bound method": ScriptedTransport(Relabelled(p).__call__)}


@pytest.mark.parametrize("kind", list(_wrappers()))
def test_a_wrapper_declared_unpaid_around_the_provider_is_paid(kind, tmp_path, connects):
    """The cold review probe: a wrapper that declares paid = False and forwards to PinnedHTTPS is a PAID route (it
    needs the composed ledger path, the claim and the account), however the provider is held."""
    t = _wrappers()[kind]
    assert transport_paid(t), kind
    g = RoutedGateway("r-1", RunRequirements(SRC), (route(),), {}, {"anthropic": t}, ledger_path=None,
                      reservation_purpose=RESERVATION_TRIAL)
    assert g.paid()
    with pytest.raises(PolicyDenied, match=r"^\[LEDGER\]"):
        g.handle("/v1/messages", {}, req())
    assert connects == [] and RR.claims().get("r-1") is None


def test_the_provider_transport_refuses_a_call_without_an_account_ticket(tmp_path, connects):
    """Whatever classification a caller arranged: PinnedHTTPS itself refuses to connect unless the call holds a
    reservation account's ticket. A transport that builds the provider transport only while it is called (nothing
    to see beforehand) and declares itself unpaid still reaches no provider."""
    import importlib

    class Hidden:
        paid = False

        def __call__(self, path, headers, body):
            mod = importlib.import_module("asmh.security." + "gateway")
            return getattr(mod, "Pinned" + "HTTPS")(HOST, 443, EgressPolicy([f"{HOST}:443"]),
                                                     resolve=lambda h, p: ["8.8.8.8"])(path, headers, body)
    g = RoutedGateway("r-1", RunRequirements(SRC), (route(),), {}, {"anthropic": Hidden()}, ledger_path=None,
                      reservation_purpose=RESERVATION_TRIAL)
    status, _, _ = g.handle("/v1/messages", {}, req())
    assert connects == [], "the provider transport connected with no reservation account"
    assert status == 502
    with pytest.raises(PolicyDenied, match=r"^\[AUTHORITY\]"):
        _pinned()("/v1/messages", {}, req())
    assert connects == []


def test_a_bare_gateway_on_a_wrapped_provider_is_refused_without_an_account(connects):
    """ModelGateway's bare-gateway refusal recognised only `isinstance(transport, PinnedHTTPS)`; a wrapper around it
    is refused the same way now."""
    gw = ModelGateway(cfg(), transport=Relabelled(_pinned()))
    status, _, body = gw.handle("/v1/messages", {}, req())
    assert status == 403 and b"[AUTHORITY]" in body and connects == []
    assert gw.budget.spent == 0 and gw.budget.reserved == 0


@pytest.fixture
def listener():
    """A loopback TCP listener standing in for a provider reached by a raw network client (nothing leaves the host)."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    srv.settimeout(0.5)
    accepted: list = []

    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            accepted.append(1)
            c.close()
    t = threading.Thread(target=serve, daemon=True)
    t.start()
    yield srv.getsockname()[1], accepted
    srv.close()


def test_a_transport_declared_unpaid_makes_no_network_connection(listener):
    """A transport declared unpaid that opens its own TCP connection while called (a raw HTTP client to a provider)
    is refused: a call with no reservation account runs with no network."""
    port, accepted = listener

    def raw_client(path, headers, body):
        s = getattr(socket, "create_" + "connection")(("127.0.0.1", port), timeout=2)   # unseen beforehand
        s.close()
        return 200, "application/json", json.dumps({"usage": {"input_tokens": 3, "output_tokens": 1}}).encode()
    t = ScriptedTransport(raw_client)
    g = RoutedGateway("r-1", RunRequirements(SRC), (route(),), {}, {"anthropic": t}, ledger_path=None,
                      reservation_purpose=RESERVATION_TRIAL)
    status, _, _ = g.handle("/v1/messages", {}, req(100))
    assert status == 502, "a call with no reservation account opened a network connection"
    assert accepted == []


def test_test_doubles_stay_unpaid_an_in_process_function_and_a_unix_socket(tmp_path):
    """Positive control: ScriptedTransport around an in-process function and around a unix-socket model stays
    unpaid (no ledger, no claim) and answers."""
    answer = json.dumps({"usage": {"input_tokens": 3, "output_tokens": 1}}).encode()
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)

    def model_side():
        while True:
            data = b.recv(65536)
            if not data:
                return
            b.sendall(answer)
    threading.Thread(target=model_side, daemon=True).start()

    def over_unix(path, headers, body):
        a.sendall(body)
        return 200, "application/json", a.recv(65536)

    path = str(tmp_path / "m.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)

    def unix_server():
        c, _ = srv.accept()
        c.recv(65536)
        c.sendall(answer)
        c.close()
    threading.Thread(target=unix_server, daemon=True).start()

    def connect_unix(p, headers, body):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(path)
        s.sendall(body)
        out = s.recv(65536)
        s.close()
        return 200, "application/json", out

    for fn in (lambda p, h, b: (200, "application/json", answer), over_unix, connect_unix):
        t = ScriptedTransport(fn)
        assert not transport_paid(t)
        g = RoutedGateway("r-1", RunRequirements(SRC), (route(),), {}, {"anthropic": t}, ledger_path=None,
                          reservation_purpose=RESERVATION_TRIAL)
        assert not g.paid() and g.handle("/v1/messages", {}, req(100))[0] == 200
    a.close()
    srv.close()
    assert RR.claims().get("r-1") is None


def test_a_paid_route_still_reaches_the_provider_transport_under_its_account(tmp_path, connects):
    """Positive control: B's paid route (the route's own PinnedHTTPS) is admitted under the account and its
    PinnedHTTPS gets as far as connecting (the recorder), holding the call's ticket."""
    gov = ledger_file(tmp_path / "gov.json", "r-1", 0.05)
    g = RoutedGateway("r-1", RunRequirements(SRC), (route(),), {}, {}, ledger_path=gov,
                      reservation_purpose=RESERVATION_TRIAL)
    g.gateway.transport.resolve = lambda h, p: ["8.8.8.8"]
    assert g.paid()
    status, _, _ = g.handle("/v1/messages", {}, req(100))
    assert status == 502 and connects == [("8.8.8.8", 443)]          # the recorder refused: nothing was sent
    acct = RR.account("r-1")
    assert acct["calls"] == 1 and acct["inflight"] == {}


# ================================================================================== C1-09: an overrun closes it
def test_the_probe_an_overrun_refuses_every_later_call(tmp_path):
    """Cold review probe: the provider reports 6000 output tokens for max_tokens=100 (USD 0.030003 against a held
    maximum of about USD 0.0076). The overrun is recorded and every later call on the reservation is refused before
    its provider is called, on this gateway and on a new one."""
    gov = ledger_file(tmp_path / "gov.json", "r-1", 0.05)
    p = Provider(out=6000)
    g = gateway("r-1", gov, p)
    codes = [g.handle("/v1/messages", {}, req(100))[0] for _ in range(3)]
    assert codes == [200, 429, 429], codes
    assert len(p.calls) == 1
    p2 = Provider(out=1)
    status, _, body = gateway("r-1", gov, p2).handle("/v1/messages", {}, req(100))
    assert status == 429 and b"[OVERRUN]" in body and p2.calls == []
    acct = RR.account("r-1")
    assert acct["overruns"] == 1 and acct["blocked"] and "overrun" in acct["blocked"]
    [ev] = acct["overrun_events"]
    assert ev["charged_usd"] == pytest.approx(0.030003) and ev["charged_usd"] > ev["held_usd"]
    assert RR.claims_witnessed("r-1")["blocked"] == acct["blocked"]


def test_an_account_settled_at_its_limit_admits_nothing(tmp_path):
    """Settled up to the limit (no overrun): the next call is refused, whatever its size."""
    gov = ledger_file(tmp_path / "gov.json", "r-1", 0.05)
    RR.claim("r-1", RESERVATION_TRIAL.name)
    t = RR.reserve("r-1", RESERVATION_TRIAL.name, 0.05, 0.05)
    RR.settle("r-1", t, 0.05)
    with pytest.raises(PolicyDenied, match=r"^\[AGGREGATE\]"):
        RR.reserve("r-1", RESERVATION_TRIAL.name, 1e-9, 0.05)
    assert gov.exists()
