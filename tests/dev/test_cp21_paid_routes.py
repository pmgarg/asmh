"""Cold review 2 N2-09 and N2-10 (B's paid model path; the kvm-bench-env tools: test_cp21_bench_reservation.py).

* N2-09: "paid" is derived from the transport that forwards the route's calls, never from "a transport was injected":
  only a transport that DECLARES itself unpaid (`paid = False`, ScriptedTransport) is unpaid; the route's own upstream,
  the provider's PinnedHTTPS and any undeclared injected transport (tools/pipeline_baseline.py `_Upstream`) are paid,
  so the gateway checks the reservation before every call (the arm runner's isolation rule:
  test_cp21_arms_negative.py).
* N2-10: runtime single use for every purpose: before its first paid call a process claims the reservation in the
  runner-local consumed-reservation registry; another process (a second dispatch, a retry after a crash) is refused.
"""
from __future__ import annotations

import importlib.util
import json
import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from asmh.core.interfaces import PolicyDenied, ValidationError
from asmh.security import reservation_registry as RR
from asmh.security.api import (RESERVATION_BENCHMARK, RESERVATION_SMOKE, ModelRoute, PinnedHTTPS, RoutedGateway,
                               RunRequirements, ScriptedTransport, transport_paid)
from asmh.security.egress import EgressPolicy
from asmh.security.gateway import GatewayConfig, Price

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))


# checkpoint 24 review CP23-06 residual: every paid composition now needs a current $0 replay gate pass; these tests
# exercise the layers below that gate with recording fakes (conftest.replay_gate_stand_in; the gate's own tests:
# test_cp25_paid_composition_gate.py, test_cp24_replay_authority.py, test_cp22d_replay_gate.py)
pytestmark = pytest.mark.usefixtures("replay_gate_stand_in")


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pb = _load("pipeline_baseline_paid", "tools/pipeline_baseline.py")

SMOKE_P = "S1.6.2 real-model Pi smoke (tools/pi_smoke.py, claude-haiku-5-5, workflow pi-smoke.yml)"
BENCH_P = "CR-0006 pipeline baseline (workflow kvm-bench-env.yml)"
REQ = json.dumps({"model": "claude-haiku-5-5", "max_tokens": 10,
                  "messages": [{"role": "user", "content": "hi"}]}).encode()
ROUTE = ModelRoute("anthropic", GatewayConfig("api.anthropic.com", {"claude-haiku-5-5": Price(1.0, 5.0)}, 0.05,
                                              lambda: "k"), frozenset({"SOURCE_CODE"}), "US", True, 30)


def entry(run, reserved, usd=None, ws="C", purpose=SMOKE_P):
    return {"run": run, "purpose": purpose, "workstream": ws, "reserved_usd": reserved, "usd": usd}


def ledger_file(path: Path, *entries) -> Path:
    path.write_text(json.dumps({"cap_usd": 60.0, "cap_decision": "owner card (test)", "entries": list(entries)}))
    return path


class RealShaped:
    """Forwards like a provider transport and declares nothing (so it is paid); records instead of sending."""

    def __init__(self):
        self.calls = []

    def __call__(self, path, headers, body):
        self.calls.append(body)
        return 200, "application/json", json.dumps({"usage": {"input_tokens": 3, "output_tokens": 2}}).encode()


def gateway(run, ledger_path, transport, purpose=RESERVATION_SMOKE):
    return RoutedGateway(run, RunRequirements(frozenset({"SOURCE_CODE"})), (ROUTE,), {}, {"anthropic": transport},
                         ledger_path=ledger_path, reservation_purpose=purpose)


# ------------------------------------------------------------------------------------------------------- N2-09
def test_paid_is_derived_from_the_transport_and_only_a_declared_scripted_transport_is_unpaid():
    def fn(path, headers, body):
        return 200, "application/json", b"{}"

    class Declared:
        paid = False

        def __call__(self, *a):
            return fn(*a)
    pinned = PinnedHTTPS("api.anthropic.com", 443, EgressPolicy(["api.anthropic.com:443"]))
    assert transport_paid(None) and transport_paid(pinned) and transport_paid(fn) and transport_paid(RealShaped())
    for vague in (None, 0, "", "no", [], True):                    # only exactly False declares a transport unpaid
        class Vague(RealShaped):
            paid = vague
        assert transport_paid(Vague()), vague
    pinned.paid = False                                             # the provider can never be declared unpaid
    assert transport_paid(pinned)
    assert not transport_paid(Declared()) and not transport_paid(ScriptedTransport(fn))
    assert ScriptedTransport(fn).__qualname__ == fn.__qualname__   # provenance still names the wrapped callable
    with pytest.raises(ValidationError):
        ScriptedTransport(pinned)


def test_the_pipeline_baselines_real_upstream_injected_into_the_gateway_is_paid_and_reservation_checked(tmp_path):
    """The production real-upstream transport (tools/pipeline_baseline.py _Upstream, PinnedHTTPS to the provider)
    injected as the route's transport: the gateway treats the route as paid and refuses before forwarding without
    the exact open reservation of the composed purpose (nothing reaches the transport: it is never called here)."""
    up = pb._Upstream(pb.UPSTREAMS["anthropic"])
    up.https = RealShaped()                         # even swapped, never reached: every case below refuses first
    assert transport_paid(up)
    for ledger, purpose, code in ((None, RESERVATION_BENCHMARK, "LEDGER"),
                                  (ledger_file(tmp_path / "a.json"), RESERVATION_BENCHMARK, "UNKNOWN"),
                                  (ledger_file(tmp_path / "b.json", entry("r:b", 1.0, ws="A", purpose=BENCH_P)),
                                   RESERVATION_SMOKE, "PURPOSE"),
                                  (ledger_file(tmp_path / "c.json", entry("r:b", 1.0, 0.5, ws="A", purpose=BENCH_P)),
                                   RESERVATION_BENCHMARK, "CLOSED")):
        g = gateway("r:b", ledger, up, purpose)
        assert g.paid()
        with pytest.raises(PolicyDenied, match=rf"^\[{code}\]"):
            g.handle("/v1/messages", {}, REQ)
    assert up.https.calls == [] and RR.claims() == {}               # refused before any claim
    ok = ledger_file(tmp_path / "ok.json", entry("r:b", 1.0, ws="A", purpose=BENCH_P))
    g = gateway("r:b", ok, up, RESERVATION_BENCHMARK)
    assert g.handle("/v1/messages", {}, REQ)[0] == 200 and len(up.https.calls) == 1
    assert RR.claims()["r:b"]["purpose"] == "benchmark" and RR.claims()["r:b"]["pid"] == os.getpid()


# ------------------------------------------------------------------------------------------------------- N2-10
_CLAIM = r"""
import json, os, signal, sys
from pathlib import Path
from asmh.core.interfaces import PolicyDenied
from asmh.security.api import RESERVATION_SMOKE, ModelRoute, RoutedGateway, RunRequirements
from asmh.security.gateway import GatewayConfig, Price
from asmh.evals import replay_gate as RG    # the parent test's stand-in for a current replay gate pass (conftest.replay_gate_stand_in)
RG.require_gate_pass = lambda **kw: {"stand-in": "current replay gate pass", "reservation": kw.get("reservation")}
from asmh.security import reservation_registry as RR
RR.WITNESS_ROOT = Path(os.environ["CP22_TEST_WITNESS_ROOT"])    # this test's witness root (tests/dev/conftest.py)
class Real:
    calls = 0
    def __call__(self, path, headers, body):
        Real.calls += 1
        return 200, "application/json", json.dumps({"usage": {"input_tokens": 3, "output_tokens": 2}}).encode()
route = ModelRoute("anthropic", GatewayConfig("api.anthropic.com", {"claude-haiku-5-5": Price(1.0, 5.0)}, 0.05,
                   lambda: "k"), frozenset({"SOURCE_CODE"}), "US", True, 30)
g = RoutedGateway(sys.argv[1], RunRequirements(frozenset({"SOURCE_CODE"})), (route,), {}, {"anthropic": Real()},
                  ledger_path=Path(sys.argv[2]), reservation_purpose=RESERVATION_SMOKE)
req = json.dumps({"model": "claude-haiku-5-5", "max_tokens": 10, "messages": [{"role": "user", "content": "hi"}]})
try:
    status = g.handle("/v1/messages", {}, req.encode())[0]
except PolicyDenied as e:
    print("REFUSED " + str(e)[:200], flush=True)
    sys.exit(3)
print(f"STATUS {status} CALLS {Real.calls}", flush=True)
if sys.argv[3] == "crash":
    os.kill(os.getpid(), signal.SIGKILL)
"""


def claim_in_another_process(run: str, ledger: Path, then: str = "exit") -> subprocess.CompletedProcess:
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    return subprocess.run([sys.executable, "-c", _CLAIM, run, str(ledger), then], capture_output=True, text=True,
                          timeout=120, env=env, cwd=str(ROOT))


def test_two_processes_on_the_same_smoke_reservation_the_second_is_refused(tmp_path):
    ledger = ledger_file(tmp_path / "gov.json", entry("r:smoke-1", 0.05), entry("r:smoke-2", 0.05))
    first = claim_in_another_process("r:smoke-1", ledger)
    assert first.returncode == 0 and "STATUS 200 CALLS 1" in first.stdout, (first.stdout, first.stderr)
    second = claim_in_another_process("r:smoke-1", ledger)          # the same still-open reservation, re-dispatched
    assert second.returncode == 3 and "REFUSED [CONSUMED]" in second.stdout and "CALLS" not in second.stdout, \
        (second.stdout, second.stderr)
    # this process (another one again) is refused too, and nothing is forwarded
    up = RealShaped()
    with pytest.raises(PolicyDenied, match=r"^\[CONSUMED\]"):
        gateway("r:smoke-1", ledger, up).handle("/v1/messages", {}, REQ)
    assert up.calls == []
    # another reservation is unaffected; within one process every gateway and call is the same claim
    g1, g2 = gateway("r:smoke-2", ledger, up), gateway("r:smoke-2", ledger, up)
    assert [g1.handle("/v1/messages", {}, REQ)[0], g2.handle("/v1/messages", {}, REQ)[0],
            g1.handle("/v1/messages", {}, REQ)[0]] == [200, 200, 200]
    assert claim_in_another_process("r:smoke-2", ledger).returncode == 3
    held = RR.claims()
    assert set(held) == {"r:smoke-1", "r:smoke-2"} and held["r:smoke-2"]["pid"] == os.getpid()
    assert held["r:smoke-1"]["pid"] != os.getpid() and held["r:smoke-1"]["purpose"] == "smoke"


def test_a_crashed_process_keeps_its_claim_and_the_reservation_is_not_reused(tmp_path):
    ledger = ledger_file(tmp_path / "gov.json", entry("r:smoke-3", 0.05))
    crashed = claim_in_another_process("r:smoke-3", ledger, then="crash")
    assert crashed.returncode == -signal.SIGKILL and "STATUS 200" in crashed.stdout, (crashed.stdout, crashed.stderr)
    retry = claim_in_another_process("r:smoke-3", ledger)
    assert retry.returncode == 3 and "REFUSED [CONSUMED]" in retry.stdout


def test_a_reused_pid_is_another_process(tmp_path):
    """A claim names the process by pid AND start time and boot id: a later process given the same pid is refused."""
    path = Path(os.environ[RR.ENV])
    path.parent.mkdir(parents=True, exist_ok=True)
    me = RR.process_identity()
    path.write_text(json.dumps({"version": 1, "claims": {"r:old": {**me, "process_start": "1", "purpose": "smoke"}}}))
    with pytest.raises(PolicyDenied, match=r"^\[CONSUMED\]"):
        RR.claim("r:old", "smoke")
    RR.claim("r:new", "smoke")
    RR.claim("r:new", "smoke")                                      # idempotent in the claiming process
    with pytest.raises(PolicyDenied, match=r"^\[CONSUMED\]"):       # and refused there under another purpose
        RR.claim("r:new", "benchmark")


def test_the_registry_fails_closed_and_never_lives_in_the_repository(tmp_path, monkeypatch):
    path = Path(os.environ[RR.ENV])
    path.parent.mkdir(parents=True, exist_ok=True)
    for bad in ("{not json", json.dumps({"version": 2, "claims": {}}), json.dumps({"version": 1, "claims": []})):
        path.write_text(bad)
        with pytest.raises(PolicyDenied, match=r"^\[REGISTRY\]"):
            RR.claim("r:x", "smoke")
        assert path.read_text() == bad                              # never reset
    for inside in (ROOT / "consumed.json", ROOT / "governance" / "consumed.json"):
        monkeypatch.setenv(RR.ENV, str(inside))
        with pytest.raises(PolicyDenied, match=r"^\[REGISTRY\].*(source tree|git work tree)"):
            RR.claim("r:x", "smoke")
        assert not inside.exists()
    repo = tmp_path / "other-checkout"
    (repo / ".git").mkdir(parents=True)
    monkeypatch.setenv(RR.ENV, str(repo / "state" / "consumed.json"))
    with pytest.raises(PolicyDenied, match=r"git work tree"):
        RR.claim("r:x", "smoke")
    # defaults: XDG_STATE_HOME, else ~/.config/asmh
    monkeypatch.delenv(RR.ENV)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    assert RR.default_path() == tmp_path / "state" / "asmh" / RR.FILE_NAME
    monkeypatch.delenv("XDG_STATE_HOME")
    assert RR.default_path() == Path.home() / ".config" / "asmh" / RR.FILE_NAME


def test_a_paid_call_in_a_repository_registry_is_refused_before_forwarding(tmp_path, monkeypatch):
    monkeypatch.setenv(RR.ENV, str(ROOT / "consumed.json"))
    ledger = ledger_file(tmp_path / "gov.json", entry("r:smoke-4", 0.05))
    up = RealShaped()
    with pytest.raises(PolicyDenied, match=r"^\[REGISTRY\]"):
        gateway("r:smoke-4", ledger, up).handle("/v1/messages", {}, REQ)
    assert up.calls == [] and not (ROOT / "consumed.json").exists()
