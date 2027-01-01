"""Checkpoint 24 independent review, CP23-06 residual (PARTIAL): the $0 replay gate ran only at the paid ENTRY points.

Finding (checkpoint-24-re-review-result.md, CP23-06 row): ``tools/bench_env.py benchmark_gateway`` checks the execution
identity but not the replay gate at composition, and ``tools/pi_smoke.py`` gates only its entry function (its
``PiPlatform`` composition is not gated). Equivalent-defect audit of every paid composition (this file's tests):

* B's ``RoutedGateway`` composed directly with a PAID transport (``transport_paid``: the route's own PinnedHTTPS
  upstream or any transport that does not declare itself unpaid);
* A's ``ControlPlane.model_gateway_for`` (the builder every Pi composition uses: ``PiPlatform`` of tools/pi_smoke.py,
  ``PiRuntime`` of the real-model trial, the greenfield/arms worlds);
* ``tools/bench_env.benchmark_gateway`` (``bench_env trial``, ``pipeline_baseline calibrate|run``);
* ``tools/pipeline_baseline.VmExecutor`` composed for the paid session (it read the provider key at composition);
* the arm runner's per-session gateway (``asmh.evals.arm_runner.SharedControls.gateway``).

Required: every one refuses, at composition, unless ``asmh.evals.replay_gate.require_gate_pass`` holds a CURRENT pass for
the reservation that composition spends, before any credential, ledger, reservation claim or network path is opened.
The SENTINEL fixture turns each of those paths into an AssertionError: on code without the composition gate the
composition succeeds, the first call opens the ledger/reservation path and the test fails on the sentinel (or on
``DID NOT RAISE``); with the gate it is refused first and the sentinel stays untouched.

Zero cost: no model, no key (the 'key' callables are sentinels), synthetic archives and synthetic owner keys in a test
register under tmp_path (tests/dev/test_cp24_replay_authority._current), a per-test seal key."""
from __future__ import annotations

import importlib.util
import json
import shutil
import socket
import sys
from pathlib import Path

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied
from asmh.evals import replay_gate as RG
from asmh.evals import run_archive as RA
from asmh.security import model_routes as MR
from asmh.security import reservation_registry as RR
from asmh.security import secrets as SEC
from asmh.security.api import (RESERVATION_BENCHMARK, RESERVATION_SMOKE, RESERVATION_TRIAL, ModelRoute, RoutedGateway,
                               RunRequirements, ScriptedTransport)
from asmh.security.gateway import GatewayConfig, Price
from tests.dev.test_cp20_replay_authority import _archive, run, seal_key  # noqa: F401 (seal_key: autouse, per test)
from tests.dev.test_cp24_replay_authority import RES, _current, dispatch  # noqa: F401 (dispatch: autouse clean env)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)

ROOT = Path(__file__).resolve().parents[2]
MODEL = "claude-haiku-5-5"
GATE = r"\[REPLAY_GATE\]"
REQ = json.dumps({"model": MODEL, "max_tokens": 10, "messages": [{"role": "user", "content": "hi"}]}).encode()
SRC = frozenset({"SOURCE_CODE"})


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Opened(AssertionError):
    pass


TOOLS = sorted(p.stem for p in (Path(__file__).resolve().parents[2] / "tools").glob("*.py"))


class Trips(list):
    key = None


@pytest.fixture
def sentinel(monkeypatch):
    """Every credential, ledger, reservation and network path a paid composition could open raises ``Opened`` and is
    recorded. A composition refused by the replay gate leaves this list empty."""
    opened = Trips()

    def trip(what):
        def f(*a, **k):
            opened.append(what)
            raise Opened(f"SENTINEL: the {what} path was opened before the replay gate refused")
        return f
    monkeypatch.setattr(RR, "claim", trip("reservation claim"))
    monkeypatch.setattr(MR, "load_ledger", trip("ledger read"))
    monkeypatch.setattr(MR, "reservation_cover", trip("reservation cover"))
    monkeypatch.setattr(SEC, "read_secret_file", trip("credential file"))
    monkeypatch.setattr(socket, "create_connection", trip("network"))
    opened.key = trip("model key")
    # a tool that is imported by its name while the paths are trapped keeps the trap in its own names: it is loaded anew here, and
    # forgotten again, so that no later test gets the trapped one (CI 53145094908)
    before = {n: sys.modules.pop(n, None) for n in TOOLS}
    yield opened
    for n, mod in before.items():
        sys.modules.pop(n, None)
        if mod is not None:
            sys.modules[n] = mod


class RealShaped:
    """Forwards like a provider transport and declares nothing (so it is PAID); records instead of sending."""

    def __init__(self):
        self.calls = []

    def __call__(self, path, headers, body):
        self.calls.append(body)
        return 200, "application/json", b"{}"


def route(key=lambda: "not-a-key", budget=0.05) -> ModelRoute:
    return ModelRoute("anthropic", GatewayConfig("api.anthropic.com", {MODEL: Price(1.0, 5.0)}, budget, key),
                      SRC, "US", True, 30)


def direct(run_id, ledger_path, transport, key=lambda: "not-a-key", purpose=RESERVATION_TRIAL) -> RoutedGateway:
    return RoutedGateway(run_id, RunRequirements(SRC), (route(key),), {},
                         {} if transport is None else {"anthropic": transport},
                         ledger_path=ledger_path, reservation_purpose=purpose)


def ledger_file(tmp_path: Path) -> Path:
    p = tmp_path / "gov-ledger.json"
    p.write_text(json.dumps({"cap_usd": 60.0, "cap_decision": "owner card (test)", "entries": []}))
    return p


# ======================================================================== no current pass: refused at composition
@pytest.mark.parametrize("transport", [None, RealShaped()], ids=["route-own-upstream", "undeclared-injected"])
def test_a_direct_paid_routed_gateway_without_a_current_pass_is_refused_before_anything_is_opened(
        tmp_path, sentinel, transport):
    with pytest.raises(PolicyDenied, match=GATE) as ei:
        g = direct(RES, ledger_file(tmp_path), transport, key=sentinel.key)
        g.handle("/v1/messages", {}, REQ)        # reached only when the composition was not refused
    assert "no passing replay gate record" in str(ei.value)
    assert sentinel == []
    assert transport is None or transport.calls == []


def test_an_unpaid_scripted_gateway_still_composes_without_a_pass(tmp_path, sentinel):
    """Positive control: the gate is for PAID compositions only; a transport that declares itself unpaid (the
    builder tests' ScriptedTransport) composes and answers with no gate pass and opens no paid path."""
    calls = []
    g = direct(RES, ledger_file(tmp_path), ScriptedTransport(lambda p, h, b: calls.append(b) or (
        200, "application/json", json.dumps({"type": "message", "stop_reason": "end_turn", "usage": {
            "input_tokens": 1, "output_tokens": 1}}).encode())))
    assert not g.paid()
    assert g.handle("/v1/messages", {}, REQ)[0] == 200 and len(calls) == 1
    assert sentinel == []


def test_the_control_planes_model_gateway_builder_is_refused_at_composition(tmp_path, sentinel):
    """A's ControlPlane.model_gateway_for: the builder of every Pi composition (PiPlatform, PiRuntime) is refused when
    any of its routes is paid, before a run starts."""
    from tests.dev.test_integration_flow import Platform
    p = Platform(InMemoryStateStore())
    with pytest.raises(PolicyDenied, match=GATE):
        build = p.cp.model_gateway_for(ledger_run=RES, ledger={}, routes=(route(sentinel.key),), transports={},
                                       requirements_of=lambda r: RunRequirements(SRC),
                                       ledger_path=ledger_file(tmp_path), reservation_purpose=RESERVATION_TRIAL)
        build({"run_id": "run_cp25"}).handle("/v1/messages", {}, REQ)
    assert sentinel == []
    # control: the same builder with a scripted (unpaid) transport composes without a pass
    build = p.cp.model_gateway_for(ledger_run=RES, ledger={}, routes=(route(),),
                                   transports={"anthropic": ScriptedTransport(RealShaped())},
                                   requirements_of=lambda r: RunRequirements(SRC))
    assert not build({"run_id": "run_cp25"}).paid()


def test_the_pi_smoke_platform_composition_is_refused(tmp_path, sentinel):
    """tools/pi_smoke.py's PiPlatform (script None, the route's own upstream) as the reviewer named it: its
    composition is refused, not only the smoke's entry function."""
    from tests.dev import test_pi_composed as T
    from tests.dev.test_integration_flow import Clock
    clock = Clock()
    store = InMemoryStateStore(clock=clock.dt)
    (tmp_path / "pi").mkdir()                     # pi_smoke composes into its own temporary directory
    with pytest.raises(PolicyDenied, match=GATE):
        p = T.PiPlatform(store, clock, tmp_path / "pi", None, route=route(sentinel.key), ledger={},
                         ledger_run="r:smoke")
        p.gateway_for({"run_id": "run_cp25"}).handle("/v1/messages", {}, REQ)
    assert sentinel == []
    store.close()


def test_the_bench_tools_benchmark_gateway_is_refused_at_composition(tmp_path, sentinel, monkeypatch):
    """tools/bench_env.benchmark_gateway (bench_env trial; pipeline_baseline calibrate|run): with the execution
    identity passed (the stand-in the existing bench tests use), it still refuses without a current replay pass."""
    be = _load("bench_env_cp25", "tools/bench_env.py")
    monkeypatch.setattr(be.EI, "_VERIFIED", ({"stand-in": "verified process"}, {}))
    with pytest.raises(SystemExit, match="replay gate"):
        g = be.benchmark_gateway(GatewayConfig("api.anthropic.com", {MODEL: Price(1.0, 5.0)}, 0.05, sentinel.key),
                                 "r:bench", ledger_file(tmp_path), transport=RealShaped())
        g.handle("/v1/messages", {}, REQ)
    assert sentinel == []


def test_the_paid_baseline_executor_refuses_before_it_reads_the_provider_key(tmp_path, sentinel, monkeypatch):
    """tools/pipeline_baseline.VmExecutor composed for the paid session (session None) read the provider key at
    composition, gated only by the tool's main(); a direct composition is refused before the key file is read."""
    pb = _load("pipeline_baseline_cp25", "tools/pipeline_baseline.py")
    monkeypatch.setattr(pb.be.EI, "_VERIFIED", ({"stand-in": "verified process"}, {}))
    with pytest.raises(SystemExit, match="replay gate"):
        pb.VmExecutor(tmp_path / "a", tmp_path / "r", tmp_path / "o", MODEL, Price(1.0, 5.0), "anthropic",
                      tmp_path / "c", reservation="r:bench", ledger_path=ledger_file(tmp_path))
    assert sentinel == []


def test_the_arm_runners_paid_session_gateway_is_refused_at_composition(tmp_path, sentinel):
    from tests.dev.test_cp22_aggregate_budget import arm_controls
    controls = arm_controls(ledger_file(tmp_path), RealShaped(), run="r:arms")
    assert controls.paid() and controls.paid_route_problems() == []
    with pytest.raises(PolicyDenied, match=GATE):
        controls.gateway(0.05).handle("/v1/messages", {}, REQ)
    assert sentinel == []


# ======================================================================== with a current pass: bound to THIS reservation
def test_a_current_pass_lets_exactly_its_reservation_compose(run, tmp_path, monkeypatch, sentinel):
    """Positive control and binding: the dispatch's current pass (reservation RES) lets a paid gateway, a plane
    builder and a pi-smoke platform spending RES compose; the same compositions spending another reservation (or the
    trial's next generation) are refused, because the gate is asked for the reservation the composition spends."""
    _current(run, tmp_path, monkeypatch)
    g = direct(RES, ledger_file(tmp_path), RealShaped(), key=sentinel.key)
    assert g.paid() and g.run == RES
    for other in ("r:another-trial", f"{RES}-resume-1"):
        with pytest.raises(PolicyDenied, match=GATE + ".*reservation"):
            direct(other, ledger_file(tmp_path), RealShaped(), key=sentinel.key)
    from tests.dev.test_integration_flow import Platform
    p = Platform(InMemoryStateStore())
    kw = dict(ledger={}, routes=(route(sentinel.key),), transports={},
              requirements_of=lambda r: RunRequirements(SRC), ledger_path=ledger_file(tmp_path),
              reservation_purpose=RESERVATION_TRIAL)
    assert p.cp.model_gateway_for(ledger_run=RES, **kw)({"run_id": "run_cp25"}).paid()
    with pytest.raises(PolicyDenied, match=GATE + ".*reservation"):
        p.cp.model_gateway_for(ledger_run="r:another-trial", **kw)
    assert sentinel == []


def test_the_pi_smoke_composition_forwards_its_ledger_file_and_purpose_to_the_gateway(run, tmp_path, monkeypatch,
                                                                                         sentinel):
    """tools/pi_smoke.py composes PiPlatform(..., ledger_path=, reservation_purpose=RESERVATION_SMOKE): the platform
    accepts both and its paid gateway re-checks that ledger file under the SMOKE purpose (it took neither, so the smoke
    would stop with a TypeError at composition and its gateway had no ledger path)."""
    from tests.dev import test_pi_composed as T
    from tests.dev.test_integration_flow import Clock
    _current(run, tmp_path, monkeypatch)
    gov = ledger_file(tmp_path)
    clock = Clock()
    store = InMemoryStateStore(clock=clock.dt)
    (tmp_path / "pi").mkdir()
    p = T.PiPlatform(store, clock, tmp_path / "pi", None, route=route(sentinel.key), ledger={}, ledger_run=RES,
                     ledger_path=gov, reservation_purpose=RESERVATION_SMOKE)
    try:
        g = p.gateway_for({"run_id": "run_cp25"})
        assert g.paid() and Path(g.ledger_path) == gov and g.reservation_purpose is RESERVATION_SMOKE
    finally:
        p.close()
        store.close()
    assert sentinel == []


# ======================================================================== trust anchor: the five probes at composition
def test_trust_anchor_probes_at_composition(run, tmp_path, monkeypatch, sentinel):
    """What the composition gate trusts: require_gate_pass, i.e. the runner's MAC'd gate pass record (written only by
    tools/replay_checks.py under the runner's seal key, beside it in the runner config directory) checked against the
    authority recomputed now (this dispatch's run attempt and reservation, the runner, the governance ref's register
    and checkpoint copies, the check implementation, the verified archive inventory and owner checkpoint).
    ABSENT and the reservation binding are above; here EMPTY, OLDER COPY, ALTERED WITH ITS OWN METADATA, ALTERNATE
    PATH/ROOT, each refused at the paid composition."""
    owner, _ = _current(run, tmp_path, monkeypatch)
    gov = ledger_file(tmp_path)
    p = RG.gate_pass_path()
    good = p.read_bytes()
    assert direct(RES, gov, RealShaped()).paid()                               # control: the current pass

    p.write_bytes(b"")                                                         # EMPTY
    with pytest.raises(PolicyDenied, match=GATE + ".*unreadable"):
        direct(RES, gov, RealShaped())
    p.write_bytes(good)

    key, _ = RA._seal_key(create=False)                                        # ALTERED WITH ITS OWN METADATA
    rec = json.loads(good)
    body = {k: v for k, v in rec.items() if k != "mac"}
    body["authority"] = {**body["authority"], "reservation": {"id": "r:forged", "base": "r:forged", "generation": 0}}
    p.write_text(json.dumps({**body, "mac": RA._mac(key, body)}))
    with pytest.raises(PolicyDenied, match=GATE + ".*reservation"):
        direct("r:forged", gov, RealShaped())
    with pytest.raises(PolicyDenied, match=GATE + ".*reservation"):
        direct(RES, gov, RealShaped())
    p.write_bytes(good)

    other = run.tmp / "archive-copy"                                           # ALTERNATE PATH / ROOT
    shutil.copytree(owner.root, other)
    monkeypatch.setenv("ASMH_RUN_ARCHIVE", str(other))
    with pytest.raises(PolicyDenied, match=GATE + ".*archive"):
        direct(RES, gov, RealShaped())
    monkeypatch.setenv("ASMH_RUN_ARCHIVE", str(owner.root))
    assert direct(RES, gov, RealShaped()).paid()

    from asmh.evals.run_archive import replay                                  # OLDER COPY (rollback)
    _archive(run, "a2")
    owner.checkpoint(owner.root)
    r = replay(owner.root, trust=owner.trust)
    assert r["ok"]
    RG.record_gate_pass(r, commit=RG.checkout_commit(ROOT))
    assert direct(RES, gov, RealShaped()).paid()
    p.write_bytes(good)
    with pytest.raises(PolicyDenied, match=GATE + ".*archive"):
        direct(RES, gov, RealShaped())
    assert sentinel == []
