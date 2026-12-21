"""Checkpoint 22 CP21-05 (parent CP20-06): ONE aggregate spend authority per trusted reservation, across routes,
clients, gateway instances, compositions and concurrent / in-flight calls.

The independent zero-network probe: one USD 0.05 reservation; two RoutedGateways in one process, each with its own
Budget (route budget 0.05), each provider call costing USD 0.030003 -> both were forwarded (0.060006, 20% over).

The authority now sits at B's gateway boundary, never in an object the caller chooses to share: before a paid call is
forwarded, its MAXIMUM cost (request bytes + overhead at the cache-write rate, max_tokens at the output rate) is
reserved against the reservation's account in the runner-local registry (asmh.security.reservation_registry), whose
limit is what the ledger rules admit for that reservation and purpose (reservation_rules.allowance); the measured
cost settles under the same account; a call whose settlement is lost stays counted at its maximum.

Every test uses a provider-shaped transport that declares nothing (so it is PAID) and records instead of sending:
no network, no key, no spend. The fixtures' registry is per test (tests/dev/conftest.py)."""
from __future__ import annotations

import importlib.util
import json
import os
import signal
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from asmh.core.interfaces import PolicyDenied
from asmh.security import reservation_registry as RR
from asmh.security import reservation_rules as R
from asmh.security.api import (RESERVATION_BENCHMARK, RESERVATION_SMOKE, RESERVATION_TRIAL, Budget, ModelRoute,
                               RoutedGateway, RunRequirements)
from asmh.security.gateway import GatewayConfig, ModelGateway, Price, worst_case_usd
from tests.dev.provider_shapes import message_json

ROOT = Path(__file__).resolve().parents[2]
MODEL, MODEL_B = "claude-haiku-5-5", "claude-sonnet-5-5"
PRICE, PRICE_B = Price(1.0, 5.0), Price(3.0, 15.0)
TRIAL_P = "real-model composed development run (tests/dev/kvm_real_model_trial.py, workflow real-model-trial.yml)"
SMOKE_P = "S1.6.2 real-model Pi smoke (tools/pi_smoke.py, claude-haiku-5-5, workflow pi-smoke.yml)"
BENCH_P = "phase 1 benchmark arms A-F, batch 1 (asmh/evals/arm_runner.py)"
SRC = frozenset({"SOURCE_CODE"})


# checkpoint 24 review CP23-06 residual: every paid composition now needs a current $0 replay gate pass; these tests
# exercise the layers below that gate with recording fakes (conftest.replay_gate_stand_in; the gate's own tests:
# test_cp25_paid_composition_gate.py, test_cp24_replay_authority.py, test_cp22d_replay_gate.py)
pytestmark = pytest.mark.usefixtures("replay_gate_stand_in")


def entry(run, reserved, usd=None, ws="A", purpose=TRIAL_P):
    return {"run": run, "purpose": purpose, "workstream": ws, "reserved_usd": reserved, "usd": usd}


def ledger(*entries, cap=60.0):
    return {"cap_usd": cap, "cap_decision": "owner card (test)", "entries": list(entries)}


def ledger_file(path: Path, *entries, cap=60.0) -> Path:
    path.write_text(json.dumps(ledger(*entries, cap=cap)))
    return path


class Provider:
    """Provider-shaped, PAID (declares nothing): records each forwarded call and answers with the probe's usage
    (3 input + 6000 output tokens = USD 0.030003 at 1/5 per MTok). `gate` (an Event) holds the call in flight;
    `fail` raises as a dropped connection does."""

    def __init__(self, out=6000, inp=3, gate: threading.Event | None = None, fail=False, on_call=None):
        self.out, self.inp, self.gate, self.fail, self.on_call = out, inp, gate, fail, on_call
        self.calls: list[bytes] = []
        self.entered = threading.Event()
        self._lock = threading.Lock()

    def __call__(self, path, headers, body):
        with self._lock:
            self.calls.append(body)
        if self.on_call is not None:
            self.on_call(body)
        self.entered.set()
        if self.gate is not None:
            assert self.gate.wait(30)
        if self.fail:
            raise ConnectionResetError("provider connection dropped")
        # checkpoint 23 CP22-01 / 25 CP24-02: a protocol-complete Messages answer in the strict shape, naming the
        # request's model (it settles measured)
        return 200, "application/json", message_json(body, {
            "input_tokens": self.inp, "output_tokens": self.out, "cache_creation_input_tokens": 0,
            "cache_read_input_tokens": 0})


def route(budget=0.05, name="anthropic", host="api.anthropic.com", prices=None, classes=SRC) -> ModelRoute:
    return ModelRoute(name, GatewayConfig(host, prices or {MODEL: PRICE}, budget, lambda: "not-a-key"),
                      classes, "US", True, 30)


def gateway(run, ledger_path, provider, *, purpose=RESERVATION_TRIAL, budget=0.05, routes=None, req=SRC):
    """B's RoutedGateway as any caller may construct it: its own ModelGateway, its own Budget of the route budget."""
    routes = routes or (route(budget),)
    return RoutedGateway(run, RunRequirements(req), routes, {}, {r.name: provider for r in routes},
                         ledger_path=ledger_path, reservation_purpose=purpose)


def req(max_tokens=6000, model=MODEL) -> bytes:
    return json.dumps({"model": model, "max_tokens": max_tokens,
                       "messages": [{"role": "user", "content": "hi"}]}).encode()


PROBE_COST = 0.030003
WORST = worst_case_usd(req(), 6000, PRICE)


def charged(*gws) -> float:
    return round(sum(r.charged_usd for g in gws for r in g.records), 9)


# =============================================================================================== the reviewer's probe
def test_the_two_gateway_probe_the_second_dispatch_is_denied_before_the_provider(tmp_path):
    """The exact probe: USD 0.05 reservation, two same-process RoutedGateways with independent Budgets (each 0.05),
    each provider call USD 0.030003. The second gateway's call no longer fits the reservation's ONE account
    (0.030003 settled + its 0.035 maximum > 0.05): refused 429 before its provider is called."""
    gov = ledger_file(tmp_path / "gov.json", entry("r:probe", 0.05))
    p1, p2 = Provider(), Provider()
    g1, g2 = gateway("r:probe", gov, p1), gateway("r:probe", gov, p2)
    assert g1.gateway.budget is not g2.gateway.budget and g1.paid() and g2.paid()
    assert g1.handle("/v1/messages", {}, req())[0] == 200 and len(p1.calls) == 1
    assert charged(g1) == pytest.approx(PROBE_COST)
    assert WORST < 0.05 < PROBE_COST + WORST                 # alone it fits; on top of the first call it does not
    status, _, body = g2.handle("/v1/messages", {}, req())
    assert status == 429, body
    assert p2.calls == [], "the second dispatch reached the provider"
    assert "[AGGREGATE]" in json.loads(body)["error"]["message"]
    assert charged(g1, g2) <= 0.05
    acct = RR.account("r:probe")
    assert acct["limit_usd"] == pytest.approx(0.05) and acct["settled_usd"] == pytest.approx(PROBE_COST)
    assert acct["inflight"] == {} and acct["calls"] == 1


def test_the_gateways_own_budget_never_gives_more_than_the_reservation(tmp_path):
    """A route budget of 1.0 against a 0.05 reservation is refused by the rules (OVER_RESERVATION) as before; a route
    budget within it on many gateways adds nothing: the n-th gateway gets what the reservation has left."""
    gov = ledger_file(tmp_path / "gov.json", entry("r:many", 0.12))
    provs = [Provider() for _ in range(6)]
    gws = [gateway("r:many", gov, p, budget=0.12) for p in provs]
    statuses = [g.handle("/v1/messages", {}, req())[0] for g in gws]
    assert statuses == [200, 200, 200, 429, 429, 429]           # 3 x 0.030003 + 0.035 > 0.12
    assert [len(p.calls) for p in provs] == [1, 1, 1, 0, 0, 0]
    assert charged(*gws) == pytest.approx(3 * PROBE_COST) and charged(*gws) <= 0.12
    with pytest.raises(PolicyDenied, match=r"^\[OVER_RESERVATION\]"):
        gateway("r:many", gov, Provider(), budget=1.0).handle("/v1/messages", {}, req())


# =============================================================================================== routes, clients
def test_multiple_routes_and_models_share_the_one_reservation(tmp_path):
    """Two routes (another name, host, data classes and pinned model) and two gateways choosing them: one account."""
    gov = ledger_file(tmp_path / "gov.json", entry("r:routes", 0.1))
    ra = route(0.1)
    rb = route(0.1, name="private", host="models.internal.example", prices={MODEL_B: PRICE_B},
               classes=frozenset({"SOURCE_CODE", "TEST_DATA"}))   # cp27 CP26-02: a class phase 1 admits (was
    pa, pb_ = Provider(), Provider(out=1000)                        # CUSTOMER_DATA, refused on every route now)
    ga = gateway("r:routes", gov, pa, routes=(ra, rb))
    gb = gateway("r:routes", gov, pb_, routes=(ra, rb), req=frozenset({"SOURCE_CODE", "TEST_DATA"}))
    assert ga.route.name == "anthropic" and gb.route.name == "private"
    assert ga.handle("/v1/messages", {}, req())[0] == 200
    worst_b = worst_case_usd(req(2000, MODEL_B), 2000, PRICE_B)
    assert PROBE_COST + worst_b < 0.1
    assert gb.handle("/v1/messages", {}, req(2000, MODEL_B))[0] == 200     # 3*3/1e6 + 1000*15/1e6 = 0.015009
    assert ga.handle("/v1/messages", {}, req())[0] == 200                  # 0.045012 settled + 0.035 <= 0.1
    assert gb.handle("/v1/messages", {}, req(1500, MODEL_B))[0] == 429     # 0.075015 + 0.038 > 0.1
    assert ga.handle("/v1/messages", {}, req())[0] == 429                  # 0.075015 + 0.035 > 0.1
    assert len(pa.calls) == 2 and len(pb_.calls) == 1
    assert charged(ga, gb) <= 0.1
    assert RR.account("r:routes")["settled_usd"] == pytest.approx(charged(ga, gb))


def _load(name: str, rel: str):
    sys.path.insert(0, str(ROOT / "tools"))
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class QualifiedStub:
    """Names itself QUALIFIED only so the arm runner's paid-route rule lets a session gateway be built (never run)."""
    CLASS, QUALIFIED = "MICROVM_STUB", True


def arm_controls(gov, provider, run="r:bench", cap=0.05):
    from asmh.evals.arm_runner import ModelConfiguration, SharedControls
    return SharedControls(engine=None, policy_engine=None, identities=None, routes=(route(cap),), ledger={},
                          ledger_run=run, transports={"anthropic": provider}, requirements=RunRequirements(SRC),
                          isolation=QualifiedStub(), protected_roots={}, secret_paths=("/nonexistent/secrets",),
                          model=ModelConfiguration(MODEL, 6000, "profile:cp22"), grader=lambda *a: None,
                          candidates=None, ledger_path=gov)


def test_independent_clients_the_arm_runner_the_bench_tool_and_a_direct_gateway_share_one_account(tmp_path,
                                                                                                   monkeypatch):
    """Same benchmark reservation through three independent constructors: the arm runner's per-session gateway
    (SharedControls.gateway, a fresh route budget per session), tools/bench_env.benchmark_gateway and a direct
    RoutedGateway. Each alone would fit; together they stop at the reservation."""
    gov = ledger_file(tmp_path / "gov.json", entry("r:bench", 0.09, purpose=BENCH_P))
    p_arm1, p_arm2, p_tool, p_direct = Provider(), Provider(), Provider(), Provider()
    controls = arm_controls(gov, p_arm1, cap=0.09)
    s1 = controls.gateway(0.05)
    assert s1.paid() and s1.reservation_purpose is RESERVATION_BENCHMARK
    assert s1.handle("/v1/messages", {}, req())[0] == 200
    s2 = arm_controls(gov, p_arm2, cap=0.09).gateway(0.05)             # another session, its own fresh cap
    assert s2.handle("/v1/messages", {}, req())[0] == 200              # 0.030003 + 0.035 <= 0.09
    be = _load("bench_env_cp22", "tools/bench_env.py")
    # cold review 1 C1-02: the bench tool's gateway needs a process that passed the execution identity check; this
    # test process stands in for one (the refusal: tests/dev/test_cp22_cold_review_identity.py)
    monkeypatch.setattr(be.EI, "_VERIFIED", ({"stand-in": "verified process"}, {}))
    tool = be.benchmark_gateway(GatewayConfig("api.anthropic.com", {MODEL: PRICE}, 0.09, lambda: "k"), "r:bench", gov,
                                transport=p_tool)
    direct = gateway("r:bench", gov, p_direct, purpose=RESERVATION_BENCHMARK, budget=0.09)
    assert tool.handle("/v1/messages", {}, req())[0] == 429
    assert direct.handle("/v1/messages", {}, req())[0] == 429
    assert s2.handle("/v1/messages", {}, req())[0] == 429
    assert (len(p_arm1.calls), len(p_arm2.calls), p_tool.calls, p_direct.calls) == (1, 1, [], [])
    assert charged(s1, s2, tool, direct) == pytest.approx(2 * PROBE_COST) and charged(s1, s2, tool, direct) <= 0.09


def test_the_arm_runner_sessions_cannot_each_spend_the_batch_reservation(tmp_path):
    """The arm runner composes one gateway per session with the session's cap: two sessions with cap 0.05 on a 0.05
    benchmark reservation are the probe through the arm runner."""
    gov = ledger_file(tmp_path / "gov.json", entry("r:arms", 0.05, purpose=BENCH_P))
    p1, p2 = Provider(), Provider()
    c = arm_controls(gov, p1, run="r:arms")
    a = c.gateway(0.05)
    c2 = arm_controls(gov, p2, run="r:arms")
    b = c2.gateway(0.05)
    assert a.handle("/v1/messages", {}, req())[0] == 200
    assert b.handle("/v1/messages", {}, req())[0] == 429 and p2.calls == []


def plane():
    from asmh.core.api import InMemoryStateStore
    from tests.dev.test_integration_flow import Platform
    return Platform(InMemoryStateStore())


def built(build, run_id, provider):
    from tests.dev.test_pi_adapter import LedgerPort
    g = build({"run_id": run_id})
    assert g.paid()
    g.gateway.transport = provider
    g.run_budget = LedgerPort()
    # checkpoint 27 CP26-02: these fake run ids name no committed run, so the plane's data-admission port refuses every
    # call; this test isolates the reservation layer below it (as it already replaces the run budget). The admission
    # port itself: tests/dev/test_cp27_phase1_data_admission.py
    g.admission = None
    return g


def test_the_composition_fallback_and_a_second_builder_share_the_reservation(tmp_path):
    """ControlPlane.model_gateway_for without a process budget keeps one Budget per route PER BUILDER; two builders
    (a second plane bind, a fallback composition), or two process budgets, used to give two allowances."""
    gov = ledger_file(tmp_path / "gov.json", entry("r:comp", 0.05))
    p = plane()
    kw = dict(ledger_run="r:comp", ledger=ledger(entry("r:comp", 0.05)), routes=(route(0.05),), transports={},
              requirements_of=lambda r: RunRequirements(SRC), ledger_path=gov, reservation_purpose=RESERVATION_TRIAL)
    first, second = p.cp.model_gateway_for(**kw), p.cp.model_gateway_for(**kw)
    third = p.cp.model_gateway_for(**kw, process_budget=Budget(0.05))
    pa, pb_, pc = Provider(), Provider(), Provider()
    a, b, c = built(first, "run_a", pa), built(second, "run_b", pb_), built(third, "run_c", pc)
    assert a.gateway.budget is not b.gateway.budget is not c.gateway.budget
    assert a.handle("/v1/messages", {}, req())[0] == 200
    assert b.handle("/v1/messages", {}, req())[0] == 429 and pb_.calls == []
    assert c.handle("/v1/messages", {}, req())[0] == 429 and pc.calls == []
    assert b.run_budget.released and c.run_budget.released               # the run budget's hold is given back


# =============================================================================================== concurrency
def test_concurrent_threads_on_many_gateways_never_exceed_the_reservation(tmp_path):
    """24 threads on 8 gateways at once: whatever the interleaving, every forwarded call had its maximum held in the
    one account before it was forwarded (checked inside the provider), and the total stays under the reservation."""
    limit = 0.3
    gov = ledger_file(tmp_path / "gov.json", entry("r:threads", limit))
    seen: list[str] = []

    def check_account(_body):
        a = RR.account("r:threads")
        held = a["settled_usd"] + sum(a["inflight"].values())
        if held > limit + 1e-9 or not a["inflight"]:
            seen.append(f"held {held} inflight {a['inflight']}")
    provs = [Provider(on_call=check_account) for _ in range(8)]
    gws = [gateway("r:threads", gov, p, budget=limit) for p in provs]
    start = threading.Barrier(24)
    results: list[int] = []
    lock = threading.Lock()

    def worker(g):
        start.wait()
        s = g.handle("/v1/messages", {}, req())[0]
        with lock:
            results.append(s)
    ts = [threading.Thread(target=worker, args=(gws[i % 8],)) for i in range(24)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(60)
    assert len(results) == 24 and set(results) <= {200, 429}
    forwarded = sum(len(p.calls) for p in provs)
    assert forwarded == results.count(200) >= 1
    assert seen == []
    assert charged(*gws) <= limit
    acct = RR.account("r:threads")
    assert acct["inflight"] == {} and acct["calls"] == forwarded
    assert acct["settled_usd"] == pytest.approx(charged(*gws))              # settled once each, never twice


def test_an_in_flight_call_counts_at_its_maximum_until_it_settles(tmp_path):
    gov = ledger_file(tmp_path / "gov.json", entry("r:inflight", 0.05))
    gate = threading.Event()
    slow, other = Provider(gate=gate), Provider()
    g1, g2 = gateway("r:inflight", gov, slow), gateway("r:inflight", gov, other)
    out: list = []
    t = threading.Thread(target=lambda: out.append(g1.handle("/v1/messages", {}, req())))
    t.start()
    assert slow.entered.wait(30)
    held = RR.account("r:inflight")
    assert list(held["inflight"].values()) == [pytest.approx(WORST)] and held["settled_usd"] == 0
    assert g2.handle("/v1/messages", {}, req())[0] == 429 and other.calls == []   # nothing settled yet: still refused
    gate.set()
    t.join(30)
    assert out[0][0] == 200
    acct = RR.account("r:inflight")
    assert acct["inflight"] == {} and acct["settled_usd"] == pytest.approx(PROBE_COST)


def test_a_transport_error_books_the_whole_maximum(tmp_path):
    """A call whose outcome is unknown (connection dropped after forwarding) is charged its whole maximum, in the
    gateway and in the reservation's account."""
    gov = ledger_file(tmp_path / "gov.json", entry("r:err", 0.08))
    bad, good = Provider(fail=True), Provider()
    g1, g2 = gateway("r:err", gov, bad, budget=0.08), gateway("r:err", gov, good, budget=0.08)
    assert g1.handle("/v1/messages", {}, req())[0] == 502 and len(bad.calls) == 1
    acct = RR.account("r:err")
    assert acct["settled_usd"] == pytest.approx(WORST) and acct["inflight"] == {}
    assert g2.handle("/v1/messages", {}, req())[0] == 200                   # 0.035 + 0.035 <= 0.08
    assert g2.handle("/v1/messages", {}, req())[0] == 429 and len(good.calls) == 1


def test_a_lost_settlement_keeps_the_call_at_its_maximum(tmp_path, monkeypatch):
    """The registry cannot be written when the call settles (disk full, killed between): the provider's answer is
    returned (the call happened), the call stays in the account at its maximum, never at zero, never twice."""
    gov = ledger_file(tmp_path / "gov.json", entry("r:lost", 0.08))
    p = Provider()
    g = gateway("r:lost", gov, p, budget=0.08)
    real_write = RR._write

    def failing_write(path, d):
        raise OSError("no space left on device")

    def on_call(_body):
        monkeypatch.setattr(RR, "_write", failing_write)
    p.on_call = on_call
    assert g.handle("/v1/messages", {}, req())[0] == 200 and len(p.calls) == 1
    monkeypatch.setattr(RR, "_write", real_write)
    acct = RR.account("r:lost")
    assert list(acct["inflight"].values()) == [pytest.approx(WORST)] and acct["settled_usd"] == 0
    p.on_call = None
    assert g.handle("/v1/messages", {}, req())[0] == 200                    # 0.035 (lost, at max) + 0.035 <= 0.08
    assert g.handle("/v1/messages", {}, req())[0] == 429 and len(p.calls) == 2
    acct = RR.account("r:lost")
    assert acct["settled_usd"] + sum(acct["inflight"].values()) == pytest.approx(WORST + PROBE_COST)


def test_a_ticket_settles_once_and_a_duplicate_claim_is_the_same_account(tmp_path):
    """Duplicate claims in one process are the same claim and the same account (no second allowance); a ticket
    settles once (a replayed settlement is refused and changes nothing); an unknown ticket is refused."""
    ledger_file(tmp_path / "gov.json", entry("r:dup", 0.05))
    RR.claim("r:dup", "trial")
    RR.claim("r:dup", "trial")
    t1 = RR.reserve("r:dup", "trial", 0.03, 0.05)
    with pytest.raises(PolicyDenied, match=r"^\[AGGREGATE\]"):
        RR.reserve("r:dup", "trial", 0.03, 0.05)
    RR.claim("r:dup", "trial")
    with pytest.raises(PolicyDenied, match=r"^\[AGGREGATE\]"):
        RR.reserve("r:dup", "trial", 0.03, 0.05)
    RR.settle("r:dup", t1, 0.01)
    with pytest.raises(PolicyDenied, match=r"^\[SETTLEMENT\]"):
        RR.settle("r:dup", t1, 0.01)
    with pytest.raises(PolicyDenied, match=r"^\[SETTLEMENT\]"):
        RR.settle("r:dup", "tkt-unknown", 0.0)
    acct = RR.account("r:dup")
    assert acct["settled_usd"] == pytest.approx(0.01) and acct["inflight"] == {}
    # the limit never grows: a larger limit offered later is ignored
    RR.reserve("r:dup", "trial", 0.035, 1.0)
    with pytest.raises(PolicyDenied, match=r"^\[AGGREGATE\]"):
        RR.reserve("r:dup", "trial", 0.01, 1.0)
    assert RR.account("r:dup")["limit_usd"] == pytest.approx(0.05)
    with pytest.raises(PolicyDenied, match=r"^\[CONSUMED\]"):           # unclaimed / another purpose: no account
        RR.reserve("r:never-claimed", "trial", 0.01, 0.05)
    with pytest.raises(PolicyDenied, match=r"^\[CONSUMED\]"):
        RR.reserve("r:dup", "smoke", 0.01, 0.05)
    with pytest.raises(PolicyDenied):
        RR.reserve("r:dup", "trial", float("nan"), 0.05)


# =============================================================================================== processes, resume
_CHILD = r"""
import json, os, signal, sys
from pathlib import Path
from asmh.core.interfaces import PolicyDenied
from asmh.security.api import RESERVATION_TRIAL, ModelRoute, RoutedGateway, RunRequirements
from asmh.security.gateway import GatewayConfig, Price
from asmh.evals import replay_gate as RG    # the parent test's stand-in for a current replay gate pass (conftest.replay_gate_stand_in)
RG.require_gate_pass = lambda **kw: {"stand-in": "current replay gate pass", "reservation": kw.get("reservation")}
from asmh.security import reservation_registry as RR
RR.WITNESS_ROOT = Path(os.environ["CP22_TEST_WITNESS_ROOT"])    # this test's witness root (tests/dev/conftest.py)
run, gov, calls, then = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]

def provider(path, headers, body):
    with open(calls, "a") as f:
        f.write("call\n")
    if then == "crash":
        os.kill(os.getpid(), signal.SIGKILL)
    return 200, "application/json", json.dumps({"id": "msg_1", "type": "message", "role": "assistant",
        "model": json.loads(body)["model"], "content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn",
        "stop_sequence": None, "usage": {"input_tokens": 3, "output_tokens": 6000, "cache_creation_input_tokens": 0,
        "cache_read_input_tokens": 0}}).encode()

route = ModelRoute("anthropic", GatewayConfig("api.anthropic.com", {"claude-haiku-5-5": Price(1.0, 5.0)}, 0.05,
                                              lambda: "k"), frozenset({"SOURCE_CODE"}), "US", True, 30)
g = RoutedGateway(run, RunRequirements(frozenset({"SOURCE_CODE"})), (route,), {}, {"anthropic": provider},
                  ledger_path=gov, reservation_purpose=RESERVATION_TRIAL)
body = json.dumps({"model": "claude-haiku-5-5", "max_tokens": 6000, "messages": [{"role": "user", "content": "hi"}]})
try:
    print("STATUS", g.handle("/v1/messages", {}, body.encode())[0], flush=True)
except PolicyDenied as e:
    print("REFUSED", str(e)[:40], flush=True)
    sys.exit(3)
"""


def child(run, gov, calls: Path, then="exit"):
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    return subprocess.run([sys.executable, "-c", _CHILD, run, str(gov), str(calls), then], capture_output=True,
                          text=True, timeout=120, env=env, cwd=str(ROOT))


def test_a_second_process_gets_no_allowance_on_the_same_reservation(tmp_path):
    """This process spends under the reservation; a second process (a re-dispatch) on the same runner registry is
    refused before its provider is called, and so is a third after it."""
    gov = ledger_file(tmp_path / "gov.json", entry("r:proc", 0.05))
    p = Provider()
    assert gateway("r:proc", gov, p).handle("/v1/messages", {}, req())[0] == 200
    calls = tmp_path / "child-calls"
    for _ in range(2):
        r = child("r:proc", gov, calls)
        assert r.returncode == 3 and "REFUSED [CONSUMED]" in r.stdout, (r.stdout, r.stderr)
    assert not calls.exists()
    assert RR.account("r:proc")["calls"] == 1


def test_a_crashed_process_leaves_its_in_flight_call_counted_and_no_one_reuses_it(tmp_path):
    """A process killed while its call is in flight: the call stays in the account at its maximum (conservative crash
    accounting); no process (this one included) gets the reservation again; nothing here can release it."""
    gov = ledger_file(tmp_path / "gov.json", entry("r:crash", 0.05))
    calls = tmp_path / "child-calls"
    r = child("r:crash", gov, calls, then="crash")
    assert r.returncode == -signal.SIGKILL and calls.read_text() == "call\n"
    acct = RR.account("r:crash")
    assert list(acct["inflight"].values()) == [pytest.approx(WORST)] and acct["settled_usd"] == 0
    p = Provider()
    with pytest.raises(PolicyDenied, match=r"^\[CONSUMED\]"):
        gateway("r:crash", gov, p).handle("/v1/messages", {}, req())
    assert p.calls == []
    assert child("r:crash", gov, tmp_path / "again").returncode == 3
    # no reset, release or reconciliation on the runner: the owner records the actual and reserves anew
    public = {n for n in dir(RR) if not n.startswith("_")}
    assert not {n for n in public if any(w in n.lower() for w in ("reset", "release", "reconcil", "unclaim", "clear",
                                                                     "forget", "delete"))}


def test_a_redispatch_in_this_process_gets_no_fresh_allowance(tmp_path):
    """New gateway instances (a re-composed driver, a retried session) after the first ones are gone: the same
    account, never a fresh one."""
    import gc
    gov = ledger_file(tmp_path / "gov.json", entry("r:again", 0.05))
    g = gateway("r:again", gov, Provider())
    assert g.handle("/v1/messages", {}, req())[0] == 200
    del g
    gc.collect()
    p = Provider()
    assert gateway("r:again", gov, p).handle("/v1/messages", {}, req())[0] == 429 and p.calls == []


def test_a_continuation_has_its_own_account_of_what_the_trial_has_left(tmp_path):
    """`<base>-resume-1` of a trial that reserved 0.1 and spent 0.04: the continuation's account is the 0.06 the rules
    admit (RESUME_OVER_TRIAL), whatever its gateways' route budgets; the closed base admits nothing."""
    gov = ledger_file(tmp_path / "gov.json", entry("r:t", 0.1, usd=0.04), entry("r:t-resume-1", 0.06))
    v, amount = R.allowance(json.loads(gov.read_text()), "r:t-resume-1", RESERVATION_TRIAL)
    assert v.ok and amount == pytest.approx(0.06)
    provs = [Provider() for _ in range(3)]
    gws = [gateway("r:t-resume-1", gov, p, budget=0.06) for p in provs]
    assert [g.handle("/v1/messages", {}, req())[0] for g in gws] == [200, 429, 429]
    assert RR.account("r:t-resume-1")["limit_usd"] == pytest.approx(0.06)
    p = Provider()
    with pytest.raises(PolicyDenied, match=r"^\[CLOSED\]"):
        gateway("r:t", gov, p).handle("/v1/messages", {}, req())
    assert p.calls == []


def test_a_reservation_lowered_in_the_ledger_lowers_the_account_and_never_raises_it(tmp_path):
    """Each gateway below has a fresh Budget that would admit its call; only the account decides."""
    gov = ledger_file(tmp_path / "gov.json", entry("r:low", 0.1))
    p = Provider()
    assert gateway("r:low", gov, p, budget=0.1).handle("/v1/messages", {}, req())[0] == 200
    assert RR.account("r:low")["limit_usd"] == pytest.approx(0.1)
    ledger_file(gov, entry("r:low", 0.06))                      # the owner lowers it mid-run
    assert gateway("r:low", gov, p, budget=0.06).handle("/v1/messages", {}, req())[0] == 429 and len(p.calls) == 1
    assert RR.account("r:low")["limit_usd"] == pytest.approx(0.06)
    ledger_file(gov, entry("r:low", 5.0))                       # raising the ledger does not raise the running account
    assert gateway("r:low", gov, p, budget=0.1).handle("/v1/messages", {}, req())[0] == 429 and len(p.calls) == 1
    assert RR.account("r:low")["limit_usd"] == pytest.approx(0.06)


@pytest.mark.parametrize("first,second", [(RESERVATION_TRIAL, RESERVATION_SMOKE),
                                          (RESERVATION_TRIAL, RESERVATION_BENCHMARK),
                                          (RESERVATION_SMOKE, RESERVATION_TRIAL),
                                          (RESERVATION_BENCHMARK, RESERVATION_TRIAL)])
def test_a_reservation_serves_one_purpose_in_one_account(tmp_path, first, second):
    """Cross-purpose: a reservation spent by one kind of run is refused to another kind in the same process, by the
    rules (PURPOSE) and by the claim (CONSUMED), before anything is forwarded; the account is untouched."""
    text = {"trial": (TRIAL_P, "A"), "smoke": (SMOKE_P, "C"), "benchmark": (BENCH_P, "A")}[first.name]
    gov = ledger_file(tmp_path / "gov.json", entry("r:x", 0.05, purpose=text[0], ws=text[1]))
    assert gateway("r:x", gov, Provider(out=10), purpose=first).handle("/v1/messages", {}, req(10))[0] == 200
    before = RR.account("r:x")
    p = Provider(out=10)
    with pytest.raises(PolicyDenied, match=r"^\[(PURPOSE|CONSUMED)\]"):
        gateway("r:x", gov, p, purpose=second).handle("/v1/messages", {}, req(10))
    assert p.calls == [] and RR.account("r:x") == before
    with pytest.raises(PolicyDenied, match=r"^\[CONSUMED\]"):
        RR.claim("r:x", second.name)


@pytest.mark.parametrize("purpose,text,ws,amount", [(RESERVATION_TRIAL, TRIAL_P, "A", 0.05),
                                                    (RESERVATION_SMOKE, SMOKE_P, "C", 0.05),
                                                    (RESERVATION_BENCHMARK, BENCH_P, "EXIT", 0.05)])
def test_every_purpose_has_one_account(tmp_path, purpose, text, ws, amount):
    gov = ledger_file(tmp_path / "gov.json", entry("r:p", amount, purpose=text, ws=ws))
    p1, p2 = Provider(), Provider()
    assert gateway("r:p", gov, p1, purpose=purpose).handle("/v1/messages", {}, req())[0] == 200
    assert gateway("r:p", gov, p2, purpose=purpose).handle("/v1/messages", {}, req())[0] == 429 and p2.calls == []
    assert RR.account("r:p")["purpose"] == purpose.name


# =============================================================================================== rules == gate
def _cases():
    yield ledger(entry("r:a", 0.05)), "r:a", RESERVATION_TRIAL
    yield ledger(entry("r:a", 12.0)), "r:a", RESERVATION_TRIAL                      # per-run maximum 10
    yield ledger(entry("r:a", 2.0), entry("r:o", 57.5), cap=60.0), "r:a", RESERVATION_TRIAL
    yield ledger(entry("r:a", 3.0), entry("r:o", 57.5, usd=56.5), cap=60.0), "r:a", RESERVATION_TRIAL
    yield ledger(entry("r:s", 0.8, ws="C", purpose=SMOKE_P)), "r:s", RESERVATION_SMOKE
    yield ledger(entry("r:s", 3.0, ws="C", purpose=SMOKE_P)), "r:s", RESERVATION_SMOKE     # smoke maximum 1
    yield ledger(entry("r:b", 7.0, purpose=BENCH_P)), "r:b", RESERVATION_BENCHMARK
    yield ledger(entry("r:t", 5.0, usd=4.5), entry("r:t-resume-1", 0.5)), "r:t-resume-1", RESERVATION_TRIAL
    yield ledger(entry("r:t", 5.0, usd=3.0), entry("r:t-resume-1", 1.25, usd=1.25),
                 entry("r:t-resume-2", 0.75)), "r:t-resume-2", RESERVATION_TRIAL
    yield ledger(entry("r:a", 0.05)), "r:a", RESERVATION_SMOKE                      # refused: purpose
    yield ledger(entry("r:a", 0.05, usd=0.01)), "r:a", RESERVATION_TRIAL            # refused: closed


@pytest.mark.parametrize("case", list(range(11)))
def test_the_rules_allowance_is_exactly_what_the_gate_admits(tmp_path, case):
    """reservation_rules.allowance is the largest amount `evaluate` (the gateway's and tools/model_budget.py's one
    implementation) admits; the tool's `allowance` command prints the same number; the runtime account's limit is it."""
    d, run, purpose = list(_cases())[case]
    v, amount = R.allowance(d, run, purpose)
    probe = [0.001, 0.01, 0.0499, 0.05, 0.0501, 0.5, 0.75, 0.8, 0.9, 1.0, 1.0001, 2.0, 2.5, 4.0, 4.0001, 5.0, 7.0,
             9.99, 10.0, 10.01, 12.0]
    if not v.ok:
        assert amount == 0.0 and all(not R.evaluate(d, run, x, purpose).ok for x in probe)
        assert R.evaluate(d, run, 0.001, purpose).code == v.code
    else:
        assert R.evaluate(d, run, amount, purpose).ok
        assert not R.evaluate(d, run, amount + 1e-6, purpose).ok
        for x in probe:
            assert R.evaluate(d, run, x, purpose).ok == (x <= amount + R.EPS), (x, amount)
    gov = tmp_path / "gov.json"
    gov.write_text(json.dumps(d))
    r = subprocess.run([sys.executable, "-I", str(ROOT / "tools/model_budget.py"), "allowance", "--reservation", run,
                        "--purpose", purpose.name, "--ledger", str(gov)], capture_output=True, text=True, timeout=60)
    if v.ok:
        assert r.returncode == 0 and float(r.stdout.strip().rsplit(" ", 1)[1]) == pytest.approx(amount), r.stdout
        g = gateway(run, gov, Provider(out=1), purpose=purpose, budget=min(amount, 0.05))
        assert g.handle("/v1/messages", {}, req(1))[0] == 200
        assert RR.account(run)["limit_usd"] == pytest.approx(amount)
    else:
        assert r.returncode == 1 and f"[{v.code}]" in r.stdout


def test_the_account_follows_one_registry_per_reservation_in_a_process(tmp_path, monkeypatch):
    """Single-runner assumption, enforced: a process that has claimed a reservation in its runner registry cannot
    move it to another registry file (a second, empty account) by changing ASMH_RESERVATION_REGISTRY."""
    gov = ledger_file(tmp_path / "gov.json", entry("r:reg", 0.05))
    assert gateway("r:reg", gov, Provider()).handle("/v1/messages", {}, req())[0] == 200
    monkeypatch.setenv(RR.ENV, str(tmp_path / "elsewhere" / "consumed-reservations.json"))
    p = Provider()
    with pytest.raises(PolicyDenied, match=r"^\[REGISTRY\]"):
        gateway("r:reg", gov, p).handle("/v1/messages", {}, req())
    assert p.calls == []


def test_a_raw_model_gateway_to_the_provider_is_refused_without_the_reservation_authority():
    """The provider's own upstream (PinnedHTTPS) behind a bare ModelGateway, which no reservation covers, forwards
    nothing: only B's RoutedGateway, which binds the call to the reservation's account, may reach the provider."""
    gw = ModelGateway(GatewayConfig("api.anthropic.com", {MODEL: PRICE}, 0.05, lambda: "k"))
    resolved: list = []
    gw.transport.resolve = lambda h, p: resolved.append(h) or ["192.0.2.1"]
    status, _, body = gw.handle("/v1/messages", {}, req())
    assert status == 403 and b"[AUTHORITY]" in body and resolved == []
    assert gw.budget.spent == 0 and gw.budget.reserved == 0


def test_the_raw_gateway_still_serves_its_declared_test_doubles():
    """A bare ModelGateway on a transport that is not the provider (the isolation probe's `_no_upstream`, a scripted
    model) keeps working: the refusal is for the provider upstream only."""
    p = Provider()
    gw = ModelGateway(GatewayConfig("api.anthropic.com", {MODEL: PRICE}, 0.05, lambda: "k"), transport=p)
    assert gw.handle("/v1/messages", {}, req())[0] == 200 and len(p.calls) == 1



def test_the_real_model_trials_in_flight_watcher_keeps_the_account_binding(tmp_path):
    """tests/dev/kvm_real_model_trial._watch_inflight wraps each composed ModelGateway's handle: the wrapper passes
    the reservation's account through (a wrapper that dropped it would reach the provider unbound, or fail)."""
    from tests.dev.kvm_real_model_trial import _watch_inflight
    gov = ledger_file(tmp_path / "gov.json", entry("r:watch", 0.05))
    p1, p2 = Provider(), Provider()
    g1, g2 = gateway("r:watch", gov, p1), gateway("r:watch", gov, p2)
    for g in (g1, g2):
        _watch_inflight(g.gateway)
    assert g1.handle("/v1/messages", {}, req())[0] == 200
    assert g2.handle("/v1/messages", {}, req())[0] == 429 and p2.calls == []
    assert RR.account("r:watch")["calls"] == 1
