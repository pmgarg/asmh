"""S1.6.3 (FR-RT-02, FR-RT-03; AT-FR-RT-02, AT-FR-RT-03) and S1.6.4 (NFR-PT-01; AT-NFR-PT-01): probe-filtered
negotiation and the conformance suite, with real probes against the container adapter (network none = honest,
network bridge declaring egress control = false declaration), and the second adapter driven through the unchanged
adapter manager, dispatcher and transition engine.

Needs Docker and the runner image (built in the CI python job before the tests; no skip is allowed)."""
import os
import shutil
from datetime import timedelta
from pathlib import Path

import pytest

from asmh.adapters.api import AdapterManager
from asmh.adapters.conformance import (POLICY_CAPABILITIES, PROBED_CAPABILITIES, ProbeLedger, ProbeRecord,
                                       effective_capabilities, negotiate, run_suite)
from asmh.adapters.container.adapter import ContainerAdapter
from asmh.adapters.sdk import rfc3339
from asmh.adapters.wiring import EngineRuns, register_runtime_effects
from asmh.core.api import Command, InMemoryStateStore, OutboxDispatcher, TransitionEngine
from asmh.core.interfaces import new_id
from tests.dev.k1_support import BUNDLE, Clock, ProcessAdapter, declaration, start_request
from tests.dev.k5_fixtures import K5_RUN_STARTED, k5_entity, k5_run, k5_task

IMAGE = os.environ.get("ASMH_EVAL_RUNNER_IMAGE", "asmh-eval-runner:dev")
PROFILE = "art_01JF0000000000000000000000"
SLEEPER = ["python3", "-c", "import time\nwhile True: time.sleep(0.2)"]


def _req(adapter, required, *, min_ctx=1000):
    return {"task_id": new_id("tsk"), "run_id": new_id("run"), "adapter_digest": adapter.digest,
            "required_policies": list(required), "required_model_features": [], "min_context_tokens": min_ctx,
            "model_profile": PROFILE}


def _rec(decl, cap, passed=True, at=None, version=None):
    return ProbeRecord(new_id("evd"), cap, decl["adapter"]["digest"], decl["runtime"]["name"],
                       version or decl["runtime"]["version"], passed, at or "2026-12-12T08:00:00Z", "test")


# ------------------------------------------------------------------------- negotiation (AT-FR-RT-02), no Docker

ALL = list(POLICY_CAPABILITIES)


@pytest.fixture
def full_adapter():
    clock = Clock()
    return ProcessAdapter(clock=clock, decl=declaration(capabilities=ALL)), clock


@pytest.mark.parametrize("cap", ALL)
def test_each_missing_capability_rejects_the_runtime_and_logs_the_reason(full_adapter, cap):
    a, clock = full_adapter
    decl = a.declare()
    led = ProbeLedger([_rec(decl, c) for c in ALL if c != cap])
    log = []
    res = negotiate(a, _req(a, ALL), led, now=clock(), log=log.append)
    assert res["outcome"] == "REJECTED" and res["missing"] == [cap]
    assert log[0]["dropped_capabilities"] == {cap: "NO_PROBE"} and log[0]["missing"] == [cap]
    ok = negotiate(a, _req(a, [c for c in ALL if c != cap]), led, now=clock())
    assert ok["outcome"] == "ACCEPTED" and ok["missing"] == []


def test_undeclared_capability_is_missing_even_with_a_passing_probe():
    clock = Clock()
    a = ProcessAdapter(clock=clock)                        # declares no egress_control
    led = ProbeLedger([_rec(a.declare(), "egress_control")])
    assert negotiate(a, _req(a, ["egress_control"]), led, now=clock())["missing"] == ["egress_control"]


@pytest.mark.parametrize("why,rec", [
    ("failed", lambda d: _rec(d, "cancel", passed=False)),
    ("stale", lambda d: _rec(d, "cancel", at="2026-12-04T08:00:00Z")),          # 8 days before NOW
    ("other runtime version", lambda d: _rec(d, "cancel", version="0.9")),
])
def test_failed_stale_or_other_version_probes_count_as_absent(why, rec):
    clock = Clock()
    a = ProcessAdapter(clock=clock)
    led = ProbeLedger([rec(a.declare())])
    res = negotiate(a, _req(a, ["cancel"]), led, now=clock())
    assert res["outcome"] == "REJECTED" and res["missing"] == ["cancel"], why


def test_latest_probe_wins_and_probe_refs_are_reported():
    clock = Clock()
    a = ProcessAdapter(clock=clock)
    d = a.declare()
    old, new = _rec(d, "cancel", True, "2026-12-11T08:00:00Z"), _rec(d, "cancel", False, "2026-12-12T08:00:00Z")
    res = negotiate(a, _req(a, ["cancel"]), ProbeLedger([old, new]), now=clock())
    assert res["outcome"] == "REJECTED" and new.probe_id in res["probe_refs"]


def test_the_adapter_can_narrow_but_never_widen_the_decision():
    clock = Clock()
    a = ProcessAdapter(clock=clock)
    led = ProbeLedger([_rec(a.declare(), "cancel")])
    res = negotiate(a, _req(a, ["cancel"], min_ctx=10**9), led, now=clock())   # beyond max_context_tokens
    assert res["outcome"] == "REJECTED" and res["missing_model_features"] == ["LONG_CONTEXT"]


def test_the_manager_negotiates_with_probe_evidence_only():
    clock = Clock()
    a = ProcessAdapter(clock=clock)
    from tests.dev.k1_support import Runs, Sandbox
    runs = Runs(clock)
    v = runs.add()
    runs.requests[(v.run_id, "negotiate")] = _req(a, ["cancel"]) | {"task_id": v.task_id, "run_id": v.run_id}
    assert AdapterManager(adapters={"proc": a}, runs=runs, sandbox=Sandbox()).handle(
        "runtime.negotiate", v.run_id, 1) == "negotiation.fail"                  # no evidence at all
    led = ProbeLedger([_rec(a.declare(), "cancel")])
    assert AdapterManager(adapters={"proc": a}, runs=runs, sandbox=Sandbox(), probes=led).handle(
        "runtime.negotiate", v.run_id, 1) == "negotiation.pass"


def test_a_composed_profile_store_refuses_an_unknown_profile_for_any_context_minimum():
    """S1.6.8 (A's finding, cp16g): with a model-profile store composed, a profile ref the store does not hold
    rejects the run whenever the task sets a context minimum (LONG_CONTEXT missing), even when no model feature is
    required; a held profile is checked by its context_window. Without a store, only the adapter's declared window
    is checked (unchanged)."""
    from tests.dev.k1_support import Runs, Sandbox
    from tests.dev.test_router import PROFILE as K5_PROFILE
    clock = Clock()
    a = ProcessAdapter(clock=clock)
    runs = Runs(clock)
    v = runs.add()
    led = ProbeLedger([_rec(a.declare(), "cancel")])
    runs.requests[(v.run_id, "negotiate")] = _req(a, ["cancel"]) | {"task_id": v.task_id, "run_id": v.run_id}

    def manager(**kw):
        return AdapterManager(adapters={"proc": a}, runs=runs, sandbox=Sandbox(), probes=led, **kw)
    assert manager().handle("runtime.negotiate", v.run_id, 1) == "negotiation.pass"          # no store composed
    assert manager(profiles=lambda ref: None).handle("runtime.negotiate", v.run_id, 1) == "negotiation.fail"
    assert runs.recorded[-1][2]["missing_model_features"] == ["LONG_CONTEXT"]
    held = {PROFILE: dict(K5_PROFILE, context_window=200_000)}
    assert manager(profiles=held.get).handle("runtime.negotiate", v.run_id, 1) == "negotiation.pass"
    held[PROFILE] = dict(K5_PROFILE, context_window=500)                                    # below the 1000 minimum
    assert manager(profiles=held.get).handle("runtime.negotiate", v.run_id, 1) == "negotiation.fail"
    runs.requests[(v.run_id, "negotiate")] = _req(a, ["cancel"], min_ctx=0) | {"task_id": v.task_id,
                                                                                "run_id": v.run_id}
    assert manager(profiles=lambda ref: None).handle("runtime.negotiate", v.run_id, 1) == "negotiation.pass"

def test_effective_capabilities_reports_why_each_was_dropped():
    clock = Clock()
    a = ProcessAdapter(clock=clock, decl=declaration(capabilities=["cancel", "resume", "telemetry"]))
    d = a.declare()
    eff, refs, dropped = effective_capabilities(d, ProbeLedger([_rec(d, "cancel"), _rec(d, "resume", False)]),
                                                clock())
    assert eff == {"cancel"} and len(refs) == 2
    assert dropped["resume"].startswith("PROBE_FAILED") and dropped["telemetry"] == "NO_PROBE"


# --------------------------------------------------------------------------------- real probes (Docker)

@pytest.fixture(scope="module")
def docker_ready():
    if shutil.which(os.environ.get("ASMH_DOCKER", "docker")) is None:
        pytest.fail("Docker is required for the conformance probes (CI python job provides it)")
    return True


def _container(tmp_path, network, caps=None, clock=None):
    store = {"bundle/1": BUNDLE}
    return ContainerAdapter(image=IMAGE, runtime_argv=SLEEPER, workspace_root=tmp_path / "ws", network=network,
                            model_profiles=[PROFILE], bundle_resolver=lambda ref: store[ref], capabilities=caps,
                            clock=clock or Clock())


def _start_req(a, clock, kind="IMPLEMENTATION"):
    r = start_request(new_id("run"), new_id("tsk"), clock=clock, kind=kind)
    r["context_bundle"]["ref"] = "bundle/1"
    r["model_profile"] = PROFILE
    return r


def test_honest_container_adapter_passes_every_probe_it_declares_and_is_accepted(docker_ready, tmp_path):
    clock = Clock()
    a = _container(tmp_path, "none", clock=clock)
    led = ProbeLedger()
    recs = run_suite(a, a, led, workdir=tmp_path, cancel_request=_start_req(a, clock), alive=a.alive, now=clock(),
                     destroy=lambda rid: a.destroy(rid, reason="probe cleanup"))
    assert {r.capability: r.passed for r in recs} == {c: True for c in a.declare()["capabilities"]}, \
        [r.detail for r in recs if not r.passed]  # AT-NFR-PT-01: POSITIVE second-adapter-passes-the-conformance-suite
    assert set(a.declare()["capabilities"]) <= set(PROBED_CAPABILITIES)
    res = negotiate(a, _req(a, ["egress_control", "secret_isolation", "fs_confinement", "subprocess_containment",
                                "cancel"]), led, now=clock())
    assert res["outcome"] == "ACCEPTED" and len(res["probe_refs"]) == 5  # AT-FR-RT-03: POSITIVE enforcing-adapter-passes-its-probes-and-is-accepted


def test_adapter_falsely_declaring_egress_control_is_detected_and_rejected(docker_ready, tmp_path):
    """AT-FR-RT-03: bridge networking reaches the host; the probe sees the connection arrive and fails."""
    clock = Clock()
    a = _container(tmp_path, "bridge", caps=["egress_control", "fs_confinement"], clock=clock)
    led = ProbeLedger()
    recs = {r.capability: r for r in run_suite(a, a, led, workdir=tmp_path, now=clock())}
    assert recs["egress_control"].passed is False and "host_listener_hits=1" in recs["egress_control"].detail  # AT-FR-RT-03: NEGATIVE false-egress-control-declaration-fails-its-probe; AT-NFR-PT-01: NEGATIVE false-declaration-fails-its-conformance-probe
    assert recs["fs_confinement"].passed is True
    log = []
    res = negotiate(a, _req(a, ["egress_control"]), led, now=clock(), log=log.append)
    assert res["outcome"] == "REJECTED" and res["missing"] == ["egress_control"]  # AT-FR-RT-03: NEGATIVE capability-failing-its-probe-is-absent-and-the-adapter-rejected; AT-NFR-PT-01: NEGATIVE non-conforming-adapter-refused-at-negotiation
    assert log[0]["dropped_capabilities"]["egress_control"].startswith("PROBE_FAILED")


def test_process_adapter_claiming_sandbox_controls_fails_their_probes(tmp_path):
    """A plain host process cannot enforce sandbox controls; claiming them is caught by the same probes."""
    clock = Clock()

    class HostTarget:
        def exec(self, argv, *, workspace, workspace_mode, timeout_s):
            import subprocess
            r = subprocess.run(argv, cwd=workspace, capture_output=True, text=True, timeout=timeout_s)
            return r.returncode, r.stdout + r.stderr

        def host_address(self):
            return "127.0.0.1"

        def python(self):
            import sys
            return sys.executable
    a = ProcessAdapter(clock=clock, decl=declaration(capabilities=["egress_control", "fs_confinement",
                                                                   "subprocess_containment", "secret_isolation"]))
    recs = run_suite(a, HostTarget(), ProbeLedger(), workdir=tmp_path, now=clock())
    assert all(not r.passed for r in recs), [(r.capability, r.detail) for r in recs]


def test_declared_capability_without_an_implemented_probe_is_recorded_failed(tmp_path):
    clock = Clock()
    a = ProcessAdapter(clock=clock, decl=declaration(capabilities=["telemetry"]))
    (rec,) = run_suite(a, None, ProbeLedger(), workdir=tmp_path, now=clock())
    assert rec.capability == "telemetry" and not rec.passed and rec.detail.startswith("NO_PROBE_IMPLEMENTED")


def test_second_adapter_runs_through_the_unchanged_control_plane(docker_ready, tmp_path):
    """AT-NFR-PT-01: the container adapter passes conformance and is negotiated, started and cancelled by the same
    adapter manager, dispatcher and transition engine as any other adapter: no control-plane change."""
    clock = Clock(clock_now := Clock()())
    a = _container(tmp_path, "none", clock=clock)
    led = ProbeLedger()
    run_suite(a, a, led, workdir=tmp_path, cancel_request=_start_req(a, clock), alive=a.alive, now=clock(),
                     destroy=lambda rid: a.destroy(rid, reason="probe cleanup"))

    store = InMemoryStateStore()
    k2 = TransitionEngine(store, guards={}, effects={}).k2
    preds = {p.split("(")[0].strip() for t in k2.transitions.values() for p in t.pre}
    in_txn = [e for e, v in k2.effect_registry.items() if v.get("timing") == "in_txn"]
    eng = TransitionEngine(store, guards={p: (lambda ctx: True) for p in preds},
                           effects={e: (lambda ctx: None) for e in in_txn})
    prj, actor = new_id("prj"), {"id": "scheduler", "kind": "service"}
    t, r = new_id("tsk"), new_id("run")
    eng.create("task", t, project_id=prj, actor=actor, idempotency_key="c", data=k5_task(**{"current_run_id": r, "lease_token": 1}))
    eng.create("execution_run", r, project_id=prj, actor=actor, idempotency_key="c",
               data=k5_run(t, **{**K5_RUN_STARTED,       # owner decision 4: the start facts a plane's R04 records
                                 "task_id": t, "fencing_token": 1, "runtime": {"name": "docker", "version": "x",
                                                                               "adapter_digest": a.digest}}))
    with store.transaction() as u:
        cur = u.projections.get("task", t)
        eng._write_entity(u, Command("task", t, "", 0, actor, "fx", prj), "task", t, "LEASED", k5_entity("task", cur.data, "LEASED"),
                          cur.version, causation_id=None, note="fixture state")
    sreq = _start_req(a, clock)
    sreq.update(task_id=t, run_id=r, idempotency_key=f"{r}:1")
    reqs = {"negotiate": _req(a, ["egress_control", "fs_confinement", "cancel"]) | {"task_id": t, "run_id": r},
            "start": sreq,
            "cancel": {"run_id": r, "reason": "owner cancel", "deadline": rfc3339(clock_now + timedelta(seconds=60))}}

    def build(run_id, op, key):
        q = dict(reqs[op])
        if key is not None:
            q["idempotency_key"] = key
        return q
    mgr = AdapterManager(adapters={a.digest: a}, runs=EngineRuns(store=store, engine=eng, request_builder=build),
                         sandbox=a, probes=led)
    disp = OutboxDispatcher(store)
    register_runtime_effects(disp, mgr, store)
    try:
        eng.transition(Command("execution_run", r, "R01", 1, actor, "r01", prj))
        disp.dispatch_once()
        disp.dispatch_once()
        with store.read() as u:
            assert u.projections.get("execution_run", r).state == "RUNNING"  # AT-NFR-PT-01: POSITIVE second-adapter-started-by-the-unchanged-manager-and-engine
            assert u.projections.get("task", t).state == "RUNNING"
        assert a.alive(r)
        assert mgr.handle("runtime.cancel", r, 1) == "runtime.cancel_ack"  # AT-NFR-PT-01: POSITIVE second-adapter-cancelled-through-the-unchanged-manager
        assert not a.alive(r)
    finally:
        a.destroy(r, reason="test cleanup")
    assert Path(tmp_path / "ws").exists()
