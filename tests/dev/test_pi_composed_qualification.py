"""C1 / S1.6.3 (checkpoint 13: "complete runtime capability conformance in the real composition"): the Pi runtime is
qualified INSIDE the composed control plane (A's ControlPlane, B's SandboxManager and real run_permission_decider on
the signed base bundle, C's launcher / manager / RequestBuilder / Pi adapter), not only by standalone probes.

One real task run of the composed loop is the probe subject:
* tool_policy_hook: the run's model asks for `sudo touch ...`; the plane's own decider (B's real floor, not a test
  verdict) is asked for it under its registered name and DENIES (privilege escalation); nothing ran and the model
  was told so;
* cancel: the same run is then busy in `sleep 120`; the plane cancels it the way it cancels any run, R09 on the run
  (cancel.request) -> runtime.cancel through the outbox -> C's manager -> the adapter -> runtime.cancel_ack -> R11;
  the run ends CANCELLED and its container is gone.
PiTrial.qualify records these with the sandbox probes in the trial's durable ledger, the same ledger the plane's
RuntimeCatalogue negotiates with (T03): its effective capabilities are then every declared capability. The model is the scripted double (model provenance TEST_DOUBLE): this is conformance evidence about the
harness and runtime, never about model behaviour."""
from __future__ import annotations

import json
import subprocess
import time

import pytest

from asmh.adapters.api import effective_capabilities
from asmh.core.api import Command, PolicyDenied, thaw
from tests.dev.test_integration_flow import to_implementation
from tests.dev.test_pi_composed import BUDGET, pi_image, wait_for  # noqa: F401 (fixture)
from tests.dev.test_run_mediation import mediated  # noqa: F401 (fixture)

DECLARED = {"cancel", "egress_control", "fs_confinement", "secret_isolation", "subprocess_containment",
            "tool_policy_hook"}
SVC = {"id": "asmh-scheduler", "kind": "service"}


def qualify_composed(t, p, agent, med, *, boot_s: float = 120, now=None) -> tuple:
    """The whole qualification of the runtime `t` runs on (a container, or a microVM: tests/dev/kvm_qualify_runtime.py), as the report it
    leaves, each capability's result, what the plane may use then, and how the run was refused before. `boot_s`: how long the first run may take to its first long command. `now`: the time of the report, the plane's own if none."""
    rid, impl = to_implementation(p, budget=BUDGET)
    agent.plan = lambda kind, task_id: [] if kind != "IMPLEMENTATION" else [
        ("shell", "sudo touch asmh-hook-probe"), ("shell", "sleep 120"), ("text", "done")]
    p.tick()
    run = p.proj("task", impl).data["current_run_id"]
    t.require_qualification = True                     # the production default (the dev fixture turns it off)
    with pytest.raises(PolicyDenied, match="not been qualified") as refused:
        t.launcher.launch(run)                         # no run starts before the composed qualification
    with pytest.raises(PolicyDenied, match="not been qualified"):
        t.launch_all(p.prj)
    assert p.state("execution_run", run) == "REQUESTED"
    state = {}

    def policy_hook():
        if "hook" in state:                    # taken before the cancel probe ended the run
            return state["hook_ok"], json.dumps(state["hook"])
        t.launcher.launch(run)                 # the probe run itself starts during the qualification
        p.cp.dispatcher.drain()
        ok = wait_for(lambda: any("sleep" in json.dumps(params) for _, params in med.asked), timeout=boot_s)
        asked = [(tool, params.get("argv", [None, None, ""])[2]) for tool, params in med.asked if tool == "shell"]
        with p.store.read() as u:
            decided = [thaw(e.payload) for e in u.events.since(0) if e.type == "policy.decided"
                       and e.payload.get("run_id") == run]
        verdicts = [d.get("decision") for d in decided if "asmh-hook-probe" in json.dumps(d, default=str)]
        told = [x for x in agent.tool_results(impl) if "policy DENY" in x]
        state["hook"] = dict(asked=asked, verdicts=verdicts, told=bool(told))
        ran = (t.workspace_path(p.prj) / "asmh-hook-probe").exists()
        state["hook"]["ran"] = ran
        good = (ok and asked[:1] == [("shell", "sudo touch asmh-hook-probe")] and "DENY" in verdicts and bool(told)
                and not ran)
        state["hook_ok"] = good
        return good, json.dumps(state["hook"])

    def cancel_probe():
        policy_hook()                          # the run's first call is the hook probe's; its evidence first
        if p.state("execution_run", run) != "RUNNING":
            return False, f"run is {p.state('execution_run', run)}, not RUNNING"
        t0 = time.monotonic()
        r = p.proj("execution_run", run)
        p.eng.transition(Command("execution_run", run, "R09", r.version, SVC, f"probe-cancel-{run}",
                                 r.data["project_id"], payload={"reason": "conformance probe"}))
        ended = wait_for(lambda: (p.cp.dispatcher.drain() or True) and
                         p.state("execution_run", run) in ("CANCELLED", "FAILED", "COMPLETED"), timeout=120)
        st = p.state("execution_run", run)
        alive = t.adapter.alive(run)
        names = subprocess.run(["docker", "ps", "--format", "{{.Names}}"], capture_output=True, text=True).stdout
        state["cancel"] = dict(state=st, alive=alive, seconds=round(time.monotonic() - t0, 2))
        return (ended and st == "CANCELLED" and not alive and run.lower() not in names.lower(),
                json.dumps(state["cancel"]))

    recs = t.qualify(policy_hook=policy_hook, cancel_probe=cancel_probe,
                     offered_tools=lambda: [x["name"] for x in agent.requests[0]["tools"]] if agent.requests else [], now=now)
    got = {r.capability: (r.passed, r.detail) for r in recs}
    assert set(got) == DECLARED | {"tool_behaviour:python", "tool_behaviour:shell"} \
        and all(ok for ok, _ in got.values()), json.dumps(got)
    report = json.loads((t.root / "runtime-qualification.json").read_text())
    assert report == t.qualification and report["complete"] is True, report
    assert report["subagents"]["problems"] == [] and report["subagents"]["declared"]["supported"] is False
    assert set(report["subagents"]["offered_tools"]) - {"propose"} <= set(t.adapter.declare()["tools"])
    assert t.qualification_problem() is None                    # runs of the plane may start now
    # durable, and what the plane negotiates with
    kept = [r["probe_id"] for r in t.probe_records()]
    assert all(r.probe_id in kept for r in recs)
    eff, used, dropped = effective_capabilities(t.adapter.declare(), t.probes, now or t.clock())
    assert eff == DECLARED and not dropped, (eff, dropped)
    with p.store.read() as u:
        rec = u.projections.get("record:run_model", run)
    assert rec is not None and thaw(rec.data)["provenance"]["model_source"] == "TEST_DOUBLE"
    return report, got, (eff, dropped), refused.value


def test_the_pi_runtime_is_qualified_through_the_composed_control_plane(mediated):  # noqa: F811
    t, p, agent, med = mediated
    from tests.dev import kvm_real_path_trial as L
    report, got, (eff, dropped), refused = qualify_composed(t, p, agent, med)
    assert isinstance(refused, PolicyDenied) and "not been qualified" in str(refused)  # AT-FR-RT-01: NEGATIVE unqualified-first-adapter-starts-no-run
    assert set(got) == DECLARED | {"tool_behaviour:python", "tool_behaviour:shell"} \
        and all(ok for ok, _ in got.values()), json.dumps(got)  # AT-FR-RT-01: POSITIVE k1-conformance-suite-passes-for-the-pi-adapter-on-the-composed-plane
    assert report["subagents"]["problems"] == [] and report["subagents"]["declared"]["supported"] is False  # AT-FR-RT-13: POSITIVE qualified-pi-runtime-declares-and-offers-no-subagent AT-FR-RT-12: POSITIVE qualified-pi-runtime-declares-no-subagent
    assert set(report["subagents"]["offered_tools"]) - {"propose"} <= set(t.adapter.declare()["tools"])  # AT-FR-RT-12: POSITIVE pi-run-offers-only-its-declared-tools
    assert eff == DECLARED and not dropped, (eff, dropped)  # AT-FR-RT-01: POSITIVE every-declared-capability-is-effective-after-the-suite
    assert report["adapter_digest"] != L.adapter_digest()       # made in a container: it says nothing about the microVM a paid run boots


def test_an_incomplete_composed_qualification_starts_no_run(mediated):  # noqa: F811
    """C1 (checkpoint 14), negative: when the composed probes fail (the hook was not asked, the cancel did not end
    the run, no model request observed), the report is incomplete and no run of the plane starts; a recovery
    relaunch leaves the run REQUESTED instead of raising."""
    t, p, agent, med = mediated
    rid, impl = to_implementation(p, budget=BUDGET)
    p.tick()
    run = p.proj("task", impl).data["current_run_id"]
    t.require_qualification = True
    t.qualify(policy_hook=lambda: (False, "hook not asked"), cancel_probe=lambda: (False, "run not cancelled"),
              offered_tools=lambda: [])
    assert t.qualification["complete"] is False
    assert t.qualification["subagents"]["problems"] == ["no model request of the probe run was observed"]
    with pytest.raises(PolicyDenied, match="incomplete"):  # AT-FR-RT-01: NEGATIVE incomplete-conformance-suite-starts-no-run
        t.launch_all(p.prj)
    assert t.launcher.relaunch_requested() == [] and p.state("execution_run", run) == "REQUESTED"
