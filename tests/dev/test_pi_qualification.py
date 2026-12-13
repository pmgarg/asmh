"""C1 / S1.6.3 (FR-RT-02, FR-RT-03, FR-RT-13; checkpoint 12): conformance qualification of the REAL Pi runtime image.
Every capability the Pi adapter declares is probed against the actual image, and each probe passes:

* egress_control, secret_isolation, fs_confinement, subprocess_containment: the sandbox probes in a container;
* cancel: a real run (its model asks for `sleep 120`) is started, cancelled with a 60 s deadline, and nothing of it
  is left running;
* tool_policy_hook: a real run whose write the control plane DENIES: the call was asked, did not run, and the model
  was told so;
* FR-RT-13: Pi declares no subagents, and the tools a real run offered its model are exactly the declared tools plus
  the proposal tools, so nothing can spawn one (a runtime that declares subagents stays without them: no
  inheritance probe exists yet).

The probe records are durable (PiTrial keeps them append-only on disk) and bound to the adapter digest and runtime
version; a version change makes them stale (effective_capabilities). The model here is the scripted double."""
from __future__ import annotations

import time

from asmh.adapters.api import ProbeLedger, effective_capabilities, run_suite, subagent_problems
from tests.dev.k1_support import Decider
from tests.dev.test_pi_adapter import Env, pi_image  # noqa: F401 (fixture)

DECLARED = {"cancel", "egress_control", "fs_confinement", "secret_isolation", "subprocess_containment",
            "tool_policy_hook"}


class AskedDecider(Decider):
    def __init__(self, **kw):
        super().__init__(**kw)
        self.asked = []

    def decide(self, run, request):
        self.asked.append((request["tool"], dict(request["params"])))
        return super().decide(run, request)


def test_every_declared_capability_of_the_real_pi_image_passes_its_probe(pi_image, tmp_path):  # noqa: F811
    (tmp_path / "c").mkdir()
    (tmp_path / "h").mkdir()
    cancel_env = Env(tmp_path / "c", [{"tools": [{"name": "shell", "input": {"command": "sleep 120"}}]},
                                      {"text": "done"}])
    hook_decider = AskedDecider(verdict="DENY")
    hook_env = Env(tmp_path / "h", [{"tools": [{"name": "write", "input": {"path": "hook.txt", "content": "x"}}]},
                                    {"text": "done"}], decider=hook_decider)

    def policy_hook():
        ack = hook_env.start()
        if ack["status"] != "STARTED":
            return False, f"start refused: {ack.get('reason')}"
        hook_env.wait()
        r = hook_env.model.tool_results()
        asked = [t for t, _ in hook_decider.asked]
        ok = asked == ["write_file"] and not (hook_env.ws / "hook.txt").exists() and bool(r) and "policy DENY" in r[0]
        return ok, f"asked={asked} ran={(hook_env.ws / 'hook.txt').exists()} told={bool(r) and 'policy DENY' in r[0]}"
    try:
        led = ProbeLedger()
        kept = []
        led.attach(lambda rec: kept.append(rec.as_dict()))
        req = cancel_env.start_request()
        t0 = time.monotonic()
        recs = run_suite(cancel_env.adapter, cancel_env.adapter, led, workdir=tmp_path, cancel_request=req,
                         alive=cancel_env.adapter.alive,
                         destroy=lambda rid: cancel_env.adapter.destroy(rid, reason="probe cleanup"),
                         policy_hook=policy_hook)
        got = {r.capability: (r.passed, r.detail) for r in recs}
        assert set(got) == DECLARED and all(ok for ok, _ in got.values()), got
        assert not cancel_env.adapter.alive(req["run_id"]) and time.monotonic() - t0 < 300
        assert [k["probe_id"] for k in kept] == [r.probe_id for r in recs]           # durable, in order
        decl = cancel_env.adapter.declare()
        eff, used, dropped = effective_capabilities(decl, led, cancel_env.clock())
        assert eff == DECLARED and not dropped and len(used) == len(DECLARED)
        # FR-RT-13: no subagents declared, and the real run offered its model nothing else
        offered = [t["name"] for t in hook_env.model.requests[0]["tools"]]
        assert subagent_problems(decl, offered) == [], offered
        assert subagent_problems({**decl, "subagents": {"supported": True, "inherit_policy": True}}, offered)
        assert subagent_problems(decl, offered + ["task"]) == ["the model was offered undeclared tools ['task']"]
    finally:
        cancel_env.close()
        hook_env.close()


def test_a_capability_without_its_probe_input_is_recorded_absent(pi_image, tmp_path):  # noqa: F811
    env = Env(tmp_path, [])
    try:
        led = ProbeLedger()
        recs = run_suite(env.adapter, env.adapter, led, workdir=tmp_path)
        got = {r.capability: r for r in recs}
        assert not got["cancel"].passed and not got["tool_policy_hook"].passed
        assert "NO_PROBE_IMPLEMENTED" in got["tool_policy_hook"].detail
        eff, _, dropped = effective_capabilities(env.adapter.declare(), led, env.clock())
        assert "cancel" not in eff and "tool_policy_hook" not in eff and set(dropped) >= {"cancel", "tool_policy_hook"}
    finally:
        env.close()
