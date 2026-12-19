"""Checkpoint 24 (S1.4.1 open integration CP18-03; FR-POL-01/02/03): the mandatory controls a registered trial's
execution record signs are derived by the PRODUCTION runner (asmh.evals.production.QualifiedTrialRunner.run ->
_observed_controls -> asmh.security.api.observed_controls) from the committed records the enforcing components wrote
during the trial's own agent runs, on a durable SQLite store, with NO stub of the reader: B's PolicyEngine decisions
(policy.decided with their enforcement block, from a signed bundle activated over the durable high water in the same
store) and the sandbox manager's microVM isolation records (IsolationRecorder). The conductor's round and the
committed-state reader of everything else (trial_state) stay the stand-ins of test_production_runner.py; the agent
runs, their decisions and their isolation records are real.

Trust anchors: the controls are read from the plane's hash-chained event log (policy.decided events, the bundle
activation records written by EngineBundleHighWater, the isolation records written by IsolationRecorder as the
sandbox manager). The protected-root and secret-location inventories come from the deployment (the runner's
protected_roots_of / secret_paths_of), never from the run. Probes: ABSENT (a run with no decision: policy_floor not
signed), ALTERED WITH ITS METADATA (a forged policy.decided event carrying a well-formed enforcement block but a bundle
never activated: not enforcement), ALTERNATE PATH (one fully enforced run does not cover another run of the same trial).
EMPTY (no runs) and OLDER COPY (a bundle below the high water) are covered by test_observed_controls.py /
test_policy_high_water.py on the same reader."""
from __future__ import annotations

import pytest

from asmh.core.api import EventDraft, SqliteStateStore, TransitionEngine, new_id
from asmh.evals import production as P
from asmh.evals.results import verify_execution
from asmh.policy.api import EngineBundleHighWater, PolicyBundleRegistry, PolicyEngine
import asmh.security.api as sec
from asmh.security.api import OBSERVABLE_CONTROLS, IsolationRecorder
from tests.dev.policy_fixtures import PRJ, action_input, copy_base, set_meta, sign
from tests.dev.test_observed_controls import exited
from tests.dev.test_production_runner import World, _f, conducted  # noqa: F401 (fixture)
from tests.dev.test_trial_results import p, trust  # noqa: F401 (fixture)
from tests.dev.test_trial_results import CANDIDATE, MODEL_ID
from tests.dev.k5_fixtures import k5_run, k5_task

REAL_OBSERVED = sec.observed_controls
ACT = {"id": "asmh-run-manager", "kind": "service"}
OPS = PRJ                                    # the control plane's own project (bundle high water)


class Trial:
    """The runner's World on a durable SQLite store, with B's real policy engine over a signed bundle activated on
    that store; the runtime's launch starts real agent runs whose decisions and isolation records are committed."""

    def __init__(self, p, tmp_path, policy_keys, policy_trust, runs):
        self.w = World(p)
        self.w.eng = TransitionEngine(SqliteStateStore(tmp_path / "state.sqlite"), guards={}, effects={})
        self.w.cp.engine, self.w.cp.store = self.w.eng, self.w.eng.store
        b = copy_base(tmp_path / "bundle")
        set_meta(b, serial=1, version="1.0.0-cp24.1")
        sign(b, policy_keys)
        self.reg = PolicyBundleRegistry(policy_trust, high_water=EngineBundleHighWater(self.w.eng, project_id=OPS))
        self.reg.load(b)
        self.pol = PolicyEngine(self.reg, self.w.eng.store)
        self.plan, self.runs, self.exposed = runs, [], {}
        self.w.runtime.launch_all = self.launch_all

    def launch_all(self, pid):
        """The agent runs of the trial project: each in a microVM recorded by the sandbox manager, each tool call
        decided by B's policy engine (logged before the answer)."""
        self.w.runtime.launches += 1
        for spec in self.plan:
            tid, rid = new_id("tsk"), new_id("run")
            self.w.eng.create("task", tid, project_id=pid, actor=ACT, idempotency_key=f"t:{tid}",
                              data=k5_task(**{"role": "builder", "project_id": pid}))
            self.w.eng.create("execution_run", rid, project_id=pid, actor=ACT, idempotency_key=f"r:{rid}",
                              data=k5_run(tid, **{"task_id": tid, "project_id": pid}))
            exposed = spec.get("exposed", [f"/srv/runs/{rid}/workspace", f"/srv/runs/{rid}/sock"])
            rec = IsolationRecorder(self.w.eng)
            rec.write(rid, {**exited(exposed), "status": "BOOTING"})
            rec.write(rid, exited(exposed))
            for target, params in spec.get("calls", [("read_file", {"path": "src/a.py"})]):
                inp = action_input("tool.call", target, params)
                inp["subject"].update(run_id=rid, task_id=tid)
                inp["project"]["id"] = pid
                self.pol.decide(inp)
            if spec.get("forged"):
                forged = {"decision_id": new_id("pol"), "decision": "ALLOW", "reasons": ["x"], "run_id": rid,
                          "bundle_digest": "sha256:" + "e" * 64, "action_type": "tool.call",
                          "enforcement": {"stage": "pdp", "deny_floor": "passed", "pdp": True}}
                with self.w.eng.store.transaction() as u:
                    u.events.append(EventDraft(project_id=pid, type="policy.decided", subject_type="policy_decision",
                                               subject_id=forged["decision_id"], actor=ACT, payload=forged,
                                               correlation_id=rid, idempotency_key=forged["decision_id"]))
            self.runs.append(rid)
            self.exposed[rid] = exposed
        return []

    def run(self, monkeypatch):
        monkeypatch.setattr(sec, "observed_controls", REAL_OBSERVED)       # the conducted fixture's stub, undone
        monkeypatch.setattr(P, "trial_state", lambda cp, pid, **kw: {
            "candidate": CANDIDATE, "isolation": ["MICROVM"],
            "model_provenance": {r: "PROVIDER" for r in self.runs}, "model_ids": {r: MODEL_ID for r in self.runs},
            "provider_usd": 0.4, "recovered_usd": 0.0, "verification_history": {"digest": "sha256:" + "9" * 64},
            "exposure": {r: [x for x in self.exposed[r] if x.startswith("/srv/runs/")] for r in self.runs},
            "qa_manifest": {"use": "QUALIFIED", "key": "SHA256:synthetic-qa"}})
        self.digest = self.reg.active()[0].digest
        try:
            return verify_execution(self.w.runner.run(_f(self.w)["trial_id"]), trust())
        finally:
            self.reg.close()


def _decided(t):
    return [e.payload for e in t.w.eng.store.iter_events() if e.type == "policy.decided"]


def test_at_fr_pol_01_signed_controls_are_observed_from_the_trials_own_real_run_records(
        p, conducted, monkeypatch, tmp_path, policy_keys, policy_trust):  # noqa: F811
    """Proves AT-FR-POL-01 on the production runner (a decision-log entry before each agent action, read back from the
    durable log): two agent runs whose tool calls B's policy engine decided (one ALLOW at the PDP, one DENY at the
    floor) inside microVMs the sandbox manager recorded; the signed execution record lists exactly the four mandatory
    controls, derived by the real observed_controls from those committed records."""
    t = Trial(p, tmp_path, policy_keys, policy_trust, runs=[
        {}, {"calls": [("read_file", {"path": "src/a.py"}), ("shell", {"argv": ["cat", "/home/u/.ssh/id_rsa"]})]}])
    body = t.run(monkeypatch)
    assert len(t.runs) == 2 and body["outcome"] == "DONE"
    logged = _decided(t)
    assert sorted(d["run_id"] for d in logged) == sorted([t.runs[0], t.runs[1], t.runs[1]])
    assert [d["decision"] for d in logged if d["run_id"] == t.runs[1]] == ["ALLOW", "DENY"]
    assert {d["enforcement"]["stage"] for d in logged} == {"pdp", "floor"}
    assert body["controls"] == list(OBSERVABLE_CONTROLS) == sorted(OBSERVABLE_CONTROLS)
    direct = REAL_OBSERVED(t.w.eng, t.runs, protected_roots=[r["path"] for r in t.w.roots["roots"]],
                           secret_paths=["/srv/asmh/secrets/model-key", "/srv/asmh/broker"])
    assert direct["controls"] == body["controls"]
    assert direct["runs"][t.runs[0]]["policy_floor"]["evidence"]["bundle_digests"] == [t.digest]


@pytest.mark.parametrize("spec, missing", [
    ({"calls": []}, {"policy_floor"}),                                   # ABSENT: the run's actions were never decided
    ({"calls": [], "forged": True}, {"policy_floor"}),                   # ALTERED with its metadata: never-activated bundle
])
def test_a_control_not_observed_in_the_runs_records_is_not_signed(p, conducted, monkeypatch, tmp_path, policy_keys,
                                                                  policy_trust, spec, missing):  # noqa: F811
    """Proves AT-FR-POL-01 (negative): a run of the trial without a logged decision, or with only a forged decision
    record, loses policy_floor in the signed record. The other run of the same trial is fully enforced: one run is
    enough to lose it. (A run whose microVM exposed a protected root is refused before signing by the runner's own
    exposure check, CP17-03; the reader's loss of protected_tests/secret_isolation is test_observed_controls.py.)"""
    t = Trial(p, tmp_path, policy_keys, policy_trust, runs=[{}, spec])
    body = t.run(monkeypatch)
    assert set(OBSERVABLE_CONTROLS) - set(body["controls"]) == missing, body["controls"]
