"""Checkpoint 17 review CP17-06: the exclusive production path of a registered trial (asmh/evals/production.py):
authorize_qualified_trial -> execution eligibility -> TrialRegister.start -> trial project -> Conductor (derived
authority recheck, protected-input sources, qualified microVM runtime) -> committed state -> frozen grader -> signed
execution record -> TrialRegister.finish, then the signed register head. Synthetic keys and synthetic grading only.

The conductor's own loop (rounds, limits, protected-input declaration, authority withdrawal) is tested in
test_trial_results.py, test_integration_flow.py and test_conductor_protected_inputs.py; here its round is a stand-in
so these tests can check the order of the path and what the execution record is built from."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, TRIAL_RUNNER, TransitionEngine, thaw
from asmh.evals import production as P
from asmh.evals import reviewers as R
from asmh.evals.conductor import Conductor
from asmh.evals.results import EXECUTION_FORMAT, HEAD_FORMAT, verify_execution, verify_preregistration
from asmh.evals.trials import TrialRegister
from tests.dev.test_trial_results import (BATCH, CANDIDATE, CRITERIA, ENV, GRADER, HARNESS, MODEL_ID, SERVICE,
                                          _sign, authority, p, prereg, trust)  # noqa: F401 (p: fixture)



class Adapter:
    isolation = "microvm"

    def declare(self):
        return {"adapter": {"digest": "sha256:" + "ad" * 32}, "runtime": {"name": "microvm:asmh-pi-runtime:dev"}}


class Runtime:
    """Stands for the evaluation PiTrial (microVM runtime, composed qualification); launch_all is where spend starts."""
    evaluation, require_qualification = True, True

    def __init__(self):
        self.adapter, self.problem, self.launches = Adapter(), None, 0

    def qualification_problem(self):
        return self.problem

    def launch_all(self, pid):
        self.launches += 1
        return []


class World:
    def __init__(self, p, *, grade=None):
        self.p = p
        self.record = prereg(p)
        self.pre = verify_preregistration(self.record, trust(), p)
        self.reg = TrialRegister(BATCH, preregistration=self.pre)
        self.eng = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
        self.cp = SimpleNamespace(engine=self.eng, store=self.eng.store)
        self.runtime = Runtime()
        self.created, self.graded = [], []
        self.candidate, self.env = dict(HARNESS), ENV
        review, quals = authority(p)
        self.grade = grade or (lambda task, cand, suite: {"grader": GRADER, "suite_digest": suite["suite_digest"],
                                                          "task": task, "candidate": cand,
                                                          "criteria": {c: "PASS" for c in CRITERIA}})
        self.runner = P.QualifiedTrialRunner(
            cp=self.cp, runtime=self.runtime, register=self.reg, review=review, qualifications=quals,
            preregistration=self.pre, protocol_of=lambda: p, trust_of=trust,
            candidate_of=lambda: self.candidate, environment_digest_of=lambda: self.env,
            config_digest_of=lambda arm: self.pre.arm_configurations[arm]["config_digest"],
            create_project=self.create, protected_sources=lambda pid: {"stand-in": True},
            grader=self._grade, sign=lambda fmt, body: _sign(SERVICE, R.EVALUATION_SERVICE, fmt, body),
            service=SERVICE, costs_of=lambda pid: {"infra_usd": 0.25}, human_minutes_of=lambda pid: {
                "approval_review": 1.0, "fallback_qa": 0.0}, human=None, max_rounds=3, wait=lambda s: None)

    def _grade(self, task, cand, suite):
        self.graded.append((task, cand))
        return self.grade(task, cand, suite)

    def create(self, a, registration, budget):
        pid = f"prj_{len(self.created):026d}"
        self.eng.create("project", pid, project_id=pid, actor=TRIAL_RUNNER, idempotency_key=pid,
                        data={"owner": "olivia", "risk_class": "LOW", "budget": {"cost_usd": budget},
                              "evaluation": {"protocol_digest": a.protocol_digest, "trial_id": a.trial_id,
                                             "arm": a.arm, "registration": registration}})
        self.created.append(pid)
        return pid


@pytest.fixture
def conducted(monkeypatch):
    """The conductor's round launches once and the project completes; its committed state is the verified product."""
    state = {"rounds": 0}

    def round_(self, rec):
        state["rounds"] += 1
        self.launcher.launch_all(self.project_id)
        return 1
    monkeypatch.setattr(Conductor, "_declare_protected_inputs", lambda self: None)
    monkeypatch.setattr(Conductor, "round", round_)
    monkeypatch.setattr(Conductor, "_project_state", lambda self: "VERIFICATION")
    monkeypatch.setattr(Conductor, "completion_snapshot",
                        lambda self: None if state["rounds"] == 0 else {"event": {"seq": 1}, "facts": {}})
    monkeypatch.setattr(Conductor, "snapshot_within_limits", lambda self, rec, snap: True)
    monkeypatch.setattr(Conductor, "_end", lambda self, rec, snap=None: rec)
    monkeypatch.setattr(P, "trial_state", lambda cp, pid, **kw: {
        "candidate": CANDIDATE, "isolation": ["MICROVM"], "model_provenance": {"run_1": "PROVIDER"},
        "model_ids": {"run_1": MODEL_ID}, "provider_usd": 0.4, "recovered_usd": 0.0,
        "verification_history": {"digest": "sha256:" + "9" * 64},
        "exposure": {"run_1": ["/srv/runs/run_1/workspace", "/srv/runs/run_1/sock"]}})
    return state


def _f(w):
    return next(e for e in w.pre.inventory if e["arm"] == "F")


def test_a_registered_trial_runs_along_the_production_path_to_its_signed_execution_record(p, conducted):
    w = World(p)
    e = _f(w)
    record = w.runner.run(e["trial_id"])
    body = verify_execution(record, trust())
    assert record["format"] == EXECUTION_FORMAT and body["service"] == SERVICE
    assert w.reg.entries[e["trial_id"]].outcome == "DONE" and w.runtime.launches == 1
    assert (body["trial_id"], body["arm"], body["project_id"]) == (e["trial_id"], "F", w.created[0])
    assert body["harness_candidate"] == HARNESS and body["environment_digest"] == ENV
    assert body["config_digest"] == w.pre.arm_configurations["F"]["config_digest"]
    assert body["isolation"] == "MICROVM" and body["model"] == "PROVIDER" and body["model_id"] == MODEL_ID
    assert body["grading"]["candidate"] == CANDIDATE and w.graded == [(e["task"], CANDIDATE)]
    assert body["usage"]["model_usd"] == 0.4
    with w.eng.store.read() as u:
        budget = thaw(u.projections.get("project", w.created[0]).data)["budget"]["cost_usd"]
    assert 0 < budget <= w.pre.budgets["F"]


@pytest.mark.parametrize("change, why", [
    (lambda w: setattr(w.runtime, "problem", "the composed qualification is older than 7 days"), "qualified microVM"),
    (lambda w: setattr(w.runtime.adapter, "isolation", "container"), "qualified microVM"),
    (lambda w: setattr(w, "candidate", {"commit": "f0" * 20, "tree": "e1" * 20}), "authorised candidate"),
    (lambda w: setattr(w, "env", "sha256:" + "4" * 64), "execution environment"),
])
def test_an_ineligible_execution_is_refused_before_its_register_start_line(p, conducted, change, why):
    """Eligibility is established BEFORE the start line: an unqualified runtime, another candidate or environment
    starts nothing, creates no project and launches nothing."""
    w = World(p)
    change(w)
    with pytest.raises(PolicyDenied, match="not eligible") as x:
        w.runner.run(_f(w)["trial_id"])
    assert any(why in str(i) for i in x.value.extensions["issues"]), x.value.extensions["issues"]
    assert w.reg.entries == {} and w.created == [] and w.runtime.launches == 0


def test_a_qualification_lost_during_the_trial_withdraws_its_authority(p, conducted, monkeypatch):
    """The same eligibility is rechecked at every round from the runtime: lost mid-trial, the trial ends
    AUTHORITY_WITHDRAWN (never a result) with no further launch."""
    w = World(p)
    real = Runtime.launch_all

    def launch(self, pid):
        real(self, pid)
        self.problem = "the qualification is for another adapter or runtime version"
        return []
    monkeypatch.setattr(Runtime, "launch_all", launch)
    monkeypatch.setattr(Conductor, "completion_snapshot", lambda self: None)
    body = verify_execution(w.runner.run(_f(w)["trial_id"]), trust())
    assert body["outcome"] == "AUTHORITY_WITHDRAWN" and w.runtime.launches == 1


def test_only_the_authorised_frozen_graders_result_for_the_verified_product_is_signed(p, conducted):
    w = World(p, grade=lambda task, cand, suite: {"grader": GRADER, "suite_digest": suite["suite_digest"],
                                                  "task": task, "candidate": "f" * 40,
                                                  "criteria": {c: "PASS" for c in CRITERIA}})
    with pytest.raises(PolicyDenied, match="frozen grader"):
        w.runner.run(_f(w)["trial_id"])
    assert w.reg.entries[_f(w)["trial_id"]].outcome is None          # never finished with a forged grading


def test_a_registered_trial_without_protected_sources_spends_nothing(p, conducted):
    w = World(p)
    w.runner.protected_sources = lambda pid: None
    with pytest.raises(PolicyDenied, match="no protected-input sources"):
        w.runner.run(_f(w)["trial_id"])
    assert w.runtime.launches == 0


def test_the_runner_refuses_a_runtime_that_is_not_an_evaluation_runtime(p):
    w = World(p)
    rt = Runtime()
    rt.evaluation = False
    with pytest.raises(PolicyDenied, match="evaluation runtime"):
        P.QualifiedTrialRunner(**dict(
            cp=w.cp, runtime=rt, register=w.reg, review=None, qualifications={}, preregistration=w.pre,
            protocol_of=lambda: p, trust_of=trust, candidate_of=dict, environment_digest_of=str,
            config_digest_of=str, create_project=w.create, protected_sources=dict, grader=w._grade,
            sign=lambda f, b: {}, service=SERVICE, costs_of=dict, human_minutes_of=dict, human=None))


def test_the_batch_register_is_sealed_with_the_services_signed_head(p, conducted):
    w = World(p)
    for e in w.pre.inventory:
        w.runner.run(e["trial_id"])
    head = w.runner.seal()
    assert head["format"] == HEAD_FORMAT and w.reg.sealed


def test_a_run_that_reached_a_protected_root_gets_no_signed_execution(p, conducted, monkeypatch):
    """CP17-03 item 5, post-execution: an agent run whose recorded host exposure reaches the evaluator's protected
    store (or lacks its exposure record) leaves the trial without a signed execution: never a result."""
    w = World(p)
    w.runner.protected_roots = ["/srv/evaluator/variants"]
    assert verify_execution(w.runner.run(_f(w)["trial_id"]), trust())          # exposure outside the store: signed
    for exposure in ({"run_1": ["/srv/evaluator"]}, {"run_1": None}):
        w2 = World(p)
        w2.runner.protected_roots = ["/srv/evaluator/variants"]
        st = P.trial_state(None, None)
        monkeypatch.setattr(P, "trial_state", lambda cp, pid, _st={**st, "exposure": exposure}, **kw: _st)
        with pytest.raises(PolicyDenied, match="protected root"):
            w2.runner.run(_f(w2)["trial_id"])
        assert w2.reg.entries[_f(w2)["trial_id"]].outcome is None
