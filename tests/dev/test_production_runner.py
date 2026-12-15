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
from tests.dev.test_vertical_slice_protocol import PROTECTED_ROOTS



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
        self.roots = thaw(PROTECTED_ROOTS)        # the deployment's inventory, as its protected file holds it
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
                "approval_review": 1.0, "fallback_qa": 0.0}, human=None, protected_roots_of=lambda: self.roots,
            max_rounds=3, wait=lambda s: None)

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
        "exposure": {"run_1": ["/srv/runs/run_1/workspace", "/srv/runs/run_1/sock"]},
        "qa_manifest": {"use": "QUALIFIED", "key": "SHA256:synthetic-qa"}})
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
            sign=lambda f, b: {}, service=SERVICE, costs_of=dict, human_minutes_of=dict, human=None,
            protected_roots_of=lambda: w.roots))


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
    assert verify_execution(w.runner.run(_f(w)["trial_id"]), trust())          # exposure outside every root: signed
    # CP18-05: every root of the inventory counts, not only the hidden-variant store
    for exposure in ({"run_1": ["/srv/asmh-eval"]}, {"run_1": ["/srv/asmh-eval/qa-reference/slice-1"]},
                     {"run_1": ["/srv/asmh-eval/grader"]}, {"run_1": None}):
        w2 = World(p)
        st = P.trial_state(None, None)
        monkeypatch.setattr(P, "trial_state", lambda cp, pid, _st={**st, "exposure": exposure}, **kw: _st)
        with pytest.raises(PolicyDenied, match="protected root"):
            w2.runner.run(_f(w2)["trial_id"])
        assert w2.reg.entries[_f(w2)["trial_id"]].outcome is None


def _roots(**paths):
    inv = thaw(PROTECTED_ROOTS)
    inv["roots"] = [{"purpose": r["purpose"], "path": paths.get(r["purpose"], r["path"])} for r in inv["roots"]
                    if paths.get(r["purpose"], r["path"]) is not None]
    return inv


@pytest.mark.parametrize("roots", [
    None,                                                           # no inventory file at all
    {"format": "asmh-protected-roots/1", "roots": []},              # empty
    _roots(qa_reference=None),                                      # partial: a purpose missing
    _roots(grader_material="/srv/elsewhere/grader"),                # substituted root
    _roots(protected_tests="relative/tests"),                       # not an absolute root
])
def test_a_missing_partial_or_substituted_protected_root_inventory_is_refused_before_the_start_line(p, conducted, roots):
    """CP18-05: the protected-root inventory comes from the deployment and must be exactly the one the slice
    qualification's store probe covered; otherwise nothing starts, nothing is created and nothing launches."""
    w = World(p)
    w.roots = roots
    with pytest.raises(PolicyDenied, match="not eligible") as x:
        w.runner.run(_f(w)["trial_id"])
    assert any("protected-root inventory" in str(i) for i in x.value.extensions["issues"]), x.value.extensions
    assert w.reg.entries == {} and w.created == [] and w.runtime.launches == 0


def test_the_runner_cannot_be_composed_without_the_deployments_protected_root_inventory(p):
    """CP18-05: a caller cannot omit the protected roots and still produce qualified execution evidence."""
    w = World(p)
    kw = dict(cp=w.cp, runtime=w.runtime, register=w.reg, review=None, qualifications={}, preregistration=w.pre,
              protocol_of=lambda: p, trust_of=trust, candidate_of=dict, environment_digest_of=str,
              config_digest_of=str, create_project=w.create, protected_sources=dict, grader=w._grade,
              sign=lambda f, b: {}, service=SERVICE, costs_of=dict, human_minutes_of=dict, human=None)
    with pytest.raises(TypeError):
        P.QualifiedTrialRunner(**kw)
    with pytest.raises(PolicyDenied, match="protected-root inventory"):
        P.QualifiedTrialRunner(**kw, protected_roots_of=None)


def test_a_protected_root_inventory_changed_during_the_trial_gets_no_signed_execution(p, conducted, monkeypatch):
    """CP18-05: the inventory is re-read at every protected boundary; substituted while the trial ran, the trial
    ends without a signed execution (it is never a result)."""
    w = World(p)
    real = Runtime.launch_all

    def launch(self, pid):
        real(self, pid)
        w.roots = _roots(evaluator_store="/srv/other/variants")
        return []
    monkeypatch.setattr(Runtime, "launch_all", launch)
    try:
        body = verify_execution(w.runner.run(_f(w)["trial_id"]), trust())
    except PolicyDenied as x:
        assert "protected-root inventory" in str(x.detail)
        assert w.reg.entries[_f(w)["trial_id"]].outcome is None
    else:
        assert body["outcome"] == "AUTHORITY_WITHDRAWN"         # the round recheck caught it first


@pytest.mark.parametrize("stage", ["DISCOVERY", "REQUIREMENTS", "DESIGN", "IMPLEMENTATION"])
def test_a_trial_that_stops_before_any_verified_product_is_signed_as_unsuccessful(p, conducted, monkeypatch, stage):
    """CP18-06: the arm's engineering stops in `stage` with no verified product: the runner signs an unsuccessful
    trial (not an infrastructure failure) with no product commit, every hidden criterion FAIL from the frozen
    grader, and the trial's spend; a grader that passes anything for no product is refused before signing."""
    st = P.trial_state(None, None)
    monkeypatch.setattr(P, "trial_state", lambda cp, pid, _st={**st, "candidate": None}, **kw: _st)
    monkeypatch.setattr(Conductor, "_project_state", lambda self: stage)
    monkeypatch.setattr(Conductor, "completion_snapshot", lambda self: None)
    w = World(p, grade=lambda task, cand, suite: {"grader": GRADER, "suite_digest": suite["suite_digest"],
                                                  "task": task, "candidate": cand,
                                                  "criteria": dict.fromkeys(CRITERIA, "FAIL")})
    body = verify_execution(w.runner.run(_f(w)["trial_id"]), trust())
    assert body["outcome"] != "DONE" and body["infrastructure_failure"] is False
    assert body["grading"]["candidate"] is None and set(body["grading"]["criteria"].values()) == {"FAIL"}
    assert body["usage"]["model_usd"] == 0.4 and w.graded == [(_f(w)["task"], None)]
    w2 = World(p, grade=lambda task, cand, suite: {"grader": GRADER, "suite_digest": suite["suite_digest"],
                                                   "task": task, "candidate": cand,
                                                   "criteria": {c: "PASS" for c in CRITERIA}})
    with pytest.raises(PolicyDenied, match="passes no hidden criterion"):
        w2.runner.run(_f(w2)["trial_id"])
    assert w2.reg.entries[_f(w2)["trial_id"]].outcome is None


@pytest.mark.parametrize("use", ["DEVELOPMENT", "UNSIGNED"])
def test_the_runner_never_signs_a_trial_whose_qa_manifest_is_synthetic_or_unsigned(p, conducted, monkeypatch, use):
    """Owner point 8: the production path signs no execution on a DEVELOPMENT (synthetic QA key) or unsigned
    runtime manifest; the trial stays unfinished and never becomes a result."""
    st = P.trial_state(None, None)
    monkeypatch.setattr(P, "trial_state", lambda cp, pid, _st={**st, "qa_manifest": {"use": use}}, **kw: _st)
    w = World(p)
    with pytest.raises(PolicyDenied, match="QUALIFIED QA key"):
        w.runner.run(_f(w)["trial_id"])
    assert w.reg.entries[_f(w)["trial_id"]].outcome is None
