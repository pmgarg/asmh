"""Checkpoint 17 review CP17-06: the exclusive production path of a registered trial (asmh/evals/production.py):
authorize_qualified_trial -> execution eligibility -> TrialRegister.start -> trial project -> Conductor (derived
authority recheck, protected-input sources, qualified microVM runtime) -> committed state -> frozen grader -> signed
execution record -> TrialRegister.finish, then the signed register head. Synthetic keys and synthetic grading only.

The conductor's own loop (rounds, limits, protected-input declaration, authority withdrawal) is tested in
test_trial_results.py, test_integration_flow.py and test_conductor_protected_inputs.py; here its round is a stand-in
so these tests can check the order of the path and what the execution record is built from."""
from __future__ import annotations

import threading
from types import SimpleNamespace

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, TRIAL_RUNNER, TransitionEngine, thaw
from asmh.evals import production as P
from asmh.evals import reviewers as R
from asmh.evals.conductor import KEPT_OUTCOMES, Conductor
from asmh.evals.results import EXECUTION_FORMAT, HEAD_FORMAT, verify_execution, verify_preregistration
from asmh.evals.runner import GRADING
from asmh.evals.trials import TrialRegister
from tests.dev.test_trial_results import (BATCH, CANDIDATE, CRITERIA, ENV, GRADER, HARNESS, MODEL_ID, SERVICE,
                                          ComposedPlane, _sign, authority, mechanisms, p, prereg,  # noqa: F401
                                          trust)
from tests.dev.test_vertical_slice_protocol import PROTECTED_ROOTS
from tests.dev.k5_fixtures import k5_project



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


_QA_REGISTER: list = []


def synthetic_qa_register(use="QUALIFIED", entries=1):
    """A QA signer register file OUTSIDE the checkout holding `entries` synthetic Ed25519 public keys (random bytes:
    no private key exists anywhere; never a real QA key), as the protected governance ref's copy would be fetched."""
    import base64
    import json
    import os
    import tempfile
    from pathlib import Path
    from asmh.verify.api import register_entry
    d = Path(tempfile.mkdtemp(prefix="test-qa-register-"))
    head = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
    es = [register_entry("ssh-ed25519 " + base64.b64encode(head + os.urandom(32)).decode(), f"qa-person-{i}",
                         use=use, registered_by="olivia", now="2026-12-19T00:00:00Z") for i in range(entries)]
    (d / "qa-signers.json").write_text(json.dumps({"format": "asmh-qa-signer-register/1", "entries": es}))
    return d / "qa-signers.json"


def qa_signers():
    """The runner's protected QA signer port over the synthetic register (one file per test session)."""
    if not _QA_REGISTER:
        from asmh.evals.deployment import ProtectedQaSigners
        _QA_REGISTER.append(ProtectedQaSigners(synthetic_qa_register(), checkout=P.__file__.rsplit("/asmh/", 1)[0]))
    return _QA_REGISTER[0]


class World:
    def __init__(self, p, *, grade=None, path=None):
        self.p = p
        self.record = prereg(p)
        self.pre = verify_preregistration(self.record, trust(), p)
        self.path = path
        self.reg = TrialRegister(BATCH, path, preregistration=self.pre)
        self.eng = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
        self.started = 0
        self.cp = ComposedPlane(engine=self.eng, store=self.eng.store,
                                model_inventory_problems=lambda: [],   # its gateways enforce the inventory
                                # cp22d Fpolicy-05: its data protection holds (composed for real and checked in
                                # tests/dev/test_cp22d_data_protection.py)
                                data_protection_problems=lambda: [],
                                # Fcore-02: the plane's C02.7 start-up recovery (ControlPlane.start, composed for real
                                # in tests/dev/test_cp22_full_core.py); it ran and left nothing to refuse
                                start=self._start, recovery_problems=lambda: [])
        self.runtime = Runtime()
        self.created, self.graded = [], []
        self._create_lock = threading.Lock()   # trials run at once (P2-10 test): one project id each
        self.candidate, self.env = dict(HARNESS), ENV
        self.roots = thaw(PROTECTED_ROOTS)        # the deployment's inventory, as its protected file holds it
        self.grade = grade or (lambda task, cand, suite: {"grader": GRADER, "suite_digest": suite["suite_digest"],
                                                          "task": task, "candidate": cand,
                                                          "criteria": {c: "PASS" for c in CRITERIA}})
        self.mechanisms = mechanisms(p, self.pre.slices, plane=self.cp)
        self.test_review = TestReviewPort()
        # checkpoint 23 pass 2 P2-RV-01 setup: the runner requires the person's signed requirement-review channel on its
        # own plane (composed for real in tests/dev/test_cp23_fix2_review.py); a stand-in that records its turns here
        self.requirement_review = RequirementReviewStandIn(self.cp)
        self.qa_signers = qa_signers()           # S1.18.1: the protected QA signer register (synthetic key)
        self.planes = []                          # (project, plane) the runner composed
        self.plane_of = self._plane
        self.runner = self._runner()

    def _start(self):
        self.started += 1

    def restart(self):
        """A new runner process: the register replayed from disk, the same plane (its committed state)."""
        self.reg = TrialRegister.load(BATCH, self.path, preregistration=self.pre)
        self.runner = self._runner()
        return self

    def _runner(self):
        review, quals = authority(self.p)
        p = self.p
        return P.QualifiedTrialRunner(
            cp=self.cp, runtime=self.runtime, register=self.reg, review=review, qualifications=quals,
            preregistration=self.pre, protocol_of=lambda: p, trust_of=trust,
            candidate_of=lambda: self.candidate, environment_digest_of=lambda: self.env,
            mechanism_of=lambda arm: self.mechanisms.get(arm),
            secret_paths_of=lambda: ["/srv/asmh/secrets/model-key", "/srv/asmh/broker"],
            create_project=self.create, protected_sources=lambda pid: {"stand-in": True},
            grader=self._grade, sign=lambda fmt, body: _sign(SERVICE, R.EVALUATION_SERVICE, fmt, body),
            service=SERVICE, costs_of=lambda pid: {"infra_usd": 0.25}, human_minutes_of=lambda pid: {
                "approval_review": 1.0, "fallback_qa": 0.0}, human=None, protected_roots_of=lambda: self.roots,
            test_review=self.test_review, verification_plane_of=lambda pid: self.plane_of(pid), max_rounds=3,
            requirement_review=self.requirement_review, qa_signers=self.qa_signers, wait=lambda s: None)

    def _plane(self, pid):
        plane = PlaneStandIn(pid, cp=self.cp, qa_signers=self.qa_signers)
        self.planes.append((pid, plane))
        return plane

    def _grade(self, task, cand, suite):
        self.graded.append((task, cand))
        return self.grade(task, cand, suite)
    _grade.grading = GRADING              # P0EV-01: the port says how it grades
    _grade.own_report = ()                # CR-0097: and that no test rests only on the candidate's own report

    def create(self, a, registration, budget):
        # the stand-in numbers projects in creation order; two trials creating at once took the same number (CI
        # 51660501873 and 1 in 43 local runs: one trial's create replayed the other's idempotency key -> Conflict)
        with self._create_lock:
            return self._create(a, registration, budget)

    def _create(self, a, registration, budget):
        pid = f"prj_{len(self.created):026d}"
        self.eng.create("project", pid, project_id=pid, actor=TRIAL_RUNNER, idempotency_key=pid,
                        data=k5_project(**{"owner": "olivia", "risk_class": "LOW", "budget": {"cost_usd": budget},
                              "evaluation": {"protocol_digest": a.protocol_digest, "trial_id": a.trial_id,
                                             "arm": a.arm, "registration": registration}}))
        self.created.append(pid)
        return pid


class _StandInEnvironment:
    def current_digest(self):
        return "sha256:" + "e" * 64


class PlaneStandIn:
    """Stands for D's VerificationPlane of one project (asmh.sched.integration.plane; composed for real in
    tests/dev/test_verification_plane.py and the trial harness): its workers record the projects they are run for;
    its product qualification (CP20-02, D's product_qualification composed on the plane's ports) is a marker the
    runner must bind into the qualification test review."""

    def __init__(self, pid, names=("verification", "system", "integration"), product=True, cp=None, qa_signers=None):
        self.project_id, self.names, self.ran = pid, names, []
        # S1.18.1: its product validation's QA signer port (the runner requires its own protected register's)
        self.product = SimpleNamespace(qa_signers=qa_signers)
        self.product_qualification = (lambda view, q: {"qualifying": False, "problems": ["stand-in"]}) \
            if product else None
        # checkpoint 23 Fverify-03 setup: a plane's currency readers are bound to its live environment and registered
        # on the control plane (as asmh.sched.integration.plane.verification_plane does); the runner checks both
        self.environment = _StandInEnvironment()
        self.versions = lambda pid_, d: None
        self.system_evidence = lambda view, pid_: []
        for fn in (self.versions, self.system_evidence):
            fn.environment_digest_of = self.environment.current_digest
        if self.product_qualification is not None:
            self.product_qualification.environment_digest_of = self.environment.current_digest
        if cp is not None:                    # the stand-in control plane has no register_currency: its registry
            if getattr(cp, "currency_ports", None) is None:
                cp.currency_ports = {}
            cp.currency_ports[pid] = (self.versions, self.system_evidence)

    def __setattr__(self, name, value):
        if name == "product_qualification" and callable(value) and "environment" in self.__dict__:
            value.environment_digest_of = self.environment.current_digest      # a test's own reader, same binding
        object.__setattr__(self, name, value)

    def workers(self):
        return {n: (lambda pid, n=n: self.ran.append((n, pid)) or []) for n in self.names}


class RequirementReviewStandIn:
    """Stands for asmh.evals.requirement_review.SignedRequirementReview bound to the runner's plane: records its turns."""

    def __init__(self, cp):
        self.cp, self.stepped = cp, []

    def step(self, pid):
        self.stepped.append(pid)
        return []


class TestReviewPort:
    """The CP19-05 qualification port as the runner composes it (the composed path itself is exercised end to end in
    tests/dev/test_cp19_qualification_test_review.py): records what it is asked."""
    __test__ = False

    def __init__(self, problems=()):
        self.inner, self.asked, self.stepped, self._problems = None, [], [], list(problems)
        self.bound = {}                       # project -> the product reader the runner bound for it (P2-10)

    def bind_product_qualification(self, pid, pq):
        self.bound[pid] = pq

    def step(self, pid):
        self.stepped.append(pid)
        return []

    def decide(self, a):
        self.asked.append(a)
        return self.inner.decide(a) if self.inner is not None else None

    def problems(self, pid):
        return list(self._problems)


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
    monkeypatch.setattr(Conductor, "_end", lambda self, rec, snap=None, decided_on=None: rec)
    import asmh.security.api as sec                # B's reader is tested in test_observed_controls.py
    monkeypatch.setattr(sec, "observed_controls", lambda engine, runs, **kw: {
        "controls": list(sec.OBSERVABLE_CONTROLS) if runs else [], "runs": {}})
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
            mechanism_of=w.mechanisms.get, secret_paths_of=list, create_project=w.create, protected_sources=dict,
            grader=w._grade, sign=lambda f, b: {}, service=SERVICE, costs_of=dict, human_minutes_of=dict, human=None,
            protected_roots_of=lambda: w.roots, test_review=w.test_review))


def test_the_batch_register_is_sealed_with_the_services_signed_head(p, conducted):
    w = World(p)
    for e in w.pre.inventory:
        if e["arm"].startswith("F"):              # comparison arms are not composed on this runner (CP18-03)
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
              mechanism_of=w.mechanisms.get, secret_paths_of=list, create_project=w.create, protected_sources=dict,
              grader=w._grade, sign=lambda f, b: {}, service=SERVICE, costs_of=dict, human_minutes_of=dict, human=None)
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


# ------------------------------------------------------------------------------ CP18-04 durable trial recovery
@pytest.fixture
def durable_end(monkeypatch):
    """The conductor's real end persists its final outcome in the limits record (as production does)."""
    def end(self, rec, snap=None, decided_on=None):
        lim = self._limits_record()
        if lim is not None and thaw(lim.data).get("outcome"):
            rec.outcome = thaw(lim.data)["outcome"]
        elif rec.outcome in KEPT_OUTCOMES:               # as the conductor: every outcome but a wait for a person is
            self._save(rec, outcome=rec.outcome)         # kept for a registered trial (CP19-06, cp22 Fe2e-01)
        return rec
    monkeypatch.setattr(Conductor, "_end", end)


class Crash(BaseException):
    """A process dying at a boundary (failure injection)."""


def _once(monkeypatch, target, name, after=None):
    """Make target.name raise Crash on its first call (after `after` ran, when given), then behave normally."""
    real = getattr(target, name)
    state = {"n": 0}

    def f(*a, **kw):
        state["n"] += 1
        if state["n"] == 1:
            if after is not None:
                after(*a, **kw)
            raise Crash(name)
        return real(*a, **kw)
    monkeypatch.setattr(target, name, f)
    return state


def _limits(w, pid):
    with w.eng.store.read() as u:
        r = u.projections.get("record:trial_limits", pid)
    return thaw(r.data) if r is not None else None


def _resume_ends_once(w, trial, before):
    """After a crash: a NEW runner process resumes the same registered trial to one signed execution, with the same
    registration, authorization and project; the register replays cleanly and the trial is finished exactly once."""
    w.restart()
    e = w.reg.entries[trial]
    assert (e.registration, e.authorization["digest"]) == before
    body = verify_execution(w.runner.run(trial), trust())
    assert w.reg.entries[trial].outcome == body["outcome"] and w.reg.entries[trial].registration == before[0]
    assert len(w.created) == 1 and body["project_id"] == w.created[0] and body["registration"] == before[0]
    with w.eng.store.read() as u:
        projects = [x for x in u.projections.list("project")]
    assert len(projects) == 1                                              # no hidden second project
    TrialRegister.load(BATCH, w.path, preregistration=w.pre)               # the register replays: one start, one finish
    return body


@pytest.mark.parametrize("boundary", ["start_committed_no_project", "project_created_no_conductor",
                                      "conductor_interrupted", "outcome_committed_no_execution",
                                      "execution_signed_no_finish"])
def test_a_trial_interrupted_at_any_boundary_resumes_as_the_same_trial(p, conducted, durable_end, monkeypatch,
                                                                       tmp_path, boundary):
    """CP18-04: a crash at each boundary between the register start and the register finish is recovered by the
    next runner from durable state: the same trial identity, authorization, budget and project, the conductor's
    committed counts continued (never reset), and a signed execution generated once and reused, never re-signed."""
    w = World(p, path=tmp_path / "register.jsonl")
    trial = _f(w)["trial_id"]
    import sys
    signed = []
    real_sign = _sign                                    # every runner (also after restart) signs through _sign
    monkeypatch.setattr(sys.modules[__name__], "_sign",
                        lambda *a: (signed.append(a[3]["completed_at"]) if a[2] == EXECUTION_FORMAT else None,
                                    real_sign(*a))[1])
    if boundary == "start_committed_no_project":
        _once(monkeypatch, w, "create")
        w.runner.create_project = w.create
    elif boundary == "project_created_no_conductor":
        _once(monkeypatch, Conductor, "run")
    elif boundary == "conductor_interrupted":
        _once(monkeypatch, Conductor, "round")
    elif boundary == "outcome_committed_no_execution":
        _once(monkeypatch, P.QualifiedTrialRunner, "_grade")
    else:
        _once(monkeypatch, TrialRegister, "finish")
    with pytest.raises(Crash):
        w.runner.run(trial)
    e = w.reg.entries[trial]
    before = (e.registration, e.authorization["digest"])
    assert e.outcome is None
    limits_before = _limits(w, w.created[0]) if w.created else None
    body = _resume_ends_once(w, trial, before)
    with w.eng.store.read() as u:
        budget = thaw(u.projections.get("project", w.created[0]).data)["budget"]["cost_usd"]
    assert budget == w.runner.budget_for(SimpleNamespace(arm="F", budget_usd=w.pre.budgets["F"]))
    lim = _limits(w, w.created[0])
    if limits_before:                                                      # counts continue, never reset
        assert lim["rounds"] >= limits_before["rounds"] and lim.get("interrupted", 0) >= \
            limits_before.get("interrupted", 0)
    if boundary == "conductor_interrupted":
        assert limits_before["rounds"] == 1 and lim["rounds"] == 2 and lim["interrupted"] == 1   # the lost round counts
    if boundary == "outcome_committed_no_execution":
        assert limits_before["outcome"] == lim["outcome"] == body["outcome"] and w.runtime.launches == 1   # no rerun
    if boundary == "execution_signed_no_finish":
        assert len(signed) == 1 and body["completed_at"] == signed[0]     # the committed record, not a new signing
        assert w.runtime.launches == 1
    else:
        assert len(signed) == 1


def test_a_finished_trial_and_a_sealed_register_are_never_run_or_sealed_again(p, conducted, durable_end, tmp_path):
    """CP18-04 boundary 6: a finished trial returns its execution (no rerun) and sealing is resumable, never
    repeated: the register keeps one head line."""
    w = World(p, path=tmp_path / "register.jsonl")
    for e in w.pre.inventory:
        if e["arm"].startswith("F"):              # comparison arms are not composed on this runner (CP18-03)
            w.runner.run(e["trial_id"])
    launches = w.runtime.launches
    w.restart()
    trial = _f(w)["trial_id"]
    assert verify_execution(w.runner.run(trial), trust())["trial_id"] == trial and w.runtime.launches == launches
    head = w.runner.seal()
    w.restart()
    assert w.runner.seal() == head and w.reg.sealed
    lines = (tmp_path / "register.jsonl").read_text().splitlines()
    assert sum('"seal"' in x for x in lines) == 1


def test_a_resume_under_withdrawn_authority_is_refused_and_the_trial_stays_open(p, conducted, durable_end, monkeypatch,
                                                                                tmp_path):
    """CP18-04: a resume must reproduce exactly the authorization the trial started under; if anything it rests on
    changed (here the review is revoked) nothing runs and the trial stays open, so its batch can never resolve
    around it (no silent discard, no rerun under other authority)."""
    from tests.dev.test_trial_results import _revoked
    w = World(p, path=tmp_path / "register.jsonl")
    trial = _f(w)["trial_id"]
    _once(monkeypatch, Conductor, "run")
    with pytest.raises(Crash):
        w.runner.run(trial)
    w.restart()
    w.runner.trust_of = lambda: _revoked("Prateek", R.OWNER_APPROVER)
    with pytest.raises(PolicyDenied):
        w.runner.run(trial)
    assert w.reg.entries[trial].outcome is None and w.runtime.launches == 0 and w.reg.open_trials() == [trial]


def test_concurrent_starts_of_one_trial_run_it_once(p, conducted, durable_end, monkeypatch, tmp_path):
    """CP18-04: two runners of the same trial at once (threads of one process, and a second process's register
    replayed from the same file) never both start, create or launch it: one runs, the other is refused."""
    import threading
    w = World(p, path=tmp_path / "register.jsonl")
    trial = _f(w)["trial_id"]
    gate, go = threading.Event(), threading.Event()
    real = Runtime.launch_all

    def slow(self, pid):
        gate.set()
        go.wait(10)
        return real(self, pid)
    monkeypatch.setattr(Runtime, "launch_all", slow)
    out = {}
    t = threading.Thread(target=lambda: out.update(first=w.runner.run(trial)))
    t.start()
    assert gate.wait(10)
    with pytest.raises(PolicyDenied, match="being run by another runner"):
        w.runner.run(trial)                                       # same process
    import copy
    other = copy.copy(w)                                          # another process on the same register file and plane
    other.created = []
    other.restart()
    with pytest.raises(PolicyDenied, match="another runner"):
        other.runner.run(trial)
    go.set()
    t.join(10)
    assert verify_execution(out["first"], trust())["trial_id"] == trial
    assert w.runtime.launches == 1 and len(w.created) == 1 and other.created == []


def test_a_second_process_cannot_append_to_a_register_it_has_not_replayed(p, tmp_path):
    """CP18-04: the file-backed register appends only on the head it replayed; a stale second writer gets Conflict
    (it must reload), so two processes never both start a trial or interleave lines."""
    from asmh.core.api import Conflict
    from tests.dev.test_trial_results import authorization
    pre = verify_preregistration(prereg(p), trust(), p)
    path = tmp_path / "register.jsonl"
    a = TrialRegister(BATCH, path, preregistration=pre)
    b = TrialRegister.load(BATCH, path, preregistration=pre)
    e1, e2 = pre.inventory[0], pre.inventory[1]
    a.start(e1["trial_id"], arm=e1["arm"], task=e1["task"], index=e1["index"], authorization=authorization(p, pre, e1))
    with pytest.raises(Conflict, match="another writer"):
        b.start(e1["trial_id"], arm=e1["arm"], task=e1["task"], index=e1["index"],
                authorization=authorization(p, pre, e1))
    with pytest.raises(Conflict, match="another writer"):
        b.start(e2["trial_id"], arm=e2["arm"], task=e2["task"], index=e2["index"],
                authorization=authorization(p, pre, e2))
    b = TrialRegister.load(BATCH, path, preregistration=pre)        # reloaded, it sees the start and goes on
    assert list(b.entries) == [e1["trial_id"]]


# ------------------------------------------------------------------------------ CP18-03 arm mechanism
def _arm(w, arm):
    return next(e for e in w.pre.inventory if e["arm"] == arm)


def test_a_full_asmh_execution_cannot_be_relabelled_as_a_baseline_or_another_configuration(p, conducted):
    """CP18-03: the configuration identity is derived from the composed mechanism. Running ASMH under a comparison
    arm's id, or under a configuration digest that is not the composed mechanism's identity, is refused before the
    start line; the comparison arms' own mechanisms are not composed on this runner, so their trials are refused."""
    from asmh.evals.arms import ArmMechanism
    from asmh.evals.arm_runner import MICROVM_SESSION_GAP
    from asmh.evals.production import ARM_TRIAL_PATH_GAP
    w = World(p)
    with pytest.raises(PolicyDenied, match="comparison arm") as refused:
        w.runner.run(_arm(w, "A")["trial_id"])
    # checkpoint 21: the session identity exists (B's arm sessions); what is still missing is named precisely
    assert refused.value.extensions["issues"] == [MICROVM_SESSION_GAP, ARM_TRIAL_PATH_GAP]
    assert w.reg.entries == {} and w.runtime.launches == 0
    # F's trial on a mechanism of another kind or settings: refused, nothing started
    f = w.mechanisms["F"]
    for m in (ArmMechanism("STANDALONE", w.cp, dict(f.settings), f.applies),
              ArmMechanism(f.kind, w.cp, {**f.settings, "planning": "minimal fixed plan"}, f.applies),
              ArmMechanism(f.kind, ComposedPlane(engine=w.eng, store=w.eng.store), dict(f.settings), f.applies)):
        w.mechanisms["F"] = m
        with pytest.raises(PolicyDenied, match="not eligible") as x:
            w.runner.run(_f(w)["trial_id"])
        assert any("CP18-03" in str(i) for i in x.value.extensions["issues"]), x.value.extensions["issues"]
        assert w.reg.entries == {} and w.runtime.launches == 0
    w.mechanisms["F"] = f
    assert verify_execution(w.runner.run(_f(w)["trial_id"]), trust())["arm"] == "F"


def test_an_ablation_the_composed_mechanism_does_not_apply_is_refused(p, conducted):
    """CP18-03: F-minus is F with its registered difference APPLIED; a mechanism that carries the setting but does
    not act on it is no ablation, and its trial never starts."""
    from asmh.evals.arms import ArmMechanism
    w = World(p)
    ab = next(a for a in w.mechanisms if a.startswith("F-"))
    m = w.mechanisms[ab]
    w.mechanisms[ab] = ArmMechanism(m.kind, m.composed, dict(m.settings), frozenset())
    with pytest.raises(PolicyDenied, match="not eligible") as x:
        w.runner.run(_arm(w, ab)["trial_id"])
    assert any("does not apply the registered difference" in str(i) for i in x.value.extensions["issues"])


def test_a_mechanism_changed_during_the_trial_withdraws_its_authority(p, conducted, monkeypatch):
    """CP18-03: the mechanism is re-read at every round; swapped mid-trial the trial ends AUTHORITY_WITHDRAWN."""
    from asmh.evals.arms import ArmMechanism
    w = World(p)
    real = Runtime.launch_all
    f = w.mechanisms["F"]

    def launch(self, pid):
        real(self, pid)
        w.mechanisms["F"] = ArmMechanism(f.kind, f.composed, {**f.settings, "context_strategy": "none"}, f.applies)
        return []
    monkeypatch.setattr(Runtime, "launch_all", launch)
    monkeypatch.setattr(Conductor, "completion_snapshot", lambda self: None)
    body = verify_execution(w.runner.run(_f(w)["trial_id"]), trust())
    assert body["outcome"] == "AUTHORITY_WITHDRAWN" and w.runtime.launches == 1


def test_the_signed_controls_are_the_observed_ones_not_the_configured_ones(p, conducted, monkeypatch):
    """CP18-03: the execution signs the mandatory controls B's reader observed enforced for every agent run; a
    control not observed is missing from the record (the resolver then refuses it as not in force)."""
    import asmh.security.api as sec
    seen = {}
    monkeypatch.setattr(sec, "observed_controls", lambda engine, runs, **kw: (
        seen.update(runs=runs, **kw), {"controls": ["policy_floor", "sandbox"], "runs": {}})[1])
    w = World(p)
    body = verify_execution(w.runner.run(_f(w)["trial_id"]), trust())
    assert body["controls"] == ["policy_floor", "sandbox"] and seen["runs"] == ["run_1"]
    assert sorted(seen["protected_roots"]) == sorted(r["path"] for r in PROTECTED_ROOTS["roots"])
    assert seen["secret_paths"] == ["/srv/asmh/secrets/model-key", "/srv/asmh/broker"]


# ------------------------------------------------------------------ checkpoint 19 review CP19-06: waiting for a person
@pytest.fixture
def waiting(monkeypatch, conducted):
    """The conductor's rounds move nothing until a person has answered (`state["answered"]`); with nobody answering
    it ends AWAITING_HUMAN at once (human_wait_s 0)."""
    state = {"answered": False, "rounds": 0, "worked": 0}

    def round_(self, rec):
        state["rounds"] += 1
        if state["answered"]:
            state["worked"] += 1
            self.launcher.launch_all(self.project_id)
            return 1
        return 0
    monkeypatch.setattr(Conductor, "round", round_)
    monkeypatch.setattr(Conductor, "live_runs", lambda self: [])
    monkeypatch.setattr(Conductor, "pending_retries", lambda self: False)
    monkeypatch.setattr(Conductor, "no_progress_reason", lambda self, rec: "AWAITING_HUMAN")
    monkeypatch.setattr(Conductor, "pending_human", lambda self: [{"approval": "apr_source_review", "role": "owner"}])
    monkeypatch.setattr(Conductor, "completion_snapshot",
                        lambda self: {"event": {"seq": 1}, "facts": {}} if state["worked"] else None)
    return state


def test_a_trial_waiting_for_a_person_stays_open_and_a_new_runner_finishes_it_once_answered(
        p, waiting, durable_end, tmp_path):
    """CP19-06: AWAITING_HUMAN is not finalised: no execution is signed, the register keeps the trial open, the
    budget and limits stay committed. A NEW runner process (register replayed from disk) resumes the same trial
    after the person answered and finishes it exactly once with its counts continued."""
    w = World(p, path=tmp_path / "register.jsonl")
    w.runner.conductor_kw["human_wait_s"] = 0.0
    trial = _f(w)["trial_id"]
    out = w.runner.run(trial)
    assert out["status"] == "WAITING" and out["outcome"] == "AWAITING_HUMAN" and out["pending_human"], out
    e = w.reg.entries[trial]
    assert e.outcome is None and e.execution is None                       # open: not finished, nothing signed
    lim = _limits(w, w.created[0])
    assert lim["outcome"] is None and lim["rounds"] >= 1, lim              # not a final outcome: resumable
    assert w.runtime.launches == 0 and not w.graded
    # still nobody: a second call keeps it waiting (still one project, nothing signed)
    assert w.runner.run(trial)["status"] == "WAITING" and len(w.created) == 1
    before = (e.registration, e.authorization["digest"])
    rounds_before = _limits(w, w.created[0])["rounds"]
    waiting["answered"] = True                                             # the person answered, later
    w.restart()
    w.runner.conductor_kw["human_wait_s"] = 0.0
    body = verify_execution(w.runner.run(trial), trust())
    e = w.reg.entries[trial]
    assert (e.registration, e.authorization["digest"]) == before and e.outcome == body["outcome"]
    assert len(w.created) == 1 and body["project_id"] == w.created[0]
    assert _limits(w, w.created[0])["rounds"] > rounds_before               # counts continued, never reset
    assert verify_execution(w.runner.run(trial), trust()) == body          # finished: returned, never run again
    TrialRegister.load(BATCH, w.path, preregistration=w.pre)


def test_a_waiting_trial_past_its_committed_wall_limit_is_finished_not_kept_open(p, waiting, durable_end, tmp_path,
                                                                                monkeypatch):
    """Negative: waiting never extends a trial. Once its committed deadline has passed, the next run ends it
    WALL_LIMIT (final) and signs it as such; the person's late answer cannot revive it."""
    w = World(p, path=tmp_path / "register.jsonl")
    w.runner.conductor_kw["human_wait_s"] = 0.0
    trial = _f(w)["trial_id"]
    assert w.runner.run(trial)["status"] == "WAITING"
    monkeypatch.setattr(Conductor, "past_deadline", lambda self: True)
    body = verify_execution(w.runner.run(trial), trust())
    assert body["outcome"] == "WALL_LIMIT" and w.reg.entries[trial].outcome == "WALL_LIMIT"
    waiting["answered"] = True                                             # too late: the trial is over
    assert verify_execution(w.runner.run(trial), trust()) == body
    assert w.runtime.launches == 0


def test_a_registered_trial_cannot_run_without_the_human_test_review_qualification_path(p):
    """CP19-05: the runner refuses to be composed without the qualification path (fail closed), and composes it as
    the conductor's human port, worker and completion gate."""
    w = World(p)
    w.test_review = None
    with pytest.raises(PolicyDenied, match="test-review qualification path"):
        w._runner()
    w.test_review = object()
    with pytest.raises(PolicyDenied, match="test-review qualification path"):
        w._runner()
    w.test_review = TestReviewPort()
    w.test_review.bind_product_qualification = None       # P2-10: it must bind each project's own plane reader
    with pytest.raises(PolicyDenied, match="test-review qualification path"):
        w._runner()


def test_the_runner_composes_the_qualification_port_as_human_worker_and_gate(p, conducted, monkeypatch):
    w = World(p)
    seen = {}
    real = Conductor.__init__

    def capture(self, cp, pid, **kw):
        seen.update(kw)
        real(self, cp, pid, **kw)
    monkeypatch.setattr(Conductor, "__init__", capture)
    w.runner.run(_f(w)["trial_id"])
    assert seen["human"] is w.test_review and w.test_review.inner is None      # the runner's own human: none here
    assert seen["workers"]["qualification test review"] == w.test_review.step
    # checkpoint 23 fix wave Fcold-04: the gate is the runner's own, the test review's problems PLUS the signed
    # requirement review re-verification (a DEVELOPMENT review never qualifies); the test review's problems still gate
    assert seen["qualification"] == w.runner._qualification
    monkeypatch.setattr(w.test_review, "problems", lambda pid: ["test review open"])
    gate = seen["qualification"](w.planes[0][0])
    assert "test review open" in gate and any("requirement review" in x or "stakeholder map" in x for x in gate)
    # CP20-02: the review's product is the one D's product_qualification reads on the trial's own plane
    pid, plane = w.planes[0]
    assert w.test_review.bound == {pid: plane.product_qualification}


def test_the_trial_verifies_and_merges_on_the_production_plane_composed_for_its_own_project(p, conducted,
                                                                                           monkeypatch):
    """CP19-07 (S1.9.1/S1.17.1/S1.18.1/S1.18.4): the runner composes D's verification plane for the trial project it
    created, and the plane's verification, system and integration workers are the conductor's workers."""
    w = World(p)
    seen = {}
    real = Conductor.__init__

    def capture(self, cp, pid, **kw):
        seen.update(kw)
        real(self, cp, pid, **kw)
    monkeypatch.setattr(Conductor, "__init__", capture)
    w.runner.run(_f(w)["trial_id"])
    assert [pid for pid, _ in w.planes] == w.created                      # composed once, for the trial's project
    pid, plane = w.planes[0]
    for name in P.PLANE_WORKERS:
        seen["workers"][name](pid)
    assert sorted(n for n, _ in plane.ran) == sorted(P.PLANE_WORKERS) and {q for _, q in plane.ran} == {pid}


def test_concurrent_trials_on_their_own_planes_are_each_qualified_on_their_own_planes_product(p, conducted,
                                                                                            monkeypatch, tmp_path):
    """Cold review P2-10: one runner and ONE qualification test review (the real QualificationTestReview) serve two
    trials running at the same time, each on the verification plane composed for its own project. Each project's
    product is read on its own plane's product qualification, during both runs and after them; the plane composed
    last never answers for the other project (before: one shared attribute, so it did)."""
    import threading
    from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
    from asmh.evals.test_review_packet import QualificationTestReview
    w = World(p)
    trials = [e["trial_id"] for e in w.pre.inventory if e["arm"] == "F"]       # two of F's registered trials
    assert len(trials) >= 2, trials
    w.cp.protected_store_of = lambda pid: None
    review = QualificationTestReview(w.cp, tmp_path / "reviews", ReviewerTrust(ReviewerRegister([])),
                                     criterion_of=lambda pid, c: None, log=lambda m: None)
    w.test_review = review
    w.runner = w._runner()

    def plane(pid):                      # each project's plane: its product reader names the plane it belongs to
        pl = PlaneStandIn(pid, cp=w.cp, qa_signers=w.qa_signers)
        pl.product_qualification = lambda view, q, mine=pid: {"plane": mine, "asked": q, "qualifying": False,
                                                              "problems": [f"read on the plane of {mine}"]}
        w.planes.append((pid, pl))
        return pl
    w.plane_of = plane
    both_in, seen, errors = threading.Barrier(2, timeout=30), {}, []

    def launch_all(self, pid):           # both trials are inside their conductor round at once
        both_in.wait()
        seen[pid] = review.product(pid)
        both_in.wait()
        seen[pid, "after the other bound"] = review.product(pid)
        return []
    monkeypatch.setattr(Runtime, "launch_all", launch_all)
    # each project completes after its own round (the fixture's single round count is for one trial at a time)
    monkeypatch.setattr(Conductor, "completion_snapshot", lambda self: {"event": {"seq": 1}, "facts": {}}
                        if (self.project_id, "after the other bound") in seen else None)

    def run(t):
        try:
            w.runner.run(t)
        except Exception as e:           # noqa: BLE001 - reported below
            errors.append(e)
    threads = [threading.Thread(target=run, args=(t,)) for t in trials[:2]]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert not errors, errors
    assert len(w.created) == 2 and sorted(pid for pid, _ in w.planes) == sorted(w.created)
    for pid in w.created:
        assert seen[pid]["plane"] == pid and seen[pid]["asked"] == pid
        assert seen[pid, "after the other bound"]["plane"] == pid
        assert review.product(pid)["plane"] == pid                      # after both runs too
    assert review.product("prj_never_composed") is None                 # an unbound project: fail closed


@pytest.mark.parametrize("bad, why", [
    (lambda pid: None, "not that project's"),
    (lambda pid: PlaneStandIn("prj_other"), "not that project's"),
    (lambda pid: PlaneStandIn(pid, names=("verification", "system")), "lacks workers \\['integration'\\]"),
    (lambda pid: PlaneStandIn(pid, product=False, qa_signers=qa_signers()), "composes no product qualification"),
    # checkpoint 24 round 4 (S1.18.1): product validation without the runner's protected QA register (none, or another
    # register object: a caller's or the checkout's copy)
    (lambda pid: PlaneStandIn(pid), "does not verify QA attestations against the protected QA signer register"),
    (lambda pid: PlaneStandIn(pid, qa_signers=__import__("asmh.evals.deployment", fromlist=["x"]).ProtectedQaSigners(
        _QA_REGISTER[0].path, checkout=None)), "does not verify QA attestations"),
])
def test_a_trial_without_its_own_complete_verification_plane_launches_nothing(p, conducted, bad, why):
    """Negative: a plane of another project, or one without merges composed, never runs a trial; nothing launches."""
    w = World(p)
    w.plane_of = bad
    with pytest.raises(PolicyDenied, match=why):
        w.runner.run(_f(w)["trial_id"])
    assert w.runtime.launches == 0 and w.reg.entries[_f(w)["trial_id"]].outcome is None


def test_the_runner_cannot_be_composed_without_the_plane_or_with_stand_in_verification_workers(p):
    """Negative: no plane port, or a caller's own verification/system/integration worker, is refused at composition."""
    w = World(p)
    with pytest.raises(PolicyDenied, match="verification plane"):
        P.QualifiedTrialRunner(**{**_kw(w), "verification_plane_of": None})
    for name in sorted(P.PLANE_WORKERS):
        with pytest.raises(PolicyDenied, match="belong to the trial's verification plane"):
            P.QualifiedTrialRunner(**_kw(w), workers={name: lambda pid: []})


def _kw(w):
    review, quals = authority(w.p)
    return dict(cp=w.cp, runtime=w.runtime, register=w.reg, review=review, qualifications=quals,
                preregistration=w.pre, protocol_of=lambda: w.p, trust_of=trust, candidate_of=dict,
                environment_digest_of=str, mechanism_of=w.mechanisms.get, secret_paths_of=list,
                create_project=w.create, protected_sources=dict, grader=w._grade, sign=lambda f, b: {},
                service=SERVICE, costs_of=dict, human_minutes_of=dict, human=None,
                protected_roots_of=lambda: w.roots, test_review=w.test_review,
                verification_plane_of=lambda pid: PlaneStandIn(pid, cp=w.cp, qa_signers=w.qa_signers),
                requirement_review=w.requirement_review, qa_signers=w.qa_signers)


@pytest.mark.parametrize("gaps", [
    ["a model gateway is composed without the model inventory gate (S1.17.3, FR-POL-12)"],
    ["a model inventory is composed without the supplier register (S1.17.5)"],
    None,                                                           # a plane that cannot say: not composed
])
def test_a_trial_on_a_model_path_without_the_inventory_gate_never_starts(p, conducted, gaps):
    """CP19-07 (S1.17.3/S1.17.5), negative: a qualified trial on a plane whose model gateways do not enforce the model
    inventory and supplier register is refused before its start line: no project, no launch."""
    w = World(p)
    if gaps is None:
        del w.cp.model_inventory_problems
    else:
        w.cp.model_inventory_problems = lambda: list(gaps)
    with pytest.raises(PolicyDenied, match="S1.17"):
        w.runner.run(_f(w)["trial_id"])
    assert w.reg.entries == {} and w.created == [] and w.runtime.launches == 0


@pytest.mark.parametrize("says", [None, "IN_PROCESS/1"])
def test_a_trial_does_not_start_on_a_grader_that_does_not_name_the_separated_method(p, conducted, says):
    """P0EV-01, owner decision 31: the grader port is composed later, so it must say that it grades out of the candidate's reach."""
    w = World(p)

    def port(*a):
        return w._grade(*a)
    if says:
        port.grading = says
    w.runner.grader = port
    with pytest.raises(PolicyDenied, match="names the method"):
        w.runner.run(_f(w)["trial_id"])
    assert w.runtime.launches == 0 and not w.graded and not w.created and not w.reg.entries.get(_f(w)["trial_id"])
