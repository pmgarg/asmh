"""Checkpoint 22 full review, area e2e (composition root, production runner, lifecycle): regression tests for
Fe2e-01..05. Each test failed on the unfixed code (078be72) for the reason stated in its docstring."""
import pytest

from asmh.core.api import TRIAL_RUNNER
from asmh.evals import production as P
from asmh.evals.conductor import Conductor, _head_event
from asmh.evals.results import verify_execution
from tests.dev.test_production_runner import World, Crash, _f, _limits, _once, conducted  # noqa: F401
from tests.dev.test_trial_results import p, trust  # noqa: F401
from tests.dev.test_integration_flow import evidence, store  # noqa: F401
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_cp19_qualification_test_review import owner  # noqa: F401
from tests.dev.test_verify_service import needs_grader


# ------------------------------------------------------------------------------------------------------ Fe2e-01
REAL_END = Conductor._end


def _scripted(monkeypatch, world, why):
    monkeypatch.setattr(Conductor, "_end", REAL_END)       # the conductor's own end (the fixture stubs it)
    def round_(self, rec):
        if world["moves"]:                         # after the restart something would move: agents would launch
            world["launch_rounds"] += 1
            self.launcher.launch_all(self.project_id)
            return 1
        return 0                                   # first process: nothing moves -> `why`
    monkeypatch.setattr(Conductor, "round", round_)
    monkeypatch.setattr(Conductor, "live_runs", lambda self: [])
    monkeypatch.setattr(Conductor, "pending_retries", lambda self: [])
    monkeypatch.setattr(Conductor, "pending_human", lambda self: [])
    monkeypatch.setattr(Conductor, "blockers", lambda self: [])
    monkeypatch.setattr(Conductor, "no_progress_reason", lambda self, rec: why)
    monkeypatch.setattr(Conductor, "completion_snapshot",
                        lambda self: {"event": _head_event(self.cp.store, self.project_id), "facts": {}}
                        if world["launch_rounds"] else None)


@pytest.mark.parametrize("why", ["STALLED", "BUDGET_EXHAUSTED", "INFRASTRUCTURE_FAILURE"])
def test_fe2e01_a_non_waiting_outcome_is_kept_across_a_crash_before_signing(p, conducted, monkeypatch, tmp_path,
                                                                            why):
    """Fe2e-01 (CP18-04): a registered trial whose conductor ended STALLED / BUDGET_EXHAUSTED /
    INFRASTRUCTURE_FAILURE and whose runner died before the execution record was signed resumes with THAT outcome
    kept: no further round, no agent launch, the same outcome signed. Pre-fix: the limits record outcome stayed None
    (`assert lim1["outcome"] == why` failed: None != 'STALLED') and the resume played round 2, launched agents and
    signed DONE."""
    world = {"moves": False, "launch_rounds": 0}
    _scripted(monkeypatch, world, why)
    w = World(p, path=tmp_path / "register.jsonl")
    trial = _f(w)["trial_id"]
    _once(monkeypatch, P.QualifiedTrialRunner, "_observed_controls")   # the runner dies before signing
    with pytest.raises(Crash):
        w.runner.run(trial)
    lim1 = _limits(w, w.created[0])
    assert lim1["outcome"] == why                                # the outcome is committed with the trial's limits

    world["moves"] = True                                        # whatever would move now must not run
    w.restart()
    body = verify_execution(w.runner.run(trial), trust())
    lim2 = _limits(w, w.created[0])
    assert body["outcome"] == why
    assert w.runtime.launches == 0 and world["launch_rounds"] == 0
    assert lim2["rounds"] == lim1["rounds"] and lim2["outcome"] == why


def test_fe2e01_a_kept_outcome_is_decided_again_when_the_project_moved_meanwhile(p, conducted, monkeypatch, tmp_path):
    """Fe2e-01: the kept non-waiting outcome is bound (in its write's transaction) to the project's head event when
    it was decided: an event committed in between refuses it and the conductor looks again (here: DONE). Pre-fix the
    STALLED outcome was never written with a binding (`world["refused"] == 1` failed: 0)."""
    world = {"moves": False, "launch_rounds": 0, "refused": 0}
    _scripted(monkeypatch, world, "STALLED")
    real_save = Conductor._save

    def save(self, rec, *, then=None, **extra):
        if extra.get("outcome") == "STALLED" and then is not None and not world["refused"]:
            # another writer commits a project event between the decision and the outcome's write
            self.cp.engine.put_record("note", self.project_id, {"moved": True}, project_id=self.project_id,
                                      actor=dict(TRIAL_RUNNER), idempotency_key=f"note:{self.project_id}")
            world["refused"] += 1
            world["moves"] = True
        return real_save(self, rec, then=then, **extra)
    monkeypatch.setattr(Conductor, "_save", save)
    w = World(p, path=tmp_path / "register.jsonl")
    body = verify_execution(w.runner.run(_f(w)["trial_id"]), trust())
    assert world["refused"] == 1
    assert body["outcome"] == "DONE" and _limits(w, w.created[0])["outcome"] == "DONE"


# ------------------------------------------------------------------------------------------------------ Fe2e-03
class _NoJobs:
    @staticmethod
    def run_due():
        return {}


def _conductor_of(platform):
    from asmh.evals.conductor import Conductor as C
    return C(platform.cp, platform.prj, human=object(), jobs=_NoJobs(), wait=lambda s: None)


@pytest.mark.parametrize("store", ["memory", "sqlite"], indirect=True)
def test_fe2e03_a_task_failed_at_the_lease_expiry_limit_is_an_infrastructure_failure(store):  # noqa: F811
    """Fe2e-03 (LLD C03.3: above the infra limit T10 fails the task "with class INFRASTRUCTURE"): the composed reaper
    records the class on the task in the transaction before R14 + T10 (so T10's ESCALATION binds it), and the trial
    conductor classifies the stall INFRASTRUCTURE_FAILURE, not AWAITING_HUMAN on that escalation. Pre-fix:
    `last_failure_class == "INFRASTRUCTURE"` failed (None) and the conductor said AWAITING_HUMAN."""
    from datetime import timedelta
    from asmh.evals.conductor import TrialRecord
    from asmh.sched.leases import EXPIRY_LIMIT
    from tests.dev.test_integration_flow import Platform, run_task, to_implementation
    p = Platform(store)
    _, impl = to_implementation(p)
    for n in range(EXPIRY_LIMIT + 1):
        p.tick()
        run_task(p, impl)
        p.clock.at += timedelta(seconds=p.cp.lease_ttl + 1)
        assert impl in p.cp.leases.reap(p.prj)
        if n < EXPIRY_LIMIT:
            assert p.proj("task", impl).data.get("last_failure_class") is None     # a restart is not a failure
            p.clock.at += timedelta(hours=1)
    t = p.proj("task", impl)
    assert t.state == "FAILED_TERMINAL"
    assert t.data.get("last_failure_class") == "INFRASTRUCTURE"
    assert dict(t.data.get("last_failure") or {}).get("source") == "lease_expiry"
    c = _conductor_of(p)
    assert c.no_progress_reason(TrialRecord(p.prj)) == "INFRASTRUCTURE_FAILURE"
    # the escalation T10 opened is bound to the task as failed (its binding includes the recorded class): current
    # (SW3-06: the setup's never started tasks reach the same limit and have an escalation of their own)
    with p.store.read() as u:
        subjects = [u.projections.get("approval", x["approval"]).data["subject"]["id"] for x in c.pending_human()]
    assert {x.get("kind") for x in c.pending_human()} == {"ESCALATION"} and subjects.count(impl) == 1


@pytest.mark.parametrize("store", ["memory"], indirect=True)
def test_fe2e03_an_environment_diagnosis_is_an_infrastructure_failure_of_the_trial(store):  # noqa: F811
    """Fe2e-03: D's failure route sends an ENVIRONMENT diagnosis to T10 INFRA_LIMIT (LLD C03.5: ENVIRONMENT counts
    toward the infra limit) with last_failure_class ENVIRONMENT; the conductor classifies it as an infrastructure
    failure. Pre-fix: `== "INFRASTRUCTURE_FAILURE"` failed ('STALLED')."""
    from asmh.evals.conductor import TrialRecord
    from tests.dev.test_integration_flow import RUNTIME, SVC, Platform, run_task, to_implementation
    p = Platform(store)
    _, impl = to_implementation(p)
    t = p.proj("task", impl)
    p.eng.record_data("task", impl, {"last_failure_class": "ENVIRONMENT"}, expected_version=t.version,
                      project_id=p.prj, actor=SVC, note="diagnosed ENVIRONMENT")
    assert _conductor_of(p).no_progress_reason(TrialRecord(p.prj)) != "INFRASTRUCTURE_FAILURE"      # E2E-08: the task is still workable
    p.tick()
    run_task(p, impl)
    p.fire("task", impl, "T10", RUNTIME, guard_inputs={"failure_class": "INFRA_LIMIT"})
    assert _conductor_of(p).no_progress_reason(TrialRecord(p.prj)) == "INFRASTRUCTURE_FAILURE"


# ------------------------------------------------------------------------------------------------------ Fe2e-04
def test_fe2e04_an_executor_outage_in_a_worker_turn_ends_the_registered_trial_as_infrastructure_failure(
        p, conducted, monkeypatch, tmp_path):
    """Fe2e-04 on the production runner: a plane worker whose isolated executor is unavailable (D's
    ExecutorUnavailable, not an AsmhError) is recorded as an infrastructure error of the round; nothing else moves,
    so the registered trial ends INFRASTRUCTURE_FAILURE, kept and signed (infrastructure_failure, no grading).
    Pre-fix: `w.runner.run(trial)` raised ExecutorUnavailable out of Conductor.run() (no outcome, trial open)."""
    from asmh.evals.conductor import TrialRecord  # noqa: F401
    from asmh.verify.api import ExecutorUnavailable

    def down(pid):
        raise ExecutorUnavailable("docker: Cannot connect to the Docker daemon (simulated outage)")

    def round_(self, rec):
        self._turn(rec, "verification", lambda: down(self.project_id), serialized=False)
        return 0
    monkeypatch.setattr(Conductor, "round", round_)
    monkeypatch.setattr(Conductor, "_end", REAL_END)
    monkeypatch.setattr(Conductor, "completion_snapshot", lambda self: None)
    w = World(p, path=tmp_path / "register.jsonl")
    trial = _f(w)["trial_id"]
    body = verify_execution(w.runner.run(trial), trust())
    assert body["outcome"] == "INFRASTRUCTURE_FAILURE" and body["infrastructure_failure"] is True
    assert body.get("grading") is None and not w.graded
    assert _limits(w, w.created[0])["outcome"] == "INFRASTRUCTURE_FAILURE"


@pytest.mark.parametrize("store", ["sqlite"], indirect=True)
def test_fe2e04_the_composed_verification_executor_outage_is_classified_not_raised(store, evidence, base_registry,
                                                                                    tmp_path, monkeypatch):  # noqa: F811
    """Fe2e-04 on the composed plane (D's VerificationController, real DockerExecutor class with `build` down): the
    conductor records the outage as an infrastructure error of the verification turn and the trial ends
    INFRASTRUCTURE_FAILURE with its outcome; no false result. Pre-fix: trial() raised ExecutorUnavailable."""
    from asmh.verify import service as S
    from tests.dev.test_integration_flow import trial
    calls = []

    def down(self, *a, **kw):
        calls.append(1)
        raise S.ExecutorUnavailable("docker: Cannot connect to the Docker daemon (simulated outage)")
    monkeypatch.setattr(S.DockerExecutor, "build", down)
    _, rec, _, _ = trial(store, evidence=evidence, rounds=200, work=tmp_path / "w", merges=True,
                         policy_registry=base_registry, conductor_opts={"human_wait_s": 0.0, "durable_limits": True})
    assert calls
    assert rec.outcome == "INFRASTRUCTURE_FAILURE", (rec.outcome, rec.errors[-3:])
    assert any(e.get("infrastructure") and e["actor"] == "verification" and "ExecutorUnavailable" in e["error"]
               for e in rec.errors)


# ------------------------------------------------------------------------------------------------------ Fe2e-05
def _web_saas_project(profile_ids=("web-saas",)):
    from asmh.core.api import InMemoryStateStore
    from tests.dev import test_integration_flow as IF
    p = IF.Platform(InMemoryStateStore())                      # profiles_of not passed (as every trial composition)
    IF.to_requirements(p)
    with p.eng.store.read() as u:
        v = u.projections.get("project", p.prj).version
    p.eng.record_data("project", p.prj, {"profile_ids": list(profile_ids)}, expected_version=v, project_id=p.prj,
                      actor=IF.SVC, note="project created with its profiles (K4 ProjectCreate.profile_ids)")
    return p


def test_fe2e05_the_plane_reads_the_projects_committed_profiles_by_default():
    """Fe2e-05 (FR-VR-28 / S1.17.4, K6 project.profile): with no profiles_of port, the composed plane reads the
    project's committed profile_ids: a web-saas SPEC submit is refused without a current reviewed threat model, and
    the K6 decision context states the profile. Pre-fix: K6 project.profile was [] (`assert [] == ['web-saas']`) and
    the submit went through (PROPOSED, the probe's observation)."""
    from asmh.core.api import PolicyDenied, ReadView
    from tests.dev.test_threat_model_composed import _draft, _submit
    p = _web_saas_project()
    with p.eng.store.read() as u:
        assert p.cp._project_decision_part(ReadView(u), p.prj)["project"]["profile"] == ["web-saas"]
    rid = _draft(p)
    with pytest.raises(PolicyDenied, match="threat model"):
        _submit(p, rid, "s1")
    assert p.state("requirement", rid) == "DRAFT"


def test_fe2e05_a_project_with_no_profile_adds_nothing_and_a_malformed_one_is_refused():
    """Fe2e-05: an empty committed profile list is no profile (the SPEC is proposed as before); a profile list that
    is not a list of profile ids is an unknown profile, refused (fail closed) rather than read as none. Pre-fix: no
    reader of the committed profiles existed (ImportError of committed_profiles); every list was ignored."""
    from asmh.core.api import PolicyDenied, ReadView
    from tests.dev.test_threat_model_composed import _draft, _submit
    p = _web_saas_project(profile_ids=())
    assert _submit(p, _draft(p), "s1") == "PROPOSED"
    from asmh.sched.proposals import committed_profiles
    assert committed_profiles({"profile_ids": ["Web-SaaS"]}) == ("Web-SaaS",)
    assert committed_profiles({}) == ()
    for bad in ("web-saas", [1], [None], {"web-saas": True}):
        with pytest.raises(PolicyDenied, match="profile"):
            committed_profiles({"profile_ids": bad})
    with p.eng.store.read() as u:
        assert p.cp._project_decision_part(ReadView(u), p.prj)["project"]["profile"] == []


# ------------------------------------------------------------------------------------------------------ Fe2e-02
@needs_grader
@pytest.mark.parametrize("store", ["sqlite"], indirect=True)
def test_fe2e02_the_qualification_packet_on_the_persistent_store_keeps_the_lock_order(store, evidence, base_registry,
                                                                                      tmp_path, owner):  # noqa: F811
    """Fe2e-02 (N4-06 lock order plane -> state store -> protected store): test_cp19_qualification_test_review's
    trial on D's PERSISTENT protected store (the deployment's, protected_root) with the suite's debug lock-order
    checker on. The packet's evidence check is decided before the store call: no violation, the packet is built and
    the trial waits for the person's TEST_REVIEW (AWAITING_HUMAN). Pre-fix: two LockOrderViolations were recorded
    (`assert not violations` failed) and the trial ended STALLED with no TEST_REVIEW requested."""
    from asmh.evals.source_review import reviewer_principals
    from asmh.evals.test_review_packet import QualificationTestReview
    from tests.dev.test_cp19_qualification_test_review import WAIT, _qualification_approvals
    from tests.dev.test_integration_flow import trial
    _, trust = owner

    def test_review(p, inner):
        return QualificationTestReview(p.cp, tmp_path / "reviews", trust, criterion_of=p.cp._criterion, inner=inner,
                                       log=lambda m: None)
    test_review.principals = reviewer_principals(trust)
    p, rec, _, _ = trial(store, evidence=evidence, rounds=300, work=tmp_path / "w", merges=True,
                         policy_registry=base_registry, conductor_opts=WAIT, test_review=test_review, persistent=True)
    assert getattr(p.cp, "_persistent_stores", None), "the persistent protected store is composed"
    assert not list(p.cp.mutations.violations)
    assert rec.outcome == "AWAITING_HUMAN", (rec.outcome, rec.blockers[-3:], rec.errors[-3:])
    assert _qualification_approvals(p, "REQUESTED")
