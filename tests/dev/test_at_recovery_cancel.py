"""Checkpoint 24 round 2: frozen acceptance tests of S1.2 / S1.6 / S1.9 that no test proved clause by clause on the
composed control plane (design/baseline/09-acceptance-tests.md): AT-FR-SM-04 (failure injection, recovery routing per
the LLD C03.5 table, attempt limit), AT-FR-SM-07 (each dependency type, approvals and waivers with real binds through
the fan-out) and AT-FR-RT-06 (cancel within the timeout on the real runtime; the timeout path destroys the sandbox).

Trust anchors (owner rule): the routing reads only committed state the controller wrote (the run's ACCEPTED K1 result,
the controller's ``last_failure``, the persisted DiagnosisBook); the injected failure is the runtime's own K1 result,
posted with the run's own token through the composed B2 endpoints."""
from __future__ import annotations

import pytest

from asmh.adapters.api import run_result_of
from asmh.core.api import Command, InMemoryStateStore, SqliteStateStore, thaw
from asmh.sched.task_effects import MAX_ATTEMPTS
from asmh.verify.api import FailureFacts
from tests.dev import test_runflow as R
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import OWNER, RUNTIME, SVC, VERIFIER, Platform, evidence, run_task, to_implementation, verify  # noqa: F401

SCHED = {"id": "asmh-scheduler", "kind": "service"}

# ============================================================================================ AT-FR-SM-04
# LLD C03.5 recovery table, for the K5 failure classes a runtime reports in its K1 result (common failureClass):
# expected (recovery class of the diagnosis or None when the class is routed by its own rule, K2 transition, end state)
RUN_REPORTED = {
    "OUTPUT_INVALID": ("OUTPUT_INVALID", "T14", "READY"),            # retry once, then switch
    "ENVIRONMENT": ("ENVIRONMENT", "T14", "READY"),                  # retry with a fresh sandbox
    "INFRASTRUCTURE": ("INFRASTRUCTURE", "T14", "READY"),            # retry in a fresh sandbox
    "UNKNOWN": ("UNKNOWN", "T14", "READY"),                          # one diagnostic re-run (attempt counted by K2)
    "LOCAL_DEFECT": ("UNKNOWN", "T14", "READY"),                     # a run's own word is no rule label: re-run
    "REGRESSION": ("UNKNOWN", "T14", "READY"),
    "REQUIREMENT_MISUNDERSTANDING": (None, "T16", "INVALIDATED"),    # replan after clarification (owner decision 7:
                                                                     # held until the owner answers the consultation)
    "MISSING_INFORMATION": (None, "T16", "INVALIDATED"),             # consultation or research: replan
    "INCOMPATIBLE_DEPENDENCY": (None, "T16", "INVALIDATED"),         # reopen the technology ADR: replan
    "ARCHITECTURAL_LIMIT": (None, "T16", "INVALIDATED"),             # reopen design
    "POLICY": (None, "T10", "FAILED_TERMINAL"),                      # no retry; escalate
    "REPEATED_FAILURE": (None, "T10", "FAILED_TERMINAL"),            # FAILED_TERMINAL with escalation
}
# Classes a runtime may NOT report about itself: the budget ledger (AT-FR-CP-08) and the verifier own them
NOT_RUN_REPORTED = ("BUDGET_EXHAUSTED", "VERIFICATION_LIMITATION")
# Verifier-observed failures (verification failure route): observed class -> (recovery class, action, transition, state)
VERIFIER_OBSERVED = {
    "BUILD_ERROR": ("LOCAL_DEFECT", "REPAIR", "T14", "READY"), "TEST_FAILED": ("LOCAL_DEFECT", "REPAIR", "T14", "READY"),
    "CRASH": ("LOCAL_DEFECT", "REPAIR", "T14", "READY"), "TIMEOUT": ("ENVIRONMENT", "RETRY", "T14", "READY"),
    "INSTALL_FAILED": ("INCOMPATIBLE_DEPENDENCY", "RESEARCH", "T16", "INVALIDATED"),
    "POLICY_DENIED": ("POLICY", "ESCALATE", "T15", "FAILED_TERMINAL"),
    "SANDBOX_ERROR": ("INFRASTRUCTURE", "RETRY", "T14", "READY")}


@pytest.fixture(params=["memory", "sqlite"])
def runplat(request, tmp_path):
    clock = R.Clock()
    s = (InMemoryStateStore(clock=clock.dt) if request.param == "memory"
         else SqliteStateStore(tmp_path / "s.db", clock=clock.dt))
    p = R.RunPlatform(s, clock, R._workspace(tmp_path))
    yield p
    p.close()
    s.close()


def _fail_run(p, impl, run, cls):
    body = R.result(impl, status="FAILED", failure={"class": cls, "detail": "failure injection"})
    del body["commit"]
    return R.post(p, run, "result", body).body


def _route(p, rounds=3):
    """The plane's own recovery step, as the conductor runs it each round: the controller diagnoses failed runs
    (ControlPlane.diagnose_run_failures) and A's scheduler (ControlPlane.scheduler, the plane's clock) routes."""
    moved = []
    for _ in range(rounds):
        p.cp.diagnose_run_failures(p.prj)
        p.cp.consult_before_replan(p.prj)                    # owner decision 7: the recovery consultation step
        p.clock.advance(days=1)                              # past any backoff (at most 15 min)
        moved.append({k: v for k, v in p.cp.scheduler(p.prj).tick().items() if v})
    return moved


def _transitions(p, task_id):
    return [e.transition_id for e in p.store.iter_events()
            if e.subject_id == task_id and e.type == "task.transitioned"]


def _escalations(p, task_id):
    with p.store.read() as u:
        return [a for a in u.projections.list("approval")
                if a.data.get("kind") == "ESCALATION" and (a.data.get("subject") or {}).get("id") == task_id]


@pytest.mark.parametrize("cls", sorted(RUN_REPORTED))
def test_at_fr_sm_04_each_run_reported_failure_class_is_routed_per_the_lld_recovery_table(runplat, cls):
    """Proves AT-FR-SM-04 (failure injection, run-reported classes) on the composed plane with C's real runtime path:
    the runtime's K1 result reports a FAILED run of each K5 failure class; the plane's own recovery step (the
    controller's run-failure diagnosis, then A's scheduler with its backoff on the plane clock) moves the task by the
    K2 transition the LLD C03.5 table gives (retry T14 -> READY with attempt + 1, replan T16 -> INVALIDATED with a
    PLANNING task, escalate -> FAILED_TERMINAL with an escalation) and by nothing else.
    Failing before (checkpoint 24 round 2): the four replan classes stayed FAILED_RETRYABLE for good (T09 keeps the
    class in its guard inputs only, and T16's replan_class guard read the task's failure_class, which nothing wrote)."""
    p = runplat
    impl, run, _ = R.started(p)
    assert _fail_run(p, impl, run, cls)["status"] == "ACCEPTED"
    want_class, want_t, want_state = RUN_REPORTED[cls]
    moved = _route(p)
    if cls == "REQUIREMENT_MISUNDERSTANDING":
        # owner decision 7 (LLD C03.5 "replan after clarification"): held, with a consultation, until the owner answers
        assert not {"T14", "T15", "T16"} & set(_transitions(p, impl)) and p.state("task", impl) == "FAILED_RETRYABLE"
        (rec,) = [r for r in (thaw(p.proj("task", impl).data).get("consultations") or {}).values() if r.get("recovery")]
        p.grant(rec["approval"], OWNER)
        moved += _route(p)
    got = thaw(p.proj("task", impl).data)
    trs = _transitions(p, impl)
    if want_t == "T10":                                       # R13 couples T10 at once (non-retryable class)
        assert "T10" in trs and p.state("task", impl) == want_state, (trs, moved)
        assert _escalations(p, impl), "an escalation is created"
        return
    assert want_t in trs, (cls, trs, moved, p.state("task", impl))
    others = {"T14", "T15", "T16"} - {want_t}
    assert not others & set(trs), (cls, trs)
    if want_class is not None:
        assert got["current_diagnosis"]["result"]["recovery_class"] == want_class, got.get("current_diagnosis")
    if want_t == "T14":
        assert got["attempt"] == 1 and p.state("task", impl) in ("READY", "LEASED"), p.state("task", impl)
    else:
        assert p.state("task", impl) == want_state
        planning = [t for t in p.tasks("PLANNING") if t.state not in ("SUCCEEDED",)]
        assert planning, "T16 creates the replanning task"


@pytest.mark.parametrize("cls", NOT_RUN_REPORTED)
def test_at_fr_sm_04_classes_owned_by_the_ledger_or_the_verifier_are_not_taken_from_a_run(runplat, cls):
    """Proves AT-FR-SM-04 (the other two K5 classes): a runtime cannot route itself to suspension by reporting
    BUDGET_EXHAUSTED or VERIFICATION_LIMITATION; the result is refused and the task keeps running (the budget ledger
    suspends, AT-FR-CP-08 in tests/dev/test_at_core.py; the verifier escalates VERIFICATION_LIMITATION, below)."""
    p = runplat
    impl, run, _ = R.started(p)
    assert _fail_run(p, impl, run, cls)["status"] == "REJECTED"
    assert p.state("task", impl) == "RUNNING" and p.state("execution_run", run) == "RUNNING"


@pytest.mark.parametrize("observed", sorted(VERIFIER_OBSERVED))
def test_at_fr_sm_04_each_verifier_observed_failure_is_routed_per_the_lld_recovery_table(observed, evidence):  # noqa: F811
    """Proves AT-FR-SM-04 (failure injection, verifier-observed classes) on the composed plane: the candidate fails
    verification (signed FAIL evidence, the controller's obligation set, T12 refused), T13 leaves VERIFYING, the
    controller records the observed failure and its rule diagnosis in the plane's persisted DiagnosisBook (as the
    verification failure route does), and A's scheduler (plane clock, past the backoff) fires exactly the transition of
    the diagnosis action (C03.5): REPAIR/RETRY T14 -> READY, RESEARCH T16 -> INVALIDATED, ESCALATE T15 ->
    FAILED_TERMINAL."""
    want_class, want_action, want_t, want_state = VERIFIER_OBSERVED[observed]
    p = Platform(InMemoryStateStore(), evidence=evidence)
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    p.fire("task", impl, "T06", RUNTIME, token=tok)
    verify(p, impl, "FAIL")
    p.report_defect(impl)
    p.fire("task", impl, "T13", VERIFIER, guard_inputs={"failure_class": "TEST_ASSERTION"})
    assert p.state("task", impl) == "FAILED_RETRYABLE"
    cand = "sha256:" + "c" * 64
    p.controller_record(impl, last_failure={"attempt": 0, "candidate": cand, "observed": [observed]})
    d = p.book.record(FailureFacts(impl, 0, cand, (observed,)))
    assert (d.recovery_class, d.action) == (want_class, want_action)
    moved = []
    for _ in range(2):                                        # the first tick draws the backoff, the next fires T14
        p.clock.advance(days=1)
        moved.append(p.cp.scheduler(p.prj).tick())
    trs = _transitions(p, impl)
    assert want_t in trs and not ({"T14", "T15", "T16"} - {want_t}) & set(trs), (observed, trs, moved)
    assert p.state("task", impl) == want_state or (want_state == "READY" and p.state("task", impl) == "LEASED")


def test_at_fr_sm_04_attempt_limit_is_enforced(runplat):
    """Proves AT-FR-SM-04 (attempt limit) on the composed plane with C's real runtime path: a task whose runs keep
    failing with a retryable class (ENVIRONMENT) is retried by T14 after each diagnosis until its attempt reaches
    max_attempts (default 3); then T14 is refused and T15 makes it FAILED_TERMINAL with an escalation, never a fourth
    run."""
    p = runplat
    impl, run, _ = R.started(p)
    runs = [run]
    for n in range(MAX_ATTEMPTS + 1):
        assert _fail_run(p, impl, runs[-1], "ENVIRONMENT")["status"] == "ACCEPTED"
        _route(p, rounds=2)
        if p.state("task", impl) == "FAILED_TERMINAL":
            break
        t = p.proj("task", impl)
        assert t.state == "LEASED", t.state
        nxt = t.data["current_run_id"]
        assert nxt != runs[-1]
        p.launcher.launch(nxt)
        p.cp.dispatcher.drain()
        assert p.state("execution_run", nxt) == "RUNNING"
        p.tokens["wl-" + nxt] = nxt
        runs.append(nxt)
    trs = _transitions(p, impl)
    assert p.state("task", impl) == "FAILED_TERMINAL", (trs, p.state("task", impl))
    assert trs.count("T14") == MAX_ATTEMPTS and trs[-1] == "T15", trs
    assert len(runs) == MAX_ATTEMPTS + 1 and thaw(p.proj("task", impl).data)["attempt"] == MAX_ATTEMPTS
    assert _escalations(p, impl)


# ============================================================================================ AT-FR-RT-06
from tests.dev.test_pi_composed import BUDGET, pi_image, wait_for  # noqa: E402,F401,F811 (fixture)
from tests.dev.test_scripted_agent import trial  # noqa: E402,F401 (fixture: PiTrial on the composed plane)


def _busy_run(t, p, agent):
    """A build task whose real Pi run is busy in a long shell command (the run's own process tree in its container).
    The scripted model sees a command only in the request carrying its result (after it ended), so a short marker
    command runs first and the long one (printing, so the shim's 60 s idle kill never fires) is asked for in answer."""
    import secrets as _s
    rid, impl = to_implementation(p, budget=BUDGET)
    mark = "asmh-run-busy-" + _s.token_hex(6)
    agent.plan = lambda kind, task_id: [] if kind != "IMPLEMENTATION" else [
        ("shell", f"echo {mark}"), ("shell", "for i in $(seq 150); do echo busy; sleep 2; done"), ("text", "done")]
    p.tick()
    run = p.proj("task", impl).data["current_run_id"]
    t.launcher.launch(run)
    p.cp.dispatcher.drain()
    assert wait_for(lambda: any(mark in str(r) for r in agent.requests), timeout=120), "the run never got busy"
    __import__("time").sleep(3)
    assert p.state("execution_run", run) == "RUNNING" and t.adapter.alive(run)
    return impl, run


def _containers():
    import subprocess
    return subprocess.run(["docker", "ps", "-a", "--format", "{{.Names}}"], capture_output=True, text=True).stdout.lower()


def _request_cancel(p, tid):
    t = p.proj("task", tid)
    p.eng.record_data("task", tid, {"cancel_requested": True, "cancel_reason": "owner request"},
                      expected_version=t.version, project_id=p.prj, actor=SVC, note="owner cancel request")


def test_at_fr_rt_06_cancel_stops_the_real_run_within_the_timeout_and_releases_the_lease(trial):  # noqa: F811
    """Proves AT-FR-RT-06 (first clause) on the composed plane with C's real Pi runtime: an owner's cancel request of a
    run busy in its container is acted on by the plane's OWN maintenance (ControlPlane.maintenance composes the
    cancellation controller with the runtime's sandbox port, PiTrial.bind): R09 -> runtime.cancel through the outbox ->
    C's manager -> the adapter stops the container -> runtime.cancel_ack -> R11, T19. It completes within the
    configured timeout (CANCEL_TIMEOUT_S, K1 deadline plus grace, measured in real seconds), every sandbox process is
    gone (no container of the run left), the lease is released (the run token no longer verifies), and the run and
    task are CANCELLED with the adapter's cancel-result recorded (terminated: true).
    Failing before (checkpoint 24 round 2): nothing in production composed the cancellation controller (no caller of
    ControlPlane.cancellation under asmh/), so a cancel request was never acted on."""
    import time as _time
    from asmh.sched.api import CANCEL_TIMEOUT_S
    t, p, agent, _ = trial
    impl, run = _busy_run(t, p, agent)
    jobs = p.cp.maintenance(p.prj)
    assert "cancellation" in jobs.jobs, sorted(jobs.jobs)
    _request_cancel(p, impl)
    t0 = _time.monotonic()
    ended = wait_for(lambda: (jobs.run_due() or True) and (p.cp.dispatcher.drain() or True)
                     and p.state("task", impl) == "CANCELLED", timeout=CANCEL_TIMEOUT_S)
    took = _time.monotonic() - t0
    assert ended and took < CANCEL_TIMEOUT_S, (p.state("task", impl), p.state("execution_run", run), took)
    assert p.state("execution_run", run) == "CANCELLED"
    assert not t.adapter.alive(run) and run.lower() not in _containers()
    from asmh.security.api import EngineRunLeases
    assert EngineRunLeases(p.eng).lease(run) is None                           # the lease is released
    with p.store.read() as u:
        acks = [e for e in u.events.since(0) if e.subject_id == run and e.transition_id == "R11"]
    assert acks and acks[-1].payload["command"]["payload"]["trigger"] == "runtime.cancel_ack", acks
    assert acks[-1].payload["command"]["payload"]["outcome"]["terminated"] is True


def test_at_fr_rt_06_a_missed_cancel_timeout_destroys_the_sandbox_and_revokes_the_lease(trial):  # noqa: F811
    """Proves AT-FR-RT-06 (timeout path) on the composed plane with C's real Pi runtime: the adapter never confirms
    the cancel (its runtime.cancel is not delivered), so at the K1 deadline plus grace the plane's cancellation
    controller revokes the lease (the run's token stops verifying), destroys the sandbox through B's SandboxManager
    (the real container of the run is gone) and records R11 cancel.timeout (run.cancel_forced); T19 cancels the task.
    Before the deadline nothing is forced. The agent sandbox on this host is the container runtime: the same
    SandboxManager port destroys a Firecracker microVM on the KVM runner (asmh.security.agent_vm, KVM-only)."""
    from asmh.sched.api import CANCEL_TIMEOUT_S
    t, p, agent, _ = trial
    impl, run = _busy_run(t, p, agent)
    cc = p.cp.cancellation(p.prj, sandbox=p.cp.run_sandbox)
    _request_cancel(p, impl)
    assert cc.tick()["R09"] == [impl] and p.state("execution_run", run) == "CANCELLING"
    p.clock.advance(seconds=CANCEL_TIMEOUT_S - 1)
    assert cc.tick()["waiting"] == [impl] and t.adapter.alive(run)          # nothing forced before the deadline
    p.clock.advance(seconds=2)
    assert cc.tick()["forced"] == [impl]
    assert p.state("execution_run", run) == "CANCELLED" and p.state("task", impl) == "CANCELLED"
    assert wait_for(lambda: not t.adapter.alive(run) and run.lower() not in _containers(), timeout=30)
    with p.store.read() as u:
        forced = [e for e in u.events.since(0) if e.subject_id == run and e.transition_id == "R11"]
    assert forced and forced[-1].payload["command"]["payload"]["trigger"] == "cancel.timeout", forced
    from asmh.security.api import EngineRunLeases
    assert EngineRunLeases(p.eng).lease(run) is None                           # the lease is revoked


# ============================================================================================ AT-FR-SM-07
@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_at_fr_sm_07_a_requirement_version_change_stales_exactly_the_approvals_bound_to_it_with_real_binds(kind,
                                                                                                         tmp_path):
    """Proves AT-FR-SM-07 (approval/waiver branch of the fan-out with REAL binds; S1.2.5 open integration item) on the
    composed plane: B's ApprovalService records each approval with the binds digest of its subject (the SPEC approval
    of the requirement version, the project's other approvals with theirs). When the APPROVED requirement is superseded
    by an approved new version (Q04, A's replanner fan-out in the same transaction), B's own dependency_new_version
    guard (the subject's CURRENT binds digest against the recorded one) moves exactly the approvals that bind the old
    version to STALE by A04; every other approval (the new version's SPEC grant, the discovery and review grants) keeps
    its state; the dependent build task is INVALIDATED by T20 and one PLANNING task is opened; all of it commits with
    the version change (one transaction: every A04/T20 event is caused by the Q04 events)."""
    from tests.dev.test_integration_flow import approved_new_version
    store = InMemoryStateStore() if kind == "memory" else SqliteStateStore(tmp_path / "s.db")
    p = Platform(store)
    rid, impl = to_implementation(p)
    new = approved_new_version(p, rid)
    with p.store.read() as u:
        before = {a.entity_id: (a.state, thaw(a.data)) for a in u.projections.list("approval")}
        reviewed = {r.entity_id: {x.get("id") for x in thaw(r.data).get("set") or []}
                    for r in u.projections.list("record:requirement_review")}
        methods = {r.entity_id: {x["id"] for x in thaw(r.data)["content"]["requirement_versions"]}      # how the criteria are verified: asked per design
                   for r in u.projections.list("record:design_compilation")}
    mid = {aid: st for aid, (st, _) in before.items()}

    def linked(d):
        """Linked to the old version: its subject is the requirement, its recorded binds name the requirement, or it
        is the review of a requirement set that holds it (C06.7)."""
        subj = d.get("subject") or {}
        return (subj.get("id") == rid
                or any(b.get("id") == rid for b in (d.get("binds") or {}).get("requirement_versions") or [])
                or (subj.get("type") == "requirement_review" and rid in reviewed.get(subj.get("id"), set()))
                or (subj.get("type") == "verification_methods" and rid in methods.get(subj.get("id"), set())))
    bound = {aid for aid, (st, d) in before.items() if st in ("GRANTED", "REQUESTED") and linked(d)}
    assert bound and any((d.get("subject") or {}).get("id") == rid for aid, (_, d) in before.items() if aid in bound)
    assert all(d.get("binds_digest") for _, d in before.values())          # real binds recorded by B
    unlinked = {aid for aid, (st, d) in before.items() if st == "GRANTED" and not linked(d)}
    assert unlinked, "the project has approvals not linked to the old version (its new SPEC grant, artifact reviews)"
    planning = len(p.tasks("PLANNING"))
    res = p.fire("requirement", rid, "Q04", OWNER)
    with p.store.read() as u:
        after = {a.entity_id: a.state for a in u.projections.list("approval")}
        events = list(u.events.since(0))
    changed = {aid for aid in after if mid.get(aid) != after[aid]}
    assert changed == bound and all(after[a] == "STALE" for a in bound), (  # AT-FR-SM-07: POSITIVE requirement-version-stales-exactly-the-bound-approvals
        changed, bound, {a: (before.get(a, ("?", {}))[1].get("kind"), (before.get(a, ("?", {}))[1].get("subject")))
                         for a in changed | bound})
    assert all(after[a] == "GRANTED" for a in unlinked), {a: after[a] for a in unlinked}  # AT-FR-SM-07: NEGATIVE unlinked-approvals-keep-their-state
    a04 = [e for e in events if e.transition_id == "A04"]
    assert {e.subject_id for e in a04} == bound
    assert a04 and all(e.envelope.get("causation_id") in set(res.event_ids) for e in a04)
    assert p.state("task", impl) == "INVALIDATED" and len(p.tasks("PLANNING")) == planning + 1  # AT-FR-SM-07: POSITIVE requirement-version-invalidates-dependent-task-and-replans
    t20 = [e for e in events if e.transition_id == "T20" and e.subject_id == impl]
    assert t20 and all(e.envelope.get("causation_id") in set(res.event_ids) for e in t20)
    _ = new
    store.close()
