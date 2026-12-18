"""Checkpoint 21 cold review 4, the plane-lock findings A owns (N4-01, N4-02, N4-05, N4-06).

* N4-01: the qualification packet's null-candidate vacuity run held D's protected store for the whole sandbox run (one
  unsplit vacuity_check call), so a run's protected_test.submit, waiting on that store under the plane lock, held
  every other run's heartbeat. Both vacuity paths now use ONE helper (asmh.sched.turns.vacuity_run): access, run with
  no store call open and the plane lock released, record.
* N4-02: the conductor's dispatcher and launcher turns ran the runtime's blocking effects (adapter start/resume/cancel:
  a microVM boot, a rootfs build, stop grace waits; the sandbox backend's create/destroy) under the plane lock, and the
  human turn the source review's `git archive`. They now run in PlaneLock.released() (Unlocked; the export directly).
* N4-05: the permission path changed plane state outside the plane lock (trajectory read-modify-write, loop warning,
  loop suspension: checkpoint then T07). The decision stays lock-free within K1's 250 ms; its state changes are handed
  to PlaneLock.defer and applied under the lock, in order, before the next holder's own work.
* N4-06: D's store asked operator_allowed (a state-store read) inside a protected store call: an inversion of the lock
  order plane lock -> state store -> protected store. It is now decided before the call (OperatorDecision), and the
  test suite runs the debug lock-order checker (tests/dev/conftest.py) that raises on any out-of-order acquisition.

Each concurrency test forces its interleaving deterministically from inside the blocking step (no sleeps racing)."""
from __future__ import annotations

import threading
import time
from types import SimpleNamespace

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, SqliteStateStore, new_id, record_digest
from asmh.sched.composition import (LOCK_ORDER, LockOrderViolation, OperatorDecision, PlaneLock, SerializedStore,
                                    Unlocked)
from tests.dev.test_integration_flow import (OPERATOR_DIRECTORY, RUN_KEYS, AllowAll, Clock, Platform, _b2_call,
                                             _eval_protocol, run_task, to_implementation, to_requirements)

PROMPT_S = 0.5        # a request answered within this while the blocking step still runs counts as "promptly"
JOIN_S = 5.0          # how long the blocking step waits for the request threads (the shim's per-delivery timeout)


def _timed(fn):
    """Run ``fn`` on a thread; -> (thread, out) where out gets (seconds waited, result)."""
    out: list = []

    def body():
        t0 = time.monotonic()
        r = fn()
        out.append((time.monotonic() - t0, r))
    t = threading.Thread(target=body, daemon=True)
    t.start()
    return t, out


def _heartbeat(lock):
    """A run's heartbeat as SerializedRunEndpoints answers it: under the plane lock."""
    with lock:
        return "OK"


# ------------------------------------------------------------------------------------------------------------ N4-01
def test_n4_01_submit_and_heartbeat_are_answered_while_the_packet_builds_vacuity_runs(tmp_path):
    """The qualification packet build (QualificationTestReview's serialized conductor turn) runs the null candidates
    of a test whose vacuity is not verified. While the sandbox runs, a test author's protected_test.submit (plane lock,
    then the SAME protected store) and another run's heartbeat (plane lock) are both answered at once. Before the fix
    the packet build held the store for the whole run inside vacuity_check: the submit waited on the store while
    holding the plane lock, and the heartbeat waited behind it (probe_n4_01: 1.30 s for a 1.5 s run)."""
    from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
    from asmh.evals.test_review_packet import QualificationTestReview
    from asmh.verify.service import ExecutorUnavailable
    from tests.dev import test_verify_protected_store as T
    from tests.dev.test_cr0024_test_review_packet import CRITERIA
    work = tmp_path / "w"
    work.mkdir()
    p = Platform(InMemoryStateStore(), protected_root=tmp_path / "w-protected", sandbox_roots=(work,))
    store = p.cp.protected_store_of(T.PROJECT)
    assert isinstance(store, SerializedStore)
    h = T.admit(store, T.ptest(mode="BLACK_BOX"), critical=True)
    seen: dict = {}

    class Executor:                                  # the project's verification plane executor (a sandbox per call)
        def blackbox(self, *a, **kw):
            if "submit" not in seen:
                seen["plane_lock_held"] = p.cp.mutations.held()
                seen["store_held"] = store.held_by_caller()
                submit = _timed(lambda: _heartbeat_then(p.cp.mutations, lambda: T.admit(
                    store, T.ptest(criterion=T.CRIT2, body=T.BODY.replace(b"5", b"6")), body=T.BODY.replace(b"5", b"6"),
                    critical=True)))
                beat = _timed(lambda: _heartbeat(p.cp.mutations))
                for name, (t, out) in (("submit", submit), ("heartbeat", beat)):
                    t.join(JOIN_S)
                    seen[name] = out[0][0] if out else None          # None: still waiting when the run ended
            raise ExecutorUnavailable("no sandbox in this test")      # the null candidates' result: UNAVAILABLE

        pytest = blackbox
    p.cp.register_vacuity(T.PROJECT, Executor(), lambda: 8080)
    review = QualificationTestReview(p.cp, str(tmp_path / "review"), ReviewerTrust(ReviewerRegister([])),
                                     criterion_of=lambda pid, c: CRITERIA.get(c), log=lambda m: None)
    obligations = {r["obligation_id"] for r in store.inventory(T.CONTROLLER, purpose="t")}
    scope = {"qualifying": True, "candidate": "c" * 40, "digest": "sha256:" + "0" * 64,
             "protected_suite": store.suite_digest(), "evidence": {ob: [f"evd_{ob}"] for ob in obligations}}
    with p.cp.mutations:                             # the "qualification test review" turn (serialized)
        with pytest.raises(PolicyDenied, match="vacuity is not verified"):
            review._build(T.PROJECT, scope)
        assert p.cp.mutations.held()                 # given back after the run
    assert seen["plane_lock_held"] is False and seen["store_held"] is False
    assert seen["submit"] is not None and seen["submit"] < PROMPT_S, seen
    assert seen["heartbeat"] is not None and seen["heartbeat"] < PROMPT_S, seen
    # the result is recorded through D's split API: access, then record (never one vacuity_check call around the run)
    actions = [r.action for r in store.access_log()]
    i = actions.index("vacuity_check")
    assert "record_vacuity" in actions[i:]
    assert store.review_facts(T.CONTROLLER, h, purpose="t")["vacuity"]["status"] == "UNAVAILABLE"


def _heartbeat_then(lock, fn):
    with lock:                                       # SerializedRunEndpoints: the plane lock, then the store
        return fn()


def test_n4_01_one_vacuity_helper_refuses_a_store_without_the_split_api():
    """No path runs the null candidates inside one store call any more: a store without vacuity_job/record_vacuity
    is refused (nothing is run; the vacuity stays as it was, so the packet or TEST_REVIEW is refused: fail closed)."""
    from asmh.core.api import ValidationError
    from asmh.sched.api import vacuity_run
    ran = []

    class Unsplit:
        def vacuity_check(self, *a, **kw):
            ran.append(a)
    with pytest.raises(ValidationError, match="split vacuity API"):
        vacuity_run(Unsplit(), {"id": "c", "kind": "service"}, "t_1", object(), port=8080)
    assert ran == []


# ------------------------------------------------------------------------------------------------------------ N4-02
class _SlowAdapter:
    """A scripted runtime adapter: start/resume/cancel block (a microVM boot, a stop grace wait) and, meanwhile, a live
    run's heartbeat is sent on another thread."""

    def __init__(self, lock):
        self.lock, self.seen = lock, {}

    def _block(self, op):
        self.seen[f"{op}_plane_lock_held"] = self.lock.held()
        t, out = _timed(lambda: _heartbeat(self.lock))
        t.join(JOIN_S)
        self.seen[f"{op}_heartbeat"] = out[0][0] if out else None
        return {"op": op}

    def start(self, req):
        return self._block("start")

    def resume(self, req):
        return self._block("resume")

    def cancel(self, req):
        return self._block("cancel")

    def declare(self):
        return {"adapter": {"digest": "sha256:a"}}


def test_n4_02_a_heartbeat_is_answered_while_a_launch_blocks_in_the_adapter():
    """The runtime path's adapters (ControlPlane.runtime_path) run start/resume/cancel outside the plane lock: a
    heartbeat sent while a launch blocks inside the dispatcher's (or launcher's) serialized turn is answered at once.
    Everything else on the adapter (declare, now, negotiate) is the adapter's own, under whatever is held."""
    p = Platform(InMemoryStateStore())
    adapter = _SlowAdapter(p.cp.mutations)
    manager = p.cp.runtime_path(adapters={"a": adapter}, probes=None, sandbox=None, request_builder=None)
    wrapped = manager._adapters["a"]
    assert isinstance(wrapped, Unlocked) and wrapped.declare() == adapter.declare()
    with p.cp.mutations:                             # the dispatcher / launcher turn
        for op in ("start", "resume", "cancel"):
            assert getattr(wrapped, op)({}) == {"op": op}
            assert p.cp.mutations.held()
    for op in ("start", "resume", "cancel"):
        assert adapter.seen[f"{op}_plane_lock_held"] is False
        assert adapter.seen[f"{op}_heartbeat"] is not None and adapter.seen[f"{op}_heartbeat"] < PROMPT_S, adapter.seen
    # held twice (a nested critical section that may not be split) or not at all: nothing is released
    with p.cp.mutations:
        with p.cp.mutations:
            wrapped.start({})
    assert adapter.seen["start_plane_lock_held"] is True and adapter.seen["start_heartbeat"] is None


def test_n4_02_a_real_heartbeat_is_answered_while_the_sandbox_backend_boots(tmp_path):
    """End to end on the composed plane: R03's sandbox.create outbox item is dispatched in the conductor's serialized
    dispatcher turn; the backend's create (a microVM boot) blocks, and the run's own K1 heartbeat through the B2 run
    endpoints (SerializedRunEndpoints: plane lock) is answered 200 meanwhile. The sandbox record is then ACTIVE."""
    from asmh.evals.conductor import Conductor, TrialRecord
    from asmh.security.api import sandbox_plan
    from tests.dev.k1_support import POLICY_BUNDLE
    clock = Clock()
    p = Platform(InMemoryStateStore(clock=clock.dt), clock)
    seen = {}

    class Backend:
        def __init__(self, root):
            self.root = root

        def host_paths(self, run_id, profile):
            ws = self.root / run_id / "workspace"
            ctx = self.root / run_id / "context"
            ws.mkdir(parents=True, exist_ok=True)
            ctx.mkdir(parents=True, exist_ok=True)
            return {"workspace": str(ws), "context_bundle": str(ctx)}

        def create(self, run_id, plan):
            seen["plane_lock_held"] = p.cp.mutations.held()
            t, out = _timed(lambda: _b2_call(p, b2, "heartbeat", run_id, bearer, {"ts": p.clock.iso()}))
            t.join(JOIN_S)
            seen["heartbeat"] = out[0] if out else None
            return {"kind": "test-backend"}

        def destroy(self, run_id, *, reason):
            pass
    p.cp.sandboxes(Backend(tmp_path / "sbx"), state_dirs=(str(tmp_path / "state"),))
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    ids = p.cp.run_identity(RUN_KEYS, "k1")
    bearer = ids.issue(run_id=run, task_id=impl, project_id=p.prj, fencing_token=tok,
                       audience="control_plane_run_api").token
    b2 = p.cp.run_endpoints(policy=AllowAll(), policy_bundle=lambda r: POLICY_BUNDLE, run_identity=ids)
    c = Conductor(p.cp, p.prj, human=SimpleNamespace(decide=lambda a: None), wait=lambda s: None)
    rec = TrialRecord(p.prj)
    c._turn(rec, "dispatcher", lambda: [str(p.cp.dispatcher.drain())])
    assert seen["plane_lock_held"] is False
    waited, reply = seen["heartbeat"]
    assert waited < PROMPT_S and reply.status == 200, (waited, reply)
    assert sandbox_plan(p.eng, run)["status"] == "ACTIVE"


def test_n4_02_a_heartbeat_is_answered_while_the_source_review_exports_the_commit(tmp_path, monkeypatch):
    """The source review's `git archive` runs in the conductor's human turn without the plane lock: a heartbeat sent
    while the export runs is answered at once, and the packet is written as before."""
    import asmh.evals.source_review as SR
    from asmh.evals.conductor import Conductor, TrialRecord
    from tests.dev.test_cp21_source_review_files import World
    w = World(tmp_path)
    real = SR.tree_archive        # checkpoint 22 FEVALS-01: the export is tree_archive (was `git archive`)
    seen = {}

    def export(*a, **kw):
        seen["plane_lock_held"] = w.p.cp.mutations.held()
        t, out = _timed(lambda: _heartbeat(w.p.cp.mutations))
        t.join(JOIN_S)
        seen["heartbeat"] = out[0][0] if out else None
        return real(*a, **kw)
    monkeypatch.setattr(SR, "tree_archive", export)
    c = Conductor(w.p.cp, w.p.prj, human=w.reviewer(), wait=lambda s: None)
    c._turn(TrialRecord(w.p.prj), "human", lambda: [str(c.human.decide(w.ask))])
    assert seen["plane_lock_held"] is False
    assert seen["heartbeat"] is not None and seen["heartbeat"] < PROMPT_S, seen
    assert (w.d / SR.PACKET_FILE).is_file() and (w.d / SR.SOURCE_FILE).is_file()


# ------------------------------------------------------------------------------------------------------------ N4-05
class Allow:
    """A schema-valid ALLOW for every call (the policy engine is B's; its own tests cover it)."""

    def decide(self, run, request):
        return {"decision_id": new_id("pol"), "decision": "ALLOW", "reasons": ["test"],
                "params_digest": request["params_digest"], "bundle": dict(run.policy_bundle)}


def _loop_run(tmp_path):
    """A RUNNING build task with its run's B2 endpoints composed with the control plane's loop monitor."""
    from asmh.context.api import RunLoopMonitor
    from tests.dev.k1_support import BUNDLE_DIGEST, POLICY_BUNDLE
    clock = Clock()
    p = Platform(SqliteStateStore(tmp_path / "plane.db", clock=clock.dt), clock)
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    ids = p.cp.run_identity(RUN_KEYS, "k1")
    bearer = ids.issue(run_id=run, task_id=impl, project_id=p.prj, fencing_token=tok,
                       audience="control_plane_run_api").token
    monitor = RunLoopMonitor(p.eng, checkpoint=lambda r: p.cp.checkpoints.write(
        run_id=r, context_bundle_digest=BUNDLE_DIGEST, bundle_only=True))
    b2 = p.cp.run_endpoints(policy=Allow(), policy_bundle=lambda r: POLICY_BUNDLE, run_identity=ids,
                            loop_monitor=monitor)
    return p, b2, impl, run, bearer


def _permission(p, b2, run, bearer, params):
    return _b2_call(p, b2, "permission", run, bearer,
                    {"tool": "shell", "params": params, "params_digest": record_digest(params)})


def test_n4_05_the_permission_decision_never_waits_for_the_plane_lock_and_its_state_changes_are_serialized(tmp_path):
    """While a conductor turn holds the plane lock (for longer than the K1 250 ms permission budget), a run asks four
    identical tool calls: each is answered within the budget, the 4th DENY LOOP_DETECTED, and NOTHING is written while
    the turn holds the lock (no trajectory event, no loop warning, the task still RUNNING): the turn's reads are never
    interleaved. When the turn ends, the handed-over changes are applied under the lock, in call order: four trajectory
    events, one durable warning, and the T07 suspension (task SUSPENDED)."""
    p, b2, impl, run, bearer = _loop_run(tmp_path)
    params = {"argv": ["bash", "-c", "pytest -q"]}
    with p.cp.mutations:                             # a conductor turn
        before = (p.state("task", impl), len(p.listing("record:loop_warning")))
        answers = []
        for _ in range(4):
            t, out = _timed(lambda: _permission(p, b2, run, bearer, params))
            t.join(JOIN_S)
            assert out, "the permission request waited for the plane lock"
            answers.append(out[0])
        assert all(waited < 0.25 for waited, _ in answers), [w for w, _ in answers]     # K1 250 ms
        assert [r.body["decision"] for _, r in answers] == ["ALLOW", "ALLOW", "ALLOW", "DENY"]
        assert answers[3][1].body["reasons"] == ["LOOP_DETECTED"]
        # nothing changed under the turn
        assert (p.state("task", impl), len(p.listing("record:loop_warning"))) == before == ("RUNNING", 0)
        assert p.listing("record:run_trajectory") == []
    with p.cp.mutations:                             # the next holder applies whatever is still queued first
        pass
    (traj,) = p.listing("record:run_trajectory")
    assert [e["seq"] for e in traj.data["events"]] == [1, 2, 3, 4]
    (warn,) = p.listing("record:loop_warning")
    assert warn.data["count"] == 3 and warn.data["run_id"] == run
    assert p.state("task", impl) == "SUSPENDED" and p.state("execution_run", run) == "SUSPENDED"
    assert p.cp.mutations.deferred_errors == []


def test_n4_05_the_handed_over_changes_are_applied_without_another_holder(tmp_path):
    """No conductor turn or run request follows: the plane's applier thread takes the lock and applies them."""
    p, b2, impl, run, bearer = _loop_run(tmp_path)
    for _ in range(4):
        _permission(p, b2, run, bearer, {"argv": ["bash", "-c", "ls"]})
    deadline = time.monotonic() + JOIN_S
    while p.state("task", impl) != "SUSPENDED" and time.monotonic() < deadline:
        time.sleep(0.02)
    assert p.state("task", impl) == "SUSPENDED"
    assert len(p.listing("record:run_trajectory")[0].data["events"]) == 4


def test_n4_05_a_failing_change_is_reported_and_never_drops_the_next():
    lock = PlaneLock()
    done = []

    def bad():
        raise ValueError("boom")
    with lock:
        lock.defer(bad)
        lock.defer(lambda: done.append(1))
        assert done == []                            # held by this thread: applied after it, never inside the turn
    deadline = time.monotonic() + JOIN_S
    while not done and time.monotonic() < deadline:
        time.sleep(0.01)
    assert done == [1] and lock.deferred_errors == ["ValueError: boom"]


# ------------------------------------------------------------------------------------------------------------ N4-06
def _operator_plane(tmp_path):
    from asmh.evals.api import protocol_digest
    from asmh.evals.operator import RuleCheck
    proto, review = _eval_protocol(None)
    work = tmp_path / "w"
    work.mkdir()
    p = Platform(SqliteStateStore(tmp_path / "plane.db"), directory=OPERATOR_DIRECTORY,
                 operator_rule_current=RuleCheck(proto, review), protected_root=tmp_path / "w-protected",
                 sandbox_roots=(work,))
    to_requirements(p, evaluation={"protocol_digest": protocol_digest(proto), "trial_id": "t1", "arm": "F"})
    return p


def test_n4_06_the_operator_check_is_decided_before_the_protected_store_call(tmp_path):
    """The evaluation operator's read of a test (review_facts as EVAL_OPERATOR) on the project's persistent store: the
    operator is admitted (operator_allowed decided from the state store BEFORE the call) and the state store is never
    opened inside the call. The debug checker is on (tests/dev/conftest.py), so a state-store access inside the call
    would have raised LockOrderViolation; none was recorded."""
    from asmh.verify.api import EVAL_OPERATOR
    from tests.dev import test_verify_protected_store as T
    p = _operator_plane(tmp_path)
    assert p.cp.mutations.check_order is True
    store = p.cp.protected_store_of(p.prj)
    t = T.ptest(project_id=p.prj)
    h = store.admit(T.CONTROLLER, t, T.BODY, obligation=T.obligation(), approved_criteria=(T.CRIT, T.CRIT2),
                    critical=True)
    opened_inside = []
    real_read = p.store.read

    def read():
        opened_inside.append(store.held_by_caller())
        return real_read()
    p.store.read = read
    try:
        facts = store.review_facts(EVAL_OPERATOR, h, purpose="CR-0012 operator TEST_REVIEW decision")
    finally:
        del p.store.read
    assert facts["handle"] == h if "handle" in facts else facts["body_digest"]
    assert opened_inside and not any(opened_inside)          # read for the decision, never inside the call
    assert p.cp.mutations.violations == []
    # the port answers for its own project only, and only once decided on this thread
    decision = OperatorDecision(p.prj, lambda pid: True)
    assert decision(p.prj) is False                           # never decided on this thread: fail closed
    decision.decide()
    assert decision(p.prj) is True and decision("prj_other") is False
    decision.clear()                                          # after the call: undecided again
    assert decision(p.prj) is False


def test_n4_06_the_lock_order_checker_catches_each_inversion(tmp_path):
    """The debug checker (on for the whole test suite) raises on every acquisition out of LOCK_ORDER: the state
    store inside a protected store call (the N4-06 inversion), the plane lock inside a state-store read and inside a
    protected store call. In order (plane -> state -> protected) nothing is raised."""
    assert LOCK_ORDER == "plane lock -> state store -> protected store"
    from tests.dev import test_verify_protected_store as T
    work = tmp_path / "w"
    work.mkdir()
    p = Platform(SqliteStateStore(tmp_path / "plane.db"), protected_root=tmp_path / "w-protected",
                 sandbox_roots=(work,))
    store = p.cp.protected_store_of(T.PROJECT)
    lock = p.cp.mutations
    with lock:                                                # in order: no violation
        with p.store.read():
            store.suite_digest()
    assert lock.violations == []
    with store._lock:                                         # as inside a call on the protected store
        with pytest.raises(LockOrderViolation, match="state store was read or written inside a protected"):
            with p.store.read():
                pass
        with pytest.raises(LockOrderViolation, match="plane lock was taken while"):
            lock.acquire()
    with p.store.read():
        with pytest.raises(LockOrderViolation, match="plane lock was taken while"):
            lock.acquire()
    assert len(lock.violations) == 3 and not lock.held()
    with lock:                                                # re-entering a lock already held is no inversion
        with p.store.read():
            with lock:
                pass
    assert len(lock.violations) == 3



def test_n4_06_the_checker_catches_the_operator_check_as_it_was_before_the_fix(tmp_path):
    """Before the fix D's store was given the composition's operator_allowed itself, which reads the state store
    inside the protected store call: the checker raises there (the same store with the decided port does not)."""
    from asmh.verify.api import EVAL_OPERATOR
    from tests.dev import test_verify_protected_store as T
    p = _operator_plane(tmp_path)
    store = p.cp.protected_store_of(p.prj)
    h = store.admit(T.CONTROLLER, T.ptest(project_id=p.prj), T.BODY, obligation=T.obligation(),
                    approved_criteria=(T.CRIT, T.CRIT2), critical=True)
    store.review_facts(EVAL_OPERATOR, h, purpose="t")                 # decided before the call: admitted
    assert p.cp.mutations.violations == []
    decided = store._store.operator_allowed
    store._store.operator_allowed = p.cp.operator_allowed             # the port as it was
    try:
        with pytest.raises(LockOrderViolation, match="inside a protected store call"):
            store.review_facts(EVAL_OPERATOR, h, purpose="t")
    finally:
        store._store.operator_allowed = decided
    assert len(p.cp.mutations.violations) == 1


def test_n4_06_production_composition_has_the_checker_off_by_default(monkeypatch):
    monkeypatch.delenv("ASMH_LOCK_ORDER_CHECK", raising=False)
    p = Platform(InMemoryStateStore())
    assert p.cp.mutations.check_order is False and not hasattr(p.store._lock, "_later_held")
