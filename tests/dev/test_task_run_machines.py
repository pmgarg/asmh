"""S1.2.1: task and run state machines with their scheduler-owned effects (FR-SM-01, FR-SM-02, FR-SM-04, FR-SM-06;
LLD C03.2, C03.4; K2). AT-FR-SM-01: all 144 task state pairs; listed transitions succeed when the guards hold, every
other pair is rejected and logged. AT-FR-SM-02: the run machine's table. AT-FR-SM-04 (attempt limit part; the
recovery routing is D's S1.9.5): attempts counted by T14, reset by T17. AT-FR-SM-06: every FAILED_TERMINAL cause
creates an escalation and blocks dependants. Real effects: A's LeaseManager and TaskRunEffects; other owners'
effects are recorded stubs, other owners' guards allow (they are not under test here)."""
from __future__ import annotations

import pytest

from asmh.core.entities import EntitySchemaViolation
from asmh.core.interfaces import Conflict, PreconditionFailed, new_id
from asmh.core.statemachines import k2
from asmh.core.store import InMemoryStateStore, SqliteStateStore
from asmh.core.transitions import Command, TransitionEngine, pair_consistent, rebuild
from asmh.sched.leases import LeaseManager
from asmh.sched.task_effects import VERIFICATION_CONTROLLER_ACTOR, TaskRunEffects, resumable
from tests.dev.k5_fixtures import k5_entity

K2 = k2()
ACTOR = {"id": "scheduler", "kind": "service"}
PRJ, OTHER = new_id("prj"), new_id("prj")
PREDICATES = {p.split("(")[0].strip() for t in K2.transitions.values() for p in t.pre}
IN_TXN = [e for e, v in K2.effect_registry.items() if v.get("timing") == "in_txn"]
TASK = K2.machines["task"]
RUN = K2.machines["execution_run"]
TASK_T = {tid: t for tid, t in TASK.transitions.items()}
RUN_STATES = (None,) + RUN.states
_n = iter(range(10**9))


class World:
    def __init__(self, store, runtime_for=None, profile_for=None, **guard_overrides):
        self.store, self.calls = store, []
        self.leases = LeaseManager(None, clock=lambda: 1000.0, ttl=300)
        self.fx = TaskRunEffects(runtime_for=runtime_for, profile_for=profile_for)
        guards = {p: (lambda ctx: True) for p in PREDICATES}
        guards.update(self.fx.guards())
        guards.update(guard_overrides)
        effects = {e: self._stub(e) for e in IN_TXN}
        effects.update(self.leases.effects())
        effects.update(self.fx.effects())
        self.eng = TransitionEngine(store, guards=guards, effects=effects)
        self.leases.engine = self.eng

    def _stub(self, name):
        def fx(ctx):
            self.calls.append((name, ctx.machine, ctx.entity_id))
        return fx

    def cmd(self, machine, eid, tid, project=PRJ, **kw):
        return Command(machine, eid, tid, self.get(machine, eid).version, ACTOR, f"k{next(_n)}", project, **kw)

    def fire(self, machine, eid, tid, **kw):
        return self.eng.transition(self.cmd(machine, eid, tid, **kw))

    def get(self, machine, eid):
        with self.store.read() as u:
            return u.projections.get(machine, eid)

    def put(self, machine, eid, state, data, project=PRJ, actor=ACTOR):
        """Fixture write (creation events only, never a transition), by `actor` (checkpoint 30: a verification stop
        counts for T19 only when the verification controller's identity wrote it)."""
        cur = self.get(machine, eid)
        if cur is None:
            self.eng.create(machine, eid, project_id=project, actor=ACTOR, idempotency_key="c",
                            data=k5_entity(machine, {"project_id": project, **data}))
            cur = self.get(machine, eid)
        with self.store.transaction() as u:
            self.eng._write_entity(u, Command(machine, eid, "", 0, actor, "", project), machine, eid, state,
                                   k5_entity(machine, {**dict(cur.data), **data}, state), cur.version, causation_id=None, note="fixture")
        return eid

    def task(self, state="PENDING", run_state=None, project=PRJ, **data):
        t = new_id("tsk")
        data.setdefault("depends_on", [])
        if run_state is not None:
            r = new_id("run")
            self.put("execution_run", r, run_state, {"task_id": t}, project)
            data["current_run_id"] = r
        return self.put("task", t, state, data, project)


@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path):
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    yield s
    s.close()


def rejections(store, eid):
    return [e for e in store.iter_events() if e.subject_id == eid and e.type == "request.rejected"]


# ------------------------------------------------------------------------------------------------ AT-FR-SM-01

FACTS = {"T09": "TIMEOUT", "T10": "POLICY_DENIAL", "T13": "TEST_ASSERTION"}     # trigger-reported failure class
SUSPENDED_FROM = {"T11": "RUNNING", "T22": "VERIFYING"}


def _fire_listed(src, tid):
    """Fire a listed transition from `src` in some INV-01..06 consistent world; True if it committed to `to`."""
    for rs in RUN_STATES:
        w = World(InMemoryStateStore())
        t = w.task(src, rs, lease_token=1, lease_id="x#1", lease_expires=2000.0,
                   **({"suspended_from": SUSPENDED_FROM[tid]} if tid in SUSPENDED_FROM else {}))
        if tid == "T19" and src == "VERIFYING":
            w.put("task", t, src, {"verification_stop": {"by": "asmh-verification-controller",
                                                         "run_id": w.get("task", t).data.get("current_run_id")}},
                  actor=VERIFICATION_CONTROLLER_ACTOR)
        if not pair_consistent("task", w.get("task", t), "execution_run",
                               w.get("execution_run", w.get("task", t).data.get("current_run_id", "")) if rs else None):
            continue
        try:
            if tid == "T19" and rs == "CANCELLING":     # confirmation arrives on the run (R11); T19 couples
                w.fire("execution_run", w.get("task", t).data["current_run_id"], "R11")
                res = w.get("task", t)
            else:
                res = w.fire("task", t, tid, guard_inputs={"failure_class": FACTS[tid]} if tid in FACTS else {},
                             # FR-DT-01: a K5 SUSPENDED task records why (every production T07 names its reason)
                             **({"payload": {"reason": "LOOP_DETECTED"}} if tid == "T07" else {}))
        except (Conflict, PreconditionFailed):
            continue
        if res.state == TASK_T[tid].to:
            return True
    return False


def test_all_144_task_state_pairs():
    assert len(TASK.states) == 12
    pairs = [(s, d) for s in TASK.states for d in TASK.states]
    assert len(pairs) == 144
    listed = {}
    for tid, tr in TASK_T.items():
        for s in tr.from_states:
            listed.setdefault((s, tr.to), []).append(tid)
    checked = 0
    for s, d in pairs:
        if (s, d) in listed:
            for tid in listed[(s, d)]:
                assert _fire_listed(s, tid), f"{tid} {s}->{d} did not commit with its guards holding"
        else:
            w = World(InMemoryStateStore())
            t = w.task(s)
            # every transition into d is refused from s; a state nothing enters (PENDING) is requested through
            # any transition not enabled from s
            into = [x for x, tr in TASK_T.items() if tr.to == d]
            for tid in into or [next(x for x, tr in TASK_T.items() if s not in tr.from_states)]:
                with pytest.raises(Conflict, match="not enabled"):
                    w.fire("task", t, tid)
            assert w.get("task", t).state == s
            assert rejections(w.store, t), f"{s}->{d} rejection not logged"
        checked += 1
    assert checked == 144


def test_a_suspension_without_a_reason_is_refused_by_the_k5_task_schema(store):
    """FR-DT-01: K5 task requires suspension_reason on a SUSPENDED task; a T07 that names none commits nothing and
    the refusal is logged."""
    w = World(store)
    t = w.task("RUNNING", "RUNNING", lease_token=1, lease_id="x#1", lease_expires=2000.0)
    before = w.get("task", t)
    with pytest.raises(EntitySchemaViolation, match="suspension_reason"):
        w.fire("task", t, "T07")
    assert w.get("task", t) == before and rejections(w.store, t)
    assert w.fire("task", t, "T07", payload={"reason": "LOOP_DETECTED"}).state == "SUSPENDED"


def test_run_machine_table_and_illegal_run_transitions(store):
    w = World(store)
    for tid, tr in RUN.transitions.items():
        for s in RUN.states:
            r = new_id("run")
            w.put("execution_run", r, s, {"task_id": new_id("tsk")})
            if s in tr.from_states:
                continue                         # legal edges are exercised with their task partner elsewhere
            with pytest.raises(Conflict, match="not enabled"):
                w.fire("execution_run", r, tid)
    assert len(RUN.states) == 13


# ------------------------------------------------------------------------------------------------ runs

def test_lease_creates_a_requested_run_carrying_the_lease_token(store):
    w = World(store)
    t = w.task("READY")
    w.fire("task", t, "T03")
    task = w.get("task", t)
    run = w.get("execution_run", task.data["current_run_id"])
    assert task.state == "LEASED" and run.state == "REQUESTED"
    assert run.data["fencing_token"] == task.data["lease_token"] == 1
    assert run.data["task_id"] == t and run.data["task_ref"]["id"] == t and run.data["mode"] == "START"
    with store.read() as u:
        live = u.projections.digest()
    assert rebuild(store) == live


def test_new_run_records_the_locally_negotiated_runtime_or_the_lease_fails_closed(store):
    picks = {"ok": {"name": "asmh-pi", "version": "0.73.1", "adapter_digest": "sha256:" + "a" * 64}, "none": None,
             "nameless": {"version": "1"}}
    w = World(store, runtime_for=lambda d: picks[d.get("pick", "ok")])
    t = w.task("READY")
    w.fire("task", t, "T03")
    assert w.get("execution_run", w.get("task", t).data["current_run_id"]).data["runtime"]["name"] == "asmh-pi"
    for pick in ("none", "nameless"):
        t2 = w.task("READY", pick=pick)
        with pytest.raises(Conflict):
            w.fire("task", t2, "T03")
        assert w.get("task", t2).state == "READY" and w.get("task", t2).data.get("current_run_id") is None


def test_new_run_records_the_execution_profile_of_an_assurance_job_or_the_lease_fails_closed(store):
    """CR-0014: a VERIFICATION_JOB run carries its Z4 profile (C13.14: TEST_AUTHORING -> test_author) for B's sandbox
    manager; other tasks get none (B uses the task role); an empty answer fails the lease transaction."""
    table = {"TEST_AUTHORING": "test_author"}
    w = World(store, profile_for=lambda d: (table.get(d.get("assurance_type"), "") if d.get("kind") == "VERIFICATION_JOB"
                                            else None))
    t = w.task("READY", kind="VERIFICATION_JOB", assurance_type="TEST_AUTHORING")
    w.fire("task", t, "T03")
    assert w.get("execution_run", w.get("task", t).data["current_run_id"]).data["profile"] == "test_author"
    b = w.task("READY", kind="IMPLEMENTATION")
    w.fire("task", b, "T03")
    assert "profile" not in w.get("execution_run", w.get("task", b).data["current_run_id"]).data
    # FR-DT-01: an assurance job of a type K5 does not know is refused at write and nothing is committed
    with pytest.raises(EntitySchemaViolation, match="assurance_type"):
        w.task("READY", kind="VERIFICATION_JOB", assurance_type="UNKNOWN")
    # a K5 assurance type the profile table does not map: the empty answer fails the lease closed
    bad = w.task("READY", kind="VERIFICATION_JOB", assurance_type="SEMANTIC_JUDGE")
    with pytest.raises(Conflict, match="no execution profile"):
        w.fire("task", bad, "T03")
    assert w.get("task", bad).state == "READY"


def test_resumable_suspended_run_is_resumed_under_the_new_token(store):
    w = World(store)
    t = w.task("READY", "SUSPENDED", lease_token=3)
    r = w.get("task", t).data["current_run_id"]
    w.put("execution_run", r, "SUSPENDED", {"resume": "session", "adapter_resume_token": "rt-1"})
    w.fire("task", t, "T03")                                              # R06 couples in the same transaction
    task, run = w.get("task", t), w.get("execution_run", r)
    assert task.data["current_run_id"] == r and run.state == "RESUMING"
    assert run.data["fencing_token"] == task.data["lease_token"] == 4 and run.data["mode"] == "RESUME"


@pytest.mark.parametrize("run_data", [{}, {"resume": "session"}, {"resume": "none", "adapter_resume_token": "x"},
                                      {"resume": "session", "adapter_resume_token": ""}])
def test_unresumable_suspended_run_is_superseded_by_a_restart(store, run_data):
    w = World(store)
    t = w.task("READY", "SUSPENDED", lease_token=3)
    old = w.get("task", t).data["current_run_id"]
    w.put("execution_run", old, "SUSPENDED", run_data)
    assert not resumable(w.get("execution_run", old).data)
    w.fire("task", t, "T03")                                              # R08 supersedes the old run
    task = w.get("task", t)
    new = w.get("execution_run", task.data["current_run_id"])
    assert w.get("execution_run", old).state == "SUPERSEDED"
    assert new.entity_id != old and new.state == "REQUESTED" and new.data["mode"] == "RESTART"
    assert new.data["restart_of"] == old and new.data["fencing_token"] == 4


def _restart_checks(w, t, old, seq):
    task = w.get("task", t)
    new = w.get("execution_run", task.data["current_run_id"])
    assert new.entity_id != old and new.state == "REQUESTED" and new.data["mode"] == "RESTART"
    assert new.data["restart_of"] == old and new.data["checkpoint_seq"] == seq
    assert new.data["fencing_token"] == task.data["lease_token"]
    assert w.get("execution_run", old).state in ("EXPIRED", "FAILED", "SUPERSEDED")       # never resumed
    return new


def test_recovery_after_lease_expiry_restarts_from_the_checkpoint(store):
    """FR-SM-11 / review A01: an EXPIRED run is never resumed, even if it declared session resume.
    Proves AT-FR-SM-11: the recovery produces a RESTART run from the checkpoint seq, never a resume of the old run.
    """
    w = World(store)
    t = w.task("RUNNING", "RUNNING", lease_token=2, lease_expiries=0)
    old = w.get("task", t).data["current_run_id"]
    w.put("execution_run", old, "RUNNING", {"checkpoint_seq": 5, "resume": "session", "adapter_resume_token": "rt"})
    w.fire("execution_run", old, "R14")                                   # T08 couples: task back to READY
    assert w.get("task", t).state == "READY"
    w.fire("task", t, "T03")
    _restart_checks(w, t, old, 5)


def test_recovery_after_a_failed_run_restarts_from_the_checkpoint(store):
    w = World(store)
    t = w.task("RUNNING", "RUNNING", lease_token=2)
    old = w.get("task", t).data["current_run_id"]
    w.put("execution_run", old, "RUNNING", {"checkpoint_seq": 2})
    w.fire("execution_run", old, "R13", guard_inputs={"failure_class": "RUNTIME_EXCEPTION"})   # T09 couples
    assert w.get("task", t).state == "FAILED_RETRYABLE"
    w.fire("task", t, "T14")
    w.fire("task", t, "T03")
    _restart_checks(w, t, old, 2)


def test_resume_refusal_restarts_from_the_checkpoint(store):
    """Proves AT-FR-SM-11: the recovery produces a RESTART run from the checkpoint seq, never a resume of the old run."""
    w = World(store)
    t = w.task("READY", "SUSPENDED", lease_token=3)
    old = w.get("task", t).data["current_run_id"]
    w.put("execution_run", old, "SUSPENDED", {"resume": "none", "checkpoint_seq": 4})
    w.fire("task", t, "T03")                                              # R08 supersedes in the same transaction
    _restart_checks(w, t, old, 4)


def test_a_run_without_a_recorded_checkpoint_restarts_from_the_tasks_start(store):
    w = World(store)
    t = w.task("READY", "EXPIRED", lease_token=2)
    old = w.get("task", t).data["current_run_id"]
    w.fire("task", t, "T03")
    _restart_checks(w, t, old, 0)


@pytest.mark.parametrize("prev", ["REJECTED", "CANCELLED", "COMPLETED"])
def test_nothing_to_restart_from_starts_a_fresh_run(store, prev):
    """Adapter refusal in negotiation (REJECTED): nothing ran; CANCELLED / COMPLETED: no recovery."""
    w = World(store)
    t = w.task("READY", prev, lease_token=2)
    old = w.get("task", t).data["current_run_id"]
    w.fire("task", t, "T03")
    new = w.get("execution_run", w.get("task", t).data["current_run_id"])
    assert new.entity_id != old and new.data["mode"] == "START" and "restart_of" not in new.data


def test_control_plane_crash_recovery_restarts_and_never_resumes(tmp_path):
    """A crash with a live run: the restarted control plane recovers its projections from the log, the lease expires
    (R14 + T08), and the next lease RESTARTs from the run's checkpoint.
    Proves AT-FR-SM-11: the recovery produces a RESTART run from the checkpoint seq, never a resume of the old run.
    """
    from asmh.core.transitions import recover
    path = tmp_path / "crash.db"
    w = World(SqliteStateStore(path))
    t = w.task("RUNNING", "RUNNING", lease_token=2)
    old = w.get("task", t).data["current_run_id"]
    w.put("execution_run", old, "RUNNING", {"checkpoint_seq": 7, "resume": "session", "adapter_resume_token": "rt"})
    w.store.close()                                                       # crash: nothing in memory survives
    store = SqliteStateStore(path)
    try:
        rep = recover(store)
        assert rep.chain_ok and not rep.read_only
        w2 = World(store)
        assert w2.get("task", t).state == "RUNNING" and w2.get("execution_run", old).state == "RUNNING"
        w2.fire("execution_run", old, "R14")
        w2.fire("task", t, "T03")
        new = _restart_checks(w2, t, old, 7)
        assert new.data["mode"] != "RESUME" and w2.get("execution_run", old).state == "EXPIRED"
    finally:
        store.close()


def test_lease_refused_while_the_task_still_has_a_live_run(store):
    w = World(store)
    t = w.task("READY", "RUNNING", lease_token=2)
    with pytest.raises((Conflict, PreconditionFailed)):
        w.fire("task", t, "T03")
    assert w.get("task", t).state == "READY"


def test_resume_impossible_restarts_under_the_same_lease(store):
    w = World(store)
    t = w.task("LEASED", "RESUMING", lease_token=7)
    old = w.get("task", t).data["current_run_id"]
    w.fire("execution_run", old, "R10")
    task = w.get("task", t)
    new = w.get("execution_run", task.data["current_run_id"])
    assert w.get("execution_run", old).state == "SUPERSEDED" and new.state == "REQUESTED"
    assert new.data["restart_of"] == old and new.data["fencing_token"] == 7 and new.data["mode"] == "RESTART"
    assert pair_consistent("task", task, "execution_run", new)


def test_restart_of_a_run_that_is_not_current_is_refused(store):
    w = World(store)
    t = w.task("LEASED", "REQUESTED", lease_token=1)
    stray = new_id("run")
    w.put("execution_run", stray, "RESUMING", {"task_id": t})
    with pytest.raises(Conflict, match="not its task's current run"):
        w.fire("execution_run", stray, "R10")


# ------------------------------------------------------------------------------------------------ attempts (FR-SM-04)

def test_attempts_counted_on_retry_and_reset_on_reopen(store):
    w = World(store)
    t = w.task("FAILED_RETRYABLE", attempt=1, lease_expiries=2)
    w.fire("task", t, "T14")
    assert w.get("task", t).data["attempt"] == 2
    w.put("task", t, "FAILED_TERMINAL", {})
    w.fire("task", t, "T17")                                              # owner reopen (ESCALATION approval)
    d = w.get("task", t).data
    assert d["attempt"] == 0 and d["lease_expiries"] == 0


def test_attempt_limit_guard_decides_retry_versus_terminal(store):
    def exhausted(ctx):
        d = ctx.entity.data
        return int(d.get("attempt", 0)) >= int(d.get("max_attempts", 3)), "attempts remain"

    w = World(store, attempts_exhausted=exhausted)                       # attempts_remaining: A's real guard
    t = w.task("FAILED_RETRYABLE", attempt=0, max_attempts=2)
    for _ in range(2):
        with pytest.raises(PreconditionFailed):
            w.fire("task", t, "T15")
        w.fire("task", t, "T14")
        w.put("task", t, "FAILED_RETRYABLE", {})
    with pytest.raises(PreconditionFailed) as exc:
        w.fire("task", t, "T14")
    assert any(f.startswith("attempts_remaining") for f in exc.value.extensions["failed"])
    w.fire("task", t, "T15")
    assert w.get("task", t).state == "FAILED_TERMINAL" and w.get("task", t).data["attempt"] == 2


# ------------------------------------------------------------------------------------------------ AT-FR-SM-06

@pytest.mark.parametrize("cause,src,tid", [("policy denial", "RUNNING", "T10"), ("unrecoverable", "VERIFYING", "T10"),
                                           ("infra limit", "LEASED", "T10"), ("retry limit", "FAILED_RETRYABLE", "T15"),
                                           ("no compliant runtime", "READY", "T21")])
def test_every_terminal_cause_escalates_and_blocks_dependants(store, cause, src, tid):
    w = World(store)
    run = {"RUNNING": "RUNNING", "VERIFYING": None, "LEASED": "REQUESTED"}.get(src)
    t = w.task(src, run, lease_token=1, lease_id="x#1", lease_expires=2000.0)
    a = w.task("PENDING", depends_on=[t])
    b = w.task("READY", depends_on=[a])                                   # transitive dependant
    c = w.task("RUNNING", "RUNNING", depends_on=[t])                      # running dependant: its own path decides
    d = w.task("PENDING")                                                 # unrelated
    e = w.task("PENDING", project=OTHER, depends_on=[t])                  # another project's task never touched
    w.fire("task", t, tid, payload={"reason": cause}, guard_inputs={"failure_class": {
        "policy denial": "POLICY_DENIAL", "unrecoverable": "UNRECOVERABLE", "infra limit": "INFRA_LIMIT"}.get(cause)})
    assert w.get("task", t).state == "FAILED_TERMINAL"
    assert ("escalation.create", "task", t) in w.calls
    assert w.get("task", a).state == "BLOCKED" and list(w.get("task", a).data["blocked_by"]) == [t]
    assert w.get("task", b).state == "BLOCKED"
    assert w.get("task", c).state == "RUNNING" and w.get("task", d).state == "PENDING"
    assert w.get("task", e).state == "PENDING"
    with store.read() as u:
        live = u.projections.digest()
    assert rebuild(store) == live


def test_cancellation_blocks_dependants(store):
    w = World(store)
    t = w.task("PENDING")
    a = w.task("READY", depends_on=[t])
    w.fire("task", t, "T18")
    assert w.get("task", t).state == "CANCELLED" and w.get("task", a).state == "BLOCKED"


# ------------------------------------------------------------------------------------------------ runtime exclusion

def test_rejected_runtime_is_excluded_from_the_next_negotiation(store):
    w = World(store)
    t = w.task("LEASED", "NEGOTIATING", lease_token=1)
    r = w.get("task", t).data["current_run_id"]
    w.put("execution_run", r, "NEGOTIATING", {"runtime": {"name": "pi", "version": "0.73.1",
                                                           "adapter_digest": "sha256:" + "a" * 64}})
    w.fire("execution_run", r, "R02")                                     # R02 couples T05
    task = w.get("task", t)
    assert task.state == "READY" and list(task.data["rejected_runtimes"]) == ["pi"]
    assert task.data["lease_expiries"] == 1


def test_lease_expiry_before_negotiation_ends_excludes_nothing(store):
    w = World(store)
    t = w.task("LEASED", "NEGOTIATING", lease_token=1)
    r = w.get("task", t).data["current_run_id"]
    w.fire("execution_run", r, "R14")                                     # lease expired: R14 couples T05
    task = w.get("task", t)
    assert task.state == "READY" and "rejected_runtimes" not in task.data and task.data["lease_expiries"] == 1


def test_rejected_run_without_a_runtime_name_fails_closed(store):
    w = World(store)
    t = w.task("LEASED", "NEGOTIATING", lease_token=1)
    r = w.get("task", t).data["current_run_id"]
    with pytest.raises(Conflict, match="names no runtime"):
        w.fire("execution_run", r, "R02")
    assert w.get("task", t).state == "LEASED" and w.get("execution_run", r).state == "NEGOTIATING"


# ------------------------------------------------------------------------------------------------ trigger facts

@pytest.mark.parametrize("tid,src,run,ok,bad", [("T09", "RUNNING", "FAILED", "TIMEOUT", "POLICY_DENIAL"),
                                                ("T13", "VERIFYING", None, "TEST_ASSERTION", "TIMEOUT"),
                                                ("T10", "VERIFYING", None, "UNRECOVERABLE", "TEST_ASSERTION")])
def test_failure_class_guards_read_the_trigger_fact(store, tid, src, run, ok, bad):
    w = World(store)
    t = w.task(src, run, lease_token=1)
    for fc in (bad, None):
        with pytest.raises(PreconditionFailed):
            w.fire("task", t, tid, guard_inputs={"failure_class": fc} if fc else {})
    w.fire("task", t, tid, guard_inputs={"failure_class": ok})
    assert w.get("task", t).state == TASK_T[tid].to


def test_resume_from_suspension_returns_to_where_it_was_suspended(store):
    w = World(store)
    t = w.task("SUSPENDED", suspended_from="VERIFYING")
    with pytest.raises(PreconditionFailed):
        w.fire("task", t, "T11")                                          # suspended from VERIFYING, not RUNNING
    w.fire("task", t, "T22")
    assert w.get("task", t).state == "VERIFYING"


@pytest.mark.parametrize("run_state", ["RUNNING", "CANCELLING", "STARTING", "RESUMING"])
def test_cancel_of_a_live_run_is_refused_until_the_run_is_confirmed_cancelled(store, run_state):
    """Review A02: CANCELLING is a request, not a confirmation."""
    w = World(store)
    t = w.task("RUNNING", run_state, lease_token=1)
    with pytest.raises(PreconditionFailed, match="T19"):
        w.fire("task", t, "T19")
    assert w.get("task", t).state == "RUNNING"


def test_confirmed_run_cancellation_cancels_the_task_in_the_same_transaction(store):
    """The adapter's confirmation (or the cancel-timeout path) applies R11; T19 couples in the same transaction."""
    w = World(store)
    t = w.task("RUNNING", "CANCELLING", lease_token=1)
    r = w.get("task", t).data["current_run_id"]
    w.fire("execution_run", r, "R11")
    assert w.get("execution_run", r).state == "CANCELLED" and w.get("task", t).state == "CANCELLED"


@pytest.mark.parametrize("run_state", ["REQUESTED", "NEGOTIATING"])
def test_a_run_that_never_started_is_cancelled_with_the_task(store, run_state):
    w = World(store)
    t = w.task("LEASED", run_state, lease_token=1)
    w.fire("task", t, "T19")                                              # R16 couples: nothing was started
    assert w.get("task", t).state == "CANCELLED"
    assert w.get("execution_run", w.get("task", t).data["current_run_id"]).state == "CANCELLED"


def test_cancel_while_verifying_needs_the_controller_to_stop_this_runs_verification_job(store):
    w = World(store)
    t = w.task("VERIFYING", "COMPLETED", lease_token=1)
    r = w.get("task", t).data["current_run_id"]
    good = {"by": "asmh-verification-controller", "run_id": r, "stopped_at": "2026-12-12T20:00:00Z"}
    # checkpoint 30: the controller's exact field written by ANOTHER writer (the scheduler's identity) is refused too
    for stop in (None, {"by": "builder-1", "run_id": r}, {"by": "asmh-verification-controller", "run_id": "run_x"},
                 good):
        if stop is not None:
            w.put("task", t, "VERIFYING", {"verification_stop": stop})
        with pytest.raises(PreconditionFailed, match="T19"):
            w.fire("task", t, "T19")
    w.put("task", t, "VERIFYING", {"verification_stop": dict(good, stopped_at="2026-12-12T20:00:01Z")},
          actor=VERIFICATION_CONTROLLER_ACTOR)
    w.fire("task", t, "T19")
    assert w.get("task", t).state == "CANCELLED" and w.get("execution_run", r).state == "COMPLETED"


# ------------------------------------------------------------------- R13 routing of K5 recovery classes (LLD C03.5)

def _k5_failure_classes():
    import json
    from pathlib import Path
    import asmh.schemas
    doc = json.loads((Path(asmh.schemas.__file__).parent / "k5" / "common.schema.json").read_text())
    return doc["$defs"]["failureClass"]["enum"]


def test_every_k5_recovery_class_has_one_r13_route():
    """A new K5 failure class fails the build until C03.5 routes it (T09, T10, or a named suspension)."""
    from asmh.sched.task_effects import K5_RETRYABLE, K5_TERMINAL, NOT_ON_R13
    enum = set(_k5_failure_classes())
    routes = [K5_RETRYABLE, K5_TERMINAL, NOT_ON_R13]
    assert set().union(*routes) == enum
    assert sum(len(r) for r in routes) == len(enum)                      # disjoint: one route per class


@pytest.mark.parametrize("cls", _k5_failure_classes())
def test_a_failed_run_result_with_a_k5_class_couples_its_c03_5_route(store, cls):
    """Workstream C found that a schema-valid FAILED result (K5 failure.class) coupled neither T09 nor T10."""
    from asmh.core.api import PreconditionFailed
    from asmh.sched.task_effects import K5_RETRYABLE, K5_TERMINAL
    w = World(store)
    t = w.task("RUNNING", "RUNNING", lease_token=1)
    run = w.get("task", t).data["current_run_id"]
    if cls in K5_RETRYABLE | K5_TERMINAL:
        w.fire("execution_run", run, "R13", guard_inputs={"failure_class": cls})
        assert w.get("execution_run", run).state == "FAILED"
        assert w.get("task", t).state == ("FAILED_RETRYABLE" if cls in K5_RETRYABLE else "FAILED_TERMINAL")
    else:
        with pytest.raises(PreconditionFailed):                                # C03.5 SUSPEND classes
            w.fire("execution_run", run, "R13", guard_inputs={"failure_class": cls})
        assert w.get("task", t).state == "RUNNING" and w.get("execution_run", run).state == "RUNNING"
