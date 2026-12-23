"""S1.1.2: atomic transition function, coupling (INV-17), projections, outbox recording, idempotent replay,
rejection logging, rebuild and recovery (FR-CP-01, FR-CP-02, FR-SM-01, FR-SM-03; LLD C02.2, C02.3, C02.7)."""
from __future__ import annotations

import os
import subprocess
import sys
import textwrap

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

from asmh.core.interfaces import Conflict, NotFound, PreconditionFailed, Unavailable, ValidationError, new_id
from asmh.core.statemachines import k2
from asmh.core.store import InMemoryStateStore, SqliteStateStore
from asmh.core.transitions import (Command, TransitionEngine, pair_consistent, rebuild, recover)
from asmh.core.frozen import thaw
from tests.dev.k5_fixtures import K5_RUN_STARTED, k5_approval, k5_decided, k5_requirement, k5_run, k5_task

K2 = k2()
ACTOR = {"id": "scheduler", "kind": "service"}
PRJ = new_id("prj")
ALL_PREDICATES = {t_pre.split("(")[0].strip() for t in K2.transitions.values() for t_pre in t.pre}
IN_TXN = [e for e, v in K2.effect_registry.items() if v.get("timing") == "in_txn"]


def allow_all(**overrides):
    g = {p: (lambda ctx: True) for p in ALL_PREDICATES}
    g.update(overrides)
    return g


def noop_effects(**overrides):
    e = {name: (lambda ctx: None) for name in IN_TXN}
    e.update(overrides)
    return e


@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path):
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    yield s
    s.close()


def engine(store, guards=None, effects=None):
    return TransitionEngine(store, guards=allow_all() if guards is None else guards,
                            effects=noop_effects() if effects is None else effects)


_n = iter(range(10**9))


def cmd(machine, subject, tid, version, key=None, **kw):
    return Command(machine, subject, tid, version, ACTOR, key or f"k{next(_n)}", PRJ, **kw)


def state(store, machine, eid):
    with store.read() as u:
        p = u.projections.get(machine, eid)
        return (p.state, p.version) if p else None


def events(store):
    return list(store.iter_events())


def task_with_run(eng, task_state, run_state):
    """Create a task and its current run directly in the given states (fixture: creation events only)."""
    t, r = new_id("tsk"), new_id("run")
    eng.create("task", t, project_id=PRJ, actor=ACTOR, idempotency_key="c", data=k5_task(**{"current_run_id": r}))
    # owner decision 4 (CR-0039): the run carries its start facts, as a run placed in a started state must
    eng.create("execution_run", r, project_id=PRJ, actor=ACTOR, idempotency_key="c",
               data=k5_run(t, **{"task_id": t, **K5_RUN_STARTED}))
    with eng.store.transaction() as u:
        for machine, eid, st_ in (("task", t, task_state), ("execution_run", r, run_state)):
            cur = u.projections.get(machine, eid)
            data = {**thaw(cur.data), **({"suspended_from": "RUNNING", "suspension_reason": "fixture"}
                                         if (machine, st_) == ("task", "SUSPENDED") else {})}
            eng._write_entity(u, cmd(machine, eid, "", 0), machine, eid, st_, data, cur.version,
                              causation_id=None, note="fixture state")
    return t, r


# ------------------------------------------------------------------------------------------------ basics

def test_transition_appends_event_and_updates_projection_atomically(store):
    eng = engine(store)
    t = new_id("tsk")
    eng.create("task", t, project_id=PRJ, actor=ACTOR, idempotency_key="create", data=k5_task())
    res = eng.transition(cmd("task", t, "T01", 1))
    assert (res.state, res.version, res.replayed) == ("READY", 2, False)
    ev = events(store)[-1]
    assert ev.type == "task.transitioned" and ev.transition_id == "T01" and ev.payload["from"] == "PENDING"
    assert ev.payload["projection"]["state"] == "READY" and state(store, "task", t) == ("READY", 2)
    assert store.verify_chain().ok


@pytest.mark.parametrize("tid, version, exc, reason", [
    ("T04", 1, Conflict, "not enabled"),          # LEASED -> RUNNING from PENDING: illegal
    ("T01", 7, Conflict, "stale version"),
    ("R01", 1, Conflict, "execution_run transition"),
])
def test_illegal_or_stale_transitions_are_rejected_and_logged(store, tid, version, exc, reason):
    eng = engine(store)
    t = new_id("tsk")
    eng.create("task", t, project_id=PRJ, actor=ACTOR, idempotency_key="create", data=k5_task())
    before = len(events(store))
    with pytest.raises(exc, match=reason):
        eng.transition(cmd("task", t, tid, version))
    assert state(store, "task", t) == ("PENDING", 1)
    after = events(store)
    assert len(after) == before + 1 and after[-1].type == "request.rejected"
    assert after[-1].payload["transition_id"] == tid and store.verify_chain().ok


def test_unknown_entity_is_not_found(store):
    with pytest.raises(NotFound):
        engine(store).transition(cmd("task", new_id("tsk"), "T01", 1))


def test_failed_guard_blocks_and_unregistered_guard_fails_closed(store):
    t = new_id("tsk")
    eng = engine(store, guards=allow_all(deps_succeeded=lambda ctx: (False, "dependency tsk_x not SUCCEEDED")))
    eng.create("task", t, project_id=PRJ, actor=ACTOR, idempotency_key="create", data=k5_task())
    with pytest.raises(PreconditionFailed) as e:
        eng.transition(cmd("task", t, "T01", 1))
    assert any("dependency tsk_x" in f for f in e.value.extensions["failed"])
    g = allow_all()
    del g["deps_succeeded"]
    with pytest.raises(PreconditionFailed) as e:
        engine(store, guards=g).transition(cmd("task", t, "T01", 1))
    assert any("no implementation registered" in f for f in e.value.extensions["failed"])
    assert state(store, "task", t) == ("PENDING", 1)


def test_guard_receives_the_argument_and_inputs(store):
    seen = []
    eng = engine(store, guards=allow_all(capability_available=lambda ctx: seen.append(
        (ctx.arg, ctx.command.guard_inputs["task_kind"], ctx.entity.state)) or True))
    t = new_id("tsk")
    eng.create("task", t, project_id=PRJ, actor=ACTOR, idempotency_key="c", data=k5_task())
    eng.transition(cmd("task", t, "T01", 1, guard_inputs={"task_kind": "IMPLEMENTATION"}))
    assert seen == [("task_kind", "IMPLEMENTATION", "PENDING")]


def test_guards_cannot_write(store):
    def sneaky(ctx):
        assert not hasattr(ctx.view, "put") and not hasattr(ctx.view, "events")
        return True
    eng = engine(store, guards=allow_all(deps_succeeded=sneaky))
    t = new_id("tsk")
    eng.create("task", t, project_id=PRJ, actor=ACTOR, idempotency_key="c", data=k5_task())
    assert eng.transition(cmd("task", t, "T01", 1)).state == "READY"


# --------------------------------------------------------------------------------------------- idempotency

def test_replay_returns_the_original_response_and_key_reuse_conflicts(store):
    eng = engine(store)
    t = new_id("tsk")
    eng.create("task", t, project_id=PRJ, actor=ACTOR, idempotency_key="create", data=k5_task())
    first = eng.transition(cmd("task", t, "T01", 1, key="cmd-1"))
    n = len(events(store))
    again = eng.transition(cmd("task", t, "T01", 1, key="cmd-1"))
    assert again.replayed and again.response == first.response and len(events(store)) == n
    with pytest.raises(Conflict, match="different request"):
        eng.transition(cmd("task", t, "T09", 2, key="cmd-1"))
    assert eng.create("task", t, project_id=PRJ, actor=ACTOR, idempotency_key="create", data=k5_task()).replayed
    with pytest.raises(Conflict):
        eng.create("task", t, project_id=PRJ, actor=ACTOR, idempotency_key="other", data=k5_task())


# ------------------------------------------------------------------------------------------------ coupling

def test_coupled_transitions_commit_together(store):
    eng = engine(store)
    t, r = task_with_run(eng, "LEASED", "STARTING")
    res = eng.transition(cmd("task", t, "T04", 2))
    assert state(store, "task", t)[0] == "RUNNING" and state(store, "execution_run", r)[0] == "RUNNING"
    evs = events(store)[-2:]
    assert [e.transition_id for e in evs] == ["T04", "R04"] and evs[1].envelope["causation_id"] == evs[0].id
    assert res.event_ids == tuple(e.id for e in evs)


def test_coupling_that_would_break_inv_01_06_aborts_everything(store):
    eng = engine(store)
    t, r = task_with_run(eng, "LEASED", "REQUESTED")           # T04 needs the run STARTING or RESUMING
    n = len(events(store))
    with pytest.raises(PreconditionFailed, match="violates INV-01..06"):
        eng.transition(cmd("task", t, "T04", 2))
    assert state(store, "task", t) == ("LEASED", 2) and state(store, "execution_run", r) == ("REQUESTED", 2)
    assert [e.type for e in events(store)[n:]] == ["request.rejected"]


def test_coupled_guard_failure_aborts_when_the_pair_would_be_inconsistent(store):
    eng = engine(store, guards=allow_all(run_result_valid=lambda ctx: ctx.machine != "execution_run"))
    t, r = task_with_run(eng, "RUNNING", "RUNNING")
    assert "run_result_valid" in {p.split("(")[0] for p in K2.transition("R12").pre}
    with pytest.raises(PreconditionFailed):
        eng.transition(cmd("task", t, "T06", 2))
    assert state(store, "task", t)[0] == "RUNNING"


def test_outbox_effects_are_recorded_not_performed(store):
    eng = engine(store)
    t, r = task_with_run(eng, "RUNNING", "RUNNING")
    eng.transition(cmd("task", t, "T06", 2))
    with store.read() as u:
        items = u.outbox.items()
    assert sorted(i.effect for i in items) == ["sandbox.destroy", "verification.enqueue"]
    assert all(i.state == "PENDING" for i in items)


def test_in_txn_effect_without_an_owner_refuses_to_commit(store):
    eff = noop_effects()
    del eff["lease.grant"]
    eng = engine(store, effects=eff)
    t = new_id("tsk")
    eng.create("task", t, project_id=PRJ, actor=ACTOR, idempotency_key="c", data=k5_task())
    eng.transition(cmd("task", t, "T01", 1))
    with pytest.raises(Unavailable, match="lease.grant"):
        eng.transition(cmd("task", t, "T03", 2))
    assert state(store, "task", t) == ("READY", 2)


def test_effect_handlers_are_validated_against_the_registry(store):
    with pytest.raises(Exception, match="not in the K2 effect registry"):
        engine(store, effects=noop_effects(**{"made.up": lambda ctx: None}))
    with pytest.raises(Exception, match="INV-10"):
        engine(store, effects=noop_effects(**{"runtime.start": lambda ctx: None}))


def create_run(ctx):
    """Test owner of run.create_or_resume: creates the REQUESTED run and links it to the task."""
    r = new_id("run")
    ctx.put_entity("execution_run", r, "REQUESTED", k5_run(ctx.entity_id), 0)
    ctx.patch(current_run_id=r)


def test_effects_create_entities_and_patch_the_subject_through_events(store):
    eng = engine(store, effects=noop_effects(**{"run.create_or_resume": create_run}))
    t = new_id("tsk")
    eng.create("task", t, project_id=PRJ, actor=ACTOR, idempotency_key="c", data=k5_task())
    eng.transition(cmd("task", t, "T01", 1))
    res = eng.transition(cmd("task", t, "T03", 2))
    with store.read() as u:
        task = u.projections.get("task", t)
        run = u.projections.get("execution_run", task.data["current_run_id"])
    assert task.state == "LEASED" and run.state == "REQUESTED" and res.state == "LEASED"
    assert pair_consistent("task", task, "execution_run", run)
    with store.read() as u:
        live = u.projections.digest()
    assert rebuild(store) == live


def test_fencing_token_must_match_the_current_lease(store):
    eng = engine(store)
    t, r = task_with_run(eng, "LEASED", "STARTING")
    with store.transaction() as u:
        cur = u.projections.get("task", t)
        eng._write_entity(u, cmd("task", t, "", 0), "task", t, "LEASED", {**cur.data, "lease_token": 5},
                          cur.version, causation_id=None, note="lease fixture")
    with pytest.raises(Conflict, match="fencing"):
        eng.transition(cmd("task", t, "T04", 3, fencing_token=4))
    assert eng.transition(cmd("task", t, "T04", 3, fencing_token=5)).state == "RUNNING"


# --------------------------------------------------------------------------------------- rebuild, recovery

def test_recover_rebuilds_projections_behind_the_log(store):
    eng = engine(store, effects=noop_effects(**{"run.create_or_resume": create_run}))
    t = new_id("tsk")
    eng.create("task", t, project_id=PRJ, actor=ACTOR, idempotency_key="c", data=k5_task())
    eng.transition(cmd("task", t, "T01", 1))
    eng.transition(cmd("task", t, "T03", 2))
    with store.read() as u:
        live = u.projections.digest()
    assert recover(store).stale_projections == 0
    with store.transaction() as u:             # projections lost or restored from an older backup
        u.projections.clear()
    rep = recover(store)
    assert rep.chain_ok and rep.rebuilt and rep.stale_projections == 2 and rep.projections_digest == live


def test_recover_enters_read_only_on_a_broken_chain(tmp_path):
    import sqlite3
    path = tmp_path / "s.db"
    s = SqliteStateStore(path)
    eng = engine(s)
    t = new_id("tsk")
    eng.create("task", t, project_id=PRJ, actor=ACTOR, idempotency_key="c", data=k5_task())
    eng.transition(cmd("task", t, "T01", 1))
    raw = sqlite3.connect(path)
    raw.executescript("DROP TRIGGER events_no_update; UPDATE events SET payload=replace(payload,'READY','SUCCEEDED');")
    raw.close()
    s2 = SqliteStateStore(path, verify_on_open=False)
    rep = recover(s2)
    assert not rep.chain_ok and s2.read_only
    with pytest.raises(Unavailable):
        engine(s2).transition(cmd("task", t, "T09", 2))


CHILD = textwrap.dedent("""
    import os, sys
    sys.path.insert(0, {root!r})
    from asmh.core.statemachines import k2
    from asmh.core.store import SqliteStateStore
    from asmh.core.transitions import Command, TransitionEngine
    path, prj, task = sys.argv[1:4]
    K2 = k2()
    guards = {{p.split("(")[0].strip(): (lambda c: True) for t in K2.transitions.values() for p in t.pre}}
    def die(ctx):
        os._exit(9)            # crash after the event was appended, before projection effects finished and COMMIT
    effects = {{e: (lambda c: None) for e, v in K2.effect_registry.items() if v.get("timing") == "in_txn"}}
    effects["lease.grant"] = die
    eng = TransitionEngine(SqliteStateStore(path), guards=guards, effects=effects)
    eng.transition(Command("task", task, "T03", 2, {{"id": "s", "kind": "service"}}, "crash", prj))
""")


def test_crash_between_append_and_effects_is_recovered(tmp_path):
    path = tmp_path / "s.db"
    s = SqliteStateStore(path)
    eng = engine(s)
    t = new_id("tsk")
    eng.create("task", t, project_id=PRJ, actor=ACTOR, idempotency_key="c", data=k5_task())
    eng.transition(cmd("task", t, "T01", 1))
    n = len(events(s))
    s.close()
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    script = tmp_path / "child.py"
    script.write_text(CHILD.format(root=root))
    assert subprocess.run([sys.executable, str(script), str(path), PRJ, t], timeout=120).returncode == 9
    s2 = SqliteStateStore(path)
    rep = recover(s2)
    assert rep.chain_ok and not rep.rebuilt and len(events(s2)) == n
    assert state(s2, "task", t) == ("READY", 2)
    assert engine(s2).transition(cmd("task", t, "T03", 2)).state == "LEASED"     # the command can be retried


# -------------------------------------------------------------------------------------- random walk property

TASK_RUN_TIDS = sorted(t.id for t in K2.transitions.values() if t.machine in ("task", "execution_run"))


@settings(max_examples=80, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(st.lists(st.integers(0, 10**6), min_size=1, max_size=40))
def test_random_walk_keeps_inv_01_06_and_rebuild_equals_live(walk):
    """Each step fires a transition that is enabled from the current task or run state (chosen by the drawn
    integer), with every guard true, so only couplings and the INV-01..06 pair check keep the pair consistent."""
    s = InMemoryStateStore()
    eng = engine(s, effects=noop_effects(**{"run.create_or_resume": create_run,
                                            "run.create_restart": create_run}))
    t = new_id("tsk")
    eng.create("task", t, project_id=PRJ, actor=ACTOR, idempotency_key="c", data=k5_task())
    for pick in walk:
        with s.read() as u:
            task = u.projections.get("task", t)
            rid = task.data.get("current_run_id")
            run = u.projections.get("execution_run", rid) if rid else None
        enabled = [(task, tid) for tid in TASK_RUN_TIDS if K2.transition(tid).machine == "task"
                   and task.state in K2.transition(tid).from_states]
        if run is not None:
            enabled += [(run, tid) for tid in TASK_RUN_TIDS if K2.transition(tid).machine == "execution_run"
                        and run.state in K2.transition(tid).from_states]
        if not enabled:
            break
        subject, tid = enabled[pick % len(enabled)]
        try:
            eng.transition(cmd(K2.transition(tid).machine, subject.entity_id, tid, subject.version))
        except (Conflict, PreconditionFailed):
            pass
        with s.read() as u:
            task = u.projections.get("task", t)
            rid = task.data.get("current_run_id")
            run = u.projections.get("execution_run", rid) if rid else None
        assert pair_consistent("task", task, "execution_run", run), (task.state, run and run.state, tid)
    with s.read() as u:
        live = u.projections.digest()
    assert rebuild(s) == live and s.verify_chain().ok


def test_a_run_is_fenced_by_the_current_lease_of_its_task(store):
    """LLD C02.2 leases.current(subject): a run transition carrying a token is checked against its TASK's current
    lease token (the run's own copy is not authority); a run whose task has no lease, or no task, is refused."""
    eng = engine(store)
    t, r = task_with_run(eng, "LEASED", "NEGOTIATING")

    def v(machine, eid):
        with store.read() as u:
            return u.projections.get(machine, eid).version
    with pytest.raises(Conflict, match="fencing"):                     # task holds no lease token yet
        eng.transition(cmd("execution_run", r, "R03", v("execution_run", r), fencing_token=1))
    with store.transaction() as u:
        cur = u.projections.get("task", t)
        eng._write_entity(u, cmd("task", t, "", 0), "task", t, "LEASED", {**cur.data, "lease_token": 2},
                          cur.version, causation_id=None, note="lease fixture")
        run = u.projections.get("execution_run", r)
        eng._write_entity(u, cmd("execution_run", r, "", 0), "execution_run", r, "NEGOTIATING",
                          {**run.data, "fencing_token": 1}, run.version, causation_id=None, note="run of lease 1")
    with pytest.raises(Conflict, match="fencing"):                     # the run's own (old) copy is not authority
        eng.transition(cmd("execution_run", r, "R03", v("execution_run", r), fencing_token=1))
    assert eng.transition(cmd("execution_run", r, "R03", v("execution_run", r), fencing_token=2)).state == "STARTING"
    orphan = new_id("run")
    eng.create("execution_run", orphan, project_id=PRJ, actor=ACTOR, idempotency_key="c",
               data={"task_ref": {"id": new_id("tsk"), "version": 1}, "mode": "START"})     # names no task_id
    with store.transaction() as u:
        cur = u.projections.get("execution_run", orphan)
        eng._write_entity(u, cmd("execution_run", orphan, "", 0), "execution_run", orphan, "NEGOTIATING", cur.data,
                          cur.version, causation_id=None, note="fixture")
    with pytest.raises(Conflict, match="fencing"):
        eng.transition(cmd("execution_run", orphan, "R03", v("execution_run", orphan), fencing_token=1))


def test_put_record_versions_a_lifecycle_free_record_as_events(store):
    """Records with no K2 machine (merge requests, integration records): event with full after-state, versioned
    projection `record:<type>` RECORDED, optimistic concurrency, idempotent, rebuilt from the log."""
    eng = engine(store)
    rid = new_id("art")
    p1 = eng.put_record("merge_request", rid, {"target": "main", "candidate": "c1"}, project_id=PRJ, actor=ACTOR,
                        idempotency_key="k1")
    assert (p1.entity_type, p1.state, p1.version) == ("record:merge_request", "RECORDED", 1)
    again = eng.put_record("merge_request", rid, {"target": "main", "candidate": "c1"}, project_id=PRJ, actor=ACTOR,
                           idempotency_key="k1")
    assert again.version == 1                                           # same key, same request: replayed
    with pytest.raises(Conflict):
        eng.put_record("merge_request", rid, {"target": "main"}, project_id=PRJ, actor=ACTOR, idempotency_key="k1")
    with pytest.raises(Conflict, match="stale"):
        eng.put_record("merge_request", rid, {"x": 1}, project_id=PRJ, actor=ACTOR, idempotency_key="k2")
    p2 = eng.put_record("merge_request", rid, {"target": "main", "candidate": "c2"}, project_id=PRJ, actor=ACTOR,
                        idempotency_key="k3", expected_version=1)
    assert p2.version == 2 and p2.data["candidate"] == "c2"
    for bad in ("task", "Merge", "a/b", ""):
        with pytest.raises(ValidationError):
            eng.put_record(bad, rid, {}, project_id=PRJ, actor=ACTOR, idempotency_key="k")
    with store.read() as u:
        live = u.projections.digest()
        assert [p.entity_id for p in u.projections.list("record:merge_request")] == [rid]
    assert rebuild(store) == live


def test_an_in_transaction_effect_sees_what_was_committed_after_a_snapshot(store):
    """Checkpoint 16 review CP15-05: a record write whose `then` reads the project's events after a snapshot sequence
    in the SAME transaction can refuse when anything else was committed after the snapshot; the refusal rolls the
    record back."""
    eng = engine(store)
    a, b = new_id("art"), new_id("art")
    eng.put_record("merge_request", a, {"n": 1}, project_id=PRJ, actor=ACTOR, idempotency_key="k1")
    with store.read() as u:
        snap = u.events.since(0, project_id=PRJ)[-1].envelope["seq"]

    def unchanged(ctx):
        later = [e for e in ctx.view.event_subjects_since(snap, project_id=PRJ)
                 if e["subject_type"] != "record:trial_limits"]
        if later:
            raise Conflict(f"committed after the snapshot: {[e['subject_type'] for e in later]}")

    eng.put_record("trial_limits", PRJ, {"done": 1}, project_id=PRJ, actor=ACTOR, idempotency_key="t1", then=unchanged)
    eng.put_record("merge_request", b, {"n": 2}, project_id=PRJ, actor=ACTOR, idempotency_key="k2")
    with pytest.raises(Conflict, match="record:merge_request"):
        eng.put_record("trial_limits", PRJ, {"done": 2}, project_id=PRJ, actor=ACTOR, idempotency_key="t2",
                       expected_version=1, then=unchanged)
    with store.read() as u:
        assert u.projections.get("record:trial_limits", PRJ).data["done"] == 1        # rolled back
        evs = [e.envelope for e in u.events.since(0, project_id=PRJ)]
    assert all(set(e) >= {"seq", "id", "ts"} for e in evs)


# ------------------------------------------------------------------------------------- nested transitions (S1.2.5)
def _approval(store, eng, state_="GRANTED"):
    a = new_id("apr")
    eng.create("approval", a, project_id=PRJ, actor=ACTOR, idempotency_key="c", data=k5_approval())
    with store.transaction() as u:
        p = u.projections.get("approval", a)
        eng._write_entity(u, cmd("approval", a, "", 0), "approval", a, state_, {**thaw(p.data), **k5_decided()},
                          p.version, causation_id=None, note="fixture")
    return a


def test_effect_fired_transition_commits_with_its_cause_and_carries_the_causation(store):
    """EffectContext.transition: Q05's in-transaction effect moves an approval by A04 in the same transaction."""
    holder = {}
    eng = engine(store, effects=noop_effects(**{"invalidation.fan_out": lambda ctx: holder.setdefault(
        "moved", ctx.transition("approval", holder["a"], "A04"))}))
    holder["a"] = _approval(store, eng)
    r = new_id("req")
    eng.create("requirement", r, project_id=PRJ, actor=ACTOR, idempotency_key="c", data=k5_requirement(**{}))
    res = eng.transition(cmd("requirement", r, "Q05", 1))
    assert holder["moved"] is True and state(store, "approval", holder["a"])[0] == "STALE"
    with store.read() as u:
        evs = {e.id: e for e in u.events.since(0)}
    nested = [e for e in evs.values() if e.envelope.get("transition_id") == "A04"]
    assert len(nested) == 1 and nested[0].envelope["causation_id"] in res.event_ids


def test_effect_fired_transition_that_fails_its_guard_aborts_everything_unless_optional(store):
    fails = allow_all(dependency_new_version=lambda ctx: (False, "binding still current"))
    holder = {"optional": False}
    eng = engine(store, guards=fails, effects=noop_effects(**{"invalidation.fan_out": lambda ctx: holder.setdefault(
        "moved", ctx.transition("approval", holder["a"], "A04", if_enabled=holder["optional"]))}))
    holder["a"] = _approval(store, eng)
    r = new_id("req")
    eng.create("requirement", r, project_id=PRJ, actor=ACTOR, idempotency_key="c", data=k5_requirement(**{}))
    with pytest.raises(PreconditionFailed):
        eng.transition(cmd("requirement", r, "Q05", 1, key="q1"))
    assert state(store, "requirement", r)[0] == "DRAFT" and state(store, "approval", holder["a"])[0] == "GRANTED"
    holder["optional"] = True
    eng.transition(cmd("requirement", r, "Q05", 1, key="q2"))
    assert holder["moved"] is False and state(store, "requirement", r)[0] == "WITHDRAWN"
    assert state(store, "approval", holder["a"])[0] == "GRANTED"


def test_nested_transitions_are_bounded(store):
    eng = engine(store)

    def again(ctx):                                    # an effect that keeps firing transitions that fire it again
        r = new_id("req")
        ctx.put_entity("requirement", r, "APPROVED", k5_requirement(project_id=PRJ,
                                                                  approver={"id": "owner", "kind": "human"}), 0)
        ctx.transition("requirement", r, "Q05")
    eng.effects["invalidation.fan_out"] = again
    r = new_id("req")
    eng.create("requirement", r, project_id=PRJ, actor=ACTOR, idempotency_key="c", data=k5_requirement(**{}))
    with pytest.raises(Conflict, match="deeper than"):
        eng.transition(cmd("requirement", r, "Q05", 1))
    assert state(store, "requirement", r)[0] == "DRAFT" and eng._nesting == 0
