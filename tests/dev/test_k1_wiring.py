"""S1.6.1 integration with the core (WS-A): the adapter manager is the registered owner of the four runtime outbox
effects, drives a real ProcessAdapter, and its outcomes are applied by the real TransitionEngine with coupling
(R03, R04+T04), fencing and idempotency. A dispatch queued under an old lease is dropped."""
import pytest

from asmh.adapters.api import AdapterManager
from asmh.adapters.conformance import ProbeLedger, ProbeRecord
from asmh.adapters.wiring import EngineRuns, register_runtime_effects, trigger_transitions
from asmh.core.api import Command, Conflict, InMemoryStateStore, OutboxDispatcher, SqliteStateStore, TransitionEngine
from asmh.core.interfaces import new_id
from tests.dev.k1_support import Clock, ProcessAdapter, Sandbox, start_request
from tests.dev.k5_fixtures import K5_RUN_STARTED, k5_entity, k5_run, k5_task

ACTOR = {"id": "scheduler", "kind": "service"}
PRJ = new_id("prj")


def _engine(store):
    k2 = TransitionEngine(store, guards={}, effects={}).k2
    preds = {p.split("(")[0].strip() for t in k2.transitions.values() for p in t.pre}
    in_txn = [e for e, v in k2.effect_registry.items() if v.get("timing") == "in_txn"]
    return TransitionEngine(store, guards={p: (lambda ctx: True) for p in preds},
                            effects={e: (lambda ctx: None) for e in in_txn})


@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path):
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    yield s
    s.close()


def _seed(eng, adapter, token=1):
    t, r = new_id("tsk"), new_id("run")
    # LLD C02.2: a run is fenced by its task's current lease; the run copies the task's lease_token.
    eng.create("task", t, project_id=PRJ, actor=ACTOR, idempotency_key="c",
               data=k5_task(**{"current_run_id": r, "lease_token": token}))
    eng.create("execution_run", r, project_id=PRJ, actor=ACTOR, idempotency_key="c",
               data=k5_run(t, **{**K5_RUN_STARTED,      # owner decision 4: the start facts a plane's R04 records
                                 "task_id": t, "fencing_token": token,
                     "runtime": {"name": "proc-loop", "version": "1.0", "adapter_digest": adapter.digest}}))
    with eng.store.transaction() as u:
        cur = u.projections.get("task", t)
        eng._write_entity(u, Command("task", t, "", 0, ACTOR, "fx", PRJ), "task", t, "LEASED", k5_entity("task", cur.data, "LEASED"), cur.version,
                          causation_id=None, note="fixture state")
    return t, r


def _state(store, machine, eid):
    with store.read() as u:
        p = u.projections.get(machine, eid)
        return p.state, p


def test_trigger_map_comes_from_k2(store):
    m = trigger_transitions(_engine(store))
    assert m == {"negotiation.pass": "R03", "negotiation.fail": "R02", "runtime.start_ack": "R04",
                 "runtime.resume_ok": "R07", "runtime.resume_impossible": "R10", "runtime.cancel_ack": "R11",
                 "cancel.timeout": "R11", "runtime.error": "R13"}


def test_negotiate_then_start_through_the_dispatcher_reaches_running(store):
    clock = Clock()
    adapter = ProcessAdapter(clock=clock)
    try:
        eng = _engine(store)
        t, r = _seed(eng, adapter)
        reqs = {"negotiate": {"task_id": t, "run_id": r, "adapter_digest": adapter.digest,
                              "required_policies": ["cancel"], "required_model_features": [],
                              "min_context_tokens": 1000, "model_profile": "art_01JF0000000000000000000000"},
                "start": start_request(r, t, 1, clock=clock)}

        def build(run_id, op, key):
            req = dict(reqs[op])
            if key is not None:
                req["idempotency_key"] = key
            return req
        runs = EngineRuns(store=store, engine=eng, request_builder=build)
        d = adapter.declare()
        led = ProbeLedger([ProbeRecord(new_id("evd"), "cancel", d["adapter"]["digest"], d["runtime"]["name"],
                                       d["runtime"]["version"], True, "2026-12-12T08:00:00Z", "test")])
        mgr = AdapterManager(adapters={adapter.digest: adapter}, runs=runs, sandbox=Sandbox(adapter), probes=led)
        disp = OutboxDispatcher(store)
        register_runtime_effects(disp, mgr, store)
        with pytest.raises(Conflict):                   # one owner per effect
            register_runtime_effects(disp, mgr, store)

        eng.transition(Command("execution_run", r, "R01", 1, ACTOR, "r01", PRJ))
        disp.dispatch_once()
        assert _state(store, "execution_run", r)[0] == "STARTING"
        disp.dispatch_once()
        assert _state(store, "execution_run", r)[0] == "RUNNING"
        assert _state(store, "task", t)[0] == "RUNNING"            # T04 coupled with R04
        assert adapter.launches == 1
        # a duplicate delivery of the start effect records nothing new and starts nothing
        n = len(list(store.iter_events()))
        mgr.handle("runtime.start", r, 1)
        assert adapter.launches == 1 and len(list(store.iter_events())) == n
        evs = [e for e in store.iter_events() if e.subject_id == r and e.transition_id in ("R03", "R04")]
        assert [e.transition_id for e in evs] == ["R03", "R04"]
        assert evs[1].payload["command"]["payload"]["outcome"]["status"] == "STARTED"
    finally:
        adapter.kill_all()


def test_effect_queued_under_an_old_lease_is_dropped(store):
    clock = Clock()
    adapter = ProcessAdapter(clock=clock)
    eng = _engine(store)
    t, r = _seed(eng, adapter, token=1)
    eng.transition(Command("execution_run", r, "R01", 1, ACTOR, "r01", PRJ))       # queued under token 1
    with store.transaction() as u:                                                # a newer lease (token 2)
        cur = u.projections.get("execution_run", r)
        eng._write_entity(u, Command("execution_run", r, "", 0, ACTOR, "fx2", PRJ), "execution_run", r, cur.state,
                          k5_entity("execution_run", {**dict(cur.data), "fencing_token": 2}, cur.state), cur.version, causation_id=None, note="new lease")
        tcur = u.projections.get("task", t)
        eng._write_entity(u, Command("task", t, "", 0, ACTOR, "fx3", PRJ), "task", t, tcur.state,
                          k5_entity("task", {**dict(tcur.data), "lease_token": 2}, tcur.state), tcur.version, causation_id=None, note="new lease")

    def build(*a):
        raise AssertionError("a stale dispatch must not build a request")
    runs = EngineRuns(store=store, engine=eng, request_builder=build)
    mgr = AdapterManager(adapters={adapter.digest: adapter}, runs=runs, sandbox=Sandbox())
    disp = OutboxDispatcher(store)
    register_runtime_effects(disp, mgr, store)
    rep = disp.dispatch_once()
    assert rep.done == 1 and rep.failed == 0
    assert _state(store, "execution_run", r)[0] == "NEGOTIATING" and adapter.launches == 0


def test_outcome_for_a_run_that_moved_on_is_not_recorded(store):
    clock = Clock()
    adapter = ProcessAdapter(clock=clock)
    eng = _engine(store)
    t, r = _seed(eng, adapter)
    runs = EngineRuns(store=store, engine=eng, request_builder=lambda *a: {})
    n = len(list(store.iter_events()))
    runs.record(r, "runtime.start_ack", {"status": "STARTED"}, fencing_token=1)    # run is REQUESTED, not STARTING
    assert _state(store, "execution_run", r)[0] == "REQUESTED" and len(list(store.iter_events())) == n
