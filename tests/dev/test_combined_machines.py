"""S1.2.9 cross-machine couplings in one transaction (FR-SM-10, AT-FR-SM-10; LLD C02.11).

1. Combined model check of the DURABLE engine. The CI job `contract-validator` runs validate_contracts CHK-02 on the
   contracts (product state space of task x execution_run x suspended_from, INV-01..07, INV-12). Here the same
   product graph (`product()` of the frozen validator, over the packaged K2 model the engine loads) drives the real
   TransitionEngine: from every reachable model state, every enabled primary transition is fired on the engine with
   each coupled partner that the model allows, chosen by failing the earlier partners' own guards. The engine's
   resulting (task, run, suspended_from) must be exactly the model's successor, the commit must be one transaction
   (one event per applied transition, both or neither), and no committed state may violate INV-01..07.
2. Fault injection (AT-FR-SM-10): cancellation during an external operation, invalidation of an active task (late
   result refused), verification suspension, no compliant runtime, and a failure inside the coupled transaction
   (nothing half-applied).
"""
from __future__ import annotations

import sys
from importlib import resources
from pathlib import Path

import pytest
import yaml

from asmh.core.interfaces import Conflict, PreconditionFailed, new_id
from asmh.core.store import InMemoryStateStore, SqliteStateStore
from asmh.core.transitions import Command
from tests.dev.test_task_run_machines import FACTS, PRJ, World

ROOT = Path(__file__).resolve().parents[2]


def _validator():
    sys.path.insert(0, str(ROOT / "design/baseline/tools"))
    try:
        import validate_contracts as V          # frozen baseline validator (read-only use)
    finally:
        sys.path.pop(0)
    return V


def _model():
    text = resources.files("asmh.core").joinpath("contracts", "state-machines.yaml").read_text(encoding="utf-8")
    return {"sm": yaml.safe_load(text)}


V = _validator()
M = _model()
G, SEEN = V.product(M)
SUSPENDED_FROM_GUARD = {"T11": "RUNNING", "T22": "VERIFYING"}


def _abstract(w, t):
    task = w.get("task", t)
    run_id = task.data.get("current_run_id")
    run = w.get("execution_run", run_id) if run_id else None
    sf = task.data.get("suspended_from") if task.state == "SUSPENDED" else None     # meaningful only while SUSPENDED
    return task.state, (run.state if run is not None else None), sf


def _world(state, run_data=None, **guards):
    ts, rs, sf = state
    w = World(InMemoryStateStore(), **guards)
    data = {"lease_token": 1, "lease_id": "x#1", "lease_expires": 2000.0}
    if sf is not None:
        data["suspended_from"] = sf
    t = w.task(ts, rs, **data)
    if ts == "VERIFYING" or (ts == "SUSPENDED" and sf == "VERIFYING"):
        w.put("task", t, ts, {"verification_stop": {"by": "asmh-verification-controller",
                                                    "run_id": w.get("task", t).data.get("current_run_id")}})
    if rs is not None:
        w.put("execution_run", w.get("task", t).data["current_run_id"], rs, {"fencing_token": 1, **(run_data or {})})
    return w, t


def _all_true_except(names):
    return {n: (lambda ctx, n=n: (False, f"{n} forced false")) for n in names}


def _fire(state, primary_machine, tid, fail, run_data=None):
    """Fire `tid` on the engine from abstract `state` with the guards in `fail` forced false (everything else true,
    including the real TaskRunEffects guards, so the check is structural: which couplings the engine applies)."""
    k2 = World(InMemoryStateStore()).eng.k2
    true = {p: (lambda ctx: True) for tr in k2.transitions.values() for p in (c.split("(")[0] for c in tr.pre)}
    w, t = _world(state, run_data, **{**true, **_all_true_except(fail)})
    eid = t if primary_machine == "task" else w.get("task", t).data["current_run_id"]
    before = len(list(w.store.iter_events()))
    try:
        w.eng.transition(w.cmd(primary_machine, eid, tid,
                               guard_inputs={"failure_class": FACTS[tid]} if tid in FACTS else {},
                               # FR-DT-01: a K5 SUSPENDED task records why (every production T07 names its reason)
                               **({"payload": {"reason": "LOOP_DETECTED"}} if tid == "T07" else {})))
    except (Conflict, PreconditionFailed) as e:
        return None, str(e), 0
    applied = [e for e in list(w.store.iter_events())[before:] if e.type.endswith(".transitioned")]
    return _abstract(w, t), "", len(applied)


def _edges():
    k2 = World(InMemoryStateStore()).eng.k2
    out = []
    for s, succ in G.items():
        for lab, n in succ:
            parts = lab.split("+")
            primary = k2.transition(parts[0])
            out.append((s, lab, n, primary.machine, parts[0], parts[1] if len(parts) > 1 else None))
    return out


EDGES = _edges()


def _pre(k2, tid):
    return {c.split("(")[0] for c in k2.transition(tid).pre}


def test_the_product_graph_is_the_validators_and_has_no_invariant_violation():
    assert len(G) >= 20 and sum(len(v) for v in G.values()) == len(EDGES)
    assert [v for s in G for v in V.inv_violations(s)] == []


def _forcing(k2, s, primary, partner):
    """Guards to fail so that, with `primary` fired, the engine couples `partner` (None: no partner)."""
    tr = k2.transition(primary)
    pm = "execution_run" if tr.machine == "task" else "task"
    cands = [c for c in tr.couples if k2.transition(c).machine == pm
             and (s[0] if pm == "task" else s[1]) in k2.transition(c).from_states]
    named = f"{tr.machine}.{primary}"
    cands.sort(key=lambda c: named not in (a.strip() for a in k2.transition(c).trigger.split("|")))
    earlier = cands if partner is None else cands[:cands.index(partner)] if partner in cands else None
    if earlier is None:
        return None
    fail = set().union(set(), *(_pre(k2, c) for c in earlier)) - _pre(k2, primary)
    if partner is not None:
        fail -= _pre(k2, partner)
    fail.discard("suspended_from")                 # data guard (T11/T22): the fixture sets suspended_from itself
    if any(not _pre(k2, c) for c in earlier):      # an earlier partner without guards always wins
        return None
    return fail


@pytest.mark.parametrize("edge", EDGES, ids=[f"{e[0][0]}/{e[0][1]}/{e[0][2]}:{e[1]}" for e in EDGES])
def test_every_model_edge_is_one_engine_transaction_with_the_same_result(edge):
    """The engine reproduces the model edge with one primary (either side of a coupled pair, as at run time: the
    run is the primary for R02/R13/R14, the task for T07/T10/T19/T20, LLD C02.11) and commits both or neither."""
    s, lab, n, _machine, a, b = edge
    k2 = World(InMemoryStateStore()).eng.k2
    tries = [(a, b)] + ([(b, a)] if b else [])
    seen = []
    for primary, partner in tries:
        fail = _forcing(k2, s, primary, partner)
        if fail is None:
            seen.append(f"{primary}: partner {partner} not selectable")
            continue
        resume = {"resume": "session", "adapter_resume_token": "rt-1"} if "R06" in (primary, partner) else None
        got, why, applied = _fire(s, k2.transition(primary).machine, primary, fail, resume)   # K2 R06 guard data
        seen.append(f"{primary}: {got or why}")
        if got == n and applied == (2 if b else 1):
            assert V.inv_violations(got) == []
            return
    pytest.fail(f"{lab} from {s} -> {n} not reproduced by the engine: {seen}")


def test_alone_firings_that_the_model_forbids_are_refused_by_the_engine():
    """R-transitions whose `alone` is never (or if_no_partner while a listed partner applies) never commit alone."""
    k2 = World(InMemoryStateStore()).eng.k2
    model = {(s, lab) for s, succ in G.items() for lab, _ in succ}
    checked = 0
    for s in G:
        if s[1] is None:
            continue
        for tr in k2.transitions.values():
            if tr.machine != "execution_run" or s[1] not in tr.from_states or (s, tr.id) in model:
                continue
            got, why, _ = _fire(s, "execution_run", tr.id,
                                fail=set().union(set(), *(_pre(k2, c) for c in tr.couples)) - _pre(k2, tr.id))
            assert got is None or V.inv_violations(got) == [], f"{tr.id} alone from {s} committed {got}"
            checked += 1
    assert checked > 0


# ------------------------------------------------------------------------------------------- fault injection
@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path):
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    yield s
    s.close()


def test_fault_cancel_during_an_external_operation_keeps_dependants_blocked_until_the_intent_ends(store):
    """T18/T19 while a side-effect intent is EXECUTING: the task is cancelled, the intent is not touched
    (intents continue), and a dependant stays BLOCKED by the live intent (INV-11) even after the cancel."""
    from asmh.sched.api import SchedulerGuards
    w = World(store, **SchedulerGuards().predicates())
    t = w.task("READY")
    dep = w.task("PENDING", depends_on=[t])
    intent = new_id("int")
    w.put("side_effect_intent", intent, "EXECUTING", {"task_id": t})
    w.fire("task", t, "T18")
    assert w.get("task", t).state == "CANCELLED" and w.get("side_effect_intent", intent).state == "EXECUTING"
    assert w.get("task", dep).state == "BLOCKED"
    with pytest.raises(PreconditionFailed):
        w.fire("task", dep, "T01")                                    # the live intent keeps it blocked


def test_fault_invalidating_an_active_task_refuses_the_late_result(store):
    w = World(store)
    t = w.task("RUNNING", "RUNNING", lease_token=1, lease_id="x#1", lease_expires=2000.0)
    r = w.get("task", t).data["current_run_id"]
    w.put("execution_run", r, "RUNNING", {"fencing_token": 1})
    w.fire("task", t, "T20")                                          # couples R09: run CANCELLING, task at once
    assert w.get("task", t).state == "INVALIDATED" and w.get("execution_run", r).state == "CANCELLING"
    with pytest.raises((Conflict, PreconditionFailed)):
        w.eng.transition(Command("execution_run", r, "R12", w.get("execution_run", r).version,
                                 {"id": "asmh-adapter-manager", "kind": "service"}, "late", PRJ, fencing_token=1))
    assert w.get("execution_run", r).state == "CANCELLING" and w.get("task", t).state == "INVALIDATED"


def test_fault_verification_suspension_keeps_the_completed_run_and_resumes(store):
    w = World(store)
    t = w.task("VERIFYING", "COMPLETED", lease_token=1, lease_id="x#1", lease_expires=2000.0)
    r = w.get("task", t).data["current_run_id"]
    w.fire("task", t, "T07", payload={"reason": "LOOP_DETECTED"})
    task = w.get("task", t)
    assert task.state == "SUSPENDED" and task.data["suspended_from"] == "VERIFYING"
    assert w.get("execution_run", r).state == "COMPLETED"            # no run transition: INV-04 second form
    with pytest.raises(PreconditionFailed):
        w.fire("task", t, "T11")                                      # resume-as-running refused
    w.fire("task", t, "T22")
    assert w.get("task", t).state == "VERIFYING" and w.get("execution_run", r).state == "COMPLETED"


def test_fault_no_compliant_runtime_fails_terminal_with_escalation(store):
    w = World(store)
    t = w.task("READY")
    dep = w.task("PENDING", depends_on=[t])
    w.fire("task", t, "T21")
    assert w.get("task", t).state == "FAILED_TERMINAL"
    assert ("escalation.create", "task", t) in w.calls
    assert w.get("task", dep).state == "BLOCKED"


def test_fault_inside_the_coupled_transaction_applies_neither_machine(store):
    """A failing in-transaction effect of the coupled partner rolls back the primary too (one transaction)."""
    w = World(store)

    def boom(ctx):
        raise PreconditionFailed("injected effect failure")
    w.eng.effects["dependants.block"] = boom
    t = w.task("RUNNING", "CANCELLING", lease_token=1, lease_id="x#1", lease_expires=2000.0)
    r = w.get("task", t).data["current_run_id"]
    events = len(list(store.iter_events()))
    with pytest.raises(PreconditionFailed):
        w.fire("execution_run", r, "R11")                             # R11 + T19 (dependants.block fails)
    assert w.get("execution_run", r).state == "CANCELLING" and w.get("task", t).state == "RUNNING"
    assert [e.type for e in list(store.iter_events())[events:]] == ["request.rejected"]


@pytest.mark.parametrize("primary", ["T10", "T20"])
@pytest.mark.parametrize("run_state, run_after", [("REQUESTED", "CANCELLED"), ("NEGOTIATING", "CANCELLED"),
                                                  ("STARTING", "CANCELLING"), ("RUNNING", "CANCELLING")])
def test_a_task_primary_couples_the_run_transition_its_trigger_names(store, primary, run_state, run_after):
    """K2: R09/R16 are triggered by task.T10 / task.T20; R13 (runtime error) and R14 (lease expired) couple T10
    only when the RUN is the primary. A policy denial or invalidation of a task whose run never started cancels
    the run (R16, INV-12), never marks it EXPIRED."""
    w = World(store, dependency_new_version=lambda ctx: True)
    ts = "LEASED" if run_state in ("REQUESTED", "NEGOTIATING", "STARTING") else "RUNNING"
    t = w.task(ts, run_state, lease_token=1, lease_id="x#1", lease_expires=2000.0)
    r = w.get("task", t).data["current_run_id"]
    w.fire("task", t, primary, guard_inputs={"failure_class": FACTS[primary]} if primary in FACTS else {})
    assert w.get("execution_run", r).state == run_after
