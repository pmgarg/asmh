"""S1.3.4 budget ledger with reservations; suspend on exhaustion (FR-CP-07, FR-CP-08; LLD C02.5).
AT: exhaustion at each step ends SUSPENDED with escalation and no gate change; a project over quota gets no new run."""
from __future__ import annotations

import pytest

from asmh.core.entities import EntitySchemaViolation

from asmh.core.api import BudgetExhausted, Conflict, PreconditionFailed, ReadView, budget_account, new_id
from asmh.core.transitions import rebuild
from asmh.sched.budget import BudgetControl
from tests.dev.test_task_run_machines import PRJ, World, store  # noqa: F401 (fixture)

BUDGET = {"tokens": 1000, "cost_usd": 1.0, "wall_seconds": 600}
CALL = {"tokens": 400, "cost_usd": 0.3, "wall_seconds": 60}


def world(store, project_budget=None, **guards):
    w = World(store, **guards)
    ctl = BudgetControl(w.eng)
    w.eng.guards.update(ctl.guards() if "budget_reserved" not in guards else {})
    if project_budget is not False:
        w.put("project", PRJ, "IMPLEMENTATION", {"budget": project_budget or {"tokens": 5000, "cost_usd": 5.0,
                                                                     "wall_seconds": 3600}})
    return w, ctl


def running(w, budget=BUDGET, state="RUNNING", run_state="RUNNING"):
    t = w.task(state, run_state, lease_token=1, lease_id="x#1", lease_expires=2000.0, budget=budget)
    return t, w.get("task", t).data["current_run_id"]


def acc(w, kind, owner):
    with w.store.read() as u:
        return budget_account(ReadView(u), kind, owner)


def test_reserve_settle_release_keep_run_and_project_accounts_in_step(store):
    w, ctl = world(store)
    t, r = running(w)
    a = ctl.ledger.reserve(r, CALL, purpose="model", idempotency_key="c1")
    assert ctl.ledger.reserve(r, CALL, purpose="model", idempotency_key="c1") == a          # idempotent
    assert acc(w, "run", r)["reserved"]["tokens"] == 400 == acc(w, "project", PRJ)["reserved"]["tokens"]
    ctl.ledger.settle(a, {"tokens": 350, "cost_usd": 0.25, "wall_seconds": 40})
    b = ctl.ledger.reserve(r, CALL, purpose="tool", idempotency_key="c2")
    ctl.ledger.release(b)
    for kind, owner in (("run", r), ("project", PRJ)):
        x = acc(w, kind, owner)
        assert x["spent"]["tokens"] == 350 and x["reserved"]["tokens"] == 0 and x["spent"]["cost_usd"] == 0.25
    with pytest.raises(Conflict):
        ctl.ledger.settle(a, CALL)                                                         # settled once
    with store.read() as u:
        live = u.projections.digest()
    assert rebuild(store) == live


@pytest.mark.parametrize("call", [{"tokens": 1001}, {"cost_usd": 1.01}, {"wall_seconds": 601}])
def test_a_call_over_the_run_budget_is_refused_and_nothing_is_recorded(store, call):
    w, ctl = world(store)
    t, r = running(w)
    with store.read() as u:
        before = u.projections.digest()
    with pytest.raises(BudgetExhausted, match="run "):
        ctl.ledger.reserve(r, call, purpose="model", idempotency_key="big")
    with store.read() as u:
        assert u.projections.digest() == before


def test_the_project_budget_caps_the_sum_of_its_runs(store):
    w, ctl = world(store, {"tokens": 1000, "cost_usd": 5.0, "wall_seconds": 3600})
    _, r1 = running(w)
    _, r2 = running(w)
    ctl.ledger.reserve(r1, {"tokens": 600}, purpose="model", idempotency_key="a")
    with pytest.raises(BudgetExhausted, match="project tokens"):
        ctl.ledger.reserve(r2, {"tokens": 600}, purpose="model", idempotency_key="b")


def test_actual_spend_over_the_reservation_is_booked_and_stops_the_next_call(store):
    w, ctl = world(store)
    _, r = running(w)
    a = ctl.ledger.reserve(r, {"tokens": 100}, purpose="model", idempotency_key="a")
    ctl.ledger.settle(a, {"tokens": 990})                                                  # provider actual wins
    assert acc(w, "run", r)["spent"]["tokens"] == 990
    with pytest.raises(BudgetExhausted):
        ctl.ledger.reserve(r, {"tokens": 20}, purpose="model", idempotency_key="b")


@pytest.mark.parametrize("missing", ["project", "task"])
def test_no_budget_means_no_spend(store, missing):
    w, ctl = world(store, False if missing == "project" else None)
    if missing == "task":
        # FR-DT-01: a K5 task always records a budget, so a task without one is refused at write; a task granted
        # nothing (a zero budget, what a control-plane task of an unbudgeted project records) spends nothing
        with pytest.raises(EntitySchemaViolation):
            running(w, budget=None)
        _, r = running(w, budget={"tokens": 0, "cost_usd": 0, "wall_seconds": 0})
        with pytest.raises(BudgetExhausted):
            ctl.ledger.reserve(r, {"tokens": 1}, purpose="model", idempotency_key="a")
        return
    _, r = running(w, budget=BUDGET)
    with pytest.raises(BudgetExhausted, match="no budget set"):
        ctl.ledger.reserve(r, {"tokens": 1}, purpose="model", idempotency_key="a")


@pytest.mark.parametrize("bad", [{"tokens": -1}, {"tokens": True}, {"dollars": 1}])
def test_amounts_are_validated(store, bad):
    w, ctl = world(store)
    _, r = running(w)
    with pytest.raises(Exception, match="budget"):
        ctl.ledger.reserve(r, bad, purpose="model", idempotency_key="a")


def test_a_finished_run_cannot_spend(store):
    w, ctl = world(store)
    t = w.task("VERIFYING", "COMPLETED", lease_token=1, budget=BUDGET)
    with pytest.raises(Conflict):
        ctl.ledger.reserve(w.get("task", t).data["current_run_id"], {"tokens": 1}, purpose="model",
                           idempotency_key="a")


# ------------------------------------------------------------------------------------------- T03 budget_reserved

def test_lease_needs_headroom_for_the_first_call(store):
    w, ctl = world(store, {"tokens": 1000, "cost_usd": 5.0, "wall_seconds": 3600})
    _, busy = running(w)
    held = ctl.ledger.reserve(busy, {"tokens": 1000}, purpose="model", idempotency_key="a")   # project quota held
    t = w.task("READY", budget=BUDGET)
    with pytest.raises(PreconditionFailed) as exc:
        w.fire("task", t, "T03")
    assert any("budget_reserved" in f and "project" in f for f in exc.value.extensions["failed"])
    assert w.get("task", t).state == "READY"
    ctl.ledger.release(held)                                                               # quota free again
    w.fire("task", t, "T03")
    assert w.get("task", t).state == "LEASED"


@pytest.mark.parametrize("project_budget,task_budget", [(False, BUDGET),
                                                       (None, {"tokens": 0, "cost_usd": 0, "wall_seconds": 0})])
def test_no_budget_no_lease(store, project_budget, task_budget):
    w, _ = world(store, project_budget)
    t = w.task("READY", budget=task_budget)
    with pytest.raises(PreconditionFailed, match="T03"):
        w.fire("task", t, "T03")


def test_first_call_estimate_bigger_than_the_run_budget_is_refused(store):
    w, _ = world(store)
    t = w.task("READY", budget=BUDGET)
    with pytest.raises(PreconditionFailed):
        w.fire("task", t, "T03", guard_inputs={"first_call": {"tokens": 5000}})
    w.fire("task", t, "T03", guard_inputs={"first_call": {"tokens": 500}})
    assert w.get("task", t).state == "LEASED"


# ------------------------------------------------------------------------------------------- exhaustion (FR-CP-08)

def _gate(w):
    g = new_id("art")
    w.eng.put_record("gate_status", g, {"gates": {"BUILD": "PASS"}}, project_id=PRJ,
                     actor={"id": "x", "kind": "service"}, idempotency_key="g")
    return g


@pytest.mark.parametrize("state,run_state", [("RUNNING", "RUNNING"), ("VERIFYING", "COMPLETED")])
def test_exhaustion_suspends_with_an_escalation_and_touches_no_gate(store, state, run_state):
    w, ctl = world(store)
    t, r = running(w, state=state, run_state=run_state)
    g = _gate(w)
    with store.read() as u:
        gate_before = u.projections.get("record:gate_status", g)
    if state == "RUNNING":
        with pytest.raises(BudgetExhausted):
            ctl.reserve_or_suspend(r, {"tokens": 5000}, purpose="model", idempotency_key="big")
        assert w.get("task", t).state == "SUSPENDED"
    else:
        ctl.exhausted(t, reasons=["verification spend over budget"])
    task = w.get("task", t)
    assert task.state == "SUSPENDED" and task.data["suspended_from"] == state
    assert ("escalation.create", "task", t) in w.calls
    if state == "RUNNING":
        assert w.get("execution_run", r).state == "SUSPENDED"                                # R05 coupled
    with store.read() as u:
        assert u.projections.get("record:gate_status", g) == gate_before
        assert not [p for p in u.projections.list() if p.entity_type in ("approval", "waiver")
                    or p.entity_type.startswith("record:evidence")]


def test_without_a_current_checkpoint_the_suspension_fails_closed_and_spend_stays_blocked(store):
    w, ctl = world(store, checkpoint_current=lambda ctx: (False, "no checkpoint"))
    t, r = running(w)
    with pytest.raises(BudgetExhausted) as exc:
        ctl.reserve_or_suspend(r, {"tokens": 5000}, purpose="model", idempotency_key="big")
    assert exc.value.extensions["suspended"] is False and "T07" in exc.value.extensions["suspension_refused"]
    assert any(f.startswith("checkpoint_current") for f in exc.value.extensions["suspension_failed"])
    assert w.get("task", t).state == "RUNNING"
    with pytest.raises(BudgetExhausted):
        ctl.ledger.reserve(r, {"tokens": 5000}, purpose="model", idempotency_key="again")


def test_only_running_or_verifying_tasks_are_suspended_for_budget(store):
    w, ctl = world(store)
    t = w.task("READY", budget=BUDGET)
    with pytest.raises(Conflict):
        ctl.exhausted(t, reasons=["x"])


def test_a_reservation_left_open_by_a_crash_is_charged_at_its_maximum_on_recovery(store):
    """Checkpoint 13 re-review A4/E09: a call reserved before the control plane died may or may not have been billed.
    Recovery books it at the reserved maximum (never less spend than before the restart), frees the reservation,
    marks the record as recovered, and does it once; a settled or released reservation is untouched."""
    w, ctl = world(store)
    t, r = running(w)
    a = ctl.ledger.reserve(r, CALL, purpose="model", idempotency_key="c1")
    ctl.ledger.settle(a, {"tokens": 100, "cost_usd": 0.05, "wall_seconds": 10})
    b = ctl.ledger.reserve(r, CALL, purpose="model", idempotency_key="c2")          # in flight at the crash
    c = ctl.ledger.reserve(r, CALL, purpose="tool", idempotency_key="c3")
    ctl.ledger.release(c)
    before = {k: acc(w, k, o)["spent"]["cost_usd"] for k, o in (("run", r), ("project", PRJ))}
    from asmh.core.api import BudgetLedger
    assert BudgetLedger(w.eng).settle_orphans() == [b]
    assert BudgetLedger(w.eng).settle_orphans() == []
    for kind, owner in (("run", r), ("project", PRJ)):
        x = acc(w, kind, owner)
        assert x["reserved"] == {d: 0 for d in x["reserved"]}
        assert x["spent"]["tokens"] == 100 + 400 and x["spent"]["cost_usd"] == pytest.approx(before[kind] + 0.3)
    with store.read() as u:
        rec = u.projections.get("record:budget_reservation", b).data
        live = u.projections.digest()
    assert rec["state"] == "SETTLED" and "reserved maximum" in rec["recovered"]
    assert rebuild(store) == live
