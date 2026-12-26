"""One tick leased every READY task: the 30 and more test authors a phase 2 design orders started together, each with a sandbox
and a model call reserved at its worst case, more than a trial's budget holds. The scheduler now leases beside live runs only
while there is room (asmh.sched.scheduler.Scheduler, "Room for a run")."""
from __future__ import annotations

import pytest

from asmh.core.api import BudgetLedger, thaw
from asmh.sched.composition import ControlPlane
from asmh.sched.scheduler import Scheduler
from tests.dev.test_scheduler import World

CALL = {"cost_usd": 0.75, "tokens": 70_000}
BUDGET = {"tokens": 4_000_000, "cost_usd": 5.0, "wall_seconds": 36_000}


@pytest.fixture
def ready():
    def make(n, budget=BUDGET, **scheduler):
        w = World()
        w.set("project", w.prj, budget=budget)
        w.sched = Scheduler(w.eng, w.prj, **scheduler)
        return w, [w.task("DISCOVERY", budget={**budget, "cost_usd": 3.0}) for _ in range(n)]
    return make


def states(w, tasks) -> list[str]:
    with w.store.read() as u:
        return [u.projections.get("task", t).state for t in tasks]


def test_no_more_runs_are_leased_than_may_be_live_and_an_ended_one_makes_room(ready):
    w, tasks = ready(6, max_live=4)
    first = w.sched.tick()["T03"]
    assert len(first) == 4 and sorted(states(w, tasks)) == ["LEASED"] * 4 + ["READY"] * 2
    assert w.sched.tick()["T03"] == []
    w.set("task", first[0], "SUCCEEDED")
    assert len(w.sched.tick()["T03"]) == 1


def test_runs_are_leased_only_while_the_unspent_budget_holds_a_call_of_each(ready):
    w, tasks = ready(9, max_live=None, call_reservation=lambda task: CALL)
    first = w.sched.tick()["T03"]
    assert len(first) == 6                      # six calls at USD 0.75 fit into USD 5, a seventh does not
    with w.store.read() as u:
        run = thaw(u.projections.get("task", first[0]).data)["current_run_id"]
    ledger = BudgetLedger(w.eng)
    ledger.settle(ledger.reserve(run, CALL, purpose="model", idempotency_key="one"), {"cost_usd": 1.3, "tokens": 100})
    w.set("task", first[0], "SUCCEEDED")
    assert w.sched.tick()["T03"] == []          # 1.3 spent: the five live runs may still need the 3.7 that are left
    w.set("task", first[1], "SUCCEEDED")
    w.set("task", first[2], "SUCCEEDED")
    assert len(w.sched.tick()["T03"]) == 1


def test_a_task_with_no_run_beside_it_is_never_held_for_room(ready):
    """Too little budget for one call is T03's and the gateway's to refuse and to say, not a silent hold."""
    w, tasks = ready(1, max_live=4, call_reservation=lambda task: {"cost_usd": 99, "tokens": 1})
    assert w.sched.tick()["T03"] == tasks


def test_the_control_plane_bounds_the_live_runs_of_a_project():
    assert ControlPlane.__dataclass_fields__["max_live_runs"].default == 4
