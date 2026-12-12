"""Mid-phase review A03: a task-scoped approval binds the escalation it answers (generation stamped by the engine
before escalation.create runs), the immutable task basis, the failure evidence and the attempt budget; not the task
version, which the escalating transaction's own effects change."""
from __future__ import annotations

import pytest

from asmh.core.transitions import ReadView
from asmh.sched.api import task_binds
from tests.dev.test_task_run_machines import World, store  # noqa: F401 (fixture)

FAILURE = {"attempt": 3, "candidate": "c" * 40, "observed": ["AT-1:FAIL"]}


def capture(w):
    """escalation.create that records the binds B's effect would bind the new approval to."""
    seen = []

    def effect(ctx):
        seen.append(task_binds(ctx.view, ctx.entity_id))
    w.eng.effects["escalation.create"] = effect
    return seen


def binds_now(w, t):
    with w.store.read() as u:
        return task_binds(ReadView(u), t)


@pytest.mark.parametrize("src,tid,run", [("FAILED_RETRYABLE", "T15", None), ("RUNNING", "T10", "RUNNING"),
                                         ("READY", "T21", None)])
def test_binds_are_fixed_inside_the_escalating_transaction(store, src, tid, run):
    w = World(store)
    seen = capture(w)
    t = w.task(src, run, lease_token=1, lease_id="x#1", lease_expires=2000.0, attempt=3, max_attempts=3,
               last_failure=FAILURE)
    w.fire("task", t, tid, guard_inputs={"failure_class": "UNRECOVERABLE"})
    assert w.get("task", t).data["escalation"] == {"generation": 1, "transition": tid, "from": src}
    assert seen == [binds_now(w, t)]                   # lease.revoke after escalation.create changed nothing bound


def test_each_escalation_has_its_own_binds_even_when_everything_else_repeats(store):
    w = World(store)
    seen = capture(w)
    t = w.task("FAILED_RETRYABLE", attempt=3, max_attempts=3, last_failure=FAILURE)
    w.fire("task", t, "T15")
    first = binds_now(w, t)
    w.fire("task", t, "T17")                           # owner reopened: attempt.reset
    w.put("task", t, "FAILED_RETRYABLE", {"attempt": 3, "last_failure": FAILURE})   # same failure again
    w.fire("task", t, "T15")
    assert w.get("task", t).data["escalation"]["generation"] == 2
    assert seen == [first, binds_now(w, t)] and first != seen[1]


@pytest.mark.parametrize("change", [{"last_failure": {**FAILURE, "observed": ["AT-2:FAIL"]}},
                                    {"last_failure_class": "REPEATED_FAILURE"}, {"attempt": 2}, {"max_attempts": 5},
                                    {"objective": "something else"}, {"depends_on": ["tsk_01JF0000000000000000000000"]},
                                    {"requirement_refs": [{"id": "req_01JF0000000000000000000000", "version": 2}]}])
def test_a_changed_failure_budget_or_basis_makes_the_binds_differ(store, change):
    w = World(store)
    t = w.task("FAILED_TERMINAL", attempt=3, max_attempts=3, last_failure=FAILURE, objective="build it",
               requirement_refs=[{"id": "req_01JF0000000000000000000000", "version": 1}])
    before = binds_now(w, t)
    w.put("task", t, "FAILED_TERMINAL", change)
    assert binds_now(w, t) != before


def test_lease_and_bookkeeping_fields_are_not_bound(store):
    w = World(store)
    t = w.task("FAILED_TERMINAL", attempt=3, last_failure=FAILURE)
    before = binds_now(w, t)
    w.put("task", t, "FAILED_TERMINAL", {"lease_token": 9, "lease_id": "y#9", "lease_expires": 1.0,
                                         "retry_backoff": None, "blocked_by": []})
    assert binds_now(w, t) == before


def test_requirement_versions_are_bound_by_name_and_a_missing_task_has_no_binds(store):
    w = World(store)
    ref = {"id": "req_01JF0000000000000000000000", "version": 4}
    t = w.task("FAILED_TERMINAL", requirement_refs=[ref])
    assert binds_now(w, t)["requirement_versions"] == [ref]
    assert binds_now(w, "tsk_01JF0000000000000000000000") is None
