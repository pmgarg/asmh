"""Rows this process does not own never keep its own rows from being dispatched (found by the rehearsal on the requirements of paid
run 51946599942: 34 test jobs left more than 100 rows of another owner due, and no later row was ever dispatched)."""
from __future__ import annotations

import pytest

from asmh.core.api import InMemoryStateStore, SqliteStateStore, TransitionEngine, new_id
from asmh.core.outbox import OutboxDispatcher
from tests.dev import test_enablement as E


@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path):
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    yield s
    s.close()


@pytest.mark.parametrize("foreign", [0, 99, 100, 450])
def test_rows_of_another_owner_do_not_starve_our_own(store, foreign):
    eng, prj = TransitionEngine(store, guards={}, effects={}), new_id("prj")
    d = OutboxDispatcher(store, clock=lambda: 10**10)
    mine, theirs = "verification.enqueue", "scheduler.wake"
    assert d.k2.effect_registry[theirs]["timing"] == "outbox"
    ids = []
    for n in range(foreign + 120):
        t = new_id("tsk")
        eng.create("task", t, project_id=prj, actor=E.SVC, idempotency_key=f"k{n}", data=E.k5_task(kind="IMPLEMENTATION"))
        with store.transaction() as u:
            u.outbox.add(u.events.since(0)[-1].id, theirs if n < foreign else mine, {"machine": "task", "entity_id": t})
        ids += [t] if n >= foreign else []
    done = []
    d.register(mine, d.k2.effect_registry[mine]["owner"], lambda item: done.append(item.args["entity_id"]))
    first = d.dispatch_once()
    assert (first.done, first.failed, first.unowned) == (100, 0, foreign) and done == ids[:100]      # the limit counts our rows, in order
    assert d.drain() == 20 and done == ids
    with store.read() as u:
        assert len(u.outbox.items("PENDING")) == foreign                       # left for the process that owns them, never dropped


def test_two_events_with_one_payload_both_count_and_one_event_delivered_again_counts_once(store):
    """The owner's condition on CR-0076 (2026-12-27): what an event is, is its id, never what it carries."""
    eng, prj, mine = TransitionEngine(store, guards={}, effects={}), new_id("prj"), "verification.enqueue"
    task, args = new_id("tsk"), {"note": "same payload"}

    def deliver(key):
        eng.create("task", task if key == "k1" else new_id("tsk"), project_id=prj, actor=E.SVC, idempotency_key=key,
                   data=E.k5_task(kind="IMPLEMENTATION"))
        with store.read() as u:
            return u.events.since(0)[-1].id
    first = deliver("k1")
    assert deliver("k1") == first                                          # the same command again: no second event
    second = deliver("k2")
    assert second != first
    for event in (first, second):
        for _ in range(2):                                                 # recorded twice: one row
            with store.transaction() as u:
                u.outbox.add(event, mine, args)
    seen = []

    def handler(item):
        seen.append(item.event_id)
        if len(seen) == 1:
            raise RuntimeError("the answer was lost")
    now = [10.0**10]
    d = OutboxDispatcher(store, clock=lambda: now[0])
    d.register(mine, d.k2.effect_registry[mine]["owner"], handler)
    d.dispatch_once()
    now[0] += 1000
    d.drain()
    assert seen == [first, second, first] and d.dispatch_once().done == 0    # delivered again under its own id, which its handler goes by
    with store.read() as u:
        assert {(r.event_id, r.state) for r in u.outbox.items()} == {(first, "DONE"), (second, "DONE")}
