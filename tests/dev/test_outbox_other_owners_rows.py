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
