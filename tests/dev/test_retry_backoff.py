"""FR-SM-04 / LLD C03.5 (S1.2.1 with S1.2.3): a FAILED_RETRYABLE task is retried (T14, trigger backoff.elapsed) only
after `min(2^attempt * 30 s, 15 min)` with full jitter; replan (T16) and escalation (T15) do not wait; the drawn
delay is recorded as an event so a restarted scheduler keeps it; T14 and T17 clear it."""
from __future__ import annotations

import random

import pytest

from asmh.core.api import InMemoryStateStore, TransitionEngine, new_id, thaw
from asmh.core.statemachines import k2
from asmh.core.transitions import Command
from asmh.sched.scheduler import BACKOFF_CAP_S, Scheduler, backoff_cap
from asmh.sched.task_effects import TaskRunEffects
from tests.dev.k5_fixtures import k5_entity, k5_project, k5_task

K2 = k2()
SVC = {"id": "svc", "kind": "service"}
PREDICATES = {p.split("(")[0].strip() for t in K2.transitions.values() for p in t.pre}
IN_TXN = [e for e, v in K2.effect_registry.items() if v.get("timing") == "in_txn"]


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


class World:
    """Recovery guards (owned by D's diagnosis) are switches here; attempts_remaining and the effects are A's."""

    def __init__(self, seed=7):
        self.store = InMemoryStateStore()
        self.route = {"recovery_allows_retry": True, "replan_class": False, "attempts_exhausted": False}
        guards = {p: (lambda ctx: False) for p in PREDICATES}
        te = TaskRunEffects()
        guards.update(te.guards())
        for name in self.route:
            guards[name] = (lambda n: lambda ctx: self.route[n])(name)
        effects = {e: (lambda ctx: None) for e in IN_TXN}
        effects.update(te.effects())
        self.eng = TransitionEngine(self.store, guards=guards, effects=effects)
        self.prj = new_id("prj")
        self.eng.create("project", self.prj, project_id=self.prj, actor=SVC, idempotency_key="c",
                        data=k5_project(**{"request_accepted": True, "on_hold": False}))
        self.clock = Clock()
        self.sched = Scheduler(self.eng, self.prj, clock=self.clock, rng=random.Random(seed))

    def failed_task(self, attempt=0, max_attempts=3):
        t = new_id("tsk")
        self.eng.create("task", t, project_id=self.prj, actor=SVC, idempotency_key="c",
                        data=k5_task(**{"project_id": self.prj, "kind": "IMPLEMENTATION", "attempt": attempt,
                              "max_attempts": max_attempts}))
        with self.store.read() as u:
            p = u.projections.get("task", t)
        with self.store.transaction() as u:
            self.eng._write_entity(u, Command("task", t, "", 0, SVC, "", self.prj), "task", t, "FAILED_RETRYABLE",
                                   k5_entity("task", thaw(p.data), "FAILED_RETRYABLE"), p.version, causation_id=None, note="fixture")
        return t

    def task(self, t):
        with self.store.read() as u:
            return u.projections.get("task", t)


def test_backoff_cap_doubles_from_30_seconds_to_15_minutes():
    assert [backoff_cap(a) for a in range(7)] == [30, 60, 120, 240, 480, 900, 900]
    assert backoff_cap(10_000) == BACKOFF_CAP_S and backoff_cap(-1) == 30


def test_retry_waits_for_the_jittered_backoff_then_fires_t14():
    w = World()
    t = w.failed_task(attempt=1)
    moved = w.sched.tick()
    assert moved["T14"] == [] and w.task(t).state == "FAILED_RETRYABLE"
    stamp = thaw(w.task(t).data["retry_backoff"])
    assert stamp["attempt"] == 1 and 0 <= stamp["delay_s"] <= 60
    assert stamp["not_before"] == pytest.approx(w.clock.t + stamp["delay_s"], abs=1e-3)
    w.clock.t = stamp["not_before"] - 0.01
    assert w.sched.tick()["T14"] == [] and w.task(t).state == "FAILED_RETRYABLE"
    w.clock.t = stamp["not_before"]
    assert w.sched.tick()["T14"] == [t]
    after = w.task(t)
    assert after.state in ("READY", "LEASED", "BLOCKED") and after.data["attempt"] == 2
    assert after.data.get("retry_backoff") is None                    # spent; the next failure draws afresh


def test_the_drawn_delay_survives_a_scheduler_restart():
    w = World()
    t = w.failed_task()
    w.sched.tick()
    stamp = thaw(w.task(t).data["retry_backoff"])
    fresh = Scheduler(w.eng, w.prj, clock=w.clock, rng=random.Random(99))     # another process, other jitter
    fresh.tick()
    assert thaw(w.task(t).data["retry_backoff"]) == stamp                     # no redraw, no reset of the wait
    w.clock.t = stamp["not_before"]
    assert fresh.tick()["T14"] == [t]


def test_jitter_is_full_and_bounded_by_the_cap():
    delays = []
    for seed in range(200):
        w = World(seed=seed)
        t = w.failed_task(attempt=2)
        w.sched.tick()
        delays.append(w.task(t).data["retry_backoff"]["delay_s"])
    assert all(0 <= d <= 120 for d in delays)
    assert min(delays) < 12 and max(delays) > 108                              # spread over [0, cap], not [cap/2, cap]


def test_replan_and_escalation_do_not_wait_for_the_backoff():
    w = World()
    t = w.failed_task()
    w.route["replan_class"] = True
    assert w.sched.tick()["T16"] == [t] and w.task(t).state == "INVALIDATED"
    w2 = World()
    t2 = w2.failed_task(attempt=3)
    w2.route.update(recovery_allows_retry=False, attempts_exhausted=True)
    assert w2.sched.tick()["T15"] == [t2] and w2.task(t2).state == "FAILED_TERMINAL"


def test_backoff_never_bypasses_the_retry_guards():
    w = World()
    t = w.failed_task(attempt=3, max_attempts=3)                               # attempts_remaining is false
    w.sched.tick()
    w.clock.t += 10_000
    assert w.sched.tick()["T14"] == [] and w.task(t).state == "FAILED_RETRYABLE"
    w2 = World()
    t2 = w2.failed_task()
    w2.route["recovery_allows_retry"] = False                                  # diagnosis says ESCALATE, not yet T15
    w2.sched.tick()
    w2.clock.t += 10_000
    assert w2.sched.tick()["T14"] == [] and w2.task(t2).state == "FAILED_RETRYABLE"


def test_a_reopened_task_draws_a_new_backoff():
    w = World()
    t = w.failed_task(attempt=0)
    w.sched.tick()
    first = thaw(w.task(t).data["retry_backoff"])
    p = w.task(t)                                                              # T17 effect clears it with the attempts
    with w.store.transaction() as u:
        w.eng._write_entity(u, Command("task", t, "", 0, SVC, "", w.prj), "task", t, "FAILED_RETRYABLE",
                            k5_entity("task", {**thaw(p.data), "attempt": 0, "retry_backoff": None}, "FAILED_RETRYABLE"), p.version, causation_id=None,
                            note="fixture: reopened then failed again")
    w.clock.t += 5
    w.sched.tick()
    second = thaw(w.task(t).data["retry_backoff"])
    assert second["not_before"] != first["not_before"] and second["not_before"] >= w.clock.t
