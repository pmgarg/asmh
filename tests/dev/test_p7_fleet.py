"""Phase 7, S7.1.1 (NFR-MT-02, multi-project scheduling; AT-NFR-MT-02 in part): fair places for agent runs over several projects, and one
project's trouble that stays its own. The engine, leases, scheduler and its guards are the real ones; the agents are scripted."""
from __future__ import annotations

import threading
import time
from collections import Counter

import pytest

from asmh.core.api import InMemoryStateStore, SqliteStateStore, ValidationError, new_id, thaw
from asmh.core.quotas import MEMBER, member_id
from asmh.core.transitions import Command
from asmh.sched.fleet import Fleet
from asmh.sched.scheduler import Scheduler
from tests.dev.k5_fixtures import k5_entity, k5_project
from tests.dev.test_scheduler import SVC, World


class Many(World):
    """Several projects over one store, each with its own real scheduler, and a fleet of `capacity` places."""

    def __init__(self, store, capacity, *orgs, patience_s=5.0):
        super().__init__()
        self.store = self.eng.store = store
        self.fleet = Fleet(store, capacity, patience_s=patience_s)
        self.projects, self.started, self.scheds = [], [], {}
        for n in orgs:
            org = self.project() if len(orgs) > 1 else None
            for _ in range(n):
                p = self.project()
                self.projects.append(p)
                if org:
                    self.eng.put_record(MEMBER, member_id(p), {"project": p, "organisation": org}, project_id=org, actor=SVC, idempotency_key="m")

    def project(self):
        p = new_id("prj")
        self.eng.create("project", p, project_id=p, actor=SVC, idempotency_key="c", data=k5_project(request_accepted=True, on_hold=False))
        self.scheds[p] = Scheduler(self.eng, p, hold=lambda: self.fleet.hold(p))
        return p

    def work(self, project, n=1, **kw):
        self.prj = project
        return [self.task("DISCOVERY", **kw) for _ in range(n)]

    def step(self, project):
        before = self.live()
        self.scheds[project].tick()
        self.started += [project] * (self.live()[project] - before[project])

    def live(self):
        with self.store.read() as u:
            return Counter(t.data["project_id"] for t in u.projections.list("task") if t.state in ("LEASED", "RUNNING"))

    def finish(self, project=None):
        """The scripted agents are done."""
        with self.store.read() as u:
            done = [t for t in u.projections.list("task") if t.state == "LEASED" and project in (None, t.data["project_id"])]
        for t in done:
            with self.store.transaction() as u:
                self.eng._write_entity(u, Command("task", t.entity_id, "", 0, SVC, "", t.data["project_id"]), "task", t.entity_id, "SUCCEEDED",
                                       k5_entity("task", {k: v for k, v in thaw(t.data).items() if not k.startswith("lease")}, "SUCCEEDED"), t.version,
                                       causation_id=None, note="fixture")


@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path):
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    yield s
    s.close()


def test_at_nfr_mt_02_a_busy_project_does_not_keep_the_others_waiting(store):
    """AT-NFR-MT-02 (scheduling): one project with much work and two with little share four places; nothing stands idle."""
    w = Many(store, 4, 3)
    big, *small = w.projects
    w.work(big, 10)
    for p in small:
        w.work(p)
    r = w.fleet.round(w.step)
    assert w.live() == {big: 2, **dict.fromkeys(small, 1)} and r.waiting == [big] and not r.failed
    w.finish(small[0])
    w.fleet.round(w.step)
    assert w.live() == {big: 3, small[1]: 1}                                            # the free place goes to who has work


def test_every_project_gets_a_run_when_there_are_fewer_places_than_projects(store):
    w = Many(store, 2, 7)
    for p in w.projects:
        w.work(p, 3)
    for turn in range(1, 12):
        w.fleet.round(w.step)
        assert sum(w.live().values()) == (2 if turn < 11 else 1)
        if len(w.started) in (7, 8):
            assert set(w.started) == set(w.projects)                                     # nobody twice before everybody once
        w.finish()
    assert Counter(w.started) == dict.fromkeys(w.projects, 3)


def test_an_organisation_gets_no_more_places_by_having_more_projects(store):
    w = Many(store, 4, 6, 1)
    for p in w.projects:
        w.work(p, 4)
    w.fleet.round(w.step)
    assert w.live()[w.projects[-1]] == 2 and sum(w.live().values()) == 4


def test_a_second_plane_comes_to_the_same_answer_from_the_store_alone(store):
    w = Many(store, 2, 4)
    for p in w.projects:
        w.work(p, 2)
    w.fleet.round(w.step)
    w.finish()
    w.fleet = Fleet(store, 2)                                                           # restarted: nothing remembered
    w.fleet.round(w.step)
    assert len(set(w.started)) == 4


def test_a_place_that_a_project_cannot_use_goes_to_another(store):
    """Its READY tasks pass no guard (another one holds them back): the place is not kept empty for it."""
    w = Many(store, 2, 2)
    a, b = w.projects
    w.work(a, 3)
    w.work(b, 3)
    for p in (a, b):
        w.scheds[p].tick()                                                              # both READY; a has its two places' worth of work
    w.finish()
    w.scheds[a]._room_for = lambda t: False
    w.fleet.round(w.step)
    assert w.live() == {b: 2}


def test_one_projects_failure_is_its_own_and_is_tried_again_ever_more_rarely(store):
    w = Many(store, 2, 2)
    bad, good = w.projects
    w.work(bad)
    w.work(good, 30)
    tried = []

    def step(p):
        if p == bad:
            tried.append(len(rounds))
            raise OSError("its repository is gone")
        w.step(p)
    rounds = []
    for _ in range(12):
        rounds.append(w.fleet.round(step))
        assert w.live() == {good: 2}                                                    # it has the other's place meanwhile
        w.finish()
    assert tried == [0, 1, 3, 7] and rounds[0].failed == {bad: "OSError: its repository is gone"}
    assert "failed 2 times in a row" in rounds[2].left_out[bad]
    w.fleet.round(w.step)                                                               # not yet its turn again
    for _ in range(4):
        w.fleet.round(w.step)
        w.finish()
    assert w.started.count(bad) == 1                                                    # it recovers by itself


def test_a_project_that_hangs_holds_nobody_and_is_not_started_twice(store):
    w = Many(store, 2, 2, patience_s=1.5)
    stuck, good = w.projects
    w.work(stuck)
    w.work(good, 5)
    gate, calls = threading.Event(), []

    def step(p):
        if p == stuck:
            calls.append(p)
            gate.wait(20)
        else:
            w.step(p)
    first, second = w.fleet.round(step), w.fleet.round(step)
    assert "did not return" in first.failed[stuck] and "not returned yet" in second.left_out[stuck] and calls == [stuck]
    assert w.live() == {good: 2}
    gate.set()
    time.sleep(0.05)
    w.fleet.round(step)
    assert calls == [stuck, stuck]


def test_a_project_on_hold_or_retired_keeps_no_place(store):
    w = Many(store, 2, 2)
    a, b = w.projects
    w.work(a, 2)
    w.work(b, 4)
    w.set("project", a, on_hold=True)
    w.fleet.round(w.step)
    assert w.live() == {b: 2}


def test_the_process_can_still_be_ended_from_a_step(store):
    w = Many(store, 1, 1)
    with pytest.raises(KeyboardInterrupt):
        w.fleet.round(lambda p: (_ for _ in ()).throw(KeyboardInterrupt()))


@pytest.mark.parametrize("capacity", [0, -1, 1.5, True])
def test_a_capacity_is_a_number_of_runs(capacity):
    with pytest.raises(ValidationError):
        Fleet(InMemoryStateStore(), capacity)


def test_the_plane_shares_places_from_phase_7_only():
    from tests.dev import test_integration_flow as IF
    with pytest.raises(ValidationError, match="phase 7"):
        IF.ControlPlane(InMemoryStateStore(), IF.DIRECTORY, IF.Clock(), fleet_capacity=3)


def test_at_the_assumed_scale_thirty_projects_of_three_organisations_share_twelve_places(tmp_path):
    """The size is the build thread's assumption (3 organisations, 30 projects, 12 runs at a time), not a requirement."""
    store = SqliteStateStore(tmp_path / "s.db")
    w = Many(store, 12, 10, 10, 10)
    for p in w.projects:
        w.work(p, 4)
    rounds, took = 0, []
    while len(w.started) < 120:
        t = time.monotonic()
        w.fleet.round(w.step)
        took.append(time.monotonic() - t)
        live = w.live()
        assert sum(live.values()) == min(12, 120 - 12 * rounds)
        if rounds < 10:
            assert sorted(sum(live[p] for p in w.projects[i:i + 10]) for i in (0, 10, 20)) == [4, 4, 4]
        w.finish()
        rounds += 1
    assert rounds == 10 and set(Counter(w.started).values()) == {4}
    print("rounds took", [round(x, 2) for x in took])
    store.close()
