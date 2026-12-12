"""Scheduler maintenance slots: interval jobs persisted as records, claimed once, retried, resumed after a crash."""
from __future__ import annotations

import pytest

from asmh.core.api import (InMemoryStateStore, SqliteStateStore, TransitionEngine, ValidationError, new_id,
                           rebuild)
from asmh.sched.maintenance import RECORD, MaintenanceJobs

PRJ = new_id("prj")


class Clock:
    def __init__(self):
        self.t = 1_000_000.0

    def __call__(self):
        return self.t


@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path):
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    yield s
    s.close()


def jobs(store, clock):
    return MaintenanceJobs(TransitionEngine(store, guards={}, effects={}), PRJ, clock=clock)


def test_a_job_runs_when_due_and_its_state_survives_a_restart(store):
    clock, calls = Clock(), []
    j = jobs(store, clock)
    j.register("restore_drill", 30 * 86400, lambda: calls.append(clock()))
    assert j.run_due() == {"restore_drill": "RAN"} and len(calls) == 1          # never ran: due now
    assert j.run_due() == {} and len(calls) == 1
    clock.t += 29 * 86400
    again = jobs(store, clock)                                                    # control-plane restart
    again.register("restore_drill", 30 * 86400, lambda: calls.append(clock()))
    assert again.run_due() == {} and len(calls) == 1                              # not repeated after restart
    clock.t += 86400
    assert again.run_due() == {"restore_drill": "RAN"} and len(calls) == 2
    version, data = again.state("restore_drill")
    assert data["status"] == "OK" and data["runs"] == 2 and version == 4         # claim + finish per run


def test_failures_are_recorded_retried_and_do_not_stop_other_jobs(store):
    clock, calls = Clock(), []
    j = jobs(store, clock)

    def boom():
        raise RuntimeError("restore target unreachable")
    j.register("a_failing", 3600, boom, retry_s=60)
    j.register("b_expiry", 60, lambda: calls.append("b"))
    out = j.run_due()
    assert out["a_failing"].startswith("FAILED: RuntimeError: restore target unreachable") and out["b_expiry"] == "RAN"
    assert j.state("a_failing")[1]["last_error"].startswith("RuntimeError")
    clock.t += 30
    assert "a_failing" not in j.run_due()
    clock.t += 30
    assert j.run_due()["a_failing"].startswith("FAILED")                         # retried after retry_s


def test_a_claim_is_taken_by_one_scheduler_only(store):
    clock, calls = Clock(), []
    one, two = jobs(store, clock), jobs(store, clock)
    stale = one.state("expire_due")                                 # what `two` read before `one` claimed

    def work():
        calls.append("one")
        assert two.run_due() == {}                                  # RUNNING, not timed out: not due for `two`
    one.register("expire_due", 60, work)
    two.register("expire_due", 60, lambda: calls.append("two"))
    assert one.run_due() == {"expire_due": "RAN"}
    clock.t += 60
    two.state = lambda name: stale                                  # `two` races with a stale read
    assert two.run_due() == {"expire_due": "SKIPPED"}               # its claim loses on the version check
    assert calls == ["one"]


def test_an_interrupted_run_is_claimed_again_after_its_timeout(store):
    clock, calls = Clock(), []
    j = jobs(store, clock)
    j.register("reaper", 60, lambda: calls.append(1), timeout_s=600)
    j._put("reaper", {"name": "reaper", "status": "RUNNING", "started_at": clock(), "runs": 1}, 0, "claim:1")  # crash
    clock.t += 599
    assert j.run_due() == {} and calls == []
    clock.t += 1
    assert j.run_due() == {"reaper": "RAN"} and calls == [1]


def test_job_records_are_events_and_rebuild_from_the_log(store):
    clock = Clock()
    j = jobs(store, clock)
    j.register("expire_due", 60, lambda: None)
    j.run_due()
    with store.read() as u:
        live = u.projections.get(f"record:{RECORD}", j.record_id("expire_due"))
    rebuild(store)
    with store.read() as u:
        assert u.projections.get(f"record:{RECORD}", j.record_id("expire_due")) == live


def test_registration_is_validated():
    j = MaintenanceJobs(TransitionEngine(InMemoryStateStore(), guards={}, effects={}), PRJ, clock=Clock())
    j.register("ok_name", 1, lambda: None)
    for bad in (("Bad-Name", 1), ("ok_name", 1), ("zero", 0)):
        with pytest.raises(ValidationError):
            j.register(bad[0], bad[1], lambda: None)
    with pytest.raises(ValidationError):
        j.register("neg_retry", 1, lambda: None, retry_s=-1)
