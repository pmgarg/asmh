"""A's cp21 real-Pi drill: the operator's vacuity check ran its null-candidate sandboxes inside a protected store call, so
a concurrent protected_test.submit timed out and its re-send was refused. A's split (vacuity_job -> VacuityRun.run outside
the store -> record_vacuity, refused unless the test still has the body that ran) and D's follow-up: the persistent store
serialises every public call on one object with its own re-entrant lock (flush included), so threads sharing it never
interleave half-applied state, and nothing long runs while the lock is held."""
from __future__ import annotations

import threading

import pytest

from asmh.core.api import Conflict, ValidationError
from asmh.verify.protected_store import CONTROLLER, VacuityRun
from tests.dev import test_verify_protected_store as T
from tests.dev.test_protected_store_persistent import open_store


def test_threads_sharing_one_persistent_store_never_interleave(tmp_path):
    s = open_store(tmp_path / "root")
    errors, inside, worst = [], [0], [0]
    gate = threading.Lock()
    real = type(s)._flush

    def slow_flush(self):
        with gate:
            inside[0] += 1
            worst[0] = max(worst[0], inside[0])
        try:
            real(self)
        finally:
            with gate:
                inside[0] -= 1
    type(s)._flush = slow_flush
    try:
        def admit(i):
            try:
                body = f"x{i}\n".encode()
                T.admit(s, T.ptest(body=body), body=body)
                s.suite_digest()
            except Exception as e:                      # noqa: BLE001 - collected and asserted below
                errors.append(repr(e))
        ts = [threading.Thread(target=admit, args=(i,)) for i in range(12)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
    finally:
        type(s)._flush = real
    assert errors == [] and worst[0] == 1
    again = open_store(tmp_path / "root")
    assert again.suite_digest() == s.suite_digest() and len(again._tests) == 12 and again.verify_log() == []


class _NoSandbox:
    """An executor that cannot run anything (null runs report UNAVAILABLE): enough to exercise the split itself."""

    def identity(self):
        from asmh.verify.service import ExecutorUnavailable
        raise ExecutorUnavailable("no sandbox in this test")

    def blackbox(self, *a, **kw):
        from asmh.verify.service import ExecutorUnavailable
        raise ExecutorUnavailable("no sandbox in this test")

    pytest = blackbox


def test_the_vacuity_run_happens_outside_the_store_and_is_recorded_only_for_the_test_that_ran(tmp_path):
    s = open_store(tmp_path / "root")
    h = T.admit(s)
    job = s.vacuity_job(CONTROLLER, h)
    assert isinstance(job, VacuityRun) and job.result is None
    assert s._lock.acquire(blocking=False)               # no store call is open while the job exists
    s._lock.release()
    with pytest.raises(ValidationError):
        s.record_vacuity(CONTROLLER, job)                 # not run yet
    with pytest.raises(AttributeError):
        job.result = {"status": "OK"}                     # N4-07: the result is the run's, never a caller's
    job.run(_NoSandbox(), port=8080)
    got = s.record_vacuity(CONTROLLER, job)
    assert got["binding"]["test"] == job.binding and got["binding"]["port"] == 8080
    assert open_store(tmp_path / "root")._tests[h].notes["vacuity"] == got     # persisted
    with pytest.raises(Conflict):
        s.record_vacuity(CONTROLLER, job)                 # single use
