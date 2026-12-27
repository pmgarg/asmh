"""Scheduler maintenance slots (LLD C03.2 periodic work): named jobs that run at a fixed interval per project.

Used by: B's ApprovalService.expire_due and restore_drill (S1.13.4), D's waiver expiry, A's lease reaper.
Each job's state is a controller-owned record (`record:maintenance_job`, written with TransitionEngine.put_record),
so it is in the hash-chained event log and survives a control-plane restart:

* due when the last SUCCESSFUL run started at least `every_s` ago (never ran: due now); after a FAILED run it is due
  again `retry_s` after that start;
* a run is CLAIMED first (state RUNNING, optimistic version check), so two scheduler processes never run the same
  job twice: the loser of the claim gets Conflict and skips;
* a claim older than `timeout_s` without a finish is an interrupted run (crash): it is claimed again. Jobs must
  therefore be idempotent (expiry jobs are: they act only on what is due now);
* a job's exception is recorded as FAILED with its type and message and never stops the other jobs.
"""
from __future__ import annotations

import hashlib
import logging
import re
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from asmh.core.api import Conflict, TransitionEngine, ValidationError, new_id, thaw

RECORD = "maintenance_job"
SCHEDULER_SERVICE = {"id": "asmh-scheduler", "kind": "service"}
_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_NAME = re.compile(r"^[a-z][a-z0-9_]{0,62}\Z")


@dataclass(frozen=True)
class Job:
    name: str
    every_s: float
    fn: Callable[[], Any]
    retry_s: float
    timeout_s: float
    due: Callable[[float], bool] | None = None      # work waiting now: due before `every_s` has passed


log = logging.getLogger("asmh.sched.maintenance")

ASK_AFTER_FAILURES = 3      # SW2-06 (TBC, owner-tunable): failures of a job in a row ...
ASK_AFTER_S = 900.0         # ... over at least this many plane-clock seconds, before the owner is asked


class MaintenanceJobs:
    def __init__(self, engine: TransitionEngine, project_id: str, *, clock: Callable[[], float],
                 on_failing: Callable[[str, Mapping[str, Any]], Any] | None = None,
                 on_recovered: Callable[[str, Mapping[str, Any]], Any] | None = None):
        """``on_failing(name, record)`` (SW2-06): called when a job has failed ASK_AFTER_FAILURES times in a row over at
        least ASK_AFTER_S; the composition asks the owner. The record's ``failing_since`` names the streak.
        ``on_recovered(name, record)`` (V-RD-03): called with the last record of the streak when the job works again,
        before the streak is closed; the composition withdraws its question. When it raises it is called again at the
        job's next good run, after ``retry_s``."""
        self.engine, self.project_id, self.clock = engine, project_id, clock
        self.on_failing, self.on_recovered = on_failing, on_recovered
        self.jobs: dict[str, Job] = {}

    def register(self, name: str, every_s: float, fn: Callable[[], Any], *, retry_s: float | None = None,
                 timeout_s: float = 3600.0, due: Callable[[float], bool] | None = None) -> None:
        """`every_s`: the job runs at least this often. `due(now)` (optional): True when work is waiting NOW, so the
        job runs at the next round instead of waiting out `every_s` (NFR-RE-02: an expired lease is reaped within
        10 s of its TTL, not at the next 30 s tick). A due job that is RUNNING elsewhere is not claimed again."""
        if not isinstance(name, str) or not _NAME.match(name):
            raise ValidationError("job name is a lower-case identifier")
        if name in self.jobs:
            raise ValidationError(f"job {name} is already registered")
        if not every_s > 0 or not timeout_s > 0 or (retry_s is not None and not retry_s > 0):
            raise ValidationError("every_s, retry_s and timeout_s must be positive")
        if due is not None and not callable(due):
            raise ValidationError("due is a callable of the plane time")
        self.jobs[name] = Job(name, float(every_s), fn, float(min(every_s, 300.0) if retry_s is None else retry_s),
                              float(timeout_s), due)

    def record_id(self, name: str) -> str:
        """A stable K5 id per (project, job): every scheduler process addresses the same record."""
        h = int.from_bytes(hashlib.sha256(f"{self.project_id}/{name}".encode()).digest()[:17], "big")
        return "art_" + "".join(_CROCKFORD[(h >> (5 * i)) & 31] for i in range(26))[::-1]

    def state(self, name: str) -> tuple[int, dict[str, Any]]:
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{RECORD}", self.record_id(name))
        return (0, {}) if p is None else (p.version, thaw(p.data))

    @staticmethod
    def ahead(data: Mapping[str, Any], now: float) -> float:
        """V-XE-03: by how many seconds the record of a job is dated after `now` (0: it is not): the clock was ahead when it ran."""
        return max(0.0, *(float(data[k]) - now for k in ("started_at", "last_ok_started_at") if data.get(k) is not None), 0.0)

    def is_due(self, job: Job, data: Mapping[str, Any], now: float) -> bool:
        ahead = self.ahead(data, now)
        if ahead > (job.timeout_s if data.get("status") == "RUNNING" else 0.0):
            return True                                                       # else the job was silent until that time comes
        if data.get("status") == "RUNNING":
            return now - float(data["started_at"]) >= job.timeout_s          # interrupted run: claim again
        if data.get("status") == "FAILED" or data.get("failing_since") is not None:    # or its question is not withdrawn yet
            return now - float(data["started_at"]) >= job.retry_s
        last_ok = data.get("last_ok_started_at")
        if last_ok is None or now - float(last_ok) >= job.every_s:
            return True
        return bool(job.due is not None and job.due(now))

    def run_due(self) -> dict[str, str]:
        """Run every due job once. Returns name -> RAN / FAILED: <error> / SKIPPED (another process claimed it)."""
        out: dict[str, str] = {}
        for name in sorted(self.jobs):
            job = self.jobs[name]
            version, data = self.state(name)
            now = self.clock()
            if not self.is_due(job, data, now):
                continue
            if self.ahead(data, now):
                log.warning("maintenance job %s of project %s last ran %.0f s in the future: the clock was ahead; it runs now", name,
                            self.project_id, self.ahead(data, now))
                if data.get("failing_since") is not None:
                    data = {**data, "failing_since": min(float(data["failing_since"]), now)}
            claim = {**data, "name": name, "status": "RUNNING", "started_at": now,
                     "runs": int(data.get("runs", 0)) + 1}
            try:
                version = self._put(name, claim, version, f"claim:{claim['runs']}").version
            except Conflict:
                out[name] = "SKIPPED"
                continue
            try:
                job.fn()
                done = {**claim, "status": "OK", "finished_at": self.clock(), "last_ok_started_at": now,
                        "last_error": None, "failures": 0,
                        "failing_since": None if self._recovered(name, data) else data["failing_since"]}
                out[name] = "RAN"
            except Exception as e:                                          # recorded, never stops other jobs
                err = f"{type(e).__name__}: {e}"[:500]
                done = {**claim, "status": "FAILED", "finished_at": self.clock(), "last_error": err,
                        "failures": int(data.get("failures") or 0) + 1,
                        "failing_since": data.get("failing_since") if data.get("failing_since") is not None else now}
                out[name] = f"FAILED: {err}"
                log.warning("maintenance job %s of project %s failed (%d in a row): %s", name, self.project_id,
                            done["failures"], err)
            self._put(name, done, version, f"finish:{claim['runs']}")
            if done["status"] == "FAILED":
                self._report(name, done, now)
        return out

    def _report(self, name: str, done: Mapping[str, Any], now: float) -> None:
        if self.on_failing is None or done["failures"] < ASK_AFTER_FAILURES or \
                now - float(done["failing_since"]) < ASK_AFTER_S:
            return
        try:
            self.on_failing(name, done)
        except Exception:                                   # asked again at the next failure; the other jobs go on
            log.exception("maintenance job %s of project %s: the owner could not be asked", name, self.project_id)

    def _recovered(self, name: str, data: Mapping[str, Any]) -> bool:
        if self.on_recovered is None or data.get("failing_since") is None:
            return True
        try:
            self.on_recovered(name, data)
            return True
        except Exception:                                   # the job itself worked: tried again at its next good run
            log.exception("maintenance job %s of project %s: its question could not be withdrawn", name, self.project_id)
            return False

    def _put(self, name: str, data: Mapping[str, Any], version: int, key: str):
        return self.engine.put_record(RECORD, self.record_id(name), dict(data), project_id=self.project_id,
                                      actor=SCHEDULER_SERVICE, idempotency_key=f"{key}:{version}:{new_id('evt')}",
                                      expected_version=version)


__all__ = ["MaintenanceJobs", "Job", "RECORD", "SCHEDULER_SERVICE"]
