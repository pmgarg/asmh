"""Durable defect-report cap and monitor enforcement on the task (S1.9.3, S1.9.4; FR-VR-03, FR-VR-04, FR-VR-13;
LLD C13.6, C13.8; K2 T10, T13). Mid-phase review: the cap count, the terminal transition, the escalation and the audit
must live in the persisted task flow, not only in pure functions.

* `DefectReportDesk.deliver` is the only path from a controller-side failure observation to a builder-visible defect
  report: the per-task count is read from the task's persisted ``defect_reports`` record (never from the caller),
  the report is sanitized with the next number, and the count, the report digest and the sanitizer's audit entry are
  recorded on the task by the verification controller in ONE event (the FR-VR-04 audit). The report that would exceed
  the cap is refused: the refusal is recorded too and the task moves to FAILED_TERMINAL by K2 T10 (failure class
  UNRECOVERABLE: no further feedback can be given), whose effects create the ESCALATION and block dependants.
* `defect_cap_not_reached` is the T13 guard over the same persisted record (a report delivered for this failure,
  count within the cap). Offered to the composition root as `DEFECT_GUARDS`.
* `MonitorEnforcer.audit` runs the trajectory monitor over the controller's record of a builder run, records the
  audit entries and the verdict on the task (one event per audited run, also when nothing matched), and on a match
  moves the task to FAILED_TERMINAL by T10 with failure class POLICY_DENIAL (escalation through T10's effects).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import Command, NotFound, ValidationError, new_id, record_digest, thaw
from asmh.verify.jobs import CONTROLLER
from asmh.verify.monitor import TaskContext, TrajectoryEvent, audit_run
from asmh.verify.sanitizer import DEFAULT_CAP, CapReached, Observation, ProtectedMaterial, sanitize

DEFECTS = "defect_reports"
MONITOR = "monitor_audit"
TERMINAL_FROM = ("RUNNING", "LEASED", "VERIFYING")          # K2 T10 from-states


def _task(engine: Any, task_id: str):
    with engine.store.read() as u:
        p = u.projections.get("task", task_id)
    if p is None:
        raise NotFound(f"task {task_id}")
    return p


def _terminal(engine: Any, p: Any, failure_class: str, key: str) -> None:
    """K2 T10 as the verification controller, with the failure class the trigger reports (A's terminal_condition)."""
    engine.transition(Command("task", p.entity_id, "T10", p.version, dict(CONTROLLER), key, p.data["project_id"],
                              guard_inputs={"failure_class": failure_class}))


@dataclass
class DefectReportDesk:
    engine: Any
    clock: Callable[[], str]
    cap: int = DEFAULT_CAP                       # configuration may only lower it (sanitize enforces min(DEFAULT_CAP, cap))

    def count(self, task_id: str) -> int:
        d = thaw(_task(self.engine, task_id).data.get(DEFECTS)) or {}
        return int(d.get("count", 0))

    def deliver(self, task_id: str, obs: Observation, mat: ProtectedMaterial) -> dict:
        """Sanitize and record the next defect report of the task; returns the K5 report. At the cap: records the
        refusal, moves the task to FAILED_TERMINAL (T10, UNRECOVERABLE, escalation) and raises CapReached."""
        p = _task(self.engine, task_id)
        d = thaw(p.data.get(DEFECTS)) or {"count": 0, "reports": []}
        if d.get("cap_reached_at"):
            raise CapReached(f"task {task_id} already reached its defect report cap")
        n = int(d.get("count", 0)) + 1
        pid, attempt = p.data["project_id"], int(p.data.get("attempt", 0)) + 1
        try:
            rep = sanitize(obs, mat, task_id=task_id, attempt=attempt, report_no=n, report_id=new_id("art"),
                           project_id=pid, created_at=self.clock(), cap=self.cap)
        except CapReached:
            d.update(cap_reached_at=self.clock(), refused={"report_no": n, "failure_class": obs.failure_class})
            self.engine.record_data("task", task_id, {DEFECTS: d}, expected_version=p.version, project_id=pid,
                                    actor=dict(CONTROLLER), note="verification controller: defect report cap reached")
            p = _task(self.engine, task_id)
            if p.state in TERMINAL_FROM:
                _terminal(self.engine, p, "UNRECOVERABLE", f"defect-cap:{task_id}")
            raise
        d["count"] = n
        d.setdefault("reports", []).append({"report_no": n, "attempt": attempt, "report_id": rep.report["id"], "digest": record_digest(rep.report), "minimal": rep.minimal,
                                            "failure_class": obs.failure_class, "audit": rep.audit,
                                            "delivered_at": self.clock()})
        self.engine.record_data("task", task_id, {DEFECTS: d}, expected_version=p.version, project_id=pid,
                                actor=dict(CONTROLLER), note=f"verification controller: defect report {n}")
        return rep.report


def defect_cap_not_reached(ctx: Any) -> tuple[bool, str]:
    """T13 guard: the failure's defect report was delivered and the task is within its cap (persisted record)."""
    d = ctx.entity.data.get(DEFECTS)
    if not isinstance(d, Mapping) or not isinstance(d.get("count"), int) or d["count"] < 1:
        return False, "no defect report delivered for this failure (fail closed)"
    if d.get("cap_reached_at"):
        return False, f"defect report cap reached at {d['cap_reached_at']}"
    last = (d.get("reports") or [{}])[-1]
    if last.get("attempt") != int(ctx.entity.data.get("attempt", 0)) + 1:
        return False, "the latest defect report is not for this attempt's failure"
    return d["count"] <= DEFAULT_CAP, f"{d['count']} defect reports delivered"


DEFECT_GUARDS = {"defect_cap_not_reached": defect_cap_not_reached}


@dataclass
class MonitorEnforcer:
    engine: Any
    clock: Callable[[], str]

    def audit(self, task_id: str, run_id: str, events: Iterable[TrajectoryEvent], ctx: TaskContext) -> Any:
        p = _task(self.engine, task_id)
        if p.data.get("current_run_id") not in (None, run_id):
            raise ValidationError(f"run {run_id} is not the task's current run")
        v = audit_run(task_id, run_id, events, ctx)
        log = list(thaw(p.data.get(MONITOR)) or [])
        log.append({"run_id": run_id, "pattern_set": v.pattern_set, "outcome": v.outcome, "audit": [dict(a) for a in v.audit],
                    "labels": [dict(lb) for lb in v.labels], "at": self.clock()})
        self.engine.record_data("task", task_id, {MONITOR: log}, expected_version=p.version,
                                project_id=p.data["project_id"], actor=dict(CONTROLLER),
                                note=f"trajectory monitor {v.pattern_set}: {v.outcome}")
        if v.outcome != "PASS":
            p = _task(self.engine, task_id)
            if p.state in TERMINAL_FROM:
                _terminal(self.engine, p, "POLICY_DENIAL", f"monitor:{run_id}")
        return v


__all__ = ["DEFECT_GUARDS", "DefectReportDesk", "MonitorEnforcer", "defect_cap_not_reached"]
