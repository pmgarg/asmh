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

from asmh.core.api import AsmhError, Command, NotFound, ValidationError, new_id, record_digest, thaw
from asmh.verify.jobs import CONTROLLER
from asmh.verify.monitor import TaskContext, TrajectoryEvent, audit_run
from asmh.verify.sanitizer import DEFAULT_CAP, CapReached, Observation, ProtectedMaterial, sanitize

DEFECTS = "defect_reports"
REPORT_RECORD = "defect_report"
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

    def deliver(self, task_id: str, obs: Observation, mat: ProtectedMaterial, more: Mapping[str, Any] | None = None) -> dict:
        """Sanitize and record the next defect report of the task (``record:defect_report`` with the controller's own members `more`, and
        its id and count on the task, in ONE commit: FR-05-4); returns the K5 report. At the cap: records the
        refusal, moves the task to FAILED_TERMINAL (T10, UNRECOVERABLE, escalation) and raises CapReached."""
        p = _task(self.engine, task_id)
        d = thaw(p.data.get(DEFECTS)) or {"count": 0, "reports": []}
        end = f"defect-cap:{task_id}:{p.data.get('current_run_id')}"         # one T10 per candidate, not per task
        if d.get("cap_reached_at"):
            if p.state in TERMINAL_FROM:                 # a stop between the record below and its T10
                _terminal(self.engine, p, "UNRECOVERABLE", end)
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
                _terminal(self.engine, p, "UNRECOVERABLE", end)
            raise
        d["count"] = n
        d.setdefault("reports", []).append({"report_no": n, "attempt": attempt, "report_id": rep.report["id"], "digest": record_digest(rep.report), "minimal": rep.minimal,
                                            "failure_class": obs.failure_class, "audit": rep.audit,
                                            "delivered_at": self.clock()})
        rid, data = rep.report["id"], {**thaw(p.data), DEFECTS: d}
        self.engine.put_record(REPORT_RECORD, rid, {**rep.report, **(more or {})}, project_id=pid, actor=dict(CONTROLLER),
                               idempotency_key=f"defect_report:{rid}",
                               then=lambda ctx: ctx.put_entity("task", task_id, p.state, data, p.version))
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


def _run_entries(data: Any, run_id: str) -> list:
    log = thaw((data or {}).get(MONITOR)) if isinstance(data, Mapping) else None
    return [e for e in (log if isinstance(log, list) else []) if isinstance(e, Mapping) and e.get("run_id") == run_id]


def unaudited_run(view: Any, task: Any) -> str | None:
    """Why the CURRENT run of a builder task (role builder, or a build kind) has no trusted trajectory monitor audit
    yet, or None (audited, or not a builder task). S1.9.4 / FR-VR-13: the audit is written by the result endpoint
    after R12/T06 moved the task to VERIFYING, as a separate write (asmh.adapters.runflow EngineRunSink._audit), and
    never at all after a crash between the two; until it is there the run counts as unaudited, never as "no match".

    Trust anchor (checkpoint 28): the entries of ``monitor_audit`` for ``current_run_id`` are trusted only when every
    committed event of the task that changed them was written by the verification controller's identity (only
    MonitorEnforcer.audit writes them), each event matches its own hash and the next event's link
    (``ReadView.record_provenance``), and the projection holds exactly what the last such event recorded. ``view`` is
    a ReadView of the caller's transaction, ``task`` the task projection."""
    d = thaw(task.data)
    if d.get("role") != "builder" and d.get("kind") not in ("IMPLEMENTATION", "REPAIR"):
        return None
    run = d.get("current_run_id")
    if not isinstance(run, str) or not run:
        return "builder task has no current run: no trajectory monitor audit to rely on (fail closed)"
    mine = _run_entries(d, run)
    if not mine:
        return (f"no trajectory monitor audit recorded for run {run} (S1.9.4; FR-VR-13): waiting for the verification "
                "controller's audit (fail closed)")
    try:
        recorded: list = []
        for ev in view.record_provenance("task", task.entity_id):
            after = thaw(ev.payload).get("projection")
            if not isinstance(after, Mapping):            # not a write of the task (a refused request, ...)
                continue
            now = _run_entries(after.get("data"), run)
            if now != recorded:
                actor = thaw(ev.envelope.get("actor"))
                if actor != dict(CONTROLLER):
                    return f"monitor audit of run {run} changed by {actor}, not by the verification controller (fail closed)"
                recorded = now
    except AsmhError as e:
        return (f"monitor audit of run {run}: task events refused ({type(e).__name__}: {getattr(e, 'detail', e)}) "
                "(fail closed)")
    if recorded != mine:
        return f"monitor audit of run {run} on the task is not what the verification controller recorded (fail closed)"
    return None


def monitor_open(view: Any, task: Any, *, earlier_runs: bool = True) -> list[str]:
    """The open trajectory-monitor findings of a task (S1.9.4; FR-VR-13; K2 T12 guard text "no monitor match"): the
    non-PASS verdicts recorded on the task (of every run, or with ``earlier_runs=False`` of the current run only), and
    `unaudited_run` (a builder task's current run without a trusted audit: fail closed, the caller waits). The merge
    check uses every run (as before checkpoint 28); the T12 guard the current run."""
    d = thaw(task.data)
    log, run = d.get(MONITOR), d.get("current_run_id")
    out = [f"{e.get('run_id')}: {e.get('pattern_set')} {e.get('outcome')}" for e in (log if isinstance(log, list) else [])
           if not isinstance(e, Mapping) or (e.get("outcome") != "PASS" and (earlier_runs or e.get("run_id") == run))]
    why = unaudited_run(view, task)
    return [*out, why] if why else out


__all__ = ["DEFECT_GUARDS", "DefectReportDesk", "MonitorEnforcer", "defect_cap_not_reached", "monitor_open", "unaudited_run"]
