"""Diagnosis of a FAILED agent run (A's CP19-01 recovery drill; LLD C13.10, C03.5; K2 T14-T16).

A task leaves FAILED_RETRYABLE only through T14 (retry: ``recovery_allows_retry`` needs a CURRENT diagnosis of the
current failure), T15 (attempts exhausted or the diagnosis escalates) or T16 (replan). Only the verification failure
route (asmh.verify.failure_route) recorded ``last_failure`` and a diagnosis, so a task whose agent RUN failed (R13 ->
T09, e.g. ``OUTPUT_INVALID`` when the completion gate refused its output, or a crash) had no diagnosis: T14 and T15
were refused for good and the trial stalled.

:func:`diagnose_run_failure` is the controller step for such a task. For a FAILED_RETRYABLE task whose current attempt
has no ``last_failure`` yet it reads the failure class the run's failure reported (the task's ``failure_class``, set by
R13/T09 from the K1 run result, else that run result's ``failure.class``), records ``last_failure`` {attempt,
candidate (the run's commit or None), observed ["run:<class>"], run_id, key, source "run"} and diagnoses it in the
persisted DiagnosisBook with deterministic RULE labels (asmh.verify.recovery ``RUN_FAILURE_LABELS``). A class with no rule label is
UNKNOWN: DIAGNOSE (one retry), and the task's second UNKNOWN escalates (MAX_UNKNOWN_DIAGNOSES), so nothing loops; a
retryable class retries until the attempts are exhausted (T15). Replan classes (C03.5) and the suspension classes are
left to their own rules (T16 reads the failure class when there is no diagnosis; R13 never couples a suspension).
Idempotent: a step after a crash finds the committed ``last_failure`` and the current diagnosis.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping

from asmh.core.api import ReadView, thaw
from asmh.verify.jobs import CONTROLLER
from asmh.verify.recovery import REPLAN_FAILURE_CLASSES, RUN_FAILURE_LABELS, DiagnosisBook, FailureFacts

SOURCE = "run"
# Not diagnosed here: replanning (T16 reads the failure class) and suspension (C03.5) have their own rules
LEFT_TO_OWN_RULES = frozenset(REPLAN_FAILURE_CLASSES | {"BUDGET_EXHAUSTED", "VERIFICATION_LIMITATION"})


def observed_of(failure_class: str) -> str:
    return f"{SOURCE}:{failure_class}"


def default_run_result(view: Any, task: Mapping, run_id: str | None) -> Mapping | None:
    """Fallback reader: the result in the run's own data. The composition passes C's ``run_result_of`` (the same port
    build_jobs takes), which returns only a result the run ACCEPTED."""
    p = view.projection("execution_run", run_id) if run_id else None
    r = thaw(p.data).get("result") if p is not None else None
    return r if isinstance(r, Mapping) else None


def _run_failure(view: Any, d: Mapping, run_id: str | None, run_result_of: Callable) -> tuple[str | None, str | None]:
    """(failure class, candidate commit) of the task's failed run: the task's recorded class first, else the class of
    the run's accepted FAILED result."""
    res = run_result_of(view, d, run_id) if run_id else None
    res = res if isinstance(res, Mapping) else {}
    fail = res.get("failure") if isinstance(res.get("failure"), Mapping) else {}
    fc = d.get("failure_class") or (fail.get("class") if res.get("status") == "FAILED" else None)
    commit = res.get("commit") if isinstance(res.get("commit"), str) else None
    return (str(fc) if fc else None), commit


def diagnose_run_failure(engine: Any, task_id: str, *, clock: Callable[[], str],
                         run_result_of: Callable[[Any, Mapping, str | None], Mapping | None] = default_run_result) -> dict:
    with engine.store.read() as u:
        view = ReadView(u)
        p = view.projection("task", task_id)
        if p is None:
            return {"task": task_id, "action": "NONE", "reason": "no such task"}
        d = thaw(p.data)
        run_id = d.get("current_run_id")
        fc, commit = _run_failure(view, dict(d, id=task_id), run_id, run_result_of)
    if p.state != "FAILED_RETRYABLE":
        return {"task": task_id, "action": "NONE", "reason": f"task is {p.state}"}
    attempt = int(d.get("attempt", 0) or 0)
    lf = d.get("last_failure")
    book = DiagnosisBook(project_id=d["project_id"], clock=clock, engine=engine)
    if isinstance(lf, Mapping) and lf.get("attempt") == attempt and lf.get("run_id") == run_id:
        if lf.get("source") != SOURCE:
            return {"task": task_id, "action": "NONE", "reason": "the current failure is already recorded"}
        # a step that crashed after recording the failure: diagnose it now (never twice)
        facts = FailureFacts(task_id, attempt, lf.get("candidate"), tuple(lf.get("observed") or ()), run_id)
        if book.current_for(facts) is not None and d.get("last_failure_class"):
            return {"task": task_id, "action": "NONE", "reason": "the current failure is already diagnosed"}
    else:
        if fc in LEFT_TO_OWN_RULES:
            return {"task": task_id, "action": "NONE", "reason": f"failure class {fc} is routed by its own rule"}
        facts = FailureFacts(task_id, attempt, commit, (observed_of(fc or "UNKNOWN"),), run_id)
        engine.record_data("task", task_id, {
            "last_failure": {"attempt": attempt, "candidate": commit, "observed": list(facts.observed_failures),
                             "run_id": run_id, "key": facts.key, "source": SOURCE}},
            expected_version=p.version, project_id=d["project_id"], actor=dict(CONTROLLER),
            note=f"verification controller: failed run {run_id} ({fc or 'no failure class'}) recorded for diagnosis")
    diag = book.current_for(facts) or book.record(facts)
    with engine.store.read() as u:
        p = u.projections.get("task", task_id)
    engine.record_data("task", task_id, {"last_failure_class": diag.recovery_class}, expected_version=p.version,
                       project_id=d["project_id"], actor=dict(CONTROLLER),
                       note=f"verification controller: run failure diagnosed {diag.recovery_class}/{diag.action}")
    return {"task": task_id, "action": "DIAGNOSED", "failure_class": fc, "recovery_class": diag.recovery_class,
            "recovery_action": diag.action}


def diagnose_run_failures(engine: Any, project_id: str, *, clock: Callable[[], str],
                          run_result_of: Callable[[Any, Mapping, str | None], Mapping | None] = default_run_result
                          ) -> list[dict]:
    """One worker pass: every FAILED_RETRYABLE task of the project whose current failure is not recorded yet."""
    with engine.store.read() as u:
        ids = sorted(t.entity_id for t in ReadView(u).projections("task")
                     if t.state == "FAILED_RETRYABLE" and t.data.get("project_id") == project_id)
    out = [diagnose_run_failure(engine, t, clock=clock, run_result_of=run_result_of) for t in ids]
    return [o for o in out if o["action"] != "NONE"]


__all__ = ["LEFT_TO_OWN_RULES", "diagnose_run_failure", "diagnose_run_failures", "observed_of"]
