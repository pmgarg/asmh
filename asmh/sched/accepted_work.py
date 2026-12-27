"""What a lost run leaves when its result was already accepted (V-P1C-01, V-PAA-02, V-PAA-03; FR-SM-04, LLD C03.4): one rule for all stages.

A run hands its proposals in one by one, and the plane commits each at once. When the run is lost or fails after the one its stage asks for,
the task goes back to READY and a new run would do the same work again: another report and another question to the owner, whose yes to the
first is thrown away; another design; another plan, and with it the whole product built and merged twice.

So a task of these stages whose last run was lost or failed (EXPIRED, FAILED) with its work done is not run again. It ends CANCELLED (T18: the
only way out of its states that starts no run), and what was accepted goes the way of every finished task's: a yes moves the project on, a
no opens a rework task with the reason (asmh.sched.design_stage, which waits only for live tasks), a question that lapses is asked again
(asmh.sched.lapsed). The same when that run was the last one allowed (FAILED_TERMINAL): whether to repeat what stands is no question, and a
no to it must not stop the project. A run that the plane stopped for what it did (T10 with R09: CANCELLED) is the owner's to judge first;
when they reopen the task, it ends the same way. "Done" is the stage's own completion condition, the one that would have let the run end COMPLETED
(asmh.adapters.stages), and, for the two results that a stop between the commit and its receipt could hide, the committed result itself.

Not here: the build, repair and assurance tasks, and the research tasks of phase 2 (the controller gave them a depth, or they run an
experiment). Their result is judged on the task (T12, T13; the claim check, the outcome, the experiments), so it has to come back to
VERIFYING; the second build of a product that stands is kept out by the plan, and a further research run goes on from the task's plan and
ledger, of which the first accepted proposal is only the beginning. A run that ended COMPLETED and whose verification sent it back runs
again, except a discovery whose report the owner has approved: no other report is wanted, and past DISCOVERY it could never run."""
from __future__ import annotations

from typing import Any

from asmh.adapters.api import completion_problem
from asmh.core.api import thaw

STAGES = ("DISCOVERY", "ELICITATION", "RESEARCH", "DESIGN", "PLANNING")
LOST = ("EXPIRED", "FAILED")
NOT_RUNNING = ("PENDING", "BLOCKED", "READY", "FAILED_RETRYABLE", "FAILED_TERMINAL")
BEFORE_THE_REPORT = ("INTAKE", "DISCOVERY")


def accepted_work(view: Any, task: Any) -> str | None:
    """Why ``task``, which no run holds, needs no further run (None: it does)."""
    d = task.data
    if d.get("kind") not in STAGES or task.state not in NOT_RUNNING:
        return None
    if d["kind"] == "RESEARCH" and (d.get("research_level") is not None or d.get("research_of")):
        return None
    if d["kind"] == "DISCOVERY" and _report_approved(view, d):
        return "its discovery report is approved"
    run = view.projection("execution_run", d.get("current_run_id") or "")
    if run is None or run.state not in LOST and (run.state != "CANCELLED" or task.state == "FAILED_TERMINAL"):
        return None                                      # a task with a CANCELLED run is back in work only when a person reopened it (T17)
    if _committed(view, task) or completion_problem(view, task, run.entity_id) is None:
        return f"its work was accepted before its run {run.entity_id} was {'stopped' if run.state == 'CANCELLED' else 'lost'}"
    return None


def _questions(view: Any, project_id: Any) -> list[Any]:
    """The owner's questions on the project's current discovery report."""
    pj = view.projection("project", project_id)
    digest = pj.data.get("discovery_report_digest") if pj is not None else None
    return [a for a in view.projections("approval") if digest and a.data.get("kind") == "DISCOVERY" and a.data.get("project_id") == project_id
            and digest in (thaw(a.data).get("binds") or {}).get("artifact_digests", ())]


def _report_approved(view: Any, d: Any) -> bool:
    pj = view.projection("project", d.get("project_id"))
    return pj is not None and (pj.state not in BEFORE_THE_REPORT                       # P02 is the only way out of DISCOVERY
                               or any(a.state == "GRANTED" for a in _questions(view, pj.entity_id)))


def _committed(view: Any, task: Any) -> bool:
    """The result is there although the run never got its receipt: the question on this task's report, the tasks of this task's plan."""
    rows = {"DISCOVERY": lambda: _questions(view, task.data.get("project_id")), "PLANNING": lambda: view.projections("task")}.get(task.data["kind"])
    return rows is not None and any((a.data.get("created_by") or {}).get("id") == task.entity_id for a in rows())


__all__ = ["accepted_work"]
