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
(asmh.adapters.stages), and for an elicitation that revises an older set also that what it was opened for is answered (`_answered`). Where a
stop between the commit and its receipt could hide the result, the committed result counts too (`_committed`); an elicitation report is
not looked for there, so that run is repeated.

A task that another one depends on is run again (`_awaited`): only a run brings it to SUCCEEDED, and nothing less lets the other start.

An experiment of phase 2 whose every report was replayed with the same numbers ends the same way (V-UBB-01). One whose report was not replayed
yet runs again: the files the replay needs come with the run's result, and that run ended without one.

Not here: the build, repair and assurance tasks, and the research tasks of phase 2 that the controller gave a depth. Their result is judged
on the task (T12, T13; the claim check, the outcome, the experiments), so it has to come back to VERIFYING; the second build of a product that stands is kept out by the plan, and a further research run goes on from the task's plan and
ledger, of which the first accepted proposal is only the beginning. A run that ended COMPLETED and whose verification sent it back runs
again, except a discovery whose report the owner has approved: no other report is wanted, and past DISCOVERY it could never run."""
from __future__ import annotations

from typing import Any, Mapping

from asmh.adapters.api import completion_problem
from asmh.arch.api import DESIGN_RECORD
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
    if d["kind"] == "RESEARCH" and d.get("research_of"):
        return _replayed(view, d) if (run := view.projection("execution_run", d.get("current_run_id") or "")) is not None and run.state in LOST \
            and not _awaited(view, task) else None
    if d["kind"] == "RESEARCH" and d.get("research_level") is not None:
        return None
    if d["kind"] == "DISCOVERY" and _report_approved(view, d):
        return "its discovery report is approved"
    run = view.projection("execution_run", d.get("current_run_id") or "")
    if run is None or run.state not in LOST and (run.state != "CANCELLED" or task.state == "FAILED_TERMINAL"):
        return None                                      # a task with a CANCELLED run is back in work only when a person reopened it (T17)
    if _awaited(view, task):
        return None
    if _committed(view, task, run.entity_id) or completion_problem(view, task, run.entity_id) is None and _answered(view, task):
        return f"its work was accepted before its run {run.entity_id} was {'stopped' if run.state == 'CANCELLED' else 'lost'}"
    return None


def _replayed(view: Any, d: Any) -> str | None:
    good = {r.data["report"].get("subtask_id") for r in view.projections("record:spike_report")
            if r.data.get("task_id") == d["research_of"] and r.data.get("status") == "REPLAYED_CONSISTENT"}
    named = set(d.get("experiment_subtasks") or ())
    return "the reports of its experiments were replayed with the same numbers" if named and named <= good else None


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


def _awaited(view: Any, task: Any) -> bool:
    """V-SBA-01: another task waits for this one. K2 T01 and T03 let it start only when this one has SUCCEEDED, and only a run gets it there."""
    return any(task.entity_id in (t.data.get("depends_on") or ()) and t.state not in ("SUCCEEDED", "CANCELLED", "INVALIDATED")
               for t in view.projections("task"))


def _answered(view: Any, task: Any) -> bool:
    """V-SBA-03: an elicitation run hands in its report first and revises the requirements after it, so in a set that was in order before,
    the report alone meets the completion condition. A rework is done when nothing that its reason names stands as it did; without a reason
    to compare (a change of an approved set) only the project's first elicitation is."""
    d = thaw(task.data)
    if d["kind"] != "ELICITATION":
        return True
    if not d.get("reason"):
        return not any(t.data.get("kind") == "ELICITATION" and t.data.get("project_id") == d.get("project_id") and t.entity_id != task.entity_id
                       for t in view.projections("task"))
    from asmh.req.api import constraints_sent_back
    from asmh.sched.design_stage import spec_denial, spec_review_failure
    now = {"SPEC_DENIED": spec_denial, "SPEC_REVIEW_FAILED": spec_review_failure, "CONSTRAINT_SENT_BACK": constraints_sent_back}
    for r in d["reason"]:
        if not isinstance(r, Mapping) or r.get("type") not in now:
            return False
        stands = now[r["type"]](view, d["project_id"])
        if stands is not None and any(thaw(stands[1]).get(k) == v for k, v in (r.get("findings") or {}).items()):
            return False
    return True


def _committed(view: Any, task: Any, run_id: str) -> bool:
    """The result is there although the run never got its receipt: the question on this task's report, the tasks of this task's plan, the
    research plan or design of this run."""
    kind = task.data["kind"]
    if kind == "DISCOVERY":
        return any((a.data.get("created_by") or {}).get("id") == task.entity_id for a in _questions(view, task.data.get("project_id")))
    if kind == "PLANNING":
        return any((t.data.get("created_by") or {}).get("id") == task.entity_id for t in view.projections("task"))
    if kind in ("RESEARCH", "DESIGN"):
        rows = view.projections("record:research_plan" if kind == "RESEARCH" else DESIGN_RECORD)
        return any(not r.data.get("superseded") and str((r.data.get("submitted_by") or {}).get("id")).endswith(f":{run_id}") for r in rows)
    return False


__all__ = ["accepted_work"]
