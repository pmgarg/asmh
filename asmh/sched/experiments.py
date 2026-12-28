"""What a research experiment of phase 2 is at this moment: the ONE place that says so (V-XAC-01 to V-XAC-03; FR-RS-08, LLD C09.9, C09.14 G03).

Everyone who needs to know asks here: the plan's review, the check of the claims, P05 and the dependants of the research (`open`), the lease
(T03 only when WANTED), the scheduler that ends what is OVER (T18, with the reason on the task), the replays, the conductor's wait (`waits`),
the next experiment task (`next_of`), and what the reviewer and the trial's result are shown (`left_out`). Each had its own rule before, and one let go what another waited for.

  AT_WORK  a run holds the experiment.
  WANTED   nothing is missing: the scheduler leases it, or the controller replays its report, at the next step.
  WAITING  for the event `why` names. With `holds` the research has not ended; that event comes by itself or somebody is asked for it, and
           `until` says when the wait ends where the clock decides. Without `holds` nobody waits: the plan is decided without the experiment.
  OVER     nothing more comes of it, and nothing is paid for it any more.

  experiment task                                     is        the research
  LEASED, RUNNING, VERIFYING                          AT_WORK   goes on
  the plan is approved, refused or asked again        OVER      -
  its lost run's reports were all replayed            OVER      - (while a person judges what that run did: WAITING, goes on)
  SUSPENDED                                           WAITING   goes on (the person or budget it was stopped for)
  SUSPENDED, and the owner said no to going on        WAITING   ended (the owner may still resume it until the plan is decided)
  FAILED_TERMINAL                                     WAITING   ended (the owner may reopen it until the plan is decided)
  not leased, the budget is there                     WANTED    goes on
  not leased, live runs hold the project's money      WAITING   goes on (each of them ends)
  not leased, no grant or no room for it              WAITING   ended (the owner may still pay until the plan is decided)

  planned experiment without a task                   is        the research
  it gets one at the next step (`next_of`)            as a task that is not leased
  what it needs has no accepted answer                WAITING   ended, unless something else of the table goes on

  CLAIMED report of an ended experiment               is        the research
  its run was lost, or the plan is decided            OVER      -
  not tried yet                                       WANTED    goes on
  the sandbox did not start, for up to `REPLAY_WAIT`  WAITING   goes on, `until`
  the same after it                                   OVER      ended: the reviewer sees that the report is only claimed
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Callable, NamedTuple

from asmh.core.api import thaw
from asmh.research import api as R
from asmh.sched.accepted_work import LOST, accepted_work

AT_WORK, WANTED, WAITING, OVER = "AT_WORK", "WANTED", "WAITING", "OVER"
SPIKE_REPLAY = "spike_replay"
REPLAY_WAIT = timedelta(hours=1)          # TBC (owner-tunable): how long the plan's review waits for a replay whose sandbox does not start
ENDED = ("SUCCEEDED", "CANCELLED", "INVALIDATED")
RUNS = ("LEASED", "RUNNING", "VERIFYING")
LIVE_RUN = ("REQUESTED", "NEGOTIATING", "STARTING", "RUNNING", "RESUMING", "CANCELLING")


class Stand(NamedTuple):
    state: str
    why: str
    holds: bool = False
    until: datetime | None = None


class Experiments:
    """`unpaid(view, project_id, task)`: (why a lease would get no money now, whether live runs hold it), or None. `run_stands(task_id, view)`: may what
    the lost run did stand; None: a person decides first. `replays()`: what here replays a report: "FILES", with the files its ended run committed; "REPORT", from the report alone (a deployment's own
    replayer); None: nothing. `refused(view, task)`: the owner's no to going on with this stopped task, or None. `research(view)`: the research
    controller on this view (the plan's experiments, and which of them may run now). `paper()`: the paper-to-code of the plane (phase 5) or None: it
    alone gives a task to the reproductions of a level 3 research, and says when that work is over."""

    def __init__(self, *, clock: Callable[[], datetime], unpaid: Callable[[Any, str, Any], tuple[str, bool] | None],
                 run_stands: Callable[[str, Any], bool | None], replays: Callable[[], str | None],
                 refused: Callable[[Any, Any], str | None], research: Callable[[Any], Any], paper: Callable[[], Any] = lambda: None):
        self.clock, self.unpaid, self.run_stands, self.replays = clock, unpaid, run_stands, replays
        self.refused, self.research, self.paper = refused, research, paper

    def decided(self, view: Any, project_id: str, research: str) -> str | None:
        """Why nobody waits for the experiments of this research any more: its plan, with what was found so far, has its yes or no, or another
        task asks the question now."""
        from asmh.sched.design_stage import artifact_binds, granted_on
        if why := R.asks_no_more(view, project_id, research):
            return f"decided without it: {why}"
        plan = R.plan_of(view, research)
        if plan is None:
            return None
        digests = set(artifact_binds(view, plan)["artifact_digests"])
        for kind in ("REVIEW", "RISK_ACCEPTANCE"):
            if (yes := granted_on(view, project_id, kind, plan, digests, self.clock())) is not None:
                return f"decided without it: the research plan {plan} was approved ({yes})"
            for a in view.projections("approval"):
                d = a.data
                if a.state == "DENIED" and d.get("kind") == kind and d.get("project_id") == project_id \
                        and (d.get("subject") or {}).get("id") == plan and digests <= set((d.get("binds") or {}).get("artifact_digests") or ()):
                    return f"decided without it: the research plan {plan} was refused ({a.entity_id})"
        return None

    def of_task(self, view: Any, task: Any) -> Stand:
        pid, tid = str(task.data.get("project_id")), task.entity_id
        if task.state in ENDED:
            return Stand(OVER, str(task.data.get("cancel_reason") or f"it is {task.state}"))
        if task.state in RUNS:
            return Stand(AT_WORK, "a run works on it", True)
        if why := self.decided(view, pid, str(task.data[R.RESEARCH_OF])):
            return Stand(OVER, why)
        if task.state == "SUSPENDED":
            why, no = f"its run is stopped: {task.data.get('suspension_reason')}", self.refused(view, task)
            return Stand(WAITING, why, True) if no is None else Stand(WAITING, f"{why}, and the owner said no to going on with it ({no})")
        if why := accepted_work(view, task):
            stands = self.run_stands(tid, view)
            if stands is not False:
                return Stand(OVER, why) if stands else Stand(WAITING, "a person decides whether what its lost run did may stand", True)
        if task.state == "FAILED_TERMINAL":
            return Stand(WAITING, f"it failed and is not repeated: {task.data.get('last_failure_class') or 'no attempt is left'}")
        return self.payable(view, pid, task)

    def payable(self, view: Any, project_id: str, task: Any) -> Stand:
        no = self.unpaid(view, project_id, task)
        return Stand(WANTED, "its budget is there", True) if no is None else Stand(WAITING, f"nobody pays for it: {no[0]}", no[1])

    def of_report(self, view: Any, spike: Any, at: datetime | None = None) -> Stand:
        """A report on its own, now or as it was `at` a moment before; while its experiment task still works, that task says what is open."""
        if spike.data.get("status") != "CLAIMED":
            return Stand(OVER, f"it is {spike.data.get('status')}")
        run = view.projection("execution_run", R.reporting_run(spike.data["report"]))
        task = view.projection("task", str(run.data.get("task_id"))) if run is not None else None
        by = self.replays()
        if task is None or by != "REPORT" and run.state in (*LOST, "CANCELLED"):
            return Stand(OVER, "its run was lost, and with it the files a replay needs")
        if why := self.decided(view, str(spike.data.get("project_id")), str(spike.data.get("task_id"))):
            return Stand(OVER, why)
        if by != "REPORT" and task.state not in (*ENDED, "FAILED_TERMINAL"):
            return Stand(WAITING, f"its experiment task {task.entity_id} has not ended")
        if by is None:
            return Stand(WAITING, "nothing here can replay it")
        rec = view.projection(f"record:{SPIKE_REPLAY}", spike.entity_id)
        since = rec.data.get("waiting_since") if rec is not None else None
        if since is None:
            return Stand(WANTED, "the controller replays it", True)
        now = at or self.clock()
        until = min(datetime.fromisoformat(since), now) + REPLAY_WAIT        # a start ahead of now (the clock was corrected) counts as now
        why = str(rec.data.get("problem"))
        return Stand(WAITING, why, True, until) if now < until else Stand(OVER, f"{why}, for {REPLAY_WAIT}")

    # ------------------------------------------------------------------ what the callers ask
    @staticmethod
    def _tasks(view: Any, project_id: str, research: str | None = None) -> list[Any]:
        return [t for t in view.projections("task") if t.data.get("project_id") == project_id and t.data.get("kind") == "RESEARCH"
                and t.data.get(R.RESEARCH_OF) and research in (None, t.data[R.RESEARCH_OF])]

    @staticmethod
    def _reports(view: Any, project_id: str, research: str | None = None) -> list[Any]:
        return [p for p in view.projections(f"record:{R.SPIKE}") if p.data.get("project_id") == project_id and research in (None, p.data.get("task_id"))]

    def next_of(self, view: Any, project_id: str, research: str) -> list[str]:
        """The experiments of the plan that get a task at the next step: what may run now and no task was given yet, one task at a time. A
        failed or stopped-for-good experiment is not repeated and holds up no other."""
        t = view.projection("task", research)
        if t is None or t.state != "SUCCEEDED" or self.decided(view, project_id, research):
            return []
        tasks = self._tasks(view, project_id, research)
        if any(x.state not in (*ENDED, "FAILED_TERMINAL") and not (x.state == "SUSPENDED" and self.refused(view, x)) for x in tasks):
            return []
        given = {i for x in tasks for i in x.data.get("experiment_subtasks") or ()}
        if (paper := self.paper()) is not None:
            given |= paper.reserved(view, project_id, research)
        return [i for i in self.research(view).ready_experiments(project_id, research) if i not in given]

    def open(self, view: Any, project_id: str, research: str) -> str | None:
        """Why this research can still find something through an experiment; None: it cannot."""
        for t in self._tasks(view, project_id, research):
            if (s := self.of_task(view, t)).holds:
                return f"experiment task {t.entity_id} of research task {research} has not ended ({t.state}): {s.why}"
        for p in self._reports(view, project_id, research):
            if (s := self.of_report(view, p)).holds:
                return f"the replay of the experiment report {p.entity_id} of research task {research} is open: {s.why}"
        if (ready := self.next_of(view, project_id, research)) and (s := self.payable(view, project_id, view.projection("task", research))).holds:
            return f"the experiments {', '.join(ready)} of research task {research} get their task now: {s.why}"
        return paper.open(view, project_id, research) if (paper := self.paper()) is not None else None

    def over(self, view: Any, task: Any) -> str | None:
        """Why the scheduler ends this experiment task now (T18); None: it does not, or the task has ended."""
        s = self.of_task(view, task)
        return s.why if s.state == OVER and task.state not in ENDED else None

    def waits(self, view: Any, project_id: str, at: datetime) -> dict[str, datetime]:
        """What the clock still had to end `at` that moment: report -> when nobody waits for its replay any more."""
        return {p.entity_id: s.until for p in self._reports(view, project_id) if (s := self.of_report(view, p, at)).until is not None}

    def left_out(self, view: Any, project_id: str, research: str) -> list[dict[str, Any]]:
        """The experiments of the plan that gave no result, with the reason: what a person decides without. `task` is None for one that never
        got a task."""
        ctl, owner = self.research(view), view.projection("task", research)
        nodes = {x["id"]: x for x in ctl.experiments_planned(research)}
        told = {p.data["report"].get("subtask_id") for p in self._reports(view, project_id, research)}
        told |= {i for i, x in nodes.items() if x["status"] == "WAIVED" or x["type"] != "SPIKE" and x["status"] == "SUCCEEDED"}    # only a SPIKE hands in a report
        out, given = [], set()
        for t in self._tasks(view, project_id, research):
            mine = thaw(t.data.get("experiment_subtasks") or ())
            given |= set(mine)
            missing = [i for i in mine if i not in told]
            s = self.of_task(view, t)
            if missing and s.state != AT_WORK:
                out.append({"task": t.entity_id, "experiments": missing, "why": "its run ended without a report of it" if t.state == "SUCCEEDED" else s.why})
        ready, coming = ctl.ready_experiments(project_id, research), self.next_of(view, project_id, research)
        reserved = paper.reserved(view, project_id, research) if (paper := self.paper()) is not None else ()
        for i, x in nodes.items():
            if i in told or i in given:
                continue
            if i in reserved:
                why = "it waits for the paper contract of this research and for the money of the experiment"
            elif i in coming:
                why = self.payable(view, project_id, owner).why
            elif owner.state != "SUCCEEDED":
                why = f"its research task is {owner.state}"
            elif i not in ready:
                why = f"what it needs has no accepted answer: {', '.join(x.get('depends_on') or ()) or 'the check of the claims'}"
            else:
                why = self.decided(view, project_id, research) or "another experiment of the plan has not ended"
            out.append({"task": None, "experiments": [i], "why": why})
        return out


__all__ = ["AT_WORK", "Experiments", "OVER", "REPLAY_WAIT", "SPIKE_REPLAY", "Stand", "WAITING", "WANTED"]
