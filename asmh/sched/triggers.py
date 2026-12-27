"""Condition triggers of the control plane (S1.2.8 / S1.16.1 with FR-CP-01, FR-SM-01; LLD C02, C03; K2 triggers).

K2 names a trigger for every transition. Agent results (C's run sink), human acts (K4 API), the scheduler, the
outbox and the clock jobs fire their own. What is left are the transitions whose trigger is a CONDITION over
committed state rather than an act: discovery.approved (P02), spec.approved (P03/P04), research.concluded (P05),
design.compiled (P07), increment.complete (P10), a SPEC approval granted (Q02) or denied (Q03), an approved requirement
whose newer version is approved too (Q04, SW3-09), and a suspended task
whose suspension is resolved (T11/T22). `TriggerRouter.advance(project_id)` evaluates them after every step of the
loop.

requirement.change_needed (P06) is fired for one case, whose source is committed state itself (SW3-09): a requirement was
superseded (Q04) or withdrawn (Q05) AFTER the project last left REQUIREMENTS (P03/P04), so the work in progress rests on
a requirement no longer in force. Going back to REQUIREMENTS and leaving it again ends the condition, so each change
sends the project back once. A pending change of a consultation answer is not such a case: no new version exists yet.

The other event triggers are NOT conditions and stay with their sources: research.needed (P08), redesign.needed (P09) and verification.failed (P11). Their guards read standing facts (a SUPERSEDED
requirement, the depth selector) or the triggering report carried by the command, so firing them on their guard alone
would loop: P05 then P08 for as long as the project is new, P06 for as long as a superseded requirement exists. A test
pins that loop and the router refuses any firing that would return an entity to a state it already left in the
same advance (cycle guard).

* every candidate is first checked with the engine's dry run (`TransitionEngine.check`: guards evaluated, nothing
  written, no rejection logged), and only an enabled transition is fired; its guards are evaluated again inside the
  committing transaction, so a race can only refuse, never pass;
* P03 and P04 have mutually exclusive guards (research_required / no_research_required), so their order never
  matters; the router fires at most one transition per step and re-reads state before the next;
* Q03 (approval.denied) has no guard in K2, so its trigger condition is checked here: the requirement's pending
  SPEC approval is DENIED. A transition with no guard and no checkable condition is never fired by the router;
* the release path (P12 onwards) stays with its own controller and is refused at run time until phase 4;
* the project does not move on to a state in which one of its unfinished tasks could never run again (`left_behind`): the report of a
  discovery is approved while its run still works, and when that run was then lost, its task stood BLOCKED for good and the trial
  could never end (KVM run 52094790818, a restart in that moment; a failed run that is retried is the same). A discovery task that would
  only write again what the owner has approved is cancelled instead (`_written_and_approved`);
* each firing uses an idempotency key derived from (transition, entity, version): a repeated advance after a crash
  replays instead of firing twice.

Human-act triggers (P16, P17, Q05, T17, I07, A01, A02, A05) are never fired here. The grant of a failed
task's escalation is acted on (T17, as the person who granted) by asmh.sched.lapsed.LapsedQuestions.reopen_granted."""
from __future__ import annotations

from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import AsmhError, Command, thaw
from asmh.sched.predicates import _supersedes
from asmh.sched.scheduler import allowed_task_kinds

ROUTER = {"id": "asmh-trigger-router", "kind": "service"}
PROJECT = {
    "DISCOVERY": ("P02",),
    "REQUIREMENTS": ("P03", "P04"),
    "RESEARCH": ("P05",),
    "DESIGN": ("P07",),
    "IMPLEMENTATION": ("P10",),
}
REQUIREMENT = {"PROPOSED": ("Q02", "Q03"), "APPROVED": ("Q04",)}
LEFT_REQUIREMENTS = ("P03", "P04")
CHANGED = {"SUPERSEDED": "Q04", "WITHDRAWN": "Q05"}      # requirement state -> the transition that ended it
TASK = {"SUSPENDED": ("T11", "T22")}
AT_WORK = (*PROJECT, "VERIFICATION")
MAX_ROUNDS = 25
UNLEASED = ("PENDING", "BLOCKED", "READY", "FAILED_RETRYABLE")
DONE = ("SUCCEEDED", "CANCELLED", "INVALIDATED")            # what the completion of an increment counts as done


class TriggerRouter:
    def __init__(self, engine: Any, changed: Callable[[str], Any] | None = None):
        self.engine = engine
        self.changed = changed           # called with the project after P06: its approved requirements are other ones now

    def advance(self, project_id: str) -> list[tuple[str, str, str]]:
        """Fire every enabled condition-triggered transition of the project until none is enabled.
        Returns [(machine, entity id, transition id)] in firing order."""
        self._written_and_approved(project_id)
        fired: list[tuple[str, str, str]] = []
        left: set[tuple[str, str, str]] = set()          # (machine, id, state) each entity has left in this advance
        for _ in range(MAX_ROUNDS):
            step = self._one(project_id, left)
            if step is None:
                return fired
            fired.append(step)
            if step[2] == "P06" and self.changed is not None:
                self.changed(project_id)
        return fired                     # bounded: a non-converging loop is the convergence monitor's to report

    def _written_and_approved(self, project_id: str) -> None:
        """The owner approved the current discovery report and the run that wrote it was lost or failed after it, or its verification sent
        the task back: a new run would write another report, and the owner would be asked again for what is approved (the first baseline
        names that approval). So the task is cancelled, by the scheduler as every other asked cancellation. A project past DISCOVERY has an
        approved report (P02 is the only way out of that state)."""
        with self.engine.store.read() as u:
            pj = u.projections.get("project", project_id)
            tasks = u.projections.list("task")
        if pj is None or pj.state not in AT_WORK or pj.state == "DISCOVERY" and \
                self.engine.check(Command("project", project_id, "P02", pj.version, ROUTER, f"trigger:P02:{project_id}:{pj.version}", project_id)):
            return
        for t in tasks:
            if t.data.get("project_id") == project_id and t.data.get("kind") == "DISCOVERY" and t.state in UNLEASED \
                    and not t.data.get("cancel_requested"):
                try:
                    self.engine.record_data("task", t.entity_id, {"cancel_requested": True, "cancel_reason": "its discovery report is approved"},
                                            expected_version=t.version, project_id=project_id, actor=ROUTER, note="cancel: report approved")
                except AsmhError:        # leased meanwhile: the project waits for it
                    continue

    def _one(self, project_id: str, left: set) -> tuple[str, str, str] | None:
        for machine, entity_id, tid, version, state in self._candidates(project_id):
            if (machine, entity_id, self.engine.k2.transition(tid).to) in left:
                continue                 # cycle guard: never back to a state this advance already left
            cmd = Command(machine, entity_id, tid, version, ROUTER, f"trigger:{tid}:{entity_id}:{version}", project_id)
            if self.engine.check(cmd):
                continue
            try:
                self.engine.transition(cmd)
            except AsmhError:            # lost a race: refused (and logged) inside the transaction; try the rest
                continue
            left.add((machine, entity_id, state))
            return machine, entity_id, tid
        return None

    def _candidates(self, project_id: str):
        with self.engine.store.read() as u:
            pj = u.projections.get("project", project_id)
            out = []
            if pj is not None:
                out += [("project", project_id, t, pj.version, pj.state) for t in PROJECT.get(pj.state, ())]
                out = [x for x in out if not left_behind(self.engine.k2, u.projections.list("task"), project_id, pj.state, x[2])]
            reqs = [r for r in u.projections.list("requirement") if r.data.get("project_id") == project_id]
            if pj is not None and pj.state in self.engine.k2.transition("P06").from_states and _changed_since(u, pj, reqs):
                # before the project moves on with what changed
                out.insert(0, ("project", project_id, "P06", pj.version, pj.state))
            for r in reqs:
                for t in REQUIREMENT.get(r.state, ()):
                    if t == "Q03" and not _spec_denied(u, r):
                        continue
                    if t == "Q04" and not any(_supersedes(n.data) == r.entity_id for n in reqs):
                        continue
                    out.append(("requirement", r.entity_id, t, r.version, r.state))
            for task in u.projections.list("task"):
                if task.data.get("project_id") == project_id:
                    out += [("task", task.entity_id, t, task.version, task.state) for t in TASK.get(task.state, ())]
        return out


def left_behind(k2: Any, tasks: Iterable[Any], project_id: str, state: str, transition_id: str) -> list[Any]:
    """The project's unfinished tasks whose kind may run in ``state`` and no longer in the state that ``transition_id`` leads to. A discovery
    that waits only for its verification holds nothing up: sent back later, it is cancelled (`TriggerRouter._written_and_approved`)."""
    kinds = allowed_task_kinds()
    lost = set(kinds.get(state, ())) - set(kinds.get(k2.transition(transition_id).to, ()))
    return [t for t in tasks if t.data.get("project_id") == project_id and t.data.get("kind") in lost and t.state not in DONE
            and (t.data["kind"], t.state) != ("DISCOVERY", "VERIFYING")]


def _changed_since(u: Any, project: Any, reqs: list) -> bool:
    """An approved requirement was superseded or withdrawn after the project last left REQUIREMENTS (the event log decides). A
    draft withdrawn before anybody approved it changed nothing the work rests on."""
    changed = [r for r in reqs if r.state in CHANGED and any(e.transition_id in ("Q02", "Q06")
                                                             for e in u.events.of_subject("requirement", r.entity_id))]
    if not changed:
        return False
    left = max((e.seq for e in u.events.of_subject("project", project.entity_id)
                if e.transition_id in LEFT_REQUIREMENTS), default=None)
    return left is not None and any(e.seq > left for r in changed for e in u.events.of_subject("requirement", r.entity_id)
                                    if e.transition_id == CHANGED[r.state])


def _spec_denied(u: Any, req: Any) -> bool:
    d: Mapping[str, Any] = thaw(req.data)
    aid = d.get("pending_spec_approval")
    if not isinstance(aid, str):
        return False
    a = u.projections.get("approval", aid)
    return a is not None and a.state == "DENIED"


__all__ = ["PROJECT", "REQUIREMENT", "ROUTER", "TASK", "TriggerRouter", "left_behind"]
