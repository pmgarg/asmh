"""Condition triggers of the control plane (S1.2.8 / S1.16.1 with FR-CP-01, FR-SM-01; LLD C02, C03; K2 triggers).

K2 names a trigger for every transition. Agent results (C's run sink), human acts (K4 API), the scheduler, the
outbox and the clock jobs fire their own. What is left are the transitions whose trigger is a CONDITION over
committed state rather than an act: discovery.approved, spec.approved, research.concluded, design.compiled,
increment.complete, verification.failed, research.needed, redesign.needed, requirement.change_needed, a SPEC
approval granted or denied, and a suspended task whose suspension is resolved. `TriggerRouter.advance(project_id)`
evaluates them after every step of the loop:

* every candidate is first checked with the engine's dry run (`TransitionEngine.check`: guards evaluated, nothing
  written, no rejection logged), and only an enabled transition is fired; its guards are evaluated again inside the
  committing transaction, so a race can only refuse, never pass;
* candidates of one entity are tried in a fixed priority: a needed change of scope (P06) before research (P08) and
  redesign (P09) before forward progress, so the mutually exclusive guards of K2 decide and the order only breaks
  ties the contract leaves to the controller;
* Q03 (approval.denied) has no guard in K2, so its trigger condition is checked here: the requirement's pending
  SPEC approval is DENIED. A transition with no guard and no checkable condition is never fired by the router;
* the release path (P12 onwards) stays with its own controller and is refused at run time until phase 4;
* each firing uses an idempotency key derived from (transition, entity, version): a repeated advance after a crash
  replays instead of firing twice.

Human-act triggers (P16, P17, Q05, T17, I07, A01, A02, A05) are never fired here."""
from __future__ import annotations

from typing import Any, Mapping

from asmh.core.api import AsmhError, Command, thaw

ROUTER = {"id": "asmh-trigger-router", "kind": "service"}
PROJECT = {
    "DISCOVERY": ("P02",),
    "REQUIREMENTS": ("P03", "P04"),
    "RESEARCH": ("P06", "P05"),
    "DESIGN": ("P06", "P08", "P07"),
    "IMPLEMENTATION": ("P06", "P08", "P09", "P10"),
    "VERIFICATION": ("P06", "P09", "P11"),
}
REQUIREMENT = {"PROPOSED": ("Q02", "Q03")}
TASK = {"SUSPENDED": ("T11", "T22")}
MAX_ROUNDS = 25


class TriggerRouter:
    def __init__(self, engine: Any):
        self.engine = engine

    def advance(self, project_id: str) -> list[tuple[str, str, str]]:
        """Fire every enabled condition-triggered transition of the project until none is enabled.
        Returns [(machine, entity id, transition id)] in firing order."""
        fired: list[tuple[str, str, str]] = []
        for _ in range(MAX_ROUNDS):
            step = self._one(project_id)
            if step is None:
                return fired
            fired.append(step)
        return fired                     # bounded: a non-converging loop is the convergence monitor's to report

    def _one(self, project_id: str) -> tuple[str, str, str] | None:
        for machine, entity_id, tid, version in self._candidates(project_id):
            cmd = Command(machine, entity_id, tid, version, ROUTER, f"trigger:{tid}:{entity_id}:{version}", project_id)
            if self.engine.check(cmd):
                continue
            try:
                self.engine.transition(cmd)
            except AsmhError:            # lost a race: refused (and logged) inside the transaction; try the rest
                continue
            return machine, entity_id, tid
        return None

    def _candidates(self, project_id: str):
        with self.engine.store.read() as u:
            pj = u.projections.get("project", project_id)
            out = []
            if pj is not None:
                out += [("project", project_id, t, pj.version) for t in PROJECT.get(pj.state, ())]
            for r in u.projections.list("requirement"):
                if r.data.get("project_id") != project_id:
                    continue
                for t in REQUIREMENT.get(r.state, ()):
                    if t == "Q03" and not _spec_denied(u, r):
                        continue
                    out.append(("requirement", r.entity_id, t, r.version))
            for task in u.projections.list("task"):
                if task.data.get("project_id") == project_id:
                    out += [("task", task.entity_id, t, task.version) for t in TASK.get(task.state, ())]
        return out


def _spec_denied(u: Any, req: Any) -> bool:
    d: Mapping[str, Any] = thaw(req.data)
    aid = d.get("pending_spec_approval")
    if not isinstance(aid, str):
        return False
    a = u.projections.get("approval", aid)
    return a is not None and a.state == "DENIED"


__all__ = ["PROJECT", "REQUIREMENT", "ROUTER", "TASK", "TriggerRouter"]
