"""An ASK the run cannot continue without: expiry counts as deny and suspends the waiting run (FR-POL-05; checkpoint 27).

Frozen SRS FR-POL-05 (02-SRS.md line 780): "An ask decision shall create an approval request routed to an authorised
human, and the action shall wait (the run SUSPENDED if it cannot continue) until the request is granted, denied or
expires; expiry shall count as deny." K2 names `approval.ask` among T07's suspend.requested causes.

Before checkpoint 27 the only consumer of an ASK's outcome was B's PEP at the run's NEXT decision of the same scope
(PolicyEnforcementPoint._ask logs the derived DENY then). A run that could not continue made no next decision: its
request expired, nothing counted it, and the run stayed RUNNING with its lease (checkpoint 26 independent re-review,
CP26-03 / section 6: FR-POL-05 withdrawn until the cannot-continue case is shown).

`AskExpiry.tick(project_id)` (the plane's maintenance job `ask_expiry`, ControlPlane.suspend_expired_asks), for each
RUNNING task of the project and its current run, independently of any decision of the run:

1. B's approval service expires what is due (A03), then for every ASK the run asked (its `policy.decided` ASK events,
   PolicyEngine.run_decisions) the outcome of exactly that scope (action, target, params digest) under the bundle the
   ASK was asked under (ApprovalService.scope_outcome).
2. DENIED or EXPIRED, and no DENY of that scope logged for the run after the ASK: the run's DENY is logged now
   (PolicyEngine.derived_deny, reason ask_approval_expired / ask_approval_denied), so it counts toward the run's
   rejection limit and the same parameters are not retried (FR-POL-08), once.
3. EXPIRED while the run is still WAITING for it (the run's last own decision is that ASK and no answer to it was
   logged: it decided nothing since, it cannot continue): K2 T07 with the cause `approval.ask` (guard input
   suspend_reason, payload cause), reason ASK_EXPIRED, after the plane's run-checkpoint port took the checkpoint T07
   requires; T07 couples R05 (run SUSPENDED, sandbox paused or destroyed), releases the lease and opens the owner's
   escalation. ASK_EXPIRED is resolved by a human resume (owner or operator, ControlPredicates.suspension_resolved).
   If the DENY of step 2 brought the run to its rejection limit, the limit's suspension is applied instead
   (`stopped`, RejectionLimitSuspension.suspend). A refused T07 is logged by the engine and tried again at the next
   tick (the condition is read from the durable log, never from memory).

A GRANTED request is not an outcome here: the run's next request of the scope is ALLOW (PEP). Nor is a REVOKED one: the run may have acted
under the grant already, so only its next request is refused (PEP). A run that went on with
other decisions after its ASK is not waiting: it is not suspended, but the expiry still counts as its DENY at once.
"""
from __future__ import annotations

from typing import Any, Callable

from asmh.core.api import AsmhError, Command, ReadView
from asmh.policy.api import binds_digest

ASK_EXPIRED = "ASK_EXPIRED"
CAUSE = "approval.ask"                      # a cause named by K2 T07's trigger (suspend.requested), frozen K2
ACTOR = {"id": "asmh-control-plane", "kind": "service"}
OUTCOME_REASON = {"EXPIRED": "ask_approval_expired", "DENIED": "ask_approval_denied"}
MARK = "ask_outcome_logged_by_the_control_plane"   # this job's derived DENY (the run was not told by it)


class AskExpiry:
    def __init__(self, engine: Any, policy_engine: Any, approvals: Any, *,
                 checkpoint: Callable[[str], Any] | None = None, stopped: Callable[[str], Any] | None = None,
                 actor: dict | None = None):
        self.engine, self.policy_engine, self.approvals = engine, policy_engine, approvals
        self.checkpoint, self.stopped, self.actor = checkpoint, stopped, dict(actor or ACTOR)

    def tick(self, project_id: str) -> list[str]:
        self.approvals.expire_due()
        self.policy_engine.refresh()
        with self.engine.store.read() as u:
            running = [(t.entity_id, t.data.get("current_run_id")) for t in u.projections.list("task")
                       if t.state == "RUNNING" and t.data.get("project_id") == project_id
                       and isinstance(t.data.get("current_run_id"), str)]
        suspended = []
        for task_id, run_id in running:
            try:
                if self._run(project_id, task_id, run_id):
                    suspended.append(run_id)
            except AsmhError:                    # logged by the engine; the next tick reads the log again
                continue
        return suspended

    def _run(self, project_id: str, task_id: str, run_id: str) -> bool:
        decisions = self.policy_engine.run_decisions(run_id)
        own = [d for d in decisions if d.stage != "approval"]          # the run's own decisions (not derived DENYs)
        last = own[-1] if own else None
        waiting_on: tuple[Any, str] | None = None
        counted: set[tuple[str, str]] = set()          # one DENY per scope, also when the run asked it twice
        for ask in [d for d in own if d.decision == "ASK"]:
            if not ask.target:
                continue
            scope = (project_id, ask.action_type, ask.target, ask.params_digest,
                     binds_digest({"policy_bundle_digest": ask.bundle_digest}))
            # CR-0081: another run may have asked the question again meanwhile: that is no answer to this run's own request
            out = self.approvals.expired_for(run_id, *scope) or self.approvals.scope_outcome(*scope)
            if not out or out[1] not in OUTCOME_REASON:
                continue
            approval_id, state = out
            # CR-0033: a platform fail-closed DENY of the scope is no denial of it (`counted`): the expiry still counts
            later = [d for d in decisions if d.seq > ask.seq and d.counted
                     and (d.action_type, d.params_digest) == (ask.action_type, ask.params_digest)]
            scope = (ask.action_type, ask.params_digest)
            if not later and scope not in counted:  # expiry (or a human's DENY) counts as the run's DENY, now, once
                counted.add(scope)
                self.policy_engine.derived_deny(
                    self._input(project_id, run_id, task_id, ask),
                    {"decision_id": ask.decision_id, "reasons": list(ask.reasons) + [MARK],
                     "params_digest": ask.params_digest, "bundle": {"version": "ask", "digest": ask.bundle_digest}},
                    OUTCOME_REASON[state])
            # the run was told (B's PEP answered a later request of the scope with the derived DENY, or, CR-0033 /
            # CP27-03, the run permission decider's one decision of a later request was the approval's outcome): not
            # waiting
            told = any((d.stage == "approval" and MARK not in d.reasons) or d.stage == "ask_outcome" for d in later)
            if state == "EXPIRED" and last is ask and not told:
                waiting_on = (ask, approval_id)
        if waiting_on is None:
            return False
        self.policy_engine.refresh()
        if self.stopped is not None and self.stopped(run_id) is not None:
            return True                         # the DENY reached the run's limit: the limit's suspension
        return self._suspend(task_id, run_id, *waiting_on)

    @staticmethod
    def _input(project_id: str, run_id: str, task_id: str, ask: Any) -> dict:
        return {"action": {"type": ask.action_type, "target": ask.target, "params_digest": ask.params_digest},
                "subject": {"principal": run_id, "kind": "agent_role", "run_id": run_id, "task_id": task_id},
                "project": {"id": project_id}}

    def _suspend(self, task_id: str, run_id: str, ask: Any, approval_id: str) -> bool:
        with self.engine.store.read() as u:
            task = ReadView(u).projection("task", task_id)
        if task is None or task.state != "RUNNING" or task.data.get("current_run_id") != run_id:
            return False
        if self.checkpoint is not None:
            try:                                # checkpoint_current (T07): taken now, at these task and run versions
                self.checkpoint(run_id)
            except AsmhError:                   # nothing checkpointable: T07's guard refuses and says why
                pass
            with self.engine.store.read() as u:
                task = ReadView(u).projection("task", task_id)
        self.engine.transition(Command(
            "task", task_id, "T07", task.version, self.actor, f"ask-expired:{run_id}:{approval_id}:{task.version}",
            task.data["project_id"], guard_inputs={"suspend_reason": CAUSE},
            payload={"trigger": "suspend.requested", "cause": CAUSE, "reason": ASK_EXPIRED, "run_id": run_id,
                     "approval_id": approval_id, "decision_id": ask.decision_id, "action_type": ask.action_type,
                     "target": ask.target, "params_digest": ask.params_digest},
            fencing_token=task.data.get("lease_token")))
        return True


__all__ = ["ASK_EXPIRED", "AskExpiry"]
