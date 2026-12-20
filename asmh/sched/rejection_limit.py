"""The per-run rejection limit suspends the run (FR-POL-08, AT-FR-POL-08; checkpoint 26, finding CP25-04).

FR-POL-08: "repeated denials shall count toward a per-run rejection limit (default 3) that suspends the run". B's
policy side counts and labels (PolicyEngine.run_denials over the hash-chained `policy.decided` log; the PEP raises
RejectionLimitReached(suspend_run=True); the run permission decider appends `rejection_limit_reached`), but a label
suspends nothing. `RejectionLimitSuspension` is the control plane's consumer, composed into the run endpoints
(ControlPlane.run_endpoints -> SerializedRunEndpoints):

* `reached(run_id)`: the run's DENY decisions in the durable decision log (whoever logged them: a tool call, a
  `proposal.commit`, a `dep.add` through the PEP, an ASK that ended DENIED or EXPIRED) are at least the limit. Read
  from the log itself (refreshed), never from a label in the answer or from the runtime.
* `suspend(run_id)`: the run's task, while RUNNING on this run, goes through K2 T07 (trigger suspend.requested,
  reason REJECTION_LIMIT_REACHED; T07 couples R05: run SUSPENDED, sandbox.pause_or_destroy queued) under the task's
  current lease token, after the plane's run-checkpoint port took the checkpoint T07 requires (checkpoint_current).
  T07's own effects release the lease (lease_id and expiry cleared, so the run token and fencing token are no longer
  current anywhere) and open the owner's escalation; the suspension is resolved only by a human resume (owner or
  operator, ControlPredicates.suspension_resolved). The T07 payload names the run, the limit, the count and the ids
  of the DENY decisions that reached it. Idempotent: a task that is not RUNNING on this run is left alone.

K2's T07 trigger text lists budget.exhausted | approval.ask | consultation | loop.detected | human.pause; the
rejection limit is not named there although SRS FR-POL-08 requires the suspension (CR draft
cp26-CR-DRAFT-FR-POL-08-suspension.md asks to add `policy.rejection_limit`). The state, transition, coupling and
effects used are K2's own; only the cause is named by the payload and guard input.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, Command, ReadView

REJECTION_LIMIT_REACHED = "REJECTION_LIMIT_REACHED"
SUSPEND_REASON = "policy.rejection_limit"
ACTOR = {"id": "asmh-control-plane", "kind": "service"}


class RejectionLimitSuspension:
    def __init__(self, engine: Any, policy_engine: Any, *, limit: int,
                 checkpoint: Callable[[str], Any] | None = None, actor: Mapping[str, str] = ACTOR):
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
            raise ValueError("the rejection limit must be an integer of at least 1")
        self.engine, self.policy_engine, self.limit = engine, policy_engine, limit
        self.checkpoint, self.actor = checkpoint, dict(actor)

    def denials(self, run_id: str) -> int:
        """The run's DENY decisions in the durable decision log (brought up to date first)."""
        self.policy_engine.refresh()
        return int(self.policy_engine.run_denials(run_id))

    def reached(self, run_id: str) -> bool:
        return bool(run_id) and self.denials(run_id) >= self.limit

    def _decision_ids(self, run_id: str) -> list[str]:
        with self.engine.store.read() as u:
            return [e.payload["decision_id"] for e in u.events.since(0)
                    if e.type == "policy.decided" and e.payload.get("run_id") == run_id
                    and e.payload.get("decision") == "DENY"]

    def suspend(self, run_id: str) -> dict[str, Any]:
        """T07 for the run's task (see the module text). Returns {suspended, state, reason?}; never raises for a
        refusal (the engine logs it as request.rejected, and the run endpoints keep refusing the run regardless)."""
        with self.engine.store.read() as u:
            run = u.projections.get("execution_run", run_id)
            task_id = run.data.get("task_id") if run is not None else None
            task = ReadView(u).projection("task", task_id) if isinstance(task_id, str) else None
        if task is None or task.state != "RUNNING" or task.data.get("current_run_id") != run_id:
            return {"suspended": False, "state": None if task is None else task.state,
                    "reason": "the run does not hold a RUNNING task"}
        n = self.denials(run_id)
        if n < self.limit:
            return {"suspended": False, "state": task.state, "reason": f"{n} denials, limit {self.limit}"}
        try:
            if self.checkpoint is not None:
                try:                              # checkpoint_current (T07): taken now, at these task and run versions
                    self.checkpoint(run_id)
                except AsmhError:                 # nothing checkpointable: T07's guard refuses and says why
                    pass
                with self.engine.store.read() as u:
                    task = ReadView(u).projection("task", task.entity_id)
            res = self.engine.transition(Command(
                "task", task.entity_id, "T07", task.version, self.actor,
                f"rejection-limit:{run_id}:{task.version}", task.data["project_id"],
                guard_inputs={"suspend_reason": SUSPEND_REASON},
                payload={"trigger": "suspend.requested", "reason": REJECTION_LIMIT_REACHED, "run_id": run_id,
                         "limit": self.limit, "denials": n, "decision_ids": self._decision_ids(run_id)},
                fencing_token=task.data.get("lease_token")))
        except AsmhError as e:                    # logged by the engine (request.rejected)
            return {"suspended": False, "state": task.state, "reason": f"{type(e).__name__}: {e.detail}"}
        return {"suspended": True, "state": res.state}


__all__ = ["REJECTION_LIMIT_REACHED", "RejectionLimitSuspension", "SUSPEND_REASON"]
