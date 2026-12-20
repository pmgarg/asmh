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

* `fail(run_id, why=...)` (cold review 26, fail-safe): when T07 cannot be applied (the checkpoint port raises or is
  absent, so checkpoint_current refuses; any other refusal), the run would only be starved: its lease would expire,
  the reaper would apply R14 + T08, and the next lease would start a NEW run whose denial count starts at zero (no
  suspension, no owner escalation). The task instead goes through K2 T10 (trigger policy.denied, failure class
  POLICY, terminal_condition): FAILED_TERMINAL, T10's own effects open the owner's ESCALATION, block dependants and
  revoke the lease, and the live run is cancelled (R09, runtime.cancel). The failure is recorded on the task first
  (last_failure source rejection_limit, last_failure_class POLICY) so the escalation binds it. FAILED_TERMINAL is
  left only by the owner (T17 human.reopen on the GRANTED escalation) or a cancel; nothing re-leases it. The T10
  payload names the run, the limit, the count, the DENY decision ids and why T07 was refused.
* `at_expiry(task, run)` (the lease reaper's hook, LeaseManager.at_expiry): a run whose lease expired while at its
  limit (the suspension was never applied: the plane stopped before the deferred suspension ran, or both T07 and
  T10 were refused) is failed by T10 the same way instead of being restarted by R14 + T08.

K2's T07 trigger text lists budget.exhausted | approval.ask | consultation | loop.detected | human.pause; the
rejection limit is not named there although SRS FR-POL-08 requires the suspension (CR draft
cp26-CR-DRAFT-FR-POL-08-suspension.md asks to add `policy.rejection_limit`). The state, transition, coupling and
effects used are K2's own; only the cause is named by the payload and guard input.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, Command, ReadView, thaw

REJECTION_LIMIT_REACHED = "REJECTION_LIMIT_REACHED"
SUSPEND_REASON = "policy.rejection_limit"
FAILURE_CLASS = "POLICY"                     # K5 failure class; K2 T10 guard "failure class POLICY" (terminal_condition)
FAIL_FROM = ("RUNNING", "LEASED")            # K2 T10 from-states that hold a live or expired lease of a run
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
        """T07 for the run's task (see the module text); when T07 is refused, T10 (`fail`). Returns {suspended,
        failed?, state, reason?}; never raises for a refusal (the engine logs it as request.rejected, the run endpoints
        keep refusing the run regardless, and at lease expiry the reaper's `at_expiry` fails the task)."""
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
        refused = "no run-checkpoint port"
        if self.checkpoint is not None:
            try:                                  # checkpoint_current (T07): taken now, at these task and run versions
                self.checkpoint(run_id)
                refused = ""
            except Exception as e:                # nothing checkpointable: T07's guard refuses; T10 below (fail-safe)
                refused = f"checkpoint: {type(e).__name__}: {getattr(e, 'detail', e)}"
            with self.engine.store.read() as u:
                task = ReadView(u).projection("task", task.entity_id)
        try:
            res = self.engine.transition(Command(
                "task", task.entity_id, "T07", task.version, self.actor,
                f"rejection-limit:{run_id}:{task.version}", task.data["project_id"],
                guard_inputs={"suspend_reason": SUSPEND_REASON},
                payload={"trigger": "suspend.requested", "reason": REJECTION_LIMIT_REACHED, "run_id": run_id,
                         "limit": self.limit, "denials": n, "decision_ids": self._decision_ids(run_id)},
                fencing_token=task.data.get("lease_token")))
        except AsmhError as e:                    # logged by the engine (request.rejected); fail-safe: T10
            why = "; ".join(x for x in (refused, f"T07: {type(e).__name__}: {e.detail}") if x)
            try:
                out = self.fail(run_id, why=why)
            except AsmhError as f:                # logged by the engine; the endpoints keep refusing the run and
                return {"suspended": False, "failed": False, "state": task.state,   # the reaper's at_expiry fails it
                        "reason": f"{why}; T10: {type(f).__name__}: {f.detail}"}
            return {**out, "suspended": False, "reason": why}
        return {"suspended": True, "state": res.state}

    def fail(self, run_id: str, *, why: str) -> dict[str, Any]:
        """K2 T10 for the run's task when the suspension cannot be applied (see the module text). Returns {failed,
        state, reason?}; raises the engine's refusal of T10 (the caller decides what is still safe)."""
        with self.engine.store.read() as u:
            run = u.projections.get("execution_run", run_id)
            task_id = run.data.get("task_id") if run is not None else None
            task = ReadView(u).projection("task", task_id) if isinstance(task_id, str) else None
        if task is None or task.state not in FAIL_FROM or task.data.get("current_run_id") != run_id:
            return {"failed": False, "state": None if task is None else task.state,
                    "reason": "the run does not hold a RUNNING or LEASED task"}
        n = self.denials(run_id)
        if n < self.limit:
            return {"failed": False, "state": task.state, "reason": f"{n} denials, limit {self.limit}"}
        ids = self._decision_ids(run_id)
        failure = {"source": "rejection_limit", "run_id": run_id, "attempt": int(task.data.get("attempt", 0) or 0),
                   "denials": n, "limit": self.limit, "decision_ids": ids, "observed": [REJECTION_LIMIT_REACHED],
                   "suspension_refused": why[:2000]}
        d = thaw(task.data)
        if not (d.get("last_failure_class") == FAILURE_CLASS and d.get("last_failure") == failure):
            # recorded before T10 (as the reaper's infra limit and D's failure route do), so the ESCALATION T10 opens
            # binds this failure; idempotent across a retry after a crash
            self.engine.record_data("task", task.entity_id, {"last_failure": failure,
                                                             "last_failure_class": FAILURE_CLASS},
                                    expected_version=task.version, project_id=task.data["project_id"],
                                    actor=self.actor, note=f"rejection limit reached by run {run_id} ({n} of "
                                                           f"{self.limit}); the suspension was refused: {why[:500]}")
            with self.engine.store.read() as u:
                task = ReadView(u).projection("task", task.entity_id)
        res = self.engine.transition(Command(
            "task", task.entity_id, "T10", task.version, self.actor,
            f"rejection-limit-T10:{run_id}:{task.version}", task.data["project_id"],
            guard_inputs={"failure_class": FAILURE_CLASS},
            payload={"trigger": "policy.denied", "reason": REJECTION_LIMIT_REACHED, "run_id": run_id,
                     "limit": self.limit, "denials": n, "decision_ids": ids, "suspension_refused": why[:2000]}))
        return {"failed": True, "state": res.state}

    def at_expiry(self, task: Any, run: Any) -> bool:
        """The lease reaper's hook for an expired lease (LeaseManager.at_expiry): True when the run is at its limit
        and its task was failed here by T10 (the reaper then applies no R14 + T08 restart); False otherwise."""
        run_id = getattr(run, "entity_id", None)
        if not isinstance(run_id, str) or task.data.get("current_run_id") != run_id or not self.reached(run_id):
            return False
        return bool(self.fail(run_id, why="the run's lease expired at its rejection limit before it was "
                                          "suspended").get("failed"))


__all__ = ["FAILURE_CLASS", "REJECTION_LIMIT_REACHED", "RejectionLimitSuspension", "SUSPEND_REASON"]
