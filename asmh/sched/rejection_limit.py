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

CR-0027 (owner decision 2026-12-20, Option A with the T10 fail-safe addendum; overlay
asmh/core/overlays/CR-0027.k2-t07-rejection-limit.yaml applied by asmh.core.statemachines.k2()): K2 T07's trigger
names `policy.rejection_limit` as a cause of suspend.requested. T07 is applied with that cause (guard input
`suspend_reason`, payload `trigger: suspend.requested`, `cause: policy.rejection_limit`) only when the engine's K2
names it among T07's alternatives; a K2 without the cause refuses the suspension here and the run goes through the
T10 fail-safe instead (never a T07 for an unlisted cause). The no-retry key stays (run, action_type, params_digest)
as the owner kept it (LLD C04.1).

Checkpoint 27 (CP26-03): `reached`/`stop_reason` are the common run admission barrier's rules (asmh.sched.run_admission:
the run's write-once stop flag, its limit binding trusted only as the control plane's write-once first version, its
DENYs at its limit); a refused binding stops the run instead of falling back to a number. Pre-fix `bound_limit`
trusted any well-formed same-run projection (a rewrite to 99 left a run with three denials admitted).

CR-0033 (owner decision 2026-12-22, "Separate infra count"): platform fail-closed DENYs (PolicyEngine `platform_cause`:
decision deadline, decision point error, no verified bundle, the endpoint's window or error) are enforced and logged
but not counted (`denials`, `_decision_ids`) and do not block a retry. A run whose consecutive platform DENYs reached
PLATFORM_DENIAL_LIMIT (5) is stopped by the run admission barrier (stop reason PLATFORM_DENIAL_LIMIT) and `suspend` /
`at_expiry` fail it with failure class INFRA instead of suspending it (`fail_infra`: K2 T10, trigger infra.limit, guard
failure class INFRA_LIMIT, task last_failure_class INFRASTRUCTURE as the lease reaper's infra limit records it). Which
limit stopped the run is read from the decision log (`infra_stop`: the first limit the run's logged decisions reached,
and its stop flag, when written, names the platform limit), never from memory.

The limit (CR-0027 "persistent recovery"): `bind(run)` records, once, the limit the run's endpoints apply to the run
(`record:rejection_limit`, id = run id, written by the control plane's service actor through the engine before the
run's first request is decided; first write wins). `limit_for(run_id)` is that bound limit, else this instance's own:
a lease reaper composed at startup (before the run endpoints, ControlPlane._rejection_limit_at_expiry) judges a run
by the limit it ran under, not by the default 3.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, Command, Conflict, ReadView, ValidationError, thaw
from asmh.policy.api import PLATFORM_DENIAL_LIMIT
from asmh.sched.run_admission import LIMIT_RECORD, PLATFORM_LIMIT_REACHED, REJECTION_LIMIT_REACHED, RunAdmission

SUSPEND_REASON = "policy.rejection_limit"     # CR-0027: a cause named by K2 T07's trigger (suspend.requested)
FAILURE_CLASS = "POLICY"                     # K5 failure class; K2 T10 guard "failure class POLICY" (terminal_condition)
INFRA_GUARD_CLASS = "INFRA_LIMIT"            # CR-0033: K2 T10 guard (trigger infra.limit), as the lease reaper uses it
INFRA_FAILURE_CLASS = "INFRASTRUCTURE"        # K5 failure class recorded on the task (LLD C03.3)
FAIL_FROM = ("RUNNING", "LEASED")            # K2 T10 from-states that hold a live or expired lease of a run
ACTOR = {"id": "asmh-control-plane", "kind": "service"}


class RejectionLimitSuspension:
    def __init__(self, engine: Any, policy_engine: Any, *, limit: int,
                 checkpoint: Callable[[str], Any] | None = None, actor: Mapping[str, str] = ACTOR):
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
            raise ValueError("the rejection limit must be an integer of at least 1")
        self.engine, self.policy_engine, self.limit = engine, policy_engine, limit
        self.checkpoint, self.actor = checkpoint, dict(actor)
        # checkpoint 27 (CP26-03): the common run admission barrier's rules (binding trust anchor, stop flag, count)
        self.admission = RunAdmission(engine, policy_engine, limit_of=lambda: self.limit)

    def _binding(self, run_id: str) -> tuple[int | None, str | None]:
        if not isinstance(run_id, str) or not run_id:
            return None, None
        with self.engine.store.read() as u:
            return self.admission.binding(ReadView(u), run_id)

    def bound_limit(self, run_id: str) -> int | None:
        """The limit bound to the run, trusted only as its control plane's write-once first binding (checkpoint 27,
        CP26-03: RunAdmission.binding), else None (absent, or refused: never trusted as a number)."""
        return self._binding(run_id)[0]

    def limit_for(self, run_id: str) -> int:
        """The run's limit: its trusted binding, else this instance's. A REFUSED binding does not fall back to a
        number the run could use: the run is stopped (`stop_reason`), whatever this returns."""
        bound = self.bound_limit(run_id)
        return self.limit if bound is None else bound

    def bind(self, run_id: str, *, task_id: str, project_id: str) -> int:
        """Record this instance's limit for the committed run, once (first write wins; idempotent). Returns the run's
        limit. A run that is not committed with this task and project is refused (no binding for anything else)."""
        lim, why = self._binding(run_id)
        if lim is not None or why is not None:
            return self.limit_for(run_id)
        with self.engine.store.read() as u:
            run = u.projections.get("execution_run", run_id) if isinstance(run_id, str) and run_id else None
        if run is None or run.data.get("task_id") != task_id or run.data.get("project_id") != project_id:
            raise ValidationError(f"no committed execution run {run_id} of task {task_id} in project {project_id}: "
                                  f"no rejection limit is bound for it")
        try:
            self.engine.put_record(LIMIT_RECORD, run_id, {"run_id": run_id, "task_id": task_id, "limit": self.limit},
                                   project_id=project_id, actor=self.actor, idempotency_key=f"bind:{run_id}")
        except Conflict:                       # a concurrent first request bound it: the stored value wins
            pass
        return self.limit_for(run_id)

    def stop_reason(self, run_id: str) -> str | None:
        """Checkpoint 27 (CP26-03): why the run admits nothing new (its stop flag, a refused limit binding, its DENYs
        in the durable decision log at its limit), or None."""
        if not isinstance(run_id, str) or not run_id:
            return None
        return self.admission.refusal_now(run_id, denials=self.denials(run_id))

    def cause_named(self) -> bool:
        """CR-0027: the engine's K2 names the rejection limit among T07's suspend.requested causes."""
        trigger = self.engine.k2.transition("T07").trigger
        return SUSPEND_REASON in [a.strip() for a in trigger.replace("(", "|").replace(")", "|").split("|")]

    def denials(self, run_id: str) -> int:
        """The run's DENY decisions in the durable decision log (brought up to date first)."""
        self.policy_engine.refresh()
        return int(self.policy_engine.run_denials(run_id))

    def reached(self, run_id: str) -> bool:
        return bool(run_id) and self.stop_reason(run_id) is not None

    def _decision_ids(self, run_id: str) -> list[str]:
        """The run's counted DENY decisions (CR-0033: not its platform fail-closed DENYs), from the refreshed log."""
        self.policy_engine.refresh()
        return [d.decision_id for d in self.policy_engine.run_decisions(run_id) if d.counted]

    def infra_stop(self, run_id: str) -> list[str] | None:
        """CR-0033: the ids of the consecutive platform fail-closed DENYs that stopped the run, when the run is stopped
        by its platform DENY limit, else None. Read from the durable decision log: walking the run's decisions in log
        order, the first limit reached is PLATFORM_DENIAL_LIMIT consecutive platform DENYs (not the run's rejection
        limit of counted DENYs), and the run's stop flag, if written, names that limit. Anything else (a stop flag
        with another reason, a refused binding) is the rejection limit's (POLICY) path."""
        stop = self.stop_reason(run_id)
        if stop is None or not stop.startswith(PLATFORM_LIMIT_REACHED):
            return None
        limit, counted, seq = self.limit_for(run_id), 0, []
        for d in self.policy_engine.run_decisions(run_id):
            seq = seq + [d.decision_id] if d.platform else []
            counted += 1 if d.counted else 0
            if counted >= limit:
                return None
            if len(seq) >= PLATFORM_DENIAL_LIMIT:
                return seq
        return None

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
        n, limit, stop = self.denials(run_id), self.limit_for(run_id), self.stop_reason(run_id)
        if stop is None:
            return {"suspended": False, "state": task.state, "reason": f"{n} denials, limit {limit}"}
        if self.infra_stop(run_id) is not None:   # CR-0033: failed with class INFRA, not suspended
            try:
                return {**self.fail_infra(run_id), "suspended": False}
            except AsmhError as f:                # logged by the engine; the endpoints keep refusing the run and
                return {"suspended": False, "failed": False, "state": task.state,   # the reaper's at_expiry fails it
                        "reason": f"T10 (INFRA): {type(f).__name__}: {f.detail}"}
        refused, unnamed = "no run-checkpoint port", not self.cause_named()
        if unnamed:                              # CR-0027: never a T07 for a cause K2 does not name
            refused = f"K2 T07 does not name the cause {SUSPEND_REASON} (CR-0027 overlay not applied)"
        elif self.checkpoint is not None:
            try:                                  # checkpoint_current (T07): taken now, at these task and run versions
                self.checkpoint(run_id)
                refused = ""
            except Exception as e:                # nothing checkpointable: T07's guard refuses; T10 below (fail-safe)
                refused = f"checkpoint: {type(e).__name__}: {getattr(e, 'detail', e)}"
            with self.engine.store.read() as u:
                task = ReadView(u).projection("task", task.entity_id)
        try:
            if unnamed:
                raise Conflict(refused)
            res = self.engine.transition(Command(
                "task", task.entity_id, "T07", task.version, self.actor,
                f"rejection-limit:{run_id}:{task.version}", task.data["project_id"],
                guard_inputs={"suspend_reason": SUSPEND_REASON},
                payload={"trigger": "suspend.requested", "cause": SUSPEND_REASON, "reason": REJECTION_LIMIT_REACHED,
                         "run_id": run_id, "limit": limit, "denials": n, "decision_ids": self._decision_ids(run_id),
                         "stop": stop[:2000]},
                fencing_token=task.data.get("lease_token")))
        except AsmhError as e:                    # logged by the engine (request.rejected); fail-safe: T10
            why = refused if unnamed else "; ".join(x for x in (refused, f"T07: {type(e).__name__}: {e.detail}")
                                                    if x)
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
        n, limit, stop = self.denials(run_id), self.limit_for(run_id), self.stop_reason(run_id)
        if stop is None:
            return {"failed": False, "state": task.state, "reason": f"{n} denials, limit {limit}"}
        ids = self._decision_ids(run_id)
        failure = {"source": "rejection_limit", "run_id": run_id, "attempt": int(task.data.get("attempt", 0) or 0),
                   "denials": n, "limit": limit, "decision_ids": ids, "observed": [REJECTION_LIMIT_REACHED],
                   "stop": stop[:2000], "suspension_refused": why[:2000]}
        d = thaw(task.data)
        if not (d.get("last_failure_class") == FAILURE_CLASS and d.get("last_failure") == failure):
            # recorded before T10 (as the reaper's infra limit and D's failure route do), so the ESCALATION T10 opens
            # binds this failure; idempotent across a retry after a crash
            self.engine.record_data("task", task.entity_id, {"last_failure": failure,
                                                             "last_failure_class": FAILURE_CLASS},
                                    expected_version=task.version, project_id=task.data["project_id"],
                                    actor=self.actor, note=f"rejection limit reached by run {run_id} ({n} of "
                                                           f"{limit}); the suspension was refused: {why[:500]}")
            with self.engine.store.read() as u:
                task = ReadView(u).projection("task", task.entity_id)
        res = self.engine.transition(Command(
            "task", task.entity_id, "T10", task.version, self.actor,
            f"rejection-limit-T10:{run_id}:{task.version}", task.data["project_id"],
            guard_inputs={"failure_class": FAILURE_CLASS},
            payload={"trigger": "policy.denied", "reason": REJECTION_LIMIT_REACHED, "run_id": run_id,
                     "limit": limit, "denials": n, "decision_ids": ids, "suspension_refused": why[:2000]}))
        return {"failed": True, "state": res.state}

    def fail_infra(self, run_id: str) -> dict[str, Any]:
        """CR-0033: K2 T10 for the run's task when the run's consecutive platform fail-closed DENYs reached
        PLATFORM_DENIAL_LIMIT (`infra_stop`): trigger infra.limit, guard failure class INFRA_LIMIT (terminal_condition),
        the failure recorded on the task first with class INFRASTRUCTURE (as the lease reaper's infra limit), so the
        ESCALATION T10 opens binds it; T10's effects block dependants and revoke the lease, the live run is cancelled
        (R09). Returns {failed, state, reason?}; raises the engine's refusal of T10."""
        with self.engine.store.read() as u:
            run = u.projections.get("execution_run", run_id)
            task_id = run.data.get("task_id") if run is not None else None
            task = ReadView(u).projection("task", task_id) if isinstance(task_id, str) else None
        if task is None or task.state not in FAIL_FROM or task.data.get("current_run_id") != run_id:
            return {"failed": False, "state": None if task is None else task.state,
                    "reason": "the run does not hold a RUNNING or LEASED task"}
        ids = self.infra_stop(run_id)
        if ids is None:
            return {"failed": False, "state": task.state, "reason": "the run is not stopped by its platform DENYs"}
        stop = self.stop_reason(run_id) or ""
        failure = {"source": "platform_denials", "run_id": run_id, "attempt": int(task.data.get("attempt", 0) or 0),
                   "platform_denials": len(ids), "limit": PLATFORM_DENIAL_LIMIT, "decision_ids": ids,
                   "observed": [INFRA_GUARD_CLASS], "stop": stop[:2000]}
        d = thaw(task.data)
        if not (d.get("last_failure_class") == INFRA_FAILURE_CLASS and d.get("last_failure") == failure):
            self.engine.record_data("task", task.entity_id, {"last_failure": failure,
                                                             "last_failure_class": INFRA_FAILURE_CLASS},
                                    expected_version=task.version, project_id=task.data["project_id"],
                                    actor=self.actor, note=f"run {run_id}: {len(ids)} consecutive platform fail-closed "
                                                           f"denials (limit {PLATFORM_DENIAL_LIMIT}): INFRASTRUCTURE")
            with self.engine.store.read() as u:
                task = ReadView(u).projection("task", task.entity_id)
        res = self.engine.transition(Command(
            "task", task.entity_id, "T10", task.version, self.actor,
            f"platform-denial-limit-T10:{run_id}:{task.version}", task.data["project_id"],
            guard_inputs={"failure_class": INFRA_GUARD_CLASS},
            payload={"trigger": "infra.limit", "reason": PLATFORM_LIMIT_REACHED, "run_id": run_id,
                     "limit": PLATFORM_DENIAL_LIMIT, "platform_denials": len(ids), "decision_ids": ids}))
        return {"failed": True, "state": res.state}

    def at_expiry(self, task: Any, run: Any) -> bool:
        """The lease reaper's hook for an expired lease (LeaseManager.at_expiry): True when the run is at its limit
        and its task was failed here by T10 (the reaper then applies no R14 + T08 restart); False otherwise."""
        run_id = getattr(run, "entity_id", None)
        if not isinstance(run_id, str) or task.data.get("current_run_id") != run_id or not self.reached(run_id):
            return False
        if self.infra_stop(run_id) is not None:   # CR-0033: stopped by its platform DENYs: class INFRA
            return bool(self.fail_infra(run_id).get("failed"))
        return bool(self.fail(run_id, why="the run's lease expired at its rejection limit before it was "
                                          "suspended").get("failed"))


__all__ = ["FAILURE_CLASS", "INFRA_FAILURE_CLASS", "LIMIT_RECORD", "PLATFORM_LIMIT_REACHED", "REJECTION_LIMIT_REACHED",
           "RejectionLimitSuspension", "RunAdmission", "SUSPEND_REASON"]
