"""Budget authorisation at lease time and suspension on exhaustion (S1.3.4; LLD C02.5, C03.2; FR-CP-07, FR-CP-08).

* `budget_reserved` (K2 T03, AUTHORISATION): evaluated in the committing transaction (INV-16). A new run may be
  leased only if the project account and a fresh run account under the task's budget can both still take the first
  call's maximum (`first_call` guard input from the scheduler, at least FIRST_CALL_FLOOR). A project over quota, or a
  project or task without a budget, gets no new run. The first call itself is then reserved by the gateway through
  asmh.core.budget.BudgetLedger before it is made, like every later call.
* `BudgetControl.exhausted(task_id)`: what the control plane does when a reservation is refused (BudgetExhausted):
  T07 with reason BUDGET_EXHAUSTED from RUNNING (R05 couples: checkpoint written, sandbox paused or destroyed) or
  VERIFYING. T07's effects release the lease and create the owner's escalation (B's escalation.create). Nothing else
  changes: no gate, approval or evidence is touched, and no mandatory control is skipped or downgraded (FR-CP-08).
  T07 needs `checkpoint_current` (S1.3.1). Like every control-plane suspension (the requirements consultation, the
  run loop monitor), the control plane first takes the run's checkpoint through the plane's run-checkpoint port
  (`checkpoint(run_id)`, C's run_checkpointer over Checkpoints.write), at the task and run versions T07 sees (real-model
  run 9: a DESIGN run refused at its run-token cap had no checkpoint, so the suspension was refused and the task stayed
  RUNNING with nothing able to move it). If no checkpoint can be taken (no port, no recorded context, no work tree) the
  suspension is still refused, the call is still refused (BudgetExhausted with `suspended: False` and the reason), and
  every later reservation keeps failing, so nothing is spent past the limit. The owner is told at once (`tell`), once for the task.
"""
from __future__ import annotations

from contextlib import nullcontext
from typing import Any, Callable, Mapping

from asmh.core.api import BUDGET_DIMENSIONS as DIMENSIONS
from asmh.core.api import (AsmhError, BudgetExhausted, BudgetLedger, Command, Conflict, GuardContext, PolicyDenied,
                           ReadView, ValidationError, budget_amounts as amounts, budget_headroom as headroom)

FIRST_CALL_FLOOR = {"tokens": 1, "cost_usd": 0, "wall_seconds": 1}     # a lease must leave room for some work
BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"
CONTROL_PLANE = {"id": "asmh-control-plane", "kind": "service"}


def first_call(guard_inputs: Mapping[str, Any] | None) -> dict[str, float]:
    """The scheduler's estimate of the first call's maximum, never below FIRST_CALL_FLOOR."""
    est = amounts((guard_inputs or {}).get("first_call") or {})
    return {d: max(est[d], FIRST_CALL_FLOOR.get(d, 0)) for d in DIMENSIONS}


def budget_reserved(ctx: GuardContext):
    why = headroom(ctx.view, ctx.entity, first_call(ctx.command.guard_inputs))
    return (not why), ("; ".join(why) if why else "project and run budgets can take the first call")


class BudgetControl:
    def __init__(self, engine: Any, *, actor: Mapping[str, str] = CONTROL_PLANE,
                 checkpoint: Callable[[str], Any] | None = None, serial: Any = None):
        self.engine, self.actor = engine, dict(actor)
        self.ledger = BudgetLedger(engine)
        self.checkpoint = checkpoint          # the plane's run-checkpoint port (None: no checkpoint is taken here)
        # CP19-01: the plane's mutation lock (asmh.sched.composition.PlaneLock). The gateway reserves from a run's
        # model-channel thread; a refused reservation suspends the task (read, checkpoint, T07) in several
        # transactions, which must not interleave with a conductor turn. None: no lock (a single-threaded caller)
        self.serial = serial if serial is not None else nullcontext()
        # checkpoint 27 (CP26-03, FR-POL-08): the plane's run admission barrier (asmh.sched.run_admission RunAdmission).
        # It is checked before the reservation and again inside its transaction (BudgetLedger.admission); a refusal
        # forwards nothing, and `stopped(run_id)` (the plane's suspension of a stopped run) runs under the plane lock.
        self.admission: Any = None
        self.stopped: Callable[[str], Any] | None = None
        # (project_id, task_id, why): the owner is told of a task whose suspension for budget was refused, once for the task
        self.tell: Callable[[str, str, str], Any] | None = None
        # (project_id, task_id): the task was suspended after all (T07 asks the owner itself), so the first question ends
        self.settle: Callable[[str, str], Any] | None = None

    def compose_admission(self, admission: Any, stopped: Callable[[str], Any] | None = None) -> None:
        self.admission, self.stopped = admission, stopped
        self.ledger.admission = None if admission is None else admission.in_reservation

    @staticmethod
    def guards() -> dict:
        return {"budget_reserved": budget_reserved}

    def reserve_or_suspend(self, run_id: str, maximum: Mapping[str, Any], *, purpose: str,
                           idempotency_key: str) -> str:
        """The gateway's call: a reservation id, or the task suspended for budget and BudgetExhausted re-raised."""
        with self.serial:
            return self._reserve_or_suspend(run_id, maximum, purpose=purpose, idempotency_key=idempotency_key)

    def _reserve_or_suspend(self, run_id: str, maximum: Mapping[str, Any], *, purpose: str,
                            idempotency_key: str) -> str:
        if self.admission is not None:
            try:                                    # CP26-03: the barrier first (the count brought up to date) ...
                self.admission.admit(run_id, f"{purpose} reservation")
                # ... and again inside the reservation's transaction (BudgetLedger.admission: the stop flag)
                return self.ledger.reserve(run_id, maximum, purpose=purpose, idempotency_key=idempotency_key)
            except BudgetExhausted as exc:          # before its base class: a refused budget is no refused admission
                return self._exhausted_reraise(exc, maximum)
            except PolicyDenied as exc:
                if exc.extensions.get("suspend_run") and self.stopped is not None:
                    try:
                        self.stopped(run_id)        # the run's suspension (T07, else the T10 fail-safe)
                    except AsmhError:               # refused: the reservation stays refused regardless
                        pass
                raise
        try:
            return self.ledger.reserve(run_id, maximum, purpose=purpose, idempotency_key=idempotency_key)
        except BudgetExhausted as exc:
            return self._exhausted_reraise(exc, maximum)

    def _exhausted_reraise(self, exc: BudgetExhausted, maximum: Mapping[str, Any]) -> str:
        """The run's budget reservation was refused: suspend its task for budget (T07), then re-raise."""
        task_id = exc.extensions.get("task_id")
        if isinstance(task_id, str):
            try:
                self.exhausted(task_id, reasons=exc.extensions.get("reasons") or [exc.detail],
                               need=amounts(maximum))
                exc.extensions["suspended"] = True
            except AsmhError as why:          # e.g. no current checkpoint: the call stays refused regardless
                exc.extensions["suspended"] = False
                exc.extensions["suspension_refused"] = f"{type(why).__name__}: {why.detail}"
                exc.extensions["suspension_failed"] = list(why.extensions.get("failed") or [])
                self._tell(task_id, exc.extensions["suspension_refused"])
        raise exc

    def _tell(self, task_id: str, why: str) -> None:
        """Without this the owner would hear of the exhausted budget only after the lease expired and the task was started again up to
        its limit. A task that is no longer running or verifying was moved by another writer: nothing to tell."""
        with self.engine.store.read() as u:
            t = ReadView(u).projection("task", task_id)
        if self.tell is None or t is None or t.state not in ("RUNNING", "VERIFYING"):
            return
        try:
            self.tell(t.data["project_id"], task_id, why)
        except AsmhError:                     # the call stays refused; the next refused reservation tells again
            pass

    def exhausted(self, task_id: str, *, reasons: list[str], need: Mapping[str, Any] | None = None) -> dict:
        """`need`: the reservation that was refused. T07 records it on the task (`suspension_need`), and the T11/T22
        guard resumes only when the accounts can take at least that much again: real-model run 13 resumed a DESIGN
        task 100 times because the resume guard asked only for FIRST_CALL_FLOOR while the gateway reserved a full
        call's maximum, so every resumed run was refused at once and opened one more owner escalation."""
        with self.engine.store.read() as u:
            t = ReadView(u).projection("task", task_id)
        if t is None:
            raise ValidationError(f"no task {task_id}")
        if t.state not in ("RUNNING", "VERIFYING"):
            raise Conflict(f"task {task_id} is {t.state}: only a running or verifying task is suspended for budget")
        run_id = t.data.get("current_run_id")
        if t.state == "RUNNING" and self.checkpoint is not None and isinstance(run_id, str):
            try:                              # checkpoint_current (T07): taken now, at these task and run versions
                self.checkpoint(run_id)
            except AsmhError:                 # nothing checkpointable: T07's guard refuses and says why
                pass
            with self.engine.store.read() as u:
                t = ReadView(u).projection("task", task_id)
        res = self.engine.transition(Command("task", task_id, "T07", t.version, self.actor,
                                             f"budget-exhausted:{task_id}:{t.version}", t.data["project_id"],
                                             payload={"reason": BUDGET_EXHAUSTED, "details": list(reasons),
                                                      **({"need": dict(amounts(need))} if need else {})}))
        if self.settle is not None:
            try:
                self.settle(t.data["project_id"], task_id)
            except AsmhError:                 # the suspension stands; the older question then lapses by itself
                pass
        return {"state": res.state, "events": list(res.response.get("events", ()))}


__all__ = ["BUDGET_EXHAUSTED", "FIRST_CALL_FLOOR", "BudgetControl", "budget_reserved", "first_call"]
