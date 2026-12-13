"""Cancellation controller: adapter confirmation, or authority revocation at the cancel timeout (S1.2.6; FR-SM-05;
K2 R09, R11, R16, T19; K1 s7; LLD C03.2, C11.1).

A task marked `cancel_requested` (P17 `tasks.cancel_all`, the planner, an owner request) that holds a lease leaves by
its run, never around it (INV-05, INV-12):

* no run, or a run that never started (REQUESTED, NEGOTIATING): T19 at once; R16 couples (nothing to stop);
* a started run (STARTING, RUNNING, RESUMING): R09 moves it to CANCELLING and queues `runtime.cancel`, which the
  adapter manager (C11.1, the only adapter caller) delivers. The controller records `cancel_deadline` on the task in
  the same step (now + `cancel_timeout_s`, K1 cancel deadline plus grace).
* while CANCELLING, the adapter's cancel-result (or the manager's own forced timeout) applies R11, and T19 couples in
  the same transaction (dependants.block). The controller does nothing more.
* when the deadline passes and the run is still CANCELLING (a non-responsive adapter, or a manager that never
  answered), the controller itself performs the K2 R11 timeout guard, in order: (1) revokes the lease (task
  `lease_id`/`lease_expires` cleared: every worker action, run token and broker injection bound to the lease is
  refused from this event on, S1.5.3), (2) calls `revoke_credentials(run_id)` for any credential not bound to the
  lease, (3) calls `destroy_sandbox(run_id)`; only when all three succeeded does it apply R11 with trigger
  `cancel.timeout` (idempotency key `cancel.timeout:<token>`, the key the adapter manager uses, so the outcome is
  recorded once whoever wins). T19 couples. A failing port leaves the run CANCELLING with the lease already revoked
  and is retried on the next tick.
* VERIFYING: the COMPLETED run stays; `stop_verification(task_id, run_id)` (D's VerificationController.stop) records
  the stop of this run's verification job, then T19 (guard run_cancelled checks the stop).

The controller never calls an adapter and never writes a run state except through the K2 transitions above.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Callable

from asmh.core.api import Command, Conflict, PreconditionFailed, TransitionEngine, thaw

CANCELLER = {"id": "cancellation-controller", "kind": "service"}
K1_CANCEL_DEADLINE_S = 60.0          # K1 cancel operation deadline (asmh.adapters.sdk OPS["cancel"])
CANCEL_GRACE_S = 15.0
CANCEL_TIMEOUT_S = K1_CANCEL_DEADLINE_S + CANCEL_GRACE_S
UNSTARTED = ("REQUESTED", "NEGOTIATING")
STARTED = ("STARTING", "RUNNING", "RESUMING")
HOLDS_LEASE = ("LEASED", "RUNNING", "VERIFYING")


class CancellationController:
    def __init__(self, engine: TransitionEngine, project_id: str, *, clock: Callable[[], float] | None = None,
                 cancel_timeout_s: float = CANCEL_TIMEOUT_S, revoke_credentials: Callable[[str], object] | None = None,
                 destroy_sandbox: Callable[[str], object] | None = None,
                 stop_verification: Callable[[str, str], object] | None = None):
        if cancel_timeout_s <= 0:
            raise ValueError("cancel timeout must be positive")
        self.engine, self.project_id = engine, project_id
        self._clock = clock or (lambda: datetime.now(timezone.utc).timestamp())
        self.timeout = float(cancel_timeout_s)
        self._revoke_credentials, self._destroy = revoke_credentials, destroy_sandbox
        self._stop_verification = stop_verification

    # ----------------------------------------------------------------------------------------------------- tick
    def tick(self) -> dict[str, list[str]]:
        """One pass. Returns task ids per action: T19 (cancelled now), R09 (cancel sent), forced (timeout path),
        waiting (CANCELLING before the deadline), blocked (a revocation port failed; retried next tick)."""
        out: dict[str, list[str]] = {"T19": [], "R09": [], "forced": [], "waiting": [], "blocked": []}
        with self.engine.store.read() as u:
            tasks = [t for t in u.projections.list("task") if t.data.get("project_id") == self.project_id
                     and t.data.get("cancel_requested") and t.state in HOLDS_LEASE]
        for t in tasks:
            self._one(t.entity_id, out)
        return out

    def _read(self, task_id: str):
        with self.engine.store.read() as u:
            t = u.projections.get("task", task_id)
            run_id = t.data.get("current_run_id") if t is not None else None
            r = u.projections.get("execution_run", run_id) if isinstance(run_id, str) else None
        return t, r

    def _one(self, task_id: str, out: dict[str, list[str]]) -> None:
        t, r = self._read(task_id)
        if t is None or t.state not in HOLDS_LEASE:
            return
        if t.state == "VERIFYING":
            stop = t.data.get("verification_stop")
            if not stop and self._stop_verification is not None and r is not None:
                self._stop_verification(task_id, r.entity_id)
            if self._task_t19(task_id):
                out["T19"].append(task_id)
            return
        if r is None or r.state in UNSTARTED or r.state == "CANCELLED":
            if self._task_t19(task_id):
                out["T19"].append(task_id)
            return
        if r.state in STARTED:
            self._send_cancel(t, r)
            out["R09"].append(task_id)
            return
        if r.state != "CANCELLING":
            return                                  # COMPLETED/FAILED/EXPIRED/...: another path ends this task
        deadline = t.data.get("cancel_deadline")
        if not isinstance(deadline, (int, float)):  # CANCELLING reached by another path: start the clock now
            self._record(t, {"cancel_deadline": self._clock() + self.timeout}, "cancel deadline set")
            out["waiting"].append(task_id)
            return
        if self._clock() < deadline:
            out["waiting"].append(task_id)
            return
        out["forced" if self._force(task_id) else "blocked"].append(task_id)

    # ------------------------------------------------------------------------------------------------ actions
    def _cmd(self, p, machine: str, tid: str, key: str, **kw) -> Command:
        return Command(machine, p.entity_id, tid, p.version, CANCELLER, key, self.project_id, **kw)

    def _task_t19(self, task_id: str) -> bool:
        t, _ = self._read(task_id)
        cmd = self._cmd(t, "task", "T19", f"T19:{task_id}:{t.version}")
        if self.engine.check(cmd):                  # guard refuses (e.g. verification not stopped yet)
            return False
        try:
            self.engine.transition(cmd)
        except (Conflict, PreconditionFailed):
            return False
        return True

    def _record(self, t, patch: dict, note: str):
        return self.engine.record_data("task", t.entity_id, patch, expected_version=t.version,
                                       project_id=self.project_id, actor=CANCELLER, note=note)

    def _send_cancel(self, t, r) -> None:
        # deadline first: if the process dies between the two writes, the next tick finds a CANCELLING run with a
        # deadline (or a started run and re-sends R09; the deadline is only ever moved later by a NEW request)
        if not isinstance(t.data.get("cancel_deadline"), (int, float)):
            t = self._record(t, {"cancel_deadline": self._clock() + self.timeout, "cancel_run_id": r.entity_id},
                             "cancel sent to the run; deadline set")
        self.engine.transition(self._cmd(r, "execution_run", "R09", f"R09:{r.entity_id}:{r.version}",
                                         payload={"trigger": "cancel.request", "task_id": t.entity_id}))

    def _force(self, task_id: str) -> bool:
        """K2 R11 on timeout: lease revoked, credentials revoked, sandbox destroyed, then cancel.timeout."""
        t, r = self._read(task_id)
        token = r.data.get("fencing_token")
        if t.data.get("lease_id") is not None or t.data.get("lease_expires") is not None:
            t = self._record(t, {"lease_id": None, "lease_expires": None,
                                 "cancel_forced": {"run_id": r.entity_id, "at": self._clock()}},
                             "cancel timeout: lease revoked")
        for port, what in ((self._revoke_credentials, "credentials"), (self._destroy, "sandbox")):
            if port is None:
                return False                        # composition must supply both; never record R11 without them
            try:
                if port(r.entity_id) is False:
                    return False
            except Exception:                       # noqa: BLE001 - retried next tick; the lease is already revoked
                return False
        t, r = self._read(task_id)
        if r.state != "CANCELLING":
            return r.state == "CANCELLED"           # the adapter answered meanwhile
        try:
            self.engine.transition(self._cmd(r, "execution_run", "R11", f"cancel.timeout:{token}",
                                             payload={"trigger": "cancel.timeout",
                                                      "outcome": {"forced": True, "event": "run.cancel_forced",
                                                                  "by": CANCELLER["id"]}},
                                             fencing_token=token))
        except Conflict:
            _, r = self._read(task_id)
            if r.state != "CANCELLED":
                raise
        return True
