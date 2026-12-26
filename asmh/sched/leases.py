"""Lease manager with fencing tokens, heartbeats and a reaper (S1.2.2; LLD C03.3, C03.11; FR-SM-08, FR-CP-15,
NFR-RE-02).

The lease lives on the task's controller-owned data, written only by the in-transaction effects this module owns
(`lease.grant`, `lease.release`, `lease.revoke`, owner C03.leases; `expiry.increment`, owner C03.scheduler):

* `lease_token`: monotonically increasing per task; `lease.grant` adds 1 and it never goes down;
* `lease_id`, `lease_expires` (epoch seconds), `lease_expiries` (expiry restarts, LLD C03.3 infra limit).

Authority ends at `lease_expires` whether or not the reaper has run (C03.11): `lease_live` refuses at and after
expiry, in the same step as the token check, for every worker action. Renewal is accepted only from the current
token holder before expiry and never extends a lease beyond the policy TTL from now. Tokens must be integers
(a boolean is refused).
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable

from asmh.core.api import (Command, Conflict, EffectContext, GuardContext, NotFound, PolicyDenied, TransitionEngine,
                           thaw)

log = logging.getLogger("asmh.sched.leases")
LEASE_TTL = 300.0          # NFR-RE-02 default 5 minutes (configurable)
HEARTBEAT = 30.0           # NFR-RE-02 default 30 seconds
EXPIRY_LIMIT = 3           # LLD C03.3: above 3 expiries the task fails with class INFRASTRUCTURE (TBC)
REAPER = {"id": "lease-reaper", "kind": "service"}


def _is_token(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True)
class LeaseView:
    task_id: str
    token: int
    lease_id: str | None
    expires: float | None
    expiries: int

    def live(self, now: float) -> bool:
        return self.lease_id is not None and self.expires is not None and now < self.expires


def lease_of(data) -> LeaseView:
    d = thaw(data)
    return LeaseView(d.get("_task_id", ""), int(d.get("lease_token", 0)), d.get("lease_id"), d.get("lease_expires"),
                     int(d.get("lease_expiries", 0)))


class LeaseManager:
    def __init__(self, engine: TransitionEngine, *, ttl: float = LEASE_TTL, expiry_limit: int = EXPIRY_LIMIT,
                 clock: Callable[[], float] | None = None):
        self.engine, self.ttl, self.expiry_limit = engine, float(ttl), int(expiry_limit)
        self._clock = clock or (lambda: datetime.now(timezone.utc).timestamp())
        # cold review 26 (FR-POL-08): `at_expiry(task, run) -> bool`, composed by the control plane. Asked for every
        # expired lease BEFORE R14: True means the hook decided the task's end itself (a run at its rejection limit is
        # failed by K2 T10 with the owner's escalation), so no R14 + T05/T08 restarts the task with a fresh run whose
        # denial count starts at zero. A hook that raises stops this reaper pass (never a silent restart).
        self.at_expiry: Callable[[Any, Any], bool] | None = None

    def now(self) -> float:
        return self._clock()

    # --------------------------------------------------------------------------------- effects (in txn)
    def effects(self) -> dict[str, Callable[[EffectContext], None]]:
        return {"lease.grant": self._grant, "lease.release": self._end, "lease.revoke": self._end,
                "expiry.increment": self._expiry}

    def _task_data(self, ctx: EffectContext) -> dict:
        task_id = ctx.entity_id if ctx.machine == "task" else None
        if task_id is None:
            raise Conflict(f"lease effect {ctx.effect} on a {ctx.machine}")
        return thaw(ctx.view.projection("task", task_id).data)

    def _grant(self, ctx: EffectContext) -> None:
        d = self._task_data(ctx)
        ttl = self.ttl
        requested = d.get("lease_ttl_requested")
        if _is_token(requested) and 1 <= requested <= self.ttl:     # C03.11: requested length capped by policy
            ttl = float(requested)
        token = int(d.get("lease_token", 0)) + 1
        ctx.patch(lease_token=token, lease_id=f"{ctx.entity_id}#{token}", lease_expires=self.now() + ttl)

    def _end(self, ctx: EffectContext) -> None:
        self._task_data(ctx)
        ctx.patch(lease_id=None, lease_expires=None)

    def _expiry(self, ctx: EffectContext) -> None:
        d = self._task_data(ctx)
        ctx.patch(lease_expiries=int(d.get("lease_expiries", 0)) + 1)

    # ----------------------------------------------------------------------------------------- guards
    def guards(self) -> dict[str, Callable[[GuardContext], object]]:
        return {"lease_token_current": self._token_current, "lease_expiry_within_limit": self._within_limit,
                "no_live_lease": self._no_live_lease}

    def _no_live_lease(self, ctx: GuardContext):
        """T18: cancellation without the run path only when no worker holds authority (as asmh_ref no_live_lease)."""
        task = self._task_of(ctx)
        if task.state in ("LEASED", "RUNNING") and lease_of(task.data).live(self.now()):
            return False, "live lease"
        return True

    def _task_of(self, ctx: GuardContext):
        if ctx.machine == "task":
            return ctx.entity
        task_id = ctx.entity.data.get("task_id")
        task = ctx.view.projection("task", task_id) if task_id else None
        if task is None:
            raise NotFound(f"run {ctx.entity.entity_id} has no task")
        return task

    def _token_current(self, ctx: GuardContext):
        task = self._task_of(ctx)
        lease = lease_of(task.data)
        tok = ctx.command.fencing_token
        if not _is_token(tok) or tok != lease.token:
            return False, f"fencing token {tok!r} is not the current token {lease.token}"
        if not lease.live(self.now()):
            return False, "lease expired"
        return True

    def _within_limit(self, ctx: GuardContext):
        lease = lease_of(self._task_of(ctx).data)
        if lease.expiries >= self.expiry_limit:
            return False, f"lease-expiry restarts exhausted ({lease.expiries} of {self.expiry_limit})"
        return True

    # ----------------------------------------------------------------------------------- worker side
    def lease_live(self, task_id: str, token) -> LeaseView:
        """FR-CP-15: the check every worker action (proposal, tool fetch, checkpoint, token-bearing hook) makes in
        the same step as its own work. Raises Conflict (409) on a stale or non-integer token or an expired lease."""
        with self.engine.store.read() as u:
            task = u.projections.get("task", task_id)
        return self.check_live(task_id, task, token)

    def check_live(self, task_id: str, task: Any, token, now: float | None = None) -> LeaseView:
        """The FR-CP-15 check on a task projection as the caller holds it: inside a committing transaction (the unit
        of work's own read), it is the check "in the same step" as the commit (checkpoint 22 Fcore-05)."""
        if task is None:
            raise NotFound(f"no task {task_id}")
        lease = lease_of(task.data)
        if not _is_token(token) or token != lease.token:
            raise Conflict("stale fencing token", task_id=task_id)
        if not lease.live(self.now() if now is None else now):
            raise Conflict("lease expired: worker authority has ended", task_id=task_id)
        return lease

    def renew(self, task_id: str, token, *, ttl: float | None = None) -> LeaseView:
        """Heartbeat: only the current token holder, only before expiry; never beyond the policy TTL from now. The
        token and expiry are checked, and the new expiry computed, in the transaction that writes it (Fcore-05: a
        check in an earlier read let a lease that expired in between be renewed, resurrecting its authority)."""
        want = self.ttl if ttl is None else min(float(ttl), self.ttl)
        with self.engine.store.read() as u:
            task = u.projections.get("task", task_id)
        self.check_live(task_id, task, token)                  # cheap early refusal; re-checked at commit below

        def at_commit(cur):
            now = self.now()
            self.check_live(task_id, cur, token, now)
            return {"lease_expires": now + want}
        p = self.engine.record_data("task", task_id, {}, expected_version=task.version,
                                    project_id=task.data.get("project_id"), actor=REAPER, note="lease renewed",
                                    check=at_commit)
        return lease_of(p.data)

    def lease(self, run_id: str) -> tuple[int, float] | None:
        """B's identity LeaseView port (S1.5.3): (fencing token, expiry) of the run's current lease, or None when the
        run is not its task's current run, the lease was released or revoked, or it has expired. Run tokens and
        broker injections bound to the lease end with it (S1.2.6 cancel timeout, S1.17.2)."""
        with self.engine.store.read() as u:
            run = u.projections.get("execution_run", run_id)
            task = u.projections.get("task", run.data.get("task_id") or "") if run is not None else None
        if task is None or task.data.get("current_run_id") != run_id:
            return None
        lease = lease_of(task.data)
        if lease.lease_id is None or not lease.live(self.now()):
            return None
        return lease.token, float(lease.expires)

    # ----------------------------------------------------------------------------------------- reaper
    def expiry_due(self, project_id: str | None = None, now: float | None = None) -> bool:
        """True when a lease of the project (None: any) has run out and is still recorded: the reaper has work NOW
        (NFR-RE-02, its maintenance job's `due`). A read only; `reap` decides and writes."""
        now = self.now() if now is None else now
        with self.engine.store.read() as u:
            for t in u.projections.list("task"):
                if t.state not in ("LEASED", "RUNNING", "VERIFYING") or \
                        (project_id is not None and t.data.get("project_id") != project_id):
                    continue
                lease = lease_of(t.data)
                if lease.lease_id is not None and lease.expires is not None and now >= lease.expires:
                    return True
        return False

    def reap(self, project_id: str | None = None) -> list[str]:
        """Expire every lease past its end: R14 on the current run, coupled with T05, T08 or T10 (LLD C03.3).
        `project_id` limits it to that project's tasks (the project's periodic maintenance job); None = all (startup
        recovery). Returns the task ids whose lease was expired."""
        now = self.now()
        with self.engine.store.read() as u:
            tasks = [t for t in u.projections.list("task") if t.state in ("LEASED", "RUNNING", "VERIFYING")
                     and (project_id is None or t.data.get("project_id") == project_id)]
            runs = {t.entity_id: u.projections.get("execution_run", t.data.get("current_run_id") or "")
                    for t in tasks}
        expired = []
        for t in tasks:
            lease = lease_of(t.data)
            if lease.lease_id is None or lease.expires is None or now < lease.expires:
                continue
            run = runs.get(t.entity_id)
            if run is not None and run.state == "REQUESTED":
                try:
                    run = self._open_for_expiry(t, run, lease)      # SW3-06
                except (PolicyDenied, Conflict) as e:
                    # nothing may start now (no usable phase profile), or the launcher took it this moment: it is reaped on a
                    # later pass, and never keeps the leases of the runs that did start from ending
                    log.warning("lease of never started run %s not ended yet: %s", run.entity_id, e)
                    continue
            if run is None or "R14" not in self.engine.k2.machine("execution_run").transitions or \
                    run.state not in self.engine.k2.transition("R14").from_states:
                continue
            if self.at_expiry is not None and self.at_expiry(t, run):
                expired.append(t.entity_id)
                continue
            # LLD C03.3: at the infra limit the expiry is not restarted (T08 refuses) but fails the task terminally:
            # T10 (trigger infra.limit) reads the failure class from the command, so the reaper reports INFRA_LIMIT.
            # Real-model run 46: without it R14 was refused at the limit and the run stayed RUNNING for good
            over = lease.expiries >= self.expiry_limit
            if over:
                self._record_infra_limit(t, run.entity_id, lease)
            self.engine.transition(Command("execution_run", run.entity_id, "R14", run.version, REAPER,
                                           f"expire:{t.entity_id}:{lease.token}", t.data.get("project_id"),
                                           guard_inputs={"failure_class": "INFRA_LIMIT"} if over else None))
            expired.append(t.entity_id)
        return expired

    def _open_for_expiry(self, task: Any, run: Any, lease: Any) -> Any:
        """SW3-06: a run that never started (REQUESTED: nobody could launch it) and whose lease is over ends like any other,
        so its task gets a new lease and a new run. K2 lets a run expire from NEGOTIATING on, so R01 is recorded first; the
        R14 that follows at once ends the run, and the negotiation effect of R01 then finds an ended run and is
        dropped. A crash between the two leaves NEGOTIATING, which the next reap expires. Idempotent with the launcher's R01
        (same key)."""
        if "R01" not in self.engine.k2.machine("execution_run").transitions:
            return run
        self.engine.transition(Command("execution_run", run.entity_id, "R01", run.version, REAPER, f"R01:{lease.token}",
                                       task.data.get("project_id"), fencing_token=lease.token))
        with self.engine.store.read() as u:
            return u.projections.get("execution_run", run.entity_id)

    def _record_infra_limit(self, task: Any, run_id: str, lease: Any) -> None:
        """Checkpoint 22 full review Fe2e-03 (LLD C03.3: above the infra limit the task fails "with class
        INFRASTRUCTURE"): the failure is recorded on the task BEFORE R14 + T10, as D's failure route records its
        diagnosis before its T10, so the ESCALATION T10 opens binds it (task_binding's failure keys) and the trial
        conductor classifies the stall an infrastructure failure. Idempotent across a reaper retried after a crash."""
        failure = {"source": "lease_expiry", "run_id": run_id, "attempt": int(task.data.get("attempt", 0) or 0),
                   "expiries": int(lease.expiries), "observed": ["INFRA_LIMIT"]}
        with self.engine.store.read() as u:
            cur = u.projections.get("task", task.entity_id)
        d = thaw(cur.data)
        if d.get("last_failure_class") == "INFRASTRUCTURE" and d.get("last_failure") == failure:
            return
        self.engine.record_data("task", task.entity_id, {"last_failure": failure,
                                                         "last_failure_class": "INFRASTRUCTURE"},
                                expected_version=cur.version, project_id=task.data.get("project_id"),
                                actor=dict(REAPER), note=f"lease reaper: lease-expiry infra limit reached "
                                                         f"({lease.expiries} of {self.expiry_limit}): INFRASTRUCTURE")
