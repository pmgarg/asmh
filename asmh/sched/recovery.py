"""Recovery manager (S1.3.2; LLD C02.7; FR-CP-05, FR-SM-11, NFR-RE-01).

`RecoveryManager.start()` is what a control-plane process runs before it accepts commands, after any crash of the
control plane, a worker harness or a sandbox:

1. verify the event chain (and the signed log checkpoints); on failure the store is read-only, `alert` is called and
   NOTHING else runs (fail closed). A projection AHEAD of the log (events truncated or rewritten under intact
   projections, checkpoint 22 Fcore-01) is the same: read-only, never rebuilt;
2. rebuild the projections when any is behind the log;
3. every task in LEASED, RUNNING or VERIFYING whose lease has expired: R14 on its current run, coupled with T05, T08
   or T10, through the lease reaper (credentials revoked, sandbox destroyed). The next lease RESTARTs from the last
   checkpoint (S1.3.5); an EXPIRED, FAILED or SUPERSEDED run is never resumed (INV-07). A run still REQUESTED has no
   expiry transition in K2 (R14 starts at NEGOTIATING): it is handed to the run launcher (`relaunch`, C's
   RunLauncher.launch_all), whose R01 makes it expirable;
4. a task whose lease is still valid keeps it: the next heartbeat with the current token keeps the run, otherwise the
   lease expires normally (listed in the report as `awaiting_heartbeat`);
5. SUSPENDED tasks stay suspended (resume R06 or restart R08 only when leased again);
6. the outbox is re-dispatched (handlers are idempotent by (event_id, effect) or by their own key);
7. intents in EXECUTING move to UNKNOWN (I03), which enqueues the reconciler; the re-dispatch then reconciles them
   against the real target state, never performing again;
8. budget reservations still RESERVED (their gateway call died with the old process) are settled at their reserved
   maximum, so no spend is ever lost and no headroom stays reserved forever (BudgetLedger.settle_orphans; checkpoint
   13 re-review A4/E09).

The report carries the measured recovery time (NFR-RE-01: RTO under 5 minutes; RPO 0 is the store's: SQLite WAL with
synchronous=FULL, an acknowledged event is on disk).
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable

from asmh.core.api import BudgetLedger, OutboxDispatcher, TransitionEngine, recover, recover_intents
from asmh.sched.leases import LeaseManager, lease_of

RTO_LIMIT_S = 300.0                 # NFR-RE-01 (TBC): recovery under 5 minutes


@dataclass(frozen=True)
class RecoveryOutcome:
    chain_ok: bool
    read_only: bool
    rebuilt: bool
    stale_projections: int
    projections_digest: str | None
    expired: tuple[str, ...] = ()               # step 3: tasks whose expired lease ended (R14 + T05/T08/T10)
    relaunched: tuple[str, ...] = ()            # step 3: REQUESTED runs handed to the launcher
    awaiting_heartbeat: tuple[str, ...] = ()    # step 4: live leases kept until their next heartbeat or expiry
    suspended: tuple[str, ...] = ()             # step 5: left as they are
    outbox_done: int = 0                        # step 6
    intents_unknown: tuple[str, ...] = ()       # step 7: EXECUTING -> UNKNOWN, reconciled by the re-dispatch
    budget_settled: tuple[str, ...] = ()        # step 8: orphaned reservations booked at their maximum
    elapsed_s: float = 0.0
    notes: tuple[str, ...] = field(default_factory=tuple)

    @property
    def within_rto(self) -> bool:
        return self.elapsed_s < RTO_LIMIT_S


class RecoveryManager:
    """C02.recovery. `relaunch()` re-drives REQUESTED runs (the launcher's R01), `dispatcher` owns the outbox
    handlers of this process (the executor and reconciler among them), `alert(reason)` reports a read-only store."""

    def __init__(self, engine: TransitionEngine, *, leases: LeaseManager,
                 dispatcher: OutboxDispatcher | None = None, relaunch: Callable[[], list[str]] | None = None,
                 checkpoints=(), checkpoint_key: bytes | None = None,
                 alert: Callable[[str], None] | None = None, max_rounds: int = 100):
        self.engine, self.leases, self.dispatcher, self.relaunch = engine, leases, dispatcher, relaunch
        self.checkpoints, self.checkpoint_key = tuple(checkpoints), checkpoint_key
        self.alert = alert or (lambda reason: None)
        self.max_rounds = int(max_rounds)

    def _tasks(self, *states: str):
        with self.engine.store.read() as u:
            return [t for t in u.projections.list("task") if t.state in states]

    def _requested_runs(self) -> list[str]:
        with self.engine.store.read() as u:
            return sorted(r.entity_id for r in u.projections.list("execution_run") if r.state == "REQUESTED")

    def start(self) -> RecoveryOutcome:
        t0 = time.monotonic()
        rep = recover(self.engine.store, checkpoints=self.checkpoints, checkpoint_key=self.checkpoint_key)
        if not rep.chain_ok or rep.read_only:
            why = rep.reason or "event chain verification failed"
            self.alert(f"{why}: store is read-only; human restore from backup required")
            return RecoveryOutcome(rep.chain_ok, True, False, rep.stale_projections, None,
                                   elapsed_s=time.monotonic() - t0,
                                   notes=("read-only: steps 3-8 not run", why,
                                          *(f"ahead of the log: {k}" for k in rep.ahead[:20])))
        notes: list[str] = []
        relaunched: list[str] = []
        if self.relaunch is not None and self._requested_runs():
            relaunched = list(self.relaunch() or [])
        expired = self.leases.reap()                                                   # step 3
        now = self.leases.now()
        awaiting = sorted(t.entity_id for t in self._tasks("LEASED", "RUNNING", "VERIFYING")
                          if lease_of(t.data).live(now))                               # step 4
        suspended = sorted(t.entity_id for t in self._tasks("SUSPENDED"))              # step 5
        unknown = recover_intents(self.engine)                                         # step 7 (before 6: the
        settled = BudgetLedger(self.engine).settle_orphans()                           # step 8 (before 6 too)
        done = self.dispatcher.drain(self.max_rounds) if self.dispatcher else 0       # re-dispatch reconciles them)
        left = self._requested_runs()
        if left and self.relaunch is None:
            notes.append(f"{len(left)} REQUESTED run(s) wait for the run launcher (no relaunch port)")
        return RecoveryOutcome(True, False, rep.rebuilt, rep.stale_projections, rep.projections_digest,
                               expired=tuple(expired), relaunched=tuple(relaunched),
                               awaiting_heartbeat=tuple(awaiting), suspended=tuple(suspended), outbox_done=done,
                               intents_unknown=tuple(unknown), budget_settled=tuple(settled), elapsed_s=time.monotonic() - t0, notes=tuple(notes))
