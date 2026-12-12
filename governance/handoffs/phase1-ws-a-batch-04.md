# Phase 1, workstream A, batch 4: leases (S1.2.2); intents and reconciler acceptance (S1.3.3)

Branch `phase1/ws-a-core` (PR 18). Builder handoff; no self-acceptance.

| Story | Acceptance (backlog) | State | Evidence |
|---|---|---|---|
| S1.2.2 Lease manager with fencing tokens, heartbeats, reaper (FR-SM-08, NFR-RE-02; with FR-CP-15) | Stale-token writes and credential use rejected. | CANDIDATE_READY | `asmh/sched/leases.py`; `tests/dev/test_leases.py` (14 tests: 7 scenarios on SQLite and in memory) |
| S1.3.3 Side-effect intents and reconciler (FR-CP-06) | Injected post-execution failures reconciled 100%. | CANDIDATE_READY | delivered in batch 3 (`asmh/core/intents.py`); `tests/dev/test_side_effects.py`: timeouts (4 observation outcomes x 2 stores) and a kill after the external call are all reconciled, each performed once |

## S1.2.2 behaviour (LLD C03.3, C03.11)

* `lease.grant`, `lease.release`, `lease.revoke` (owner C03.leases) and `expiry.increment` (owner C03.scheduler) are
  in-transaction effects; the lease is controller-owned task data: monotonic `lease_token`, `lease_id`,
  `lease_expires`, `lease_expiries`. A requested lease length is used only if it is an integer within the policy TTL.
* `lease_token_current` refuses a non-integer (including boolean), stale or expired token; the engine's own fencing
  check also refuses booleans. `lease_live` gives worker actions the same check (authority ends at expiry even before
  the reaper runs, FR-CP-15). `renew` accepts only the current holder before expiry and never extends beyond the
  policy TTL from now (may shorten).
* `reap` applies R14 to the current run of every task whose lease has ended; the engine couples T05 (LEASED), T08
  (RUNNING) or, once `lease_expiry_within_limit` fails at 3 expiries, T10 (FAILED_TERMINAL). R14 records
  `credentials.revoke` and `sandbox.destroy` in the outbox. Re-leasing creates a new run and token; the old holder
  stays locked out.

## Engine fix found by these tests (asmh/core/transitions.py)

Re-leasing a task whose previous run is EXPIRED was refused: the INV-01..06 pair check looked at the partner as it was
before the transition's effects, not at the new run `run.create_or_resume` had just linked. The check now resolves the
partner after the effects, as the reference kernel's `task_run_ok` does. All batch 1-3 tests still pass.

## Not in this batch

* `terminal_condition` (T10) is a test predicate here; its production definition (policy denial, unrecoverable
  error, infra limit) belongs to S1.16.1. The reaper's scheduling (every 5 s) belongs to the scheduler loop (S1.2.3).
* Credential and sandbox handlers for the R14 outbox effects are workstream B (C19).
