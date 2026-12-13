# Workstream A batch 17: S1.2.6 cancellation (builder handoff, not acceptance)

Branch phase1/ws-a-core (base main 25d8301, checkpoint 6).

## S1.2.6 Cancellation with confirmation or authority revocation (FR-SM-05, AT-FR-SM-05)

`asmh/sched/cancellation.py` CancellationController(engine, project_id, *, clock, cancel_timeout_s=75,
revoke_credentials, destroy_sandbox, stop_verification), exported from asmh.sched.api.

For each `cancel_requested` task of the project that holds a lease (LEASED, RUNNING, VERIFYING), per tick:

| Run | Action |
|---|---|
| none, REQUESTED, NEGOTIATING | T19 now (R16 couples; nothing started, no adapter call) |
| STARTING, RUNNING, RESUMING | `cancel_deadline` = now + timeout on the task, then R09 (CANCELLING; `runtime.cancel` queued for C's adapter manager) |
| CANCELLING, before the deadline | wait: the adapter's cancel-result (or the manager's forced timeout) applies R11 and T19 couples (dependants.block) |
| CANCELLING, at/after the deadline | (1) lease revoked on the task (run tokens, broker injections and B2 writes bound to it end), (2) `revoke_credentials(run_id)`, (3) `destroy_sandbox(run_id)`; only if all succeed: R11 with trigger `cancel.timeout`, key `cancel.timeout:<token>` (the adapter manager's key, so one outcome is recorded), T19 couples |
| VERIFYING (COMPLETED run kept) | `stop_verification(task_id, run_id)` (D's VerificationController.stop records verification_stop), then T19 |

A failing port leaves the run CANCELLING with the lease already revoked; the next tick retries. The deadline is
persisted on the task, so a restarted controller keeps it. Timeout = K1 cancel deadline 60 s + 15 s grace.

`LeaseManager.lease(run_id)` implements B's identity LeaseView port (S1.5.3): (token, expiry) of the run's current
lease or None, so run tokens die with a revoked lease.

Tests `tests/dev/test_cancellation.py` (20, memory + SQLite): responsive adapter (confirmation, dependants BLOCKED,
nothing forced later), non-responsive adapter (no change before the deadline, forced at it: lease revoked,
credentials, sandbox, R11 cancel.timeout, T19, dependants BLOCKED), port failure (lease revoked first, R11 never
recorded, retried), run tokens refused after revocation (B's WorkloadIdentityIssuer), never-started runs, VERIFYING
stop, restart keeps the deadline, other tasks untouched. Mutations: dropping the lease revocation fails 6, ignoring
the deadline fails 4, ignoring failing ports fails 2.

Integration pending (A, next checkpoint): compose in ControlPlane (revoke_credentials = check that no lease remains
for the run, since run credentials are lease-bound; destroy_sandbox = C's sandbox manager; stop_verification = D's
VerificationController.stop) and exercise it with C's AdapterManager and a non-responsive adapter.
