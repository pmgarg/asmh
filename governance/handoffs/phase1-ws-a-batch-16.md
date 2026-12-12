# Phase 1 workstream A, batch 16: recovery manager and crash fault-injection suite (S1.3.2)

Branch `phase1/ws-a-core`. Story S1.3.2 (FR-CP-05, NFR-RE-01; LLD C02.7). Status IMPLEMENTED, evidence scope
COMPONENT, until the candidate commit and its green push CI are recorded.

## What it does

`asmh/sched/recovery.py` `RecoveryManager(engine, leases=, dispatcher=, relaunch=, checkpoints=, checkpoint_key=,
alert=)`, with `.start()` returning `RecoveryOutcome`. It runs the seven LLD C02.7 steps:

1. Verify the chain and the signed log checkpoints. If that fails, the store goes read-only, `alert` is called, and
   no other step runs.
2. Rebuild the projections if any is behind the log.
3. Expire leases through the reaper: R14 coupled with T05, T08 or T10. REQUESTED runs go to the launcher first
   (`relaunch`).
4. Keep live leases until their next heartbeat (reported as `awaiting_heartbeat`).
5. Leave SUSPENDED tasks as they are.
6. Re-dispatch the outbox.
7. Move EXECUTING intents to UNKNOWN (I03). The re-dispatch then reconciles them; it never performs them again.

The outcome carries the measured recovery time; `within_rto` checks it against NFR-RE-01's 5 minutes.
`asmh.sched.api` exports `RecoveryManager`, `RecoveryOutcome` and `RTO_LIMIT_S`.

## Crash suite (`tests/dev/test_crash_recovery.py`)

Each drill is a real child process with a SQLite store and a Git workspace. It drives one task from PENDING to
SUCCEEDED and SIGKILLs itself at one numbered kill point. The kill points are:

- before a transaction;
- inside a transaction after its writes, before COMMIT;
- after COMMIT;
- inside the external target, after the external write and before the response is recorded.

The child acknowledges every committed transaction (event ids and hashes, fsync'd).

There are three run types:

- PLANNING;
- IMPLEMENTATION, with an external MERGE intent;
- VERIFICATION_JOB, with a verification checkpoint.

Each run type gets 20 seeded random kill points (`ASMH_CRASH_SEED`, default 20261212; `ASMH_CRASH_KILLS`). After
each kill the parent:

1. reopens the store and recovers;
2. checks that the live projections equal the rebuild from the log (zero divergence);
3. checks that every acknowledged event is present with the same hash (RPO 0);
4. checks RTO;
5. one lease TTL later, checks that no task is LEASED or RUNNING and no outbox row is left;
6. completes the flow and compares the logical end state with the uninterrupted reference run. That means:
   - task SUCCEEDED;
   - exactly one MERGE CONFIRMED and performed exactly once;
   - earlier intents ABORTED;
   - last-good tagged;
   - every earlier run ended and never resumed;
   - restart runs follow only EXPIRED, SUPERSEDED or FAILED runs.

Result: 60 drills pass. Measured recovery time is at most 0.15 s, and all four kinds of kill point are exercised.

Mutation checks, each of which the suite catches:

- `recover_intents` dropped: 2 tests fail;
- reaper dropped: 4 fail;
- relaunch dropped: 2 fail;
- outbox re-dispatch dropped: 4 fail.

## Findings

- K2 R14 has no REQUESTED source. A task whose run crashed before R01 can only expire once the launcher negotiates
  that run. Recovery therefore hands REQUESTED runs to `relaunch`, which is C's `RunLauncher.launch_all` in the
  composition root. This needs no CR.
- A MERGE whose crash came before the external write is reconciled ABSENT, giving I05 ABORTED. The controller must
  then submit a successor intent (INV-13). The crash suite's driver does exactly that.

## Scope and what is pending

Scope is COMPONENT: A's modules are real, and other owners' guards are stand-ins that allow (outbox handlers are
no-ops). What is pending in the ledger:

- A composes `RecoveryManager` into ControlPlane and runs the kill drill against the composed control plane.
- C's launcher provides `relaunch`.
