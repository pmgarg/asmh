# Phase 1, workstream A, batch 3: effect ownership, outbox dispatcher, intents (S1.1.5) and log placement (S1.1.4)

Branch `phase1/ws-a-core` (PR 18), on top of batches 1 and 2. Builder handoff; no self-acceptance.

| Story | Acceptance (backlog) | State | Evidence |
|---|---|---|---|
| S1.1.5 Effect registry, single outbox dispatcher and side-effect executor ownership (FR-CP-11) | CHK-10 green; duplicate-dispatch fault injection performs each external operation at most once per intent. | CANDIDATE_READY | `asmh/core/outbox.py`, `asmh/core/intents.py`; `tests/dev/test_side_effects.py` (25 tests); CHK-10 PASS with 5/5 negative tests (`tools/run_contract_validator.py --checks CHK-10`, also in the CI contract-validator job) |
| S1.1.4 Event log stored outside sandboxes; identity grants audit (FR-CP-03) | No sandbox route to the log. | IN_PROGRESS (control-plane side done; the sandbox manager side belongs to workstream B, C19) | `asmh/core/storage_guard.py`; `tests/dev/test_store_placement.py` (8 tests) |

## S1.1.5

* `OutboxDispatcher.register(effect, owner, handler)`: only outbox-timing effects of the K2 registry, only by the
  registry's owner, at most one handler per effect (FR-CP-11). Rows without an owner in this process stay PENDING
  (never dropped); handler failures retry with capped exponential backoff and jitter, then park with an alert.
* Intents (LLD C02.6): `intent.create(kind)` owner `IntentOwner.effect` takes the target from controller-written
  entity data, never from the command; `submit_intent` records a MERGE intent outside a K2 transition for the
  integration controller (S1.17.1, workstream D). INV-13: a second non-ABORTED intent with the same fingerprint
  (kind, target, params digest) is refused.
* `SideEffectExecutor.handle` claims with I01 and commits before the external call; it returns without performing
  when the intent is not INTENDED, when its claim conflicts, or when the claim was a replay of a committed one; a
  refused claim (policy or authorisation no longer current) aborts the intent through I08. Any failure of the call
  is treated as an unknown outcome (I03) and decided by the reconciler (I04 present, I05 absent, I06 different,
  I09 indeterminate); receipts are recorded on the intent as events and read by the C02 predicates in
  `INTENT_GUARDS`.
* `recover_intents` (LLD C02.7 step 7) moves EXECUTING intents to UNKNOWN.
* Fault injection: the same row delivered 5 times; 4 dispatcher threads and 4 dispatcher processes racing on one
  SQLite file; a process killed right after the external call and before I02, then redelivery and recovery. The
  target is performed exactly once per intent in every case. Mutation check (not committed): removing the
  executor's state, conflict and replay guards fails 5 of these tests.

## S1.1.4

* `SqliteStateStore` makes the store, WAL and SHM files owner-only (0600); with sandbox roots, uids or gids
  configured it refuses to open a store that is inside or contains a sandbox or workspace root, is a symlink, is
  owned by another identity, is group or world writable, sits in a writable store directory, or has an ancestor that
  is world writable without the sticky bit or owned by a sandbox uid (`PolicyDenied`, fail closed).
* `prepare_state_dir` creates the state directory 0700. `is_under_any(mount, [state_dir])` is the check the sandbox
  manager (C19, workstream B) must apply to every mount; until B wires it, S1.1.4 stays IN_PROGRESS.

## Not in this batch

* Production owners of the other outbox effects (runtime, sandbox, verification, gates) and of the I01 predicates
  `policy_allow_current`, `fencing_current`, `intent_authorization_current` (C04 and release work) register later.
* Human resolution of MISMATCH (I07) goes through the API and approvals (C04, K4).
