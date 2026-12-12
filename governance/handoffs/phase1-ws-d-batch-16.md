# Phase 1, workstream D, batch 16: gate STALE in the version-change transaction (FR-GT-05)

Status: wiring batch, builder handoff (no self-acceptance). Branch `phase1/ws-d-batch-16`, stacked on
`phase1/ws-d-batch-15` (checkpoint 4 base). No PR. Answers A's question on the replanner's `marks` (A batch 11,
asmh/sched/replanner.py): gate staleness is marked in the same transaction, not only derived at evaluation.

## Why a mark and not only derivation

FR-GT-05 and K2 G07 require the gate to move to STALE with the version change. A gate's recorded state (record
`gate_status`) is what later readers see (merge decision, release readiness). Derivation at evaluation would leave a
recorded PASS standing until someone re-evaluates. So both: the mark moves recorded gates in the transaction; the next
evaluation records the new state (G04/G05/... from STALE).

## What is added

| Item | Implementation | Tests |
|---|---|---|
| Gate binds | `GateService.record` stores per gate the dependency nodes it binds: from its current evidence (requirement, code baseline, test suite, policy bundle, as replanner node types) plus `GateInputs.binds` from the composition root | `test_gate_status_records_what_it_binds` |
| In-transaction mark | `asmh.gates.api.stale_mark(ctx, changed)`: every gate of the project whose binds meet a changed node and whose state has a G07 edge (PASS, FAIL, WAIVED, PENDING) becomes STALE via `ctx.put_entity` in the same transaction; BLOCKED, NOT_APPLICABLE and STALE stay | `test_stale_mark_runs_in_the_same_transaction_as_the_version_change`: real K2 Q05 with an in-transaction `invalidation.fan_out`; only the gate bound to the withdrawn requirement is marked, its event is caused by the withdrawal event; a later evaluation records G04 |

For A: `Replanner(marks=[asmh.gates.api.stale_mark])`. Ledger S1.11.3 item carries the `wired` entry.

## Checks run

* `test_gate_service.py` 13 passed. Full shared suite: 6,688 passed, 0 failures, 0 skipped.
