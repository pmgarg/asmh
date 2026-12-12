# Phase 1, workstream A, batch 8: runtime fail-closed for release, deploy and operations (owner review 2026-12-12 item 5)

Branch `phase1/ws-a-core` (PR 18). Builder handoff; no self-acceptance.

Owner review item 5: directory restrictions alone are insufficient; API, scheduler, proposal and side-effect paths
must fail closed until the mandatory controls and the R31 obligations of the later phases are satisfied.

## Behaviour

`asmh/core/enablement.py` is the single table (`RUNTIME_PHASE = 1`):

| Capability | Refused until phase | Where it is enforced |
|---|---|---|
| `release` entities (any state) | 4 | `TransitionEngine` entity writes and transitions (also inside `create_many`: all or none) |
| intents DEPLOY_STAGING, DEPLOY_CANARY, DEPLOY_FULL, ROLLBACK, PUBLISH | 4 | `TransitionEngine` intent writes: refused before any outbox entry exists |
| project states RELEASE (P07+) | 4 | project transitions |
| project state OPERATIONS | 6 | project transitions |
| OPERATIONS task leases (AUTH-3) | 6 | scheduler `task_authorized` guard |
| incident repairs in planner proposals (`repairs_incident`) | 6 (R31) | `PlannerAdmission` (batch 7) |

A refusal raises `PolicyDenied` and logs `request.rejected`. `enabled_phase` is a keyword only for contract tests of
the later-phase transition tables; `tests/dev/test_enablement.py` scans every `asmh/` module (AST) and fails if any
production code passes anything other than `RUNTIME_PHASE`. MERGE and TICKET intents stay enabled (phase 1 needs them).
`asmh.core.api` exports `refusal`, `DISABLED`, `RELEASE_INTENTS`, `RUNTIME_PHASE` so the policy (B) and API (C7)
layers refuse the same set at their own entry points.

## Evidence

`tests/dev/test_enablement.py` (10); scheduler and lifecycle tests updated (later-phase paths run at `enabled_phase=6`,
plus `test_release_and_operations_paths_fail_closed_at_the_runtime_phase`). Full suite: 4,823 tests, 0 skips
(`ASMH_REQUIRE_GRADER=1`); the 3 failures in that run were `test_phase_plan.py` expecting S1.1.1 to be
CANDIDATE_READY after batch 7's ledger moved A stories back to IMPLEMENTED; fixed here, 20/20 targeted re-run.

## Story states

All A stories are IMPLEMENTED until the candidate commit and its CI run are recorded in the ledger (owner review
item 3); the CANDIDATE_READY column in the batch 5-7 handoffs is superseded by the ledger.
