# Workstream A batch 14: budget ledger with reservations; suspend on exhaustion (S1.3.4)

Branch phase1/ws-a-core. Requirements FR-CP-07, FR-CP-08; LLD C02.5, C03.2. Status IMPLEMENTED (component evidence);
not CANDIDATE_READY until the push CI run of the commit is recorded, and not INTEGRATED until composed.

* `asmh/core/budget.py` BudgetLedger: accounts per project and per run (tokens, cost_usd, wall_seconds,
  sandbox_cpu_seconds) as `record:budget_account`, reservations as `record:budget_reservation`, both written in the
  reservation's own transaction (put_record then=). reserve(max) refuses with BudgetExhausted and records nothing
  when the run (task budget) or the project would pass a limit, or has none; settle(actual) books the provider's
  figures (may exceed the maximum: the next call is then refused); release() frees an unused reservation.
* `asmh/sched/budget.py`: K2 guard `budget_reserved` (T03) checks in the committing transaction that the project and a
  fresh run under the task's budget can take the first call (scheduler estimate in guard input `first_call`, at
  least FIRST_CALL_FLOOR); BudgetControl.reserve_or_suspend / exhausted apply T07 with reason BUDGET_EXHAUSTED from
  RUNNING (R05 couples) or VERIFYING: lease released, escalation created, no gate/approval/evidence touched.

Tests: tests/dev/test_budget_ledger.py (40 incl. both stores). Mutation checks: dropping the project check fails 2,
not booking spend fails 4, an always-true guard fails 8.

Integration pending (ledger): compose the guard in ControlPlane; gateway and tool broker call reserve/settle;
T07's checkpoint_current needs S1.3.1 (until then the suspension is refused and spend stays blocked).
