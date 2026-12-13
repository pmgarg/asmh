# Workstream A batch 21: R13 routing of K5 recovery classes (builder handoff, not acceptance)

Branch phase1/ws-a-core. FR-SM-01/02 (S1.2.1), FR-SM-11 (S1.3.5), LLD C03.5, K2 T09/T10/R13.

Defect (found by workstream C on the composed platform, 2026-12-13 05:30 UTC): `retryable_class` (T09) and
`terminal_condition` (T10) only knew the reference kernel's trigger-fact names (TIMEOUT, POLICY_DENIAL, ...). A K5
run-result `failure.class` is a C03.5 recovery class (common.schema.json failureClass), so no schema-valid FAILED
result could couple R13: every failed run was refused and waited for lease expiry.

Fix (`asmh/sched/task_effects.py`): the guards accept both vocabularies. K5 classes follow the C03.5 table:
* T09 (FAILED_RETRYABLE): LOCAL_DEFECT, REGRESSION, ENVIRONMENT, INFRASTRUCTURE, OUTPUT_INVALID, UNKNOWN, and the
  replan classes REQUIREMENT_MISUNDERSTANDING, MISSING_INFORMATION, INCOMPATIBLE_DEPENDENCY, ARCHITECTURAL_LIMIT
  (they leave FAILED_RETRYABLE by T16 through D's recovery routing);
* T10 (FAILED_TERMINAL with escalation): POLICY, REPEATED_FAILURE;
* NOT_ON_R13: BUDGET_EXHAUSTED and VERIFICATION_LIMITATION. C03.5 SUSPENDS them, and K2 R13 couples no suspension,
  so a FAILED result with these classes is refused and the run is ended by its suspension (A's BudgetControl fires
  T07 when the gateway refuses a call for budget) or by lease expiry. Open item: whether R13 should couple T07 for
  these classes is a K2 question (CR candidate), not changed here.
* T13 repairable also accepts LOCAL_DEFECT and REGRESSION (C03.5 "repair by builder").

Tests: tests/dev/test_task_run_machines.py `test_every_k5_recovery_class_has_one_r13_route` (reads the packaged K5
enum: a new class fails the build until routed; routes disjoint) and
`test_a_failed_run_result_with_a_k5_class_couples_its_c03_5_route` (14 classes). Mutation: dropping the K5 sets fails 24.

Also in this branch since aa33369: batch 18 engine partner preference (transitions.py), batch 20 checkpoint lease
check (checkpoints.py). S1.2.1, S1.3.1 and S1.3.5 are therefore back to IMPLEMENTED until CI of this commit is recorded.
