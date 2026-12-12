# Workstream A batch 13: mid-phase review fixes (A01, A02, A03, A07)

Branch phase1/ws-a-core, commits eb4996f, bc235ea, 518e91a, 5984456 (on c658003). Full dev suite on 5984456:
6,791 passed, 0 failed, 0 skipped (ASMH_REQUIRE_GRADER=1). Source: independent mid-phase interpretation review of
main 8586a21 (owner message 2026-12-12 19:08 UTC). No story is accepted by this batch; no protected file changed.

| Review item | Change | Tests |
|---|---|---|
| A03 (P0) task approval binding | The engine stamps `data.escalation = {generation, transition, from}` on every transition whose effects include `escalation.create`, before the effect runs. `asmh.sched.api.task_binds` (B's SubjectBinds provider for tasks) binds one digest over task id, escalation generation, immutable task basis (TASK_BASIS_KEYS), failure evidence (last_failure, last_failure_class, rejected_runtimes) and attempt budget, plus the task's requirement versions. Lease fields are not bound, so effects of the escalating transaction leave the binds unchanged. | tests/dev/test_task_binds.py (26); integration: test_owner_reopen_counts_only_for_the_escalation_it_answers |
| A02 (P0) T19 | `run_cancelled`: LEASED/RUNNING need the run CANCELLED (R11 applied first: adapter confirmation or timeout cleanup) or never started (REQUESTED/NEGOTIATING; R16 couples). CANCELLING is refused. VERIFYING keeps the COMPLETED run and needs `verification_stop` {by asmh-verification-controller, run_id = current run, stopped_at} recorded by the verification controller (D provides the stop). The composition's obligation guards refuse any result for a run whose verification was stopped. | test_task_run_machines.py cancel tests; integration: test_stopped_verification_refuses_late_results_and_cancels_the_task |
| A01 (P1) restart | `run.create_or_resume` RESTARTs (restart_of, checkpoint_seq) after EXPIRED, FAILED, SUPERSEDED or an unresumable SUSPENDED run; REJECTED/CANCELLED/COMPLETED start fresh. checkpoint_seq is the old run's, 0 until S1.3.1 records checkpoints. | expiry, failure, resume refusal, no checkpoint, fresh start, control-plane crash (SQLite reopen + recover) |
| A07 (P1) runtime fail-closed | `refusal` checks every write, not only state changes: a project in RELEASE/OPERATIONS and an OPERATIONS task in LEASED/RUNNING/VERIFYING/SUSPENDED are refused even on same-state updates. OutboxDispatcher re-checks the item's subject (`subject_refusal`) before performing an effect and parks refused items (never performed). | test_enablement.py (4 new) |

Deviations recorded for the owner: CR-0009 (PROPOSED) aligns the reference kernel's resume and T19 guards with K2.
Ledger: S1.2.1 and S1.3.5 acceptance tests extended; both stay below CANDIDATE_READY until the candidate CI run of
this commit is recorded (S1.3.5 also needs S1.3.1).
