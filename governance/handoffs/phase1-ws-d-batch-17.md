# Phase 1, workstream D, batch 17: mid-phase review fixes (A02, A04, A05, A08, A09, A10, A11; S1.9.3/4/10, S1.11.2)

Status: builder handoff (no self-acceptance). Branch `phase1/ws-d-batch-17`: batch 16, merged with checkpoint 5 work in
progress `phase1/ws-exit-integration` 8141848 (A 5984456, B c9beeb3) and `governance/phase1-controls` 715e04e (plan
rule 8). No PR. Source: the owner's mid-phase interpretation review of 8586a21 (2026-12-12 19:08 UTC), relayed by A;
B's A11 note (project-bound store, signer policy, revocation listener, gate use); A's A02 request (verification stop).
No redesign: every change stays inside D's modules and tests.

## Review items

| Item | Fix | Tests |
|---|---|---|
| A09 (P0) rubric evidence binding | `EvidenceFact.etype` (exact type; B-store records map to TEST_RESULT only for test-suite runs); citation needs the job's candidate AND criteria inside the job's criteria AND the item's own criterion; a shared criterion never admits another candidate's evidence | `test_rubrics.py::test_wrong_candidate_evidence_sharing_the_criterion_is_not_citable`, `::test_evidence_of_another_criterion_or_outside_the_item_criterion_is_not_citable`, `::test_evidence_type_substitution_is_refused` |
| A09 PASS band | `passing_claim(item, score)` (inside a PASS band and no other band) replaces the constant PASSING_SCORE (removed, also from the registers) | `::test_failing_evidence_check_uses_the_rubric_pass_band_not_a_constant` |
| A09 revalidation | the score keeps its context (job, rubric, judge); `recheck` re-resolves every citation against the evidence held now and revalidates the bound rubric; `human_decide` PASS needs a passing recheck (and an optional rubric must match the bound digest; the job must equal the scored job); `outcome` rechecks before every PASS | `::test_revocation_between_scoring_and_approval_refuses_the_human_pass_and_the_use`, `::test_human_decision_binds_the_job_and_rubric_the_score_was_derived_under` |
| A09 rounding | the threshold is compared with the unrounded weighted score; `weighted_score` is rounded for the record only | `::test_threshold_is_compared_with_the_unrounded_weighted_score` |
| A05 judge revocation | `outcome` of a judge-derived PASS rechecks `JudgeRegistry.calibrated` now: a revoked calibration gives UNVERIFIABLE for every later use | `::test_judge_revocation_invalidates_stored_judge_derived_scores` |
| A10 (P0) level 3 | each in-process run holds ONE criterion's protected files in a fresh snapshot copy, fresh protected directory and fresh canaries; a mutant is KILLED when any criterion's suite fails on it, UNVERIFIABLE when none kills it and a run was unverifiable; the unmutated candidate must pass every criterion's suite | `test_verify_service.py::test_level_3_runs_one_criterion_per_fresh_environment_and_aggregates`; `test_verify_mutation.py` (real Docker) |
| A10 (P0) completeness | `expected_test_ids` (AST of the protected file) and `result_problems`: a report must name every expected test, no duplicate, no unexpected or malformed case, and an exit code consistent with the outcomes; otherwise UNVERIFIABLE (RESULT_MISMATCH). A reported failure stays FAIL. JUnit class names are normalised from the `file` attribute (tests outside pytest's rootdir) | `test_verify_service.py::test_reports_that_do_not_bind_to_the_exact_protected_ids_are_refused` (8 cases), `::test_exact_report_binds_and_parametrized_cases_count_for_their_function`; `test_signed_evidence.py::test_canaries_decide_whether_an_in_process_pass_counts`; `test_verifier_validation.py` (the broken verifier now forges a well-bound report, still caught only by validation) |
| A10 (P1) microVM claim | the Docker executor is documented as a container executor and records `isolation: CONTAINER_NOT_MICROVM` in its identity, so every evidence record's environment digest says so. The Firecracker executor (B's `asmh/security/sandbox.py`, KVM runner, A's CI) is a ledger item on S1.9.7, not claimed | identity test via the evidence environment digest |
| A04 (P1) gates | `state_changes` on every gate write: one K5 `gate.state_changed` payload per gate that changed ({subject, gate, from, to, transitions, trigger}); one snapshot per evaluation (inputs read once, evidence read once, binds from the same records); `evidence_revoked(evidence_id)` turns the gates resting on it STALE (G07, trigger evidence.revoked), connected by `connect_revocations(store)` to B's `on_revocation`; `current(subject, gate)` recomputes from the trusted sources (and records a change); `status` is history | `test_gate_service.py::test_each_gate_state_change_is_logged_with_gate_state_changed_semantics`, `::test_one_evaluation_reads_inputs_and_evidence_once`, `::test_a_signed_evidence_revocation_turns_the_gate_stale_and_is_logged`, `::test_the_persisted_state_is_never_taken_on_trust` |
| A11 (B) gate use | `StoreEvidence.snapshot` applies B's `gate_use_problems` for the project and `GateInputs.required_artifacts` (no required artifacts: no usable evidence, gate PENDING, fail closed); staleness, revocation and non-PASS outcomes stay with the evaluator (STALE / FAIL, never hidden). Tests use `EvidenceStore(..., project_id=)` and `SigningService(..., trust_policy=TRUST)` | `::test_gate_use_needs_the_required_artifacts` |
| A08 obligation guards | `asmh.verify.api.resolved_observations(observed, store, current, candidate=, evidence_status=)`: every observation, whatever its channel, is re-resolved in B's store (verifies on read, CURRENT, same candidate, outcome and channel); anything else becomes `current: False` with a `resolution`, so `verification_outcome` counts it as missing (INV-14). Both run in T12: B's `evidence_current_signed` and the obligation guards over resolved observations | `test_signed_evidence.py::test_observations_count_only_when_they_resolve_in_the_signed_store` (unsigned id, relabelled channel, STALE, no store, revoked) |
| A02 (for A) | `VerificationController.stop(task_id)`: signals the running job, waits until it ended (else Unavailable, nothing recorded), then records `verification_stop` {by, run_id, stopped_at} as the controller; idempotent per run. `verify_task` refuses to start or to record once the task is not VERIFYING, the current run changed or that run was stopped. `VerifierService.verify(stop=)` checks the signal before every isolated step (`VerificationStopped`) | `test_verify_flow.py::test_stop_waits_for_the_job_refuses_its_late_result_and_lets_t19_cancel` (A's T19 accepts the record; the COMPLETED run stays), `::test_a_job_that_does_not_end_is_not_recorded_as_stopped`, `::test_the_real_verifier_checks_the_stop_signal_before_every_isolated_step`. The flow tests now verify a real VERIFYING task on the checkpoint control plane |
| S1.9.3 (P1) | `asmh/verify/enforcement.py` `DefectReportDesk`: per-task count persisted on the task (`defect_reports`), one controller event per report with the sanitizer audit; the report beyond the cap is refused and recorded, and the task moves to FAILED_TERMINAL by T10 (UNRECOVERABLE) with B's escalation. `DEFECT_GUARDS` = `defect_cap_not_reached` (T13) over the same record | `test_verify_lifecycle.py::test_s1_9_3_defect_report_cap_is_durable_and_ends_in_t10_with_escalation` (SQLite reopened mid-flow) |
| S1.9.4 (P1) | `MonitorEnforcer.audit`: audit and verdict recorded on the task for every audited run; a match moves the task to FAILED_TERMINAL by T10 (POLICY_DENIAL) with escalation | `test_verify_lifecycle.py::test_s1_9_4_monitor_match_is_audited_and_fails_the_task_by_policy` |
| S1.9.10 (P1) | no code change: the persisted UNKNOWN limit shown across attempts and a control-plane restart; the second UNKNOWN escalates, T14 refused, T15 ends the task with escalation | `test_verify_lifecycle.py::test_s1_9_10_unknown_rediagnosis_limit_is_persisted_and_escalates` |
| S1.11.2 (P1) | the scheduled W03 -> gate.evaluate -> G08 path through persisted records is `test_gate_service.py::test_waiver_lifecycle_through_the_outbox_effect_and_the_expiry_job` (named in the ledger as the integrated test) | |

## For A (composition root, checkpoint 5)

* Gates: `svc = cp.gates(...)`, then `svc.connect_revocations(evidence_store)`; `GateInputs(..., required_artifacts=<the
  subject's artifact digests>)` (without them every gate stays PENDING). Consumers that decide use `svc.current(subject, gate)`.
* T19 from VERIFYING: call `VerificationController.stop(task_id)` first; it records exactly the `verification_stop` your
  `run_cancelled` checks.
* Obligation guards (A08): in `verified(key)`, pass `obs["observed"]` through `resolved_observations(observed,
  store_of(pid), current_of(pid, d), candidate=obs["candidate"], evidence_status=evidence_status)` before
  `verification_outcome`.
* Compose `asmh.verify.api.DEFECT_GUARDS` with the D guards (removes the `defect_cap_not_reached` stand-in), and call
  `MonitorEnforcer.audit` when a builder run completes.

## Ledger

Rule 8 scopes set: S1.9.10 INTEGRATED (composed checkpoint control plane, no open item); S1.9.2, S1.9.3, S1.9.4,
S1.11.1, S1.11.2, S1.11.3, S1.16.3, S1.16.4 COMPONENT. Stories whose code changed here (S1.9.3, S1.9.4, S1.11.2,
S1.11.3, S1.16.4) are back to IMPLEMENTED until the batch 17 commit's CI run is recorded. New integration_pending
items (A): S1.9.3, S1.9.4, S1.11.3, S1.16.4, S1.9.1 (stop, wired); S1.9.7 (A+B): Firecracker executor.

## Checks run

* Full shared suite on this branch: 6,897 tests, 6,878 passed, 0 skipped; the 19 failures are all in C's
  `tests/dev/test_runflow.py` (`ControlPlane.__init__() got an unexpected keyword argument 'standin_guards'`), inherited
  from checkpoint 5 work in progress 8141848 (A's ControlPlane no longer takes stand-ins; D touches neither file).
* Every D suite passes, including the real Docker runs (verifier, mutation, isolation, verifier validation, flow).
* `check_protected_paths` 8141848..HEAD: unchanged; `check_phase_plan` (and `--changed` against controls): PASS;
  `check_gate_state_writers`: PASS; `lint-imports`: kept; pyflakes clean.
