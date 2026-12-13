# Checkpoint 13 re-review: workstream A and EXIT corrections

Review: the owner's independent re-review of main a83e656 (2026-12-13 19:15 UTC). Verdict: CHANGES REQUIRED, 7.8/10.
Plan: `/mnt/project-files/sdlc-harness/impl/phase1-review/checkpoint-13-corrections-plan.md`.

Root causes:
- RC7: the result boundary trusted structures assembled by the caller.
- RC8: two-step writes were not atomic.
- RC9: enforcement was shown only at component level.

Candidate: branch `phase1/ws-exit-integration`. The commit, tree and exact-commit CI run are in
`candidates/integration/checkpoint-2026-12-13-14.md`. Nothing here is self-accepted. Every finding stays open until
the independent re-review closes it.

Keys: synthetic only, generated in temporary directories. No owner, QA or policy key was used or seen, and no record
was signed for the owner. The new owner steps are listed under "Owner steps" at the end. None of them is needed
before the re-review.

## N01: a signed owner audit completion (RC7)
- Normative: CR-0012 C3, plus the re-review's statement that "no audit is not equivalent to an audit with no
  disagreements".
- Fix:
  - `asmh/evals/operator.py:495` `audit_sheet` is the unsigned sheet the evaluation service hands the owner. It names
    batch id, protocol digest, final register digest, population digest, seed, and every sampled decision with its
    record version, kind and outcome. Verdicts are empty.
  - The owner signs it as `asmh-audit-completion/1` with an OWNER_APPROVER key, using
    `tools/reviewer_cli.py audit-completion`. The owner fills a verdict for every sampled decision plus the minutes
    spent, then types `audited <population digest>`. The CLI refuses a sheet with any verdict or the minutes missing.
  - `audit_clearance` (`:589`):
    - raises PolicyDenied when the completion is missing or invalid;
    - requires the auditor to be the signer, verified as OWNER_APPROVER;
    - checks the body against the batch (`completion_problems`, `:509`): exactly the sampled decisions, each with a
      verdict;
    - derives every disagreement from the signed record (`audit_disagreements`, `:582`). Nothing comes from the
      caller.
  - The audit minutes come from the signed completion. `operator_report` no longer takes a minutes argument.
- Tests:
  - `tests/dev/test_integration_flow.py::test_no_audit_is_never_a_clean_audit_and_the_completion_binds_exactly_its_batch`
  - `::test_a_material_disagreement_blocks_until_a_signed_resolution_names_it`
  - `tests/dev/test_owner_signing_cli.py::test_the_owner_signs_the_audit_completion_and_an_unaudited_sheet_is_never_signed`

## N02: the clearance is bound to batch, register, protocol and population (RC7)
- Fix:
  - `AuditClearance` carries batch id, protocol digest, register digest, population digest, audit minutes and the
    completion digest. The completion must name all of them.
  - `asmh/evals/protocol.py:449` `_qualification` refuses a clearance for another protocol digest.
  - `asmh/evals/results.py:389` `resolved_problems` requires the clearance's batch, register, protocol and population
    to equal the resolved batch's own.
  - `analyse(resolved=)` refuses a clearance that is not the resolved batch's own.
  - A decision added after the audit changes the population digest, and the clearance is then refused.
- Tests: `tests/dev/test_trial_results.py::test_the_audit_clearance_binds_this_batch_register_protocol_and_population`
  (another register head, another population, a clearance from another batch, a late decision, no audit at all).

## N03: results from trusted execution and grading evidence (RC7)
- Structural fix: one resolver, `asmh/evals/results.py`. `analyse` (`asmh/evals/protocol.py:471`) gives ACCEPTANCE
  only for its sealed `ResolvedBatch`. A caller's register, scores, records or clearance give DESCRIPTIVE at most.
- Preregistration:
  - `asmh-trial-preregistration/1` (`results.py:84`, `:117`) is signed by an OWNER_APPROVER key before the batch.
  - It holds exactly the protocol's arms × tasks × trials for the batch's slices (ablations only on their own
    slice), each arm's budget and configuration, and the QA preparation minutes per slice.
- Register (`asmh/evals/trials.py:65`):
  - It is bound to the preregistration digest on its first line.
  - `start` refuses any trial outside the inventory and returns the start line's hash, the registration digest. An
    arm F project carries that digest in its fixed evaluation data (`evaluation.registration`, ws-a-cp14a 43f6e86),
    so the event log shows that registration came first.
  - `finish(execution=)` stores the evaluation service's signed `asmh-trial-execution/1`. No caller value is allowed
    beside it.
  - `seal` closes the register with an EVALUATION_SERVICE-signed `asmh-trial-register-head/1`. Nothing can be
    appended after the seal.
- `resolve_batch` (`results.py:241`):
  - It verifies every signature.
  - It requires the started trials to equal the inventory, with no open trial.
  - It cross-checks every arm F execution against the control plane's committed state through `trial_state`
    (`:361`): evaluation trial id, arm, registration and protocol; completion facts; the recorded model provenance of
    every run; the verification isolation; and the budget ledger's model spend.
- Tests:
  - `tests/dev/test_trial_results.py` (19 tests): inventory exactness, caller values refused, register head
    signed and final, committed-state cross-checks.
  - `tests/dev/test_trial_runtime.py`: `trial_state` on the whole loop on the real Pi runtime.
- Limitation: the evaluation service's own signing key is a synthetic test key until the owner provisions the
  evaluation account.

## N04: provenance from per-run evidence for every arm (RC7)
- Fix:
  - Every execution record must equal its arm's preregistered configuration: config digest, isolation class, model
    provenance and mandatory controls. This applies to arm F, every comparison arm and every ablation.
  - For arm F the isolation is read through D's `isolation_of` over the environment digest the signed evidence
    binds (D cp21 bf03ec0). The model provenance comes from C's `record:run_model` per run.
- Tests: `test_trial_results.py::test_every_arm_and_ablation_ran_its_preregistered_configuration` (4 cases) and
  `::test_arm_f_results_agree_with_the_committed_state_of_their_project` (7 cases).
- Limitation: real runs are CONTAINER_NOT_MICROVM until D7 (the Firecracker executor). A MICROVM arm configuration
  therefore cannot qualify yet, and nothing claims it.

## N05: costs recomputed (RC7)
- Fix: `resolve_batch` recomputes every ArmRecord:
  - budget from the preregistration;
  - model plus infrastructure spend from the executions;
  - human minutes by kind: per-trial approval review and fallback QA from the executions, owner audit minutes from
    the signed completion, and QA preparation from the preregistration (arm F).
  - `check_records_match` refuses a caller's ArmRecord that differs.
- Test: `test_trial_results.py::test_costs_are_recomputed_from_the_executions_audit_and_qa_preparation` (spend over
  the preregistered budget refuses the analysis).

## N06: operator acts durable before their effect (RC8)
- Fix:
  - `asmh/evals/operator.py:187` `submit_specs` and `:235` `register_manifests` write a PENDING record (with the
    intended outcome) before the external effect, and the final record after it.
  - `reconcile` (`:295`) finalises a PENDING act from committed state after a crash. `audit_sample` refuses a batch
    that still has PENDING acts.
  - No other operator act has an external effect outside the grant transaction.
- Tests: `test_integration_flow.py::test_a_crash_around_the_manifest_registration_never_drops_the_act_from_the_audit`
  and `::test_a_crash_around_the_spec_submit_never_drops_the_act_from_the_audit` (crash before and after the effect,
  memory and SQLite).

## A4/E09: composed recovery for deadlines, budgets, human waiting and external effects (RC9)
- Fix:
  - Deadlines: the conductor anchors the trial's wall limit on the project's first committed event, on the plane's
    clock (`asmh/evals/conductor.py:190`, `:198`), so a restart never extends it.
  - Budgets: recovery step 8 settles every reservation still RESERVED at restart at its reserved maximum
    (`asmh/core/budget.py:233` `settle_orphans`, `asmh/sched/recovery.py`; ws-a-cp14b 50cae34). Spend is never
    under-counted and headroom is never reserved forever.
- Tests (SQLite store; the process dies or stops, a fresh plane is composed on the same files and C02.7 runs):
  - `test_integration_flow.py::test_a_crash_after_the_merge_reaches_the_host_settles_by_reconciliation_never_a_second_merge`:
    Git moved the branch and the process died before the outcome was recorded. The intent is reconciled to
    CONFIRMED, there is one merge commit, and the trial ends DONE.
  - `::test_a_model_call_in_flight_at_a_crash_is_charged_at_its_reserved_maximum_after_restart`
  - `::test_a_pending_human_approval_survives_a_restart_and_is_answered_once`
  - `::test_a_restart_never_extends_the_trial_deadline`
  - `tests/dev/test_budget_ledger.py::test_a_reservation_left_open_by_a_crash_is_charged_at_its_maximum_on_recovery`
  - The earlier `::test_the_composed_trial_survives_a_restart_and_resumes_to_done` (4 stop points).

## Composed from the other workstreams
Each is byte-identical to its frozen ref. Details are in each owner's handoff.
- B cp28 80696fc (`phase1-ws-b-review-13.md`): P05, P07, P09, and D7 signer refusals.
- C cp14o c27ce12 (`phase1-ws-c-batch-20.md` cp14o): C1, C4, C5, P08.
- D cp21 bf03ec0 (`phase1-ws-d-batch-35.md`): N07, and the per-run executor identity used by N04.
- Shared test file: `tests/dev/test_verifier_qualification.py` (A-owned). The two tests that called the retired
  unsigned qualification API now assert the same rules on controller-signed results. They also add the not-VALID
  and unsigned refusals. Nothing was removed.

## Owner steps
These come only after a passing re-review, and the builder never holds these keys.
1. An OWNER_APPROVER SSH-Ed25519 key entry, and an EVALUATION_SERVICE key on the separate evaluation account.
2. Sign the trial preregistration of a batch.
3. After the batch, audit the sample and sign the audit completion.
4. Approve the protocol v3 digest, and sign the base bundle (Prateek as author, Neha co-signs).
