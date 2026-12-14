# Checkpoint 14 re-review: workstream A and EXIT corrections

Review: the owner's independent re-review of main e408590 (2026-12-14 02:24 UTC). Verdict: CHANGES REQUIRED, 8.1/10.
Plan: `/mnt/project-files/sdlc-harness/impl/phase1-review/checkpoint-14-corrections-plan.md`.

Root causes (grouped, each fixed as a class):
- RC10: result semantics did not follow the protocol (M01, M02, M03, QA preparation, slice qualification references).
- RC11: authenticated objects were not semantically closed (M04, M05).
- RC12: the audit population and disagreement scope (M06).
- RC13: trial limits lived in the process (M08, recovered vs provider spend).

Candidate: branch `phase1/ws-exit-integration`; commit, tree and exact-commit CI are in
`candidates/integration/checkpoint-2026-12-14-15.md`. Nothing here is self-accepted; every finding stays open until
the independent re-review closes it. Synthetic keys only (temporary directories). No owner, QA or policy key was used
or seen, and nothing was signed on the owner's behalf.

## M01: mandatory benchmark configuration from the protocol (RC10)
- Normative: protocol v3 governance (same mandatory controls in every arm, one model id per slice), E11 (qualified
  isolation is a microVM), ablations `configuration_difference` + `preserves_mandatory_controls`.
- Fix:
  - `asmh/evals/results.py:167` `mandatory_configuration_problems`: every arm has every mandatory control
    (`MANDATORY_CONTROLS`), model `PROVIDER`, a model id, one model id across the batch, isolation `MICROVM`, and
    `config_digest` = digest of its `settings`. Each F-minus arm's settings are exactly F's with the registered
    `configuration_difference` (and differ from F); isolation, model, model id and controls equal F's.
  - `verify_preregistration` (`:211`) refuses a preregistration below that minimum, whatever it declares.
  - `resolve_batch` (`:384`) re-checks every execution against the protocol minimum directly (controls, isolation,
    model, model id), not only against the arm configuration.
- Tests: `tests/dev/test_trial_results.py::test_the_preregistration_meets_the_protocols_mandatory_configuration_whatever_it_declares`
  (8 cases), `::test_an_execution_below_the_protocol_minimum_never_qualifies_even_if_it_matches_its_preregistration`,
  `::test_every_arm_and_ablation_ran_its_preregistered_configuration`.

## M02: environment comparability (RC10)
- Fix: the preregistration names the batch's one environment digest. Each execution keeps its own
  (`ResolvedBatch.executions[t].environment`). A trial in another environment is a problem (DESCRIPTIVE); an arm with
  more than one environment gets `INCOMPATIBLE:...` (`results.py:496`) and arms in different environments make
  `analyse` refuse ("not comparable"). No `MIXED` digest exists any more.
- Tests: `::test_one_arm_in_another_environment_is_refused_and_one_trial_is_never_qualified` (one arm elsewhere,
  one trial elsewhere, whole batch elsewhere).

## M03: binary primary endpoint from criterion-level grading (RC10)
- Fix:
  - No score is signed (`verify_execution`, `:285`, refuses one). The execution carries
    `grading = {grader, suite_digest, task, candidate, criteria: {id: PASS|FAIL}}`.
  - `asmh/evals/trials.py:46` `grading_result`: complete_product_success = 1 only when every criterion passed; the
    share passed is returned separately.
  - The preregistration freezes the grader and, per task, the hidden suite digest and the digest of its criterion ids.
    The resolver checks grader, suite, task and criterion set; for F and F-minus the graded candidate must be the
    project's verified product (`trial_state.candidate`, D's record:verified_baseline).
  - `analyse` reports `criterion_coverage` per arm as DESCRIPTIVE (`asmh/evals/protocol.py:590`).
- Tests: `::test_the_primary_endpoint_is_binary_complete_product_success_from_criterion_grading` (0.75 vs 0.5 coverage
  is not BETTER), `::test_grading_binds_the_frozen_grader_suite_task_and_criteria`,
  `::test_a_signed_score_or_a_grading_without_candidate_is_refused`. The old 0.9 vs 0.5 fractional fixtures are gone.

## M04: signed register replay (RC11)
- Fix: `TrialRegister` has one rule set for writes and replay: `_check` (`trials.py:119`) then `_apply` (`:180`).
  `load` (`:211`) checks the chain, then `_check`s every line against the state before it: bind only first and only
  to the expected preregistration, start only for an inventory trial (never twice, never a second trial in a slot),
  finish only for an open trial with an execution naming this batch, trial and the start line's hash, the seal only
  over the current head with no open trial, nothing after the seal. The registration digest is restored from the
  start line's hash. The resolver verifies the signed head against the rebuilt chain.
- Tests: `::test_a_signed_register_saved_and_reloaded_resolves_to_the_same_batch` (save, reload, resolve: same
  digest, ACCEPTANCE), `::test_a_rewritten_register_that_breaks_a_write_rule_is_refused_at_load` (6 re-chained
  attacks: duplicate start, line after seal, out-of-inventory start, foreign execution, second finish, another
  preregistration).

## M05: resolved result integrity and the committed-state path (RC11)
- Fix:
  - `ResolvedBatch` (`results.py:337`) holds FrozenDict/tuple snapshots (records in a read-only mapping of frozen
    `ArmRecord`s) and a digest of its whole content; `verified` recomputes it, so `analyse` refuses a copy changed
    after resolution.
  - `resolve_batch(..., plane=)` takes the composed control plane and reads committed state itself through
    `trial_state` (`:563`); no caller-supplied state callable exists. A missing plane is refused.
  - The completion facts must be exactly `COMPLETION_FACTS`; a partial set is never DONE.
- Tests: `::test_acceptance_comes_only_from_a_resolved_batch` (mutation refused, forged copy refused),
  `::test_arm_f_results_agree_with_the_committed_state_of_their_project` (13 cases incl. incomplete facts).
  `tests/dev/test_trial_runtime.py` reads `trial_state` from a real composed plane.

## M06: audit completeness and scope (RC12)
- Fix:
  - `asmh/evals/operator.py:435` `decision_population` reads the event history of `record:operator_decision` in the
    batch's F AND F-minus projects: every committed version recording an effective act, not only the latest
    projection. A record whose latest version is PENDING still refuses the sample (N06).
  - `audit_clearance(..., trials=)` (`:612`): a material disagreement must name trials of this batch including the
    trial of the decision's own project; an empty, unknown or incomplete scope blocks every trial (`:652`).
  - A resolution binds the disagreement's decision version and the evidence digest (signed execution record) of every
    affected trial; changed evidence keeps the block (`:672`).
  - `tools/reviewer_cli.py audit-resolution` now takes the owner's signed completion (decision, version, trials, note
    come from it) and an evidence file from the resolved batch.
- Tests: `test_trial_results.py::test_the_audit_population_is_the_decision_history_of_f_and_f_minus_projects`,
  `::test_a_material_disagreement_without_a_valid_trial_scope_blocks_every_trial` (3 cases),
  `::test_a_resolution_binds_the_decision_version_and_the_affected_evidence`,
  `test_integration_flow.py::test_a_material_disagreement_blocks_until_a_signed_resolution_names_it`,
  `test_owner_signing_cli.py::test_the_owner_signs_an_audit_resolution_that_clears_exactly_its_disagreement`.

## M08: durable trial limits; recovered vs provider spend (RC13)
- Fix:
  - `asmh/evals/conductor.py:229` a registered trial (its evaluation data names its register start line) keeps
    `record:trial_limits` keyed by the project: limits, started_at, cumulative rounds and human wait, outcome and
    completed_at. A restarted conductor continues the counts; other limits are refused; a final outcome is never
    re-run; a verified increment committed after the wall limit is WALL_LIMIT (`:270`).
  - Executions carry `usage.recovered_usd` beside `model_usd` (provider-settled). `trial_state` splits the budget
    ledger into provider spend and the reservations recovery settled at their maximum; both are cross-checked and
    charged, and reported apart. F and F-minus results need the limits record with a matching outcome.
- Tests: `test_integration_flow.py::test_a_registered_trial_keeps_its_limits_and_counts_in_committed_state`,
  `test_trial_results.py::test_costs_are_recomputed_from_the_executions_audit_and_qa_preparation`, cross-check cases.

## QA preparation amortisation (protocol v3)
- Fix: `trials.py:348` `qa_preparation_shares`: a slice's minutes are divided evenly over that slice's F and F-minus
  trials; each arm carries its trials' share (resolver and the register's own accounting). `QA_PREPARATION_METHOD`
  states it in every report.
- Tests: `test_trial_results.py::test_costs_are_recomputed_from_the_executions_audit_and_qa_preparation`,
  `test_vertical_slice_protocol.py::test_human_cost_is_accounted_by_kind_and_qa_preparation_amortised`.

## Slice qualification evidence references
- Fix: `protocol.py:344` `verify_slice_qualification(record, trust, evidence_of)` resolves every item's evidence ref
  (`:322`): it must be the digest of an `asmh-qualification-evidence/1` record signed by an ACTIVE EVALUATION_SERVICE
  key naming the same item, slice, protocol digest and result, with a source (CI_RUN, KVM_RUN, REPORT).
  `qualification_problems` (`:367`) treats an unresolved item as not qualified.
- Test: `test_vertical_slice_protocol.py::test_slice_qualification_evidence_must_resolve_to_a_signed_record_for_that_item`
  (URL, unknown digest, other item, other slice, FAIL record, owner key, no source, other protocol, no store).

## Composition of the other workstreams' corrections
- B cp29 `1ca9965` (M07/P07 admission-to-installer end to end, D7 mTLS signer endpoint): no composition change asked.
- C cp14p `f4b9311` (C4 complete protected-input inventory, C1 composed qualification required, P08 unoffered tools
  never run): the Pi trial harness passes `qa_reference_of`/`grader_material_of` (it holds no hidden grader material)
  and `require_qualification=False` (it is not the conformance test; `test_pi_composed_qualification.py` is).
- D cp22 `72c2393` + cp22b `28dc3cc` (D7 Firecracker verification executor): `ControlPlane.verification_executor`
  (`asmh/sched/composition.py:798`) composes D's helper (microVM when configured, never downgraded;
  `require_microvm=True` for a qualified arm-F trial). Workflow `.github/workflows/kvm-verify-executor.yml`
  (governance 4d3dc4b) runs D's in-guest selftest and the qualification suite on the KVM runner.
- Test: `test_integration_flow.py::test_the_plane_composes_the_verification_executor_and_never_downgrades_a_microvm`.

## Limits (explicit, not claimed done)
- No microVM execution evidence yet: the KVM workflow must run on the owner's runner (D7, S1.9.7 stays IMPLEMENTED).
- Held-out (Z6) verifier qualification and signer/KMS on KVM remain open; protected held-out material is the owner's.
- R1-R3 and S1.15.2 remain open until actual execution. No trial has run under protocol v3.
- Base bundle and protocol v3 remain unsigned; this candidate asks only for the re-review.

## Owner steps (only after a passing re-review)
OWNER_APPROVER, EVALUATION_SERVICE and QA keys on owner-controlled machines; sign the trial preregistration, audit
completions and resolutions (tools/reviewer_cli.py), the protocol v3 digest and the base bundle (Prateek author,
Neha co-sign).
