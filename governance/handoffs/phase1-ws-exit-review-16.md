# Phase 1 WS-A / EXIT handoff: checkpoint 16 re-review corrections (checkpoint 17)

Builder evidence for the next independent review. Nothing here closes a finding or accepts a story: every finding below
is **correction submitted**, for the reviewer to decide. No owner, QA or reviewer signature was generated; all keys in
tests are synthetic. Phase 1 is not claimed complete.

- Reviewed candidate: main `af97e7a` (checkpoint 16, PR 51). Verdict CHANGES REQUIRED, 8.7/10.
- Correction candidate: `phase1/ws-exit-integration` at the checkpoint 17 PR head (commit, tree and exact-commit CI and
  KVM runs are in the checkpoint report `candidates/integration/checkpoint-2026-12-14-17.md`).
- Composed refs (plan rule 7, byte-identical): D `phase1/ws-d-cp24d` e20a546 (CP16-01 producer side, CP16-04 merge
  boundary, CP16-05 typed records), C `phase1/ws-c-cp14v` 00763e2 (CP16-06), A core `phase1/ws-a-cp16` 13f0d63,
  governance `governance/phase1-controls` (qualify-slice and real-model-trial workflows, budget, phase plan), B
  `phase1/ws-b-cp33` 944355a (CP16-04, CP16-05; B's handoff `phase1-ws-b-review-16.md`).
- Owner-, B-, C- and D-owned registers: `phase1-ws-b-review-16.md`, `phase1-ws-c-batch-21.md`,
  `phase1-ws-d-batch-42.md`, `phase1-ws-d-batch-43.md`.

## Section 8 register (A / EXIT findings)

### CP15-04 (P1): scaling-arm spend tolerance compounded

| Field | Content |
|---|---|
| Root cause | The tolerance was applied to the arm's allocation, and the allocation was itself checked against F within the tolerance, so the bounds compounded ((1 ± t)²). |
| Normative reference | Owner decision 2026-12-14 04:41 UTC (CP15-04 card); protocol v3 `budget`; FR-EV-04. |
| Implementation | `asmh/evals/protocol.py` `spend_bounds_for` (:821), `_spend_problems` (:830); `evals/protocols/vertical-slice-protocol.yaml` `budget.spend_bounds` (protocol data, so the digest carries the rule); `asmh/evals/results.py` passes estimated recovered spend to `ArmRecord.estimated_usd`. |
| Production call path | `analyse` → `check_records_match` / `_spend_problems` for every arm of a resolved batch (`resolve_batch`). |
| Positive tests | `test_spend_at_the_edges_of_f_passes`; `test_the_spend_rule_is_protocol_data_so_the_digest_carries_it`. |
| Negative tests | `test_spend_tolerance_is_measured_against_f_and_never_compounded` (D, A, B cases). |
| Original defect shown | The three negative cases fail on af97e7a (run on that tree: 3 failed, 2 passed). |
| Recovery tests | n/a (pure function of signed records). |
| Limitations | Estimated (recovered) spend never counts toward the scaling floor; a real batch has not run. |
| Disposition | Correction submitted. |

### CP15-05 (P1): completion snapshot not the one persisted with DONE

| Field | Content |
|---|---|
| Root cause | DONE was decided on one reading of the completion facts and persisted with a later, separate reading of time and event. |
| Normative reference | FR-EV-04, M08 (durable limits), checkpoint 15 review CP15-05. |
| Implementation | `asmh/evals/conductor.py` `completion_snapshot` (:408), `snapshot_within_limits` (:425), `_end` (:436) with `then=_nothing_after` (:78) in the same transaction; `asmh/core/transitions.py` `ReadView.event_subjects_since` (ws-a-cp16); `asmh/evals/results.py` `_snapshot_consistent` (:764). |
| Production call path | `Conductor.run` → `completion_snapshot` → `_end(rec, snap)` → `engine.put_record(..., then=)`; resolver `_cross_check`. |
| Positive tests | `test_done_persists_the_one_completion_snapshot_it_validated`; `test_completion_at_the_deadline_counts_and_one_moment_later_does_not`. |
| Negative tests | `test_mandatory_facts_invalidated_after_the_snapshot_never_become_done`; the 4 snapshot edit cases in `test_trial_results.py`. |
| Recovery tests | `test_a_crash_while_persisting_done_leaves_nothing_and_a_restart_keeps_the_outcome`; `test_round_and_wait_commencement_is_committed_before_the_work`. |
| Original defect shown | Not run as a separate before/after probe (the tests use the new snapshot API). |
| Disposition | Correction submitted. |

### CP16-01 (P0): historical verification isolation (EXIT resolver side)

| Field | Content |
|---|---|
| Root cause | The resolver read verification isolation from the CURRENT task projections (job + observation set), so a re-verification replaced the only record of an earlier execution. |
| Normative reference | NFR-SE-01, FR-VR-16, FR-EV-17, S1.9.7, S1.15.2. |
| Implementation | D: immutable `record:verification_attempt` (`asmh/verify/attempts.py`, cp24). EXIT: `asmh/evals/results.py` `verification_history` (:894), `_attempt_isolation` (:861), `trial_state` uses it; `execution_body(verification_history=)` binds its digest; `_cross_check` refuses a mismatch. |
| Production call path | `resolve_batch` → `_cross_check` → `trial_state` → `verification_history` (event log via `attempts_of`, B's `EvidenceStore.all_evidence`, current jobs via `job_attempt_problems`). |
| Positive tests | `test_an_attempt_that_never_executed_is_listed_but_carries_no_execution`; `test_trial_runtime` (real plane, every attempt resolved). |
| Negative tests | `tests/dev/test_verification_history.py`: container then MICROVM, missing historical evidence, forged executor identity / foreign writer, stale observation set, duplicate or wrongly associated attempts, unclaimed evidence; `test_the_signed_execution_binds_the_complete_verification_history`. |
| Original defect shown | `test_an_earlier_container_verification_never_disappears_behind_a_later_microvm_one` first runs the af97e7a code path (`_verification_isolation` on the current job, unchanged) and shows it reports MICROVM for the project; the history reports the container attempt. |
| Recovery tests | `test_verification_retries_after_a_restart_keep_the_interrupted_attempt` (STARTED → recovered ABORTED with no executor stays UNAUTHENTICATED after a successful retry). |
| Limitations | An attempt ABORTED without an executor identity is fail-closed UNAUTHENTICATED, so a crash during verification makes that trial descriptive; no production execution-record producer exists yet (see inventory). |
| Disposition | Correction submitted. |

### CP16-02 (P0): item-specific qualification evidence

| Field | Content |
|---|---|
| Root cause | Any green KVM run of the candidate counted as evidence for every qualification item; nothing observed the item's own property. |
| Normative reference | FR-EV-17, CP15-03, protocol v3 `qualification`. |
| Implementation | `asmh/evals/protocol.py` `QUALIFICATION_PREDICATES` (`_environment_equivalence` :426, `_frozen_hidden_variants` :439, `_ablation_control_equivalence` :458), `qualification_report_verdict` (:479), `qualification_evidence_from_report` (:538), `_source_consistent` (:574, re-runs the predicate on the stored report), `qualification_producer_problems` (:220); `tools/qualify_slice.py` (producer); `.github/workflows/qualify-slice.yml`; `tools/reviewer_cli.py qualification-evidence`. |
| Production call path | `qualify-slice.yml` (KVM runner) → `tools/qualify_slice.py` report artifact → evaluation service `reviewer_cli qualification-evidence` (artifact digest checked) → `verify_slice_qualification(..., protocol=)` → `run_authorised`. |
| Positive tests | `tests/dev/test_qualify_slice.py` (4); `test_owner_signing_cli.py` producer-report tests. |
| Negative tests | `test_qualification_evidence_comes_only_from_the_items_own_producer_report`; `test_each_items_predicate_fails_when_its_property_was_not_observed` (9); `test_hidden_variants_cannot_qualify_until_their_frozen_digest_is_registered`; `test_resolution_reruns_the_predicate_on_the_stored_report` (incl. key revocation). |
| Original defect shown | Not run as a before/after probe: `qualification_evidence_from_run` (the defect) was removed. |
| Limitations | The producer has not run on a real slice; SLICE-1 hidden variants are `TO_FREEZE` (owner-held Z6 material); SLICE-2/3 have no producers in phase 1, so they cannot qualify. |
| Disposition | Correction submitted. |

### CP16-03 (P1): authority before qualified execution

| Field | Content |
|---|---|
| Root cause | Authority (owner approval, qualification, key status) was checked only at analysis time; a trial could start and spend after a key was revoked. |
| Normative reference | FR-EV-17, CR-0012 conditions, CP15-03. |
| Implementation | `asmh/evals/results.py` `TrialAuthorization` (:285, sealed), `_authorization_problems` (:333), `authorize_qualified_trial` (:376), `TrialAuthorization.recheck`; `asmh/evals/trials.py` `TrialRegister.start(authorization=)` (:248, carried on the sealed start line, checked on replay); `asmh/evals/conductor.py` `_authorize` (:286), `authority_problems` (:274), `AUTHORITY_WITHDRAWN`; resolver `_start_authorization_problems`, `record:trial_authorization` cross-check. |
| Production call path | Evaluation runner: `authorize_qualified_trial` → `TrialRegister.start` → project created with the start-line digest → `Conductor(authorization=, authority=lambda: a.recheck(protocol, current_register))` → `record:trial_authorization` before round 1, recheck before every round and before DONE. |
| Positive tests | `test_trial_results.World` (every trial authorised); plane-level M08 tests run under an authorization. |
| Negative tests | `test_a_key_revoked_after_qualification_refuses_the_trial_before_any_model_spend` (owner key and service key: no launcher call, nothing committed); `test_a_registered_trial_without_its_authorization_never_starts`; `test_a_superseded_protocol_is_refused_before_the_trial_and_at_every_recheck`; `test_a_trial_on_another_candidate_or_environment_than_qualified_is_never_authorised`; `test_the_resolver_requires_the_authorization_each_trial_started_under`. |
| Original defect shown | `candidates/review-16/exit_defect_probes.py`: on af97e7a a registered trial with no authorization reaches the launcher (`exit-probes-af97e7a.json`: DEFECT_PRESENT, 1 launcher call); on this candidate it is refused before any round (`exit-probes-cp17.json`). |
| Recovery tests | `test_authority_withdrawn_during_a_trial_ends_it_and_it_is_never_a_result` (restart keeps AUTHORITY_WITHDRAWN). |
| Limitations | The plane-level tests in `test_integration_flow.py` use a sealed authorization stand-in (`trial_authority`, test-only, documented); the authority itself is tested against real signed records in `test_trial_results.py`. |
| Disposition | Correction submitted. |

### CP16-06 (P1): protected-input declaration from authenticated records (EXIT side)

| Field | Content |
|---|---|
| Root cause | The conductor declared whatever material its caller passed (`protected_inputs=lambda pid: (qa, grader)`). |
| Normative reference | FR-VR-04, SR-15, CR-0012 amendment 3, LLD C12.1. |
| Implementation | C: `asmh/context/protected_inputs.py` (cp14v). EXIT: `asmh/evals/conductor.py` `protected_sources` and `_declare_protected_inputs` (:322) call `declare_protected_inputs_from_records`; the declaration digest goes into `record:trial_authorization`; `trial_state` reports the declaration and `context_scan_problems`; `_cross_check` refuses a missing, format-1, unnamed or unbound declaration. |
| Production call path | `Conductor.run` → `_declare_protected_inputs` → `_authorize`; resolver `_cross_check`. |
| Positive tests | `test_the_conductor_declares_from_authenticated_records_before_any_work`. |
| Negative tests | `test_the_conductor_never_takes_caller_supplied_material`; `test_the_conductor_refuses_unauthenticated_or_substituted_material`; `test_a_trial_without_its_authenticated_protected_input_declaration_never_qualifies` (4 cases). |
| Original defect shown | `exit_defect_probes.py`: on af97e7a the conductor records a declaration of arbitrary caller material (DEFECT_PRESENT); here the parameter no longer exists. |
| Recovery tests | `test_the_declaration_is_frozen_once_the_trial_authorization_is_committed`; a restart with the same records adds no version. |
| Limitations | A registered trial composed without `protected_sources` still runs; it can only be DESCRIPTIVE (the resolver refuses it). |
| Disposition | Correction submitted. |

### New from the section 7 sweep

| ID | Class | Finding | Correction | Tests |
|---|---|---|---|---|
| SW-A-01 | 1, 3 | `trial_state` read a run's model provenance from the latest `record:run_model` projection, whoever wrote it. | Only the runtime adapter's single record counts; another writer or a second version is UNAUTHENTICATED. | `test_trial_runtime` (forged second version). |
| SW-A-02 | 1, 3 | `trial_state` read `record:trial_limits` without checking its writer. | Only the trial runner's own record is read; otherwise no limits (the cross-check then refuses). | `test_trial_runtime` (forged limits). |

### B's CP16-04 and CP16-05 on A's plane (composition only; the findings are B's)

| Item | Composition | Tests |
|---|---|---|
| CP16-04 merge boundary | `ControlPlane.dependency_check_of(pid)` is D's `merge_checks(dependency_check_of=)` port: the merge_check of the project's composed dependency controller, or None (D then refuses the tree, fail closed). The composed dependency path uses the registry's own source-bound `PypiRegistry` (B's `Registry.pypi`). | `test_dependency_composed.py::test_the_planes_merge_boundary_port_rechecks_the_exact_tree_and_fails_closed_without_a_controller` |
| CP16-05 signing keys (CR-0015) | T12 on the plane with B's `ProjectSigningService` and a project-bound verifier (`require_project_keys`, as `asmh.thread.api.project_evidence_path` composes it). | `test_project_signed_evidence_composed.py` (own project key: T12; per-identity key bound to no project and another project's key: never T12) |

D's verifier build environment (`VerifierService(dependencies=)`, cp24c) takes the project's `dependency_controller(pid).install`; the trial flow composes it without (its candidates declare no dependencies, so nothing changes).

Limitation: the composed trial flow (`test_integration_flow.trial`) composes `merge_checks` without a dependency controller (its product trees declare no dependencies) and signs evidence with per-identity synthetic keys. The production signing path is `project_evidence_path`; a deployment entry point that builds it from the signer zone is not yet in the repository.

## Section 7 sweep (A core, A sched, EXIT)

1. Caller data as authority: SW-A-01, SW-A-02 fixed; the conductor's `provenance` labels and `progress_sources` are descriptive only (the resolver never reads them); `resolve_batch(resolutions=)` are signed audit resolutions checked by `audit_clearance`.
2. Current projections instead of history: verification (CP16-01) fixed; agent-run isolation already read from the event log; model provenance and limits now checked across versions. Remaining: `verified_baseline` is read from current projections (D's records are append-only by id, so no replacement path was found).
3. Mutable authenticated records: authorization and seal objects are sealed snapshots; `TrialAuthorization` digests are recomputed by the register and resolver.
4. Signature without semantics: execution, head, preregistration and qualification records are checked for their semantic bindings (trial, registration, protocol, candidate, environment, report predicate).
5. Missing context as ALLOW: `authority_problems` is empty only for unregistered projects, which can never qualify; a registered project without an authority recheck is refused.
6. Alternate paths: an unbound `TrialRegister` starts without authorization but can never be resolved (bound registers only); the conductor is the only trial driver.
7. Crash windows: declaration → authorization → limits are each idempotent on restart; DONE is written with an in-transaction check; verification attempts are aborted on recovery.
8. Declared vs observed: isolation from the attempt history and B's isolation records; model provenance from the adapter's record; qualification from producer observations.
9. Test material in qualified paths: scripted models record TEST_DOUBLE (refused); `trial_authority` in `test_integration_flow.py` is test-only. The module-private `_SEALED` seal can be imported by any Python caller; the seal is integrity against accidental mutation, not a security boundary (same as CP15-02, closed).
10. Traceability: S1.15.1 ledger entry updated (86 acceptance tests, stale names removed); S1.15.2 and S1.17.9 remain NOT_STARTED.

## Inventory against HLD/LLD/SRS (EXIT scope)

- Not yet built: the evaluation service's execution-record producer (signs `execution_body` from `trial_state`, including the verification history digest). Only tests construct execution records today.
- Not yet exercised: `qualify-slice.yml` on a real slice; the end-to-end evaluation runner (authorize → register → conductor → execution record → seal) outside tests.
- Owner-held: SLICE-1 hidden variant digest (Z6), protocol v3 digest approval (now sha256:b9502c39…), base bundle signing (B), QA key ceremony.
- Phase-deferred: S1.15.2 (full-budget remeasurement), S1.17.9 (enterprise web-app slice).
