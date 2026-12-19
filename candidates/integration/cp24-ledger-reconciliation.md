# cp24 ledger reconciliation (builder y1, worktree /tmp/w24-y1, base fd58a89)

Files: `ledger-cp24.json` (full ledger), `ledger-cp24.patch` (unified diff, `git apply` checked against fd58a89).
Placeholders the integrator fills after the exact-head CI: `<<CP24_HEAD>>`, `<<CP24_CI>>`. Every candidate I replaced
keeps the old one under `candidate.previous`. Open items carry `cp24: {verdict, waits_on, why}`. No status set to
ACCEPTED; `independent_review` untouched. governance/ not committed.

Count preview (ledger copied into the worktree, register + checklist regenerated, placeholders count as a CI run):
requirements DONE 85 -> 112, PARTIAL 67 -> 40, MISSING 0; MC=Yes DONE 43 -> 64. Register classes:
CANDIDATE_READY 82 -> 91, UNVERIFIED 14 -> 2, INCOMPLETE 9 -> 8, BLOCKED_ON_OWNER 0 -> 1, IMPLEMENTED_CONNECTED 0 -> 1,
IMPLEMENTED_NOT_COMPOSED 0 -> 2; OPEN_INTEGRATION 26 -> 15.

Tests run (all pass, `ASMH_REQUIRE_GRADER=1`, /tmp/cp7/.venv): 254 passed in 4 batches (89 + 72 + 51 + 42), incl.
every node id newly cited in the ledger.

## Items and holds

| Story | Item | Verdict | Test (node id) | Waits on |
|---|---|---|---|---|
| S1.2.5 | B: approval/waiver dependency_new_version branch with real binds | EXERCISED | test_at_recovery_cancel.py::test_at_fr_sm_07_a_requirement_version_change_stales_exactly_the_approvals_bound_to_it_with_real_binds[memory,sqlite] (waivers have no phase 1 production path: test_integration_flow.py::test_production_composition_takes_no_stand_ins_and_never_enables_waivers) | - |
| S1.4.1 | CP18-03 observed_controls in the production runner over real records | EXERCISED | test_at_observed_controls_composed.py::test_at_fr_pol_01_signed_controls_are_observed_from_the_trials_own_real_run_records, ::test_a_control_not_observed_in_the_runs_records_is_not_signed | - |
| S1.4.2 | CP18 s10 CI bundle-digest step never executed | EXERCISED | test_at_bundle_digest_ci.py::test_at_fr_pol_04_the_ci_bundle_digest_step_runs_and_passes_on_this_branch, ::test_at_fr_pol_09_an_altered_bundle_fails_the_ci_step; step itself runs in cp24 CI (integrator: check its log) | - |
| S1.4.4 | role-sandbox run_api cells without composed run handlers (503) | OPEN | tools/role_sandbox.py NOT_EXERCISED still true | CODE (B: RunEndpoints in the probe API) + KVM (re-run kvm-role-sandbox after a973591) |
| S1.5.2 | egress proxy not composed in the plane | OPEN | none (EgressProxy only re-exported) | KVM (role-sandbox proxy cells) + CR (phase 1 VMs have no network; plane-composed proxy is a scope decision) |
| S1.5.5 | no runtime admits tool definitions by digest at load | EXERCISED (stale) | test_at_tool_admission_composed.py::test_at_nfr_se_04_a_run_offered_an_unadmitted_tool_never_starts, ::test_at_nfr_se_04_the_packaged_registry_admits_exactly_the_offered_definitions_at_load | - |
| S1.9.1 | SystemVerification as conductor worker, P12/P11 | EXERCISED | test_at_verify_compose.py::test_at_fr_vr_07_each_task_shows_its_affected_set_run_and_the_release_scope_its_full_suite_run[sqlite]; test_cp21_system_failure_route.py::test_a_repairable_system_failure_is_routed_to_p11_once_by_the_control_plane; test_verification_plane.py::test_the_plane_composes_every_component_on_the_real_control_plane | story stays IMPLEMENTED: FR-VR-05, FR-VR-14 held OWNER |
| S1.9.3 | real-model run: T13 -> T14 -> next context shows the report | EXERCISED (composed, $0 scripted model) | test_at_verify_compose.py::test_s1_9_3_a_failing_builder_candidate_is_reported_retried_and_its_next_run_context_shows_the_report | a paid real-model replay is OWNER, optional |
| S1.9.5 | (item already exercised) | blocked_on OWNER set | FR-SM-04 tests test_at_recovery_cancel.py::test_at_fr_sm_04_* added | OWNER (human labels of real failures, FR-VR-08 threshold) |
| S1.9.8 | HeldEvidence from B's EvidenceStore | OPEN | none: no per-project RubricScorer over StoreHeldEvidence | CODE (A+D) |
| S1.9.8 | rubric_score.submit routing; API human_review_decide | OPEN | proposal_pipeline passes no scorer_of/judge_job_of; no route | CODE (A/C) + OWNER (derivation_scope items) + CR (release-bound gate clause) |
| S1.9.9 | Z6 held-out verifier suite | OPEN | - | OWNER |
| S1.10.2 | builder hold (evidence currency at release gate) | OPEN, hold carried into the ledger (status unchanged) | test_cp22d_env_currency.py, test_cp23_fix_verify.py cover task/merge/system gates | CR + PHASE (release gate phase 4; auto re-verification later CR) |
| S1.11.3 | B: binds digest in asmh/gates/approvals.py | EXERCISED (stale) | test_at_gate_binds_composed.py::test_the_gates_check_the_planes_approvals_with_bs_one_canonical_binds_digest | - (FR-GT-05 stays held CODE: evidence-id bindings in D's protected store) |
| S1.12.3 | memory retrieval into context bundles | EXERCISED | test_at_project_memory_context.py::test_at_fr_kn_01_project_memory_reaches_runs_only_through_the_context_builder_of_its_own_project, ::test_retrieval_trusts_no_record_on_its_word | - |
| S1.13.1 | production runner composes no ProtectedStore/Kms | OPEN | composed-plane proofs pass (test_at_data_protection_composed.py, test_data_lifecycle_composed.py); no production root calls ControlPlane.compose_data_protection | CODE (A) + OWNER (encrypted volume, KMS custodian) + CR (external anchor) |
| S1.13.1 | builder hold (reopen) | OPEN, carried into ledger: status CANDIDATE_READY -> IN_PROGRESS; TLS clause now proven (::test_at_nfr_pr_04_*) | as above | CODE + OWNER + CR |
| S1.13.2 | holds/proofs in production; TLS probe on composed API | OPEN (TLS half done) | test_at_data_protection_composed.py::test_at_nfr_pr_02_03_*, ::test_at_nfr_pr_04_* | CODE (A production root) + OWNER |
| S1.13.4 | production runner registers no backup job/drill | OPEN | test_restore_drill_composed.py (plane) | CODE (A) + OWNER (custodian, lost-KMS recovery) |
| S1.13.4 | builder hold (reopen) | OPEN, carried: CANDIDATE_READY -> IN_PROGRESS | - | CODE + OWNER |
| S1.14.3 | harness release records not composed | OPEN | test_harness_release.py (component) | PHASE (release phase 4) or owner scope CR |
| S1.17.1 | SourceProvenanceLog before moving a protected branch; guarded_update | EXERCISED (stale) | test_at_merge_composed.py::test_at_fr_tg_12_h08n_cases_then_merge_positive_on_the_composed_plane | - |
| S1.17.1 | C02.9 proposal_committers in proposal_pipeline | EXERCISED for merge.request / protected_test.submit | same + test_run39_launched_test_review.py::test_a_launched_test_is_requested_granted_and_bound_end_to_end (rubric ports = S1.9.8's open item) | - |
| S1.17.3 | ModelInventory not composed | EXERCISED | test_at_model_inventory_composed.py::test_at_fr_pol_12_the_plane_composes_the_inventory_gate_into_every_model_gateway, ::test_the_inventory_gate_trusts_only_the_planes_own_records; test_at_audit_product.py::test_at_fr_pol_12_the_planes_model_gateway_refuses_uninventoried_models_and_requalifies_on_model_change | - |
| S1.17.4 | SECURITY gate with with_threat_model_items | EXERCISED | test_at_audit_product.py::test_at_fr_vr_28_derived_security_obligations_are_items_of_the_composed_security_gate[sqlite] | - |
| S1.17.4 | threat-model submission/review through API/CLI | OPEN | no K4 operation exists (05-contracts) | CR (K4 operation) then CODE (C) |
| S1.17.5 | RiskRegister / SupplierRegister / ConfigurationBaselines | OPEN (partly composed: supplier register in gateways, risk register in the test plan) | test_at_audit_product.py::test_at_fr_pol_12_* (POL-13), test_at_verify_compose.py::test_at_fr_vr_29_* | CR (risk gate item, FR-POL-13 held) + CODE (ConfigurationBaselines composed nowhere) |
| S1.17.6 | risks from RiskRegister | EXERCISED | test_at_verify_compose.py::test_at_fr_vr_29_missing_e2e_environment_fails_the_web_saas_release_scope_run_never_skipped, ::test_fr_vr_29_plan_inputs_trust_anchors | - |
| S1.17.6 | NFRs from asmh.req | EXERCISED | same | - |
| S1.17.6 | profile gate items in gate.evaluate; runner environments | OPEN (environments half done) | same | CR (cp23-CR-DRAFT-D-release-bound-gate-items) |
| S1.17.7 | builder hold (reopen) | OPEN, carried: CANDIDATE_READY -> IN_PROGRESS | - | OWNER (signed REQUIREMENT_REVIEW) + CR (K4 ops CR-DRAFT-F-runtime-02) |
| S1.18.1 | QA pre-attestation signed | OPEN | governance/reviewers/qa-signers.json has no entry; no production root passes qa_signers | OWNER (QA key ceremony) then CODE (A) |
| S1.18.3 | browser image CI step; default browser_image composed | EXERCISED | test_product_loop.py::test_requirements_view_and_environment_come_from_committed_records; test_at_audit_product.py::test_at_fr_vr_33_apv02_to_06_caught_by_journeys_and_by_exploration, ::test_at_fr_vr_35_runtime_evidence_is_bound_and_anything_else_is_not_current | - |
| S1.18.4 | ProductValidation per plane, PASS session bound into MERGE | OPEN | composed in plane.py; rules proven on the integration controller (test_at_audit_product.py::test_at_fr_vr_37_k04_*) but no ControlPlane trial asserts the binding | CODE (composed test) |
| S1.18.4 | CR-0017 part 2 HumanJudgedReview | EXERCISED | test_judged_review_human.py::test_without_a_human_decision_the_check_is_unverifiable_and_one_review_is_requested, ::test_a_human_reviewer_decides_pass_and_fail_bound_to_the_exact_snapshot, ::test_a_qa_human_without_bs_reviewer_role_is_refused_by_b | - |
| S1.18.4 | CR-0017 part 1 real-model cli journey | OPEN | component: test_dev_qa_standin_cr0017.py | OWNER (paid real-model run); FR-VR-37 held CR |

## Story-level changes

| Story | Change | Basis |
|---|---|---|
| S1.7.1, S1.7.3, S1.7.5, S1.16.9 | IMPLEMENTED -> CANDIDATE_READY, scope INTEGRATED, candidate cp24 | AT-FR-RQ-01/02/07, -06, -10, -11 proven on the composed plane (test_at_req_verify.py, test_requirements_composed.py, test_at_gates_api.py) |
| S1.9.2 | IMPLEMENTED -> CANDIDATE_READY, INTEGRATED | items exercised; AT-FR-VR-02/04/06/12 |
| S1.9.7 | IMPLEMENTED -> CANDIDATE_READY, INTEGRATED | item exercised (KVM + plane executor); AT-FR-VR-16 |
| S1.17.1 | IMPLEMENTED -> CANDIDATE_READY, INTEGRATED | all items exercised; AT-FR-TG-12 |
| S1.18.2 | IMPLEMENTED -> CANDIDATE_READY, scope COMPONENT | KVM item exercised; AT-FR-VR-39 on the real product sandbox |
| S1.18.3 | IMPLEMENTED -> CANDIDATE_READY, scope COMPONENT | item exercised; AT-FR-VR-33/35 on the real product |
| S1.2.5, S1.4.1, S1.4.2, S1.5.5, S1.9.3, S1.11.3, S1.12.3, S1.17.3 | items closed, scope INTEGRATED, candidate cp24 | see table above |
| S1.9.1 | item closed, INTEGRATED, candidate cp24; stays IMPLEMENTED | FR-VR-05/14 owner-held |
| S1.18.1, S1.18.4, S1.17.4, S1.17.6 | candidate cp24, tests added; items still open | see table |
| S1.9.5 | blocked_on OWNER | only owner work remains |
| S1.13.1, S1.13.4, S1.17.7 | builder holds carried in: status -> IN_PROGRESS | holds' own ledger_edit |
| S1.10.2 | builder hold carried in as an open item | hold's ledger_edit |
| S1.16.3, S1.17.13, S1.17.14, S1.9.6 | unchanged (cp24_note) | no composed test (S1.16.3: builder test gap; S1.17.13: judges phase 4; S1.17.14: static register AT; S1.9.6: phase 4) |

Integrator: once this ledger lands, remove the four holds from candidates/integration/traceability-holds.json (the
ledger now carries their facts; leaving them double-counts the open item, which does not change any count).
