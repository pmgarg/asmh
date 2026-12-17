# WS-D checkpoint 19 reconciliation (CP19-07)

Scope: the D stories A listed (S1.9.1, S1.9.2, S1.9.6, S1.9.8, S1.9.9, S1.11.3, S1.16.3, S1.17.1, S1.17.4, S1.17.6,
S1.17.13, S1.17.14, S1.18.1, S1.18.3, S1.18.4). Each open `integration_pending` item and each acceptance criterion was
checked against the frozen backlog (design/baseline/06-backlog.md), LLD C13/C14, capability-availability.yaml, the
runtime enablement rule (asmh/core/enablement.py, owner review 2026-12-12 item 5) and the approved CRs.

Classes: **MISSING_INTEGRATION** (production call path absent: fixed here, ref given), **MISSING_EVIDENCE** (call path
present, the evidence needs a person or a run), **STALE_NOTE** (already composed and exercised; the ledger note was out
of date), **LATER_SCOPE** (the frozen contract puts the production use in a later phase; normative reference given).
Builder classification only: nothing here is accepted until independent review.

## Production call paths added in this correction round

| Ref | What | Before |
|---|---|---|
| batch 88 / cp67 `asmh/sched/integration/plane.py` `verification_plane(cp, project_id, ...)` | composes VerifierService, EvidencePublisher, VerificationController, build_jobs, SystemVerification + system_jobs, verification_versions, system_evidence, ProductValidation (HumanJudgedReview, publisher), merge_checks, integration controller, merge adapter and IntegrationWorker from the control plane's ports; missing ports fail closed | composed only inside tests/dev/test_integration_flow.py (the harness the real-model trial runs) |
| batch 89 `VerifierService.semantic_review`, `level_gaps`, level 3 black-box mutation, `failure_route.awaiting_semantic_review`, `build_jobs.awaited_reviews_open` | selected levels 3-5 decide T12; level 4 human fallback with a durable wait | level 3/4 results never reached T12 (fail open); level 3 ran only in-process tests |
| batch 89 `asmh.verify.api.diagnose_run_failure(s)` | a FAILED agent run gets `last_failure` + a diagnosis so T14/T15 decide | only verification failures were diagnosed: a failed run stalled the task (A's CP19-01 drill) |

Evidence: tests/dev/test_verification_plane.py; A patch batch-88-a-owned-tests.patch switches IF.Platform to the plane
(whole tests/dev/test_integration_flow.py 254/0); tests/dev/test_cp19_s196_levels.py (Docker end to end: weak suite
refused at T12 on level 3; strong suite waits for the human review, then T12); tests/dev/test_cp19_run_failure_diagnosis.py
(C's real runtime path).

## Per story

| Story | Item | Class | Production call path / evidence | Remaining |
|---|---|---|---|---|
| S1.9.1 | B evidence signing, controller T12 producer, minimal-flow entry | STALE_NOTE | composition.py `cp.verification`; test_verify_composed::test_s1_9_1_* | none |
| S1.9.1 | C review jobs project id | STALE_NOTE | composition ReviewJobService; test_verify_flow::test_review_job_project_from_the_subject_or_refused | none |
| S1.9.1 | T19 stop before VERIFYING exit | STALE_NOTE | composition cancellation -> VerificationController.stop; test_cancellation::test_verifying_task_waits_for_the_verification_stop | none |
| S1.9.1 | verification.enqueue registered | STALE_NOTE | test_verify_composed::test_verification_enqueue_is_owned_by_the_controller_and_queues_the_run_once | none |
| S1.9.1 | task_verification_guards composed | STALE_NOTE | composition `task_verification_guards`; test_verify_guards | none |
| S1.9.1 | SystemVerification as a worker, P11/P12 readers | MISSING_INTEGRATION -> fixed | plane.py (batch 88) | A calls verification_plane from the production runner |
| S1.9.1 | CP16-04 dependency install | STALE_NOTE | test_dependency_build_merge_composed::test_an_admitted_dependency_is_built_verified_and_merged_on_the_exact_tree | none |
| S1.9.2 | P07 obligation_readiness, proposal committers, review_request_port, persistent store | STALE_NOTE | composition protected_store_of/persistent_protected_store/proposal_committers/review_request_port/ProtectedTestJobs; test_design_stage::test_protected_suite_needs_a_usable_test_for_every_tier_2_obligation, test_run39_launched_test_review::test_a_launched_test_is_requested_granted_and_bound_end_to_end, test_production_runner protected_root tests | none |
| S1.9.6 | "mutation score threshold enforced; semantic judge runs end-to-end" | MISSING_INTEGRATION -> fixed | batch 89 (above) | level 4 calibrated judge = LATER_SCOPE (capability-availability.yaml calibrated_judge phase 4, fallback HUMAN_REVIEW, which is now composed) |
| S1.9.8 | rubric_score.submit routed to RubricScorer; StoreHeldEvidence | LATER_SCOPE | capability-availability.yaml: calibrated_judge available phase 4; its first use (rubric judges for requirement review and semantic trace checks) is use_phase 2; before that SR-07 gives HUMAN_REVIEW. proposal_committers already routes rubric_score.submit when scorer_of/judge_job_of are given | no judge job producer exists in phase 1 by contract; mandatory-item gate rule is component-evidenced (test_rubrics) |
| S1.9.9 | held-out verifier suite run + owner-approved digest | MISSING_EVIDENCE (owner) | asmh/verify/qualification.py run_suite / qualification_problems | owner-held Z6 suite; section 11 infrastructure work continues without it |
| S1.11.3 | binds digest from B; stale_on_change; revocations | STALE_NOTE | test_gates_stale_composed::test_a_superseded_requirement_turns_its_gates_stale_in_the_same_transaction; test_gates_composed::test_s1_11_gates_on_the_composed_control_plane_revocation_stale_and_expiry_job | release readiness reads a release subject: see "Release-bound gate items" |
| S1.16.3 | VERIFICATION_JOB creation, ISO-5 | STALE_NOTE (no open item) | composition ProtectedTestJobs.order_missing; real-model runs 26-45 | none |
| S1.17.1 | merge adapter, baselines, intake baseline, merge_checks, dependency check | STALE_NOTE | test_merge_path_integrated::test_the_exact_merge_tree_is_verified_merged_under_i01_and_reconciled_on_current_signed_evidence; test_intake_baseline::test_greenfield_baseline_0_is_the_empty_initial_commit_bound_by_the_owners_discovery_approval; test_dependency_build_merge_composed; now plane.py | none |
| S1.17.4 | SPEC blocked without threat model | STALE_NOTE | composition threat_model.spec_binds_provider; test_threat_model_composed::test_a_web_saas_spec_approval_needs_a_current_reviewed_threat_model_on_the_composed_plane | C: threat-model submission/review through API/CLI (C's item) |
| S1.17.4 | "obligations in gate" (SEC-TM-* items) | release-bound | with_threat_model_items exists; see below | CR needed |
| S1.17.6 | risk-based test plan from B risks and C NFRs | MISSING_INTEGRATION (B/C inputs) | derive_test_plan is called by no production path | D can compose once B/C name the readers; plan levels feed level selection |
| S1.17.6 | "missing E2E environment fails the gate" | release-bound | profile_gate_evidence_outcomes exists; see below | CR needed |
| S1.17.13 | judge requalification and revocation | LATER_SCOPE | JudgeRegistry gives no PASS authority before phase 4 (calibrated_judge phase 4); revocation removes authority at once (test_judges) | none in phase 1 |
| S1.17.14 | registers STR-11..13 | STALE_NOTE | test_registers + test_structural_conformance pass on the branch (with each batch's probe patch) | none |
| S1.18.1 | signed QA pre-attestation | MISSING_EVIDENCE (owner) | ProductValidation(qa_signers=); plane takes the qa_signers port | owner QA key ceremony and protected register |
| S1.18.3 | browser image CI step | MISSING_INTEGRATION (A, CI) | plane composes ProductValidation with the default BROWSER_IMAGE | A adds `bash asmh/verify/images/browser/build.sh` to CI |
| S1.18.4 | PV composition, judged review, CLI stand-in | STALE_NOTE -> plane | plane.py ProductValidation(judge=HumanJudgedReview); composition judged_review_binds | none |
| S1.18.4 | APV-1/APV-2 as FUNCTIONALITY gate items | release-bound | LLD C13.23 "APV-1 CURRENT PASS RELEASE_CANDIDATE session for the exact release artifacts" | CR needed |

## Release-bound gate items: a contract question for the owner (not implemented)

LLD C14.2 evaluates a gate against a **release** (`if release.state not in allowed_states(g.stage): return PENDING`);
APV-1 needs a RELEASE_CANDIDATE session; C14.3 readiness is the guard of release transitions L03/L08. The release
entity is C15, refused at runtime until phase 4 (asmh/core/enablement.py, owner review 2026-12-12 item 5). No
component produces `GATE_ITEM` evidence today (grep: only the schema enum). So the gate parts of S1.9.8, S1.11.3
("stale approvals block readiness"), S1.17.4 ("obligations in gate"), S1.17.6 ("missing E2E environment fails the
gate") and S1.18.4 (APV-1/2) have a component-tested mechanism and no phase 1 production trigger.

The frozen backlog puts these acceptance criteria in phase 1 while the frozen LLD and the owner's enablement rule put
their trigger in phase 4. That is a normative disagreement, so per the standing rule it needs a focused CR, not a D
decision. Options for the owner: (A) record that the release-bound gate evaluations start with C15 in phase 4 and keep
phase 1 evidence at component + composed gate-service level; (B) add a phase 1 "increment gate check" on the merged
baseline that produces GATE_ITEM evidence from the existing signed evidence (new D producer + A trigger). D recommends
(A): (B) adds a gate subject the LLD does not define.
