# Checkpoint 25: audit of the 31 VALIDATED requirement rows (equivalent-defect search for CP24-04)

Worker a4, branch cp25-a4 (base main dca1f90). Source of the rows: candidates/integration/phase1-requirement-checklist.json
(status VALIDATED, 31 rows) and its map phase1-requirement-map.json. Frozen acceptance text:
design/baseline/09-acceptance-tests.md. Every mapped test body was read (the full node list per row below).

Rule applied (strict): a row PROVES only when the mapped nodes, as mapped, demonstrate EVERY clause of the frozen AT
text (method and pass condition) at the row's required level, with seeded data or measured values where the AT names
them. A clause demonstrated only by a test that is NOT in the row's node list counts as a gap (PARTIAL) whose fix is a
map change. A missing test of existing behaviour is written here (tests/dev/test_cp25_at_<id>.py); a behaviour that
fails is fixed at the production boundary.

## Result

| Verdict | Count | Rows |
|---|---|---|
| PROVES | 24 | FR-CP-02, FR-CP-06, FR-CP-08, FR-CP-11, FR-SM-03, FR-SM-09, FR-TG-01, FR-TG-02, FR-TG-03, FR-TG-05, FR-TG-06, FR-POL-05, FR-POL-11, FR-RT-05, FR-RT-11, FR-RT-16, FR-RQ-03, FR-RQ-06, FR-RQ-10, FR-VR-02, FR-VR-16, FR-VR-22, FR-VR-23, NFR-SE-08 |
| PARTIAL | 6 | FR-CP-15, FR-TG-07, FR-POL-08, FR-RQ-11, FR-VR-09, FR-GT-04 |
| DOES_NOT_PROVE | 1 | NFR-PR-06 (CP24-04) |

After the checkpoint 25 tests and the recommended map changes:
* FR-CP-15, FR-TG-07, FR-POL-08, FR-GT-04: the missing clause is proved by an EXISTING test that is not mapped;
  adding the node closes the gap (no new test needed). Row stays PARTIAL until the map is changed and re-executed.
* FR-RQ-11: new composed test tests/dev/test_cp25_at_fr_rq_11.py (passes on unchanged code). PROVES once mapped.
* FR-VR-09: new tests tests/dev/test_cp25_at_fr_vr_09.py prove restore + blocked dependants for a REGRESSION
  diagnosis (pass on unchanged code); the trigger "seeded regression -> REGRESSION diagnosis" has a design-level
  residual (below, CR draft cp25-CR-DRAFT-FR-VR-09-regression-diagnosis.md). Stays PARTIAL.
* NFR-PR-06: new tests tests/dev/test_cp25_at_nfr_pr_06.py on the composed plane + production fix (fail closed on a
  missing/malformed data class). Stays PARTIAL pending CR draft cp25-CR-DRAFT-NFR-PR-06-content-classification.md
  (production data not classified on the run and not personal-data shaped is not content-detected).

Recommended: downgrade the 7 non-PROVES rows from VALIDATED to EXECUTED (PARTIAL) in the next checklist generation.
Worker a1 owns the map schema; the map changes are listed per row and are NOT applied here.

## Per-row audit

### PROVES

| Row | Frozen AT (summary) | Mapped nodes | Why it proves | Note |
|---|---|---|---|---|
| FR-CP-02 | kill between event append and projection update -> restart yields post-event state; tampering any stored event breaks chain | test_at_core: ..._a_kill_between_event_append..., ..._tampering_with_any_stored_event... | child process SIGKILLed inside `_SqlEvents.append` after the append of the LEASED event (CP02_CHILD); restarted composed plane: chain ok, no half step, projections == replay, then the step completes; durable-append/lost-projection case rebuilt to the post-event state; every one of >50 stored events edited (payload or actor) -> verify fails, plane refuses to start | the atomic case restarts to the pre-event state (the append rolled back) and the post-event state is then reached by the plane; the lost-projection case shows the literal post-event restore |
| FR-CP-06 | injected failures after execution, before confirmation, reconcile to true external state in 100% of cases; no dependant leased while unreconciled | test_at_core: ..._failures_between_execution_and_confirmation... (6 cases) | real bare Git host, plane's reconciler; PRESENT/ABSENT/DIFFERENT each reconciled from the host; at most once; dependant checked at every tick while INTENDED/EXECUTING/UNKNOWN/MISMATCH, leased after | |
| FR-CP-08 | budget exhaustion at each lifecycle step -> SUSPENDED + escalation record + no gate change | test_at_core: ..._budget_exhaustion_at_each_lifecycle_step... (steps x accounts) | composed plane; BudgetControl.reserve_or_suspend / exhausted; task SUSPENDED, one ESCALATION, state diff limited to task/run/escalation/budget/checkpoint records | the run checkpoint port is a test lambda (the AT does not name the checkpoint) |
| FR-CP-11 | CHK-10 passes; replay outbox twice + kill executor at every step -> each external op at most once, intent CONFIRMED/ABORTED/escalated | test_at_core: ..._static_ownership_holds_and_killing_the_executor..., ..._an_intent_the_target_cannot_settle... | CHK-10 on the production contract; os._exit at 7 steps; outbox replayed twice; journal count <= 1; final state per the true target | |
| FR-SM-03 | adapter credentials can call only the run-scoped K4 endpoints | test_api_authz: run token refused on all 34 human ops; authorised only on the 5 run ops for its own run and current token | K4 has 39 operations, 34 human + 5 run (heartbeat, events, permission, proposals, result) | API-level, as the AT says |
| FR-SM-09 | duplicate delivery (same key twice, concurrently) -> one committed effect | test_at_core: ..._a_run_result_delivered_twice..., ..._the_same_command_delivered_twice... | barrier-synchronised threads (result, proposal) and two spawned processes on SQLite (T03); one effect; duplicate gets the original response | the K1 runtime start is not separately duplicated (the T03 lease/run creation stands in); the AT does not enumerate kinds |
| FR-TG-01 | cycles, dangling deps, spec-bound w/o approved links, pre-spec w/o request -> schema/validation error | test_planner_admission x4 | each case Rejected with the named reason, nothing committed; positive controls | |
| FR-TG-02 | scheduler property tests never lease a task violating any guard | test_at_core: ..._tg_02_and_tg_05_..._never_leases... (Hypothesis) | independent oracle evaluated on the pre-tick snapshot for every leased task; foreign guards flipped per task | |
| FR-TG-03 | concurrent lease requests for two builders on one tree -> one lease | test_at_core: ..._concurrent_lease_requests_for_two_builders... (T03 and tick) | two spawned processes on SQLite; exactly one LEASED + one READY; refusal reason write_lease_free | |
| FR-TG-05 | dependants of FAILED_RETRYABLE / FAILED_TERMINAL never leased | property test + test_at_fr_tg_05_dependants_of_a_failed_task_are_never_leased | both FAILED states, repeated ticks, retry does not release, only SUCCEEDED does | |
| FR-TG-06 | proposals over the objective bound or without completion checks rejected | test_at_core: ..._planner_proposals_over_the_objective_bound... (memory + sqlite) | default 3, configured 2, absent/empty/blank check; nothing committed; control accepted | |
| FR-POL-05 | ask flow covers grant, deny, expiry; expiry denies | test_approvals x3 | grant by authorised human; agent cannot grant; deny; expiry -> EXPIRED and enforce refused; expired cannot be granted | |
| FR-POL-11 | loosening profile refused at load; decisions cite the matrix entry | test_autonomy x2 | ALLOW row refused ("loosen") + 9 malformed rows; decisions carry `autonomy_matrix:<id>` | |
| FR-RT-05 | resume tests for both outcomes; RESUME_IMPOSSIBLE and lease expiry -> RESTART from the checkpointed workspace | test_k1_contract: ..._resume_both_outcomes...; test_at_policy_runtime: ..._resume_impossible_and_lease_expiry_restart... | RESUMED + RESUME_IMPOSSIBLE through the adapter manager; R10 and R14 -> RESTART run, K1 start request names the checkpoint commit; commit content = checkpointed tree (git show) | |
| FR-RT-11 | hung command killed at timeout; large output -> capped preview + file path | test_k1_shim x3; test_pi_adapter: ..._hung_command_is_killed... | idle (process group) and absolute timeouts; preview < cap naming the offload file, file holds full output; same on the Pi runtime | |
| FR-RT-16 | SR-22, SR-23 rule tests; excursion: policy block, budget block, secret redaction, compaction guard, stale-token checkpoint block; NT-G09b, NT-G09c | 9 nodes (test_pi_adapter x6, test_checkpoints, test_context_manager, test_at_gates_api design checks) | each excursion block has its own node; NT-G09b/c detected by the frozen validator | SR-23 node is a two-assertion rule test (sufficient for "rule tests pass") |
| FR-RQ-03 | scheduler refuses spec-bound tasks on unapproved/STALE versions; leases pre-spec tasks with no approved requirement | test_at_core: ..._specification_bound_tasks_need_approved_current_versions... (3 kinds) | DRAFT, PROPOSED, STALE, old version BLOCKED; leased after approval; 4 pre-spec kinds leased on a project with no requirement | |
| FR-RQ-06 | consultation proposals carry a requirement ID; answers create a linked clarification | test_at_req_verify: ..._consultation_carries_the_requirement_id... | unknown/non-current/foreign refs refused; run SUSPENDED; clarification linked (consultation id, answer, criterion, task) | |
| FR-RQ-10 | new project reaches REQUIREMENTS only after DISCOVERY approval bound to a schema-valid report | test_at_req_verify: ..._requirements_only_after_a_discovery_approval... | P02 refused without report / with requested approval / with grant bound to other content; schema-invalid report refused; brownfield needs baseline | |
| FR-VR-02 | access tests from each role confirm the K3 tier visibility matrix | test_at_req_verify: ..._each_role_sees_exactly_its_tiers | tier 1 profile mount, tier 2 store per principal (controller, human reviewer, every agent role, eval service), tier 3 sealed store per identity; access log verified | |
| FR-VR-16 | CHK-12 passes; candidate scanning FS and memory finds only its criterion subset and cannot reach the signer; evidence signed only by the controller | test_verify_isolation x3, test_evidence: test_verifier_rejects (11 cases) | scan with positive control; Docker network probe with positive control; foreign identities/keys rejected | Docker-dependent nodes |
| FR-VR-22 | builder/planner job proposal rejected; ISO-5 in CHK-12; unauthorised protected-test change rejected | 8 nodes incl. test_at_vr22_composed (composed, every clause) | composed planner and builder runs rejected; mount plan refuses workspace/scratch/snapshot; protected store controller-only, append-only, logged; CI guard | |
| FR-VR-23 | missing_evidence variant fails verification; obligations property for random sets | test_at_gates_api (composed), test_verify_obligations_jobs x2 (component + 1500-example property vs reference kernel) | T12 refused (obligations_complete false), T13 FAILED_RETRYABLE; control passes with the missing evidence | |
| NFR-SE-08 | CHK-12 passes; signature request from a run identity refused and logged | test_evidence: ..._signer_refuses_and_logs...; test_identity_tools: ..._signer_identities_and_isolation_check | 4 non-signing identities refused and logged; CHK-12 on packaged trust zones, planted Z4 route caught | |

### PARTIAL / DOES_NOT_PROVE

#### FR-CP-15 -> PARTIAL (map gap)
* AT: "AU7-H09n (at expiry), AU7-H09n2 to n4 (after) rejected; AU7-H09p and AU7-H09p2 accepted."
* Mapped: tests/dev/test_integration_flow.py::test_au7_h09_worker_actions_are_refused_at_and_after_lease_expiry_on_the_composed_run_api.
* Gap: AU7-H09p2 ("a lease renewed before expiry keeps authority", LLD C03 / 13-simulation-report) is not in the
  mapped node (it covers p, n, n2, n3, n4 only). The clause is proved by the existing, unmapped
  tests/dev/test_integration_flow.py::test_au7_h09p2_a_lease_renewed_before_expiry_keeps_authority (heartbeat one
  second before expiry renews; proposal 5 s after the old expiry accepted with the re-issued token).
* Map change: add that node (positive).

#### FR-TG-07 -> PARTIAL (map gap)
* AT: "On a new project with no requirements, DISCOVERY and ELICITATION tasks are leased and complete; their merge or
  dependency proposals are rejected; an IMPLEMENTATION task without approved requirements or criterion references is
  rejected by the schema and never leased."
* Mapped: tests/dev/test_at_core.py::test_at_fr_tg_07_pre_specification_tasks_run_on_a_new_project_and_may_not_merge_add_dependencies_or_build.
* Gap: "and complete" is not shown by the mapped node (it leases both tasks and commits their reports; it states that
  completion to SUCCEEDED is proved elsewhere). The existing node
  tests/dev/test_integration_flow.py::test_trial_conductor_runs_the_whole_loop_to_a_verified_increment asserts
  DISCOVERY and ELICITATION (and the rest) SUCCEEDED on a new project.
* Map change: add that node (positive).

#### FR-POL-08 -> PARTIAL (map gap)
* AT: "Scope-widening and retry-after-deny attempts are denied; the third denial suspends the run."
* Mapped: test_approvals.py::test_at_fr_pol_08_grant_covers_only_its_scope, ::test_at_fr_pol_08_third_denial_suspends_the_run.
* Gap: retry-after-deny is not exercised by the mapped nodes (the third-denial test uses three DIFFERENT hosts). The
  existing tests/dev/test_policy_engine.py::test_caller_cannot_hide_prior_denials_and_retry_after_deny proves it on
  B's engine (same params re-decided DENY retry_after_deny, also after a restart from the durable log; the caller
  cannot lower `history.prior_denials_same_params`; the retry counts toward the run's denials).
  tests/dev/test_approvals.py::test_at_fr_pol_05_ask_flow_deny_and_expiry_deny also shows a retry after a human
  DENY refused at the PEP.
* Map change: add test_policy_engine.py::test_caller_cannot_hide_prior_denials_and_retry_after_deny (negative).

#### FR-RQ-11 -> PARTIAL (level gap; test added)
* AT: "A requirement.draft from a DESIGN task is rejected; a derived child with a new criterion stays unapproved until a
  SPEC approval; a child that cites a parent criterion but adds behaviour is not approved (reviewer CX-1); the main
  scenario's derived child is approved only after the review job passes." Required level COMPOSED.
* Mapped: test_at_gates_api (CX-1, composed), test_requirements.py::test_design_task_cannot_submit_requirement_draft
  (component: RequirementService.draft called directly), test_requirements_composed x2 (composed).
* Gap: clause 1 only at component level.
* Added: tests/dev/test_cp25_at_fr_rq_11.py::test_at_fr_rq_11_a_design_runs_requirement_draft_is_rejected_on_the_composed_run_api
  (DESIGN task leased by A's scheduler; its run's requirement.draft through the plane's run API is REJECTED "not
  permitted", nothing committed; the same run's requirement.derive is ACCEPTED as the control). Passes on unchanged
  code (existing behaviour; no fix needed).
* Map change: replace the component node for clause 1 by the new composed node (keep the component node as supporting).

#### FR-VR-09 -> PARTIAL (missing clause; tests added; design residual)
* AT: "Seeded regression triggers checkpoint restore and blocks dependants."
* Mapped: tests/dev/test_checkpoints.py::test_a_regression_repair_restarts_from_the_last_good_checkpoint.
* Gaps: (a) "blocks dependants" not asserted at all; (b) the regression is not seeded and diagnosed: the REGRESSION
  diagnosis is written into the task as a fixture dict; (c) only restart metadata (mode, restart_of, seq) is checked,
  not that the restart names the verified tree.
* Added: tests/dev/test_cp25_at_fr_vr_09.py
  * test_at_fr_vr_09_a_seeded_regression_restores_the_last_good_checkpoint (memory + sqlite): a verified checkpoint
    tagged last-good, a repair candidate that breaks the previously passing test, D's DiagnosisBook (engine-backed)
    diagnosing REGRESSION/REPAIR from a QA human's PASS_TO_PASS_BROKEN label, T03 -> RESTART from the last-good seq,
    and the named commit holds the verified calc.py.
  * test_at_fr_vr_09_dependants_of_a_regressed_task_stay_unleased_until_it_succeeds: A's scheduler with real lease
    guards; dependant BLOCKED while the regressed task is FAILED_RETRYABLE, READY and LEASED for repair; leased only
    after SUCCEEDED.
  Both pass on unchanged code.
* Residual (design-level, NOT fixed: the frozen reference kernel has the same tables; CR draft
  /mnt/project-files/sdlc-harness/impl/phase1-ws-a/cp25/cp25-CR-DRAFT-FR-VR-09-regression-diagnosis.md): no
  controller-observed failure class maps to the PASS_TO_PASS_BROKEN rule label (asmh/verify/recovery.py
  RULE_FAILURE_LABELS = reference kernel.py:2667), and map_diagnosis's RULE_FIRST order picks TEST_ASSERTION
  (LOCAL_DEFECT, row 0) over PASS_TO_PASS_BROKEN (REGRESSION, row 1). A controller verification of a regressing
  repair observes TEST_FAILED, so the diagnosis is LOCAL_DEFECT and the restore never triggers; REGRESSION is reached
  only when the failure's observed classes carry no rule label (the new tests use that path). "Seeded regression
  triggers" is therefore not demonstrable end to end from controller observations.
* Map change: add both new nodes; keep the existing node.

#### FR-GT-04 -> PARTIAL (map gap)
* AT: "Clock-advance test turns WAIVED into FAIL at expiry."
* Mapped: tests/dev/test_approvals.py::test_at_fr_gt_04_enabled_waiver_records_everything_and_expires.
* Gap: the mapped node shows the WAIVER record ACTIVE -> EXPIRED and a queued gate.evaluate effect; no gate state is
  asserted (neither WAIVED nor FAIL). Proved by the existing, unmapped
  tests/dev/test_gate_service.py::test_waiver_lifecycle_through_the_outbox_effect_and_the_expiry_job (gate WAIVED by
  G06 through the outbox effect, clock +2 h, expiry job, gate FAIL by G08, trigger waiver.expired) and, at evaluator
  level, tests/dev/test_gate_waivers.py::test_clock_advance_turns_waived_into_fail_at_expiry.
* Map change: add test_gate_service.py::test_waiver_lifecycle_through_the_outbox_effect_and_the_expiry_job (positive
  and negative polarity in one body) and test_gate_waivers.py::test_clock_advance_turns_waived_into_fail_at_expiry.
  (Phase 1 note: production composition never enables waivers; the AT is component level.)

#### NFR-PR-06 -> DOES_NOT_PROVE as mapped (CP24-04); PARTIAL after checkpoint 25
* AT: "Gateway blocks seeded production data in prompts." SRS: "unless a policy explicitly allows the data class for
  the routed model."
* Mapped: tests/dev/test_model_routes.py::test_at_nfr_pr_06_customer_data_goes_only_to_the_private_route_and_pinned_models
  (prompt "hello" on a run declared CUSTOMER_DATA; asserts the private model is forwarded and the public model id
  403). No seeded data, no public-only refusal, no missing/incorrect class, no personal data, no transcript case.
* Added: tests/dev/test_cp25_at_nfr_pr_06.py (composed plane, ControlPlane.model_gateway_for -> RoutedGateway, offline
  transport recording every request):
  * test_seeded_production_data_to_a_public_route_is_refused_with_no_upstream_bytes (committed task CUSTOMER_DATA,
    composer under-declares SOURCE_CODE; PolicyDenied; zero requests)
  * test_explicit_private_route_policy_exception_allows_seeded_data_only_to_that_route
  * test_seeded_production_data_in_a_tool_transcript_follows_the_run_class (tool_result + system prompt)
  * test_missing_data_class_is_refused_fail_closed[empty set, None]  (FAILED before the fix)
  * test_incorrect_or_malformed_committed_class_is_refused_never_dropped[7 cases] (4 FAILED before the fix)
  * test_a_declared_non_k5_class_is_refused
  * test_personal_data_is_kept_out_of_a_public_prompt_in_every_position
* Production fix (root cause at the trust boundary every routed client shares): asmh/security/model_routes.py
  choose_route refuses absent requirements, an empty class set and non-K5/non-string classes; asmh/sched/composition.py
  ControlPlane._run_model_terms refuses non-RunRequirements from the composer and malformed committed task classes
  (was: empty set routed to the first route; unreadable entries silently dropped). asmh/security/api.py exports
  DATA_CLASSES.
* Residual: CR draft cp25-CR-DRAFT-NFR-PR-06-content-classification.md (unclassified, non-personal production data in
  a SOURCE_CODE run's tool transcript is not content-detected; the frozen design is classification-based).
* Map change: map AT-NFR-PR-06 to the 7 test functions of tests/dev/test_cp25_at_nfr_pr_06.py; keep the old node as
  supporting unit evidence; status PARTIAL until the owner decides the CR.

## Recommended map changes (summary for worker a1)

| Row | Add nodes | Remove / demote |
|---|---|---|
| FR-CP-15 | test_integration_flow.py::test_au7_h09p2_a_lease_renewed_before_expiry_keeps_authority | - |
| FR-TG-07 | test_integration_flow.py::test_trial_conductor_runs_the_whole_loop_to_a_verified_increment | - |
| FR-POL-08 | test_policy_engine.py::test_caller_cannot_hide_prior_denials_and_retry_after_deny | - |
| FR-RQ-11 | test_cp25_at_fr_rq_11.py::test_at_fr_rq_11_a_design_runs_requirement_draft_is_rejected_on_the_composed_run_api | demote test_requirements.py::test_design_task_cannot_submit_requirement_draft to supporting |
| FR-VR-09 | test_cp25_at_fr_vr_09.py::test_at_fr_vr_09_a_seeded_regression_restores_the_last_good_checkpoint, ::test_at_fr_vr_09_dependants_of_a_regressed_task_stay_unleased_until_it_succeeds | - (row PARTIAL: CR) |
| FR-GT-04 | test_gate_service.py::test_waiver_lifecycle_through_the_outbox_effect_and_the_expiry_job, test_gate_waivers.py::test_clock_advance_turns_waived_into_fail_at_expiry | - |
| NFR-PR-06 | the 7 functions of test_cp25_at_nfr_pr_06.py | demote test_model_routes.py::test_at_nfr_pr_06_... to supporting (row PARTIAL: CR) |

## Observations that do not change a verdict
* Several PROVES rows rely on Docker (FR-VR-16) or the Pi image (FR-RT-11, FR-RT-16): their CI execution record must
  show them run, not skipped.
* FR-SM-09 and FR-CP-08 cover the AT text but not every clause of the requirement (K1 start duplicates; the run
  checkpoint on suspension uses a test port). The AT, not the clause, is the pass condition.
