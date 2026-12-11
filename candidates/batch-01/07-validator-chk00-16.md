# Cross-contract validation report

Result: **PASS**. Checks: 17 of 17 pass. Negative tests detected: 110 of 110.

## Checks on the draft.4 sources

| Check | Scope | Result | Errors |
|---|---|---|---|
| CHK-00 | schemas | PASS | 0 |
| CHK-01 | enums | PASS | 0 |
| CHK-02 | state coupling and bootstrap | PASS | 0 |
| CHK-03 | API, authorization and B2 parity | PASS | 0 |
| CHK-04 | conditional payloads | PASS | 0 |
| CHK-05 | proposal kinds | PASS | 0 |
| CHK-06 | phases and prerequisites | PASS | 0 |
| CHK-07 | acceptance tests | PASS | 0 |
| CHK-08 | mandatory controls | PASS | 0 |
| CHK-09 | traceability and research coverage | PASS | 0 |
| CHK-10 | effect ownership | PASS | 0 |
| CHK-11 | release lifecycle | PASS | 0 |
| CHK-12 | isolation | PASS | 0 |
| CHK-13 | semantic rules and counterexamples | PASS | 0 |
| CHK-14 | derived-status authority | PASS | 0 |
| CHK-15 | guard predicates and TOCTOU | PASS | 0 |
| CHK-16 | cross-phase capability availability | PASS | 0 |

## Negative tests (each mutation must be detected)

| Test | Finding | Check | Mutation | Detected | First error reported |
|---|---|---|---|---|---|
| NT-F01a | F01 | CHK-02 | INTAKE allows only IMPLEMENTATION tasks (draft.1: every task needed an approved spec) | yes | bootstrap: project state INTAKE does not allow DISCOVERY tasks |
| NT-F01b | F01 | CHK-02 | discovery report can only be submitted by IMPLEMENTATION tasks | yes | bootstrap: discovery_report.submit not allowed for DISCOVERY tasks |
| NT-F01c | F01 | CHK-02 | task schema refuses PROJECT_REQUEST authorisation | yes | bootstrap: a DISCOVERY task authorised by the project request is rejected by the task schema |
| NT-F01d | F01 | CHK-05 | merge.request allowed for DISCOVERY tasks | yes | merge.request allowed for pre-specification kinds |
| NT-F02a | F02 | CHK-11 | staging authorisation requires ALL gates (draft.1 circular staging/production dependency) | yes | staging authorisation must require exactly the PRE_STAGING gates |
| NT-F02b | F02 | CHK-11 | DEPLOYED without a confirmed DEPLOY_FULL intent | yes | INV-08: DEPLOYED reachable without a CONFIRMED DEPLOY_FULL intent |
| NT-F02c | F02 | CHK-11 | DATA gate evidence produced only after production approval | yes | L08: gate DATA required but its evidence states ['CANARY'] are not reachable before ['STAGING_VERIFIED'] (circular) |
| NT-F02d | F02 | CHK-11 | production approval without RELEASE approval | yes | PRODUCTION_APPROVED without RELEASE approval |
| NT-F03a | F03 | CHK-12 | verifier sandbox that runs candidate code holds the controller identity (draft.1 Z3 design) | yes | ISO-1: candidate_blackbox runs untrusted code with signing identity asmh-verification-controller |
| NT-F03b | F03 | CHK-12 | candidate runner mounts the full protected test store | yes | ISO-2: candidate_blackbox runs untrusted code and mounts protected stores ['protected_test_store'] |
| NT-F03c | F03 | CHK-12 | builder has a route to the signer | yes | ISO-1: builder runs untrusted code with a route to the signer |
| NT-F03d | F03 | CHK-12 | signer accepts the run-workload identity | yes | ISO-3: signer accepts ['asmh-verification-controller', 'asmh-build-service', 'asmh-lifecycle-manager', 'run-workload'] |
| NT-F03e | F03 | CHK-12 | in-process runner gets network access | yes | ISO-2: candidate_in_process runs untrusted code and mounts protected stores ['test_subset_per_criterion'] |
| NT-F03f | F03 | CHK-12 | verification controller marked as executing candidate code | yes | ISO-1: verification_controller runs untrusted code with signing identity asmh-verification-controller |
| NT-F04a | F04 | CHK-10 | scheduler transition starts the adapter directly (draft.1 adapter.start in T03) | yes | effect adapter.start: direct external call pattern |
| NT-F04b | F04 | CHK-10 | release transition performs the external deploy directly (draft.1 external.perform) | yes | L05: external effect external.perform named directly in a transition (must be intent.create) |
| NT-F04c | F04 | CHK-10 | runtime.start owned by the scheduler | yes | effect runtime.start: owner is not the adapter manager |
| NT-F04d | F04 | CHK-10 | runtime.start recorded by two transitions | yes | runtime.start recorded by ['T04', 'R03'] (must be exactly one transition) |
| NT-F04e | F04 | CHK-10 | effect missing from the registry | yes | T12: effect notify.slack not in effect_registry |
| NT-F05a | F05 | CHK-03 | B2 lists only heartbeat, events, result (draft.1) | yes | B2 ['events', 'heartbeat', 'result'] / K1 shim ops ['events', 'heartbeat', 'permission', 'proposals', 'result'] / OpenAPI run endpoints ['events', 'heartbeat', 'permission', 'proposals', 'result'] differ |
| NT-F05b | F05 | CHK-03 | approval grant without separation of duties | yes | POST /v1/projects/{projectId}/approvals/{id}:grant: decision endpoint without separation_of_duties |
| NT-F05c | F05 | CHK-03 | mutating endpoint without Idempotency-Key | yes | POST /v1/projects: mutating without Idempotency-Key |
| NT-F05d | F05 | CHK-03 | entity schema used as request body (draft.1 approval body) | yes | POST /v1/projects/{projectId}/approvals/{id}:grant: entity schema used as request body (schemas/entities/approval.schema.json) |
| NT-F05e | F05 | CHK-03 | human principal on a run endpoint | yes | POST /v1/runs/{runId}/heartbeat: principal human but security ['runAuth'] |
| NT-F05f | F05 | CHK-03 | operation without x-asmh-permission | yes | POST /v1/projects/{projectId}/releases: no x-asmh-permission |
| NT-F05g | F05 | CHK-03 | heartbeat request schema without the shim header | yes | K1 heartbeat: request lacks shim header {'fencing_token'} |
| NT-F05h | F05 | CHK-04 | decision schema loses its MODIFY/ASK/DEFER conditionals (draft.1) | yes | N01-allow-with-ask: invalid instance accepted by policy/decision.schema.json |
| NT-F05i | F05 | CHK-04 | cancel-result terminated accepts strings (draft.1 'forced') | yes | N06-cancel-result-forced-string: invalid instance accepted by runtime/cancel-result.schema.json |
| NT-F05j | F05 | CHK-04 | approval states not conditional on record type (draft.1 single enum) | yes | N21-approval-with-waiver-state: invalid instance accepted by entities/approval.schema.json |
| NT-F05k | F05 | CHK-05 | proposal event without per-kind body discrimination | yes | proposal kind task_graph.update has no body discriminator |
| NT-F05l | F05 | CHK-00 | schema requires a property it does not declare (generator merge bug found in draft.2) | yes | artifacts/claim-ledger.schema.json: required but not declared with additionalProperties false: ['checker_notes'] |
| NT-F06a | F06 | CHK-04 | claim ledger accepts SUPPORTED without checker | yes | N11-claim-supported-without-checker: invalid instance accepted by artifacts/claim-ledger.schema.json |
| NT-F06b | F06 | CHK-04 | research outcome without stopping reason | yes | N26-research-outcome-without-reason: invalid instance accepted by artifacts/research-plan.schema.json |
| NT-F07a | F07 | CHK-04 | COMPLETE design coverage with gaps accepted | yes | N18-complete-coverage-with-gaps: invalid instance accepted by artifacts/design-coverage-report.schema.json |
| NT-F07b | F07 | CHK-09 | C10 independent coverage section removed from the LLD | yes | P15 'Independent coverage of criteria by inte': unknown LLD section C10.10 |
| NT-F08a | F08 | CHK-04 | trace link VALIDATED by an agent accepted | yes | N13-trace-link-validated-by-agent: invalid instance accepted by artifacts/trace-link.schema.json |
| NT-F08b | F08 | CHK-04 | trace validation COMPLETE with blocking findings | yes | N24-trace-complete-with-blocking: invalid instance accepted by artifacts/trace-validation-report.schema.json |
| NT-F09a | F09 | CHK-04 | REPRODUCED without expert review | yes | N19-reproduced-without-expert: invalid instance accepted by artifacts/scientific-replay-record.schema.json |
| NT-F09b | F09 | CHK-09 | ReproAgent mechanism marked SPECIFIED without an LLD algorithm | yes | P20 'Paper-contract graph integrity at freeze': SPECIFIED without requirement, LLD and contract |
| NT-F10a | F10 | CHK-04 | rubric score above zero without evidence | yes | N17-rubric-score-without-evidence: invalid instance accepted by artifacts/rubric-score.schema.json |
| NT-F10b | F10 | CHK-11 | gate without any mandatory item (averaging only) | yes | gate FUNCTIONALITY: no mandatory item |
| NT-F11a | F11 | CHK-02 | R09 no longer couples T10 (task terminal while run keeps running) | yes | coupling T10->R09 not mirrored |
| NT-F11b | F11 | CHK-02 | EXPIRED run can be resumed (draft.1) | yes | INV-07: R06 leaves a dead run state |
| NT-F11c | F11 | CHK-02 | cancel of a REQUESTED run impossible (draft.1 gap) | yes | INV-12: task=LEASED with run REQUESTED has no direct cancel (the runtime would have to start first) |
| NT-F11d | F11 | CHK-02 | T06 completes the task without coupling R12 | yes | INV-02 violated in reachable state task=RUNNING run=COMPLETED via T01 > T03 > R01 > R03 > T04+R04 > R12 |
| NT-F12 | F12 | CHK-06 | dependency admission requirement moved to phase 4 while its story stays in phase 1 | yes | FR-RL-01: phase 4 but earliest story in phase 1 |
| NT-F13 | F13 | CHK-01 | project lifecycle state removed from the schema enum | yes | machine project: no schema enum equals its states ['DESIGN', 'DISCOVERY', 'IMPLEMENTATION', 'INTAKE', 'OPERATIONS', 'RELEASE', 'REQUIREMENTS', 'RESEARCH', 'RETIRED', 'RETIRING', 'VERIFICATION'] |
| NT-F14 | F14 | CHK-04 | requirement draft with neither source nor assumption accepted | yes | N27-requirement-draft-unsourced: invalid instance accepted by proposals/requirement-draft.schema.json |
| NT-F15a | F15 | CHK-06 | phase without a functional acceptance check | yes | phase 1: missing functional_acceptance |
| NT-F15b | F15 | CHK-06 | phase 0 story depends on a phase 1 requirement | yes | S0.1.1: prerequisite requirement FR-VR-16 delivered in phase 1 |
| NT-F16 | F16 | CHK-09 | requirement assigned to C07 but no C07 LLD section | yes | FR-RQ-05: component C07 has no LLD section |
| NT-F17 | F17 | CHK-04 | APPROXIMATE impact analysis with SELECTED scope accepted | yes | N12-approximate-impact-selected-scope: invalid instance accepted by artifacts/impact-analysis-report.schema.json |
| NT-F18 | F18 | CHK-09 | research coverage references a missing LLD section | yes | P04 'Staged compaction and handoff template': unknown LLD section C12.9 |
| NT-F19 | F19 | CHK-09 | parallel integration protocol (C03.7) removed from the LLD | yes | LLD references missing section C03.7 |
| NT-F20a | F20 | CHK-07 | matched-budget baseline requirement without acceptance criterion | yes | AT-FR-EV-13: no usable acceptance criterion |
| NT-F20b | F20 | CHK-06 | phase 0 story for matched-budget baselines removed | yes | FR-EV-13: no story |
| NT-F20c | F20 | CHK-04 | multi-step eval manifest without per-step scoring | yes | N30-eval-scoring-without-cumulative: invalid instance accepted by artifacts/eval-manifest.schema.json |
| NT-F21a | F21 | CHK-08 | optimiser key overlaps a mandatory key | yes | optimisable and mandatory keys overlap: ['policy.deny_floor'] |
| NT-F21b | F21 | CHK-04 | optimiser proceeds on MODEL_CAPABILITY | yes | N14-optimiser-proceeds-on-model-capability: invalid instance accepted by artifacts/harness-optimization-candidate.schema.json |
| NT-F22 | F22 | CHK-04 | UNKNOWN diagnosis allowed to REPAIR | yes | N15-unknown-diagnosis-repairs: invalid instance accepted by artifacts/diagnosis.schema.json |
| NT-F22b | F22 | CHK-01 | failure class added to schema without recovery routing row | yes | LLD C03.5 recovery rows differ from failureClass enum: ['FLAKY_TEST'] |
| NT-F23b | F23 | CHK-04 | usage record without cache-read split | yes | N29-usage-without-cache-split: invalid instance accepted by artifacts/usage-record.schema.json |
| NT-F23 | F23 | CHK-09 | paper with only cited mechanisms counted as implemented | yes | P02: no SPECIFIED mechanism (cited-only papers do not count as implemented) |
| NT-F24 | F24 | CHK-09 | operations requirement points to a removed C16 section | yes | FR-OP-01: component C16 has no LLD section |
| NT-F25 | F25 | CHK-09 | threat model loses the B4 (controller to candidate) rows | yes | threat model has no STRIDE row for boundary B4 |
| NT-MC | F15 | CHK-08 | mandatory-control requirement verified only by inspection | yes | NFR-SE-08: mandatory-control requirement not verified by test |
| NT-K6 | F05 | CHK-01 | K6 action table and decision-input enum diverge | yes | K6 action table ['api.call'] differs from decision-input action enum |
| NT-G02b | G02 | CHK-12 | test_author profile mounts the candidate workspace | yes | ISO-5: test_author can read candidate or product code (G02: tests must be written without seeing the candidate) |
| NT-G05a | G05 | CHK-14 | judge calibration status no longer derived (agent may write CALIBRATED) | yes | artifacts/judge-calibration-report.schema.json status is authoritative but not x-asmh-derived |
| NT-G05b | G05 | CHK-14 | agents may set design coverage COMPLETE | yes | artifacts/design-coverage-report.schema.json verdict: agents may set authoritative values ['COMPLETE'] |
| NT-G05c | G05 | CHK-13 | proposal kind names a semantic rule that does not exist | yes | proposal kind adr.draft: unknown semantic rule SR-99 |
| NT-G06a | G06 | CHK-15 | T03 grants a lease without re-checking authorisation (draft.2 TOCTOU) | yes | TOCTOU T03 grants a lease without re-checking ['task_authorized'] |
| NT-G06b | G06 | CHK-15 | executor claim I01 without intent_authorization_current | yes | guard-predicates.yaml defines unused predicate intent_authorization_current |
| NT-G07 | G07 | CHK-13 | planning rule SR-24 removed from semantic-rules.yaml | yes | artifacts/capability-register.schema.json/properties/selected_by: x-asmh-derived names unknown rule SR-24 |
| NT-G08 | G08 | CHK-14 | N-version winner chosen by an agent | yes | artifacts/nversion-selection.schema.json selected is authoritative but not x-asmh-derived |
| NT-G09 | G09 | CHK-13 | middleware manifest hook list diverges from the baseline | yes | middleware hook enum differs from middleware-baseline.yaml / semantic-rules.yaml |
| NT-G10 | G10 | CHK-14 | harness promotion decided by the optimiser without derived matched-budget baselines | yes | artifacts/harness-optimization-candidate.schema.json promotion is authoritative but not x-asmh-derived |
| NT-G11 | G11 | CHK-14 | implementation state of a design node set by the planner | yes | artifacts/design-compilation.schema.json nodes/*/implementation_state is authoritative but not x-asmh-derived |
| NT-G12 | G12 | CHK-13 | test obligation without an executable test contract | yes | G12: artifacts/design-compilation.schema.json test_obligations/* does not require contract |
| NT-G13a | G13 | CHK-13 | trace-link endpoint version optional again | yes | G13: artifacts/trace-link.schema.json from does not require version |
| NT-G13b | G13 | CHK-13 | trace-edge-rules.yaml loses the produced_by edge used for commit-task-requirement chains | yes | trace-link edge enum differs from trace-edge-rules.yaml |
| NT-G14 | G14 | CHK-13 | research plan without recorded executions (reflection gate unverifiable) | yes | G14: artifacts/research-plan.schema.json  does not require executions |
| NT-G15 | G15 | CHK-13 | claim ledger without source identity and quality | yes | G15: artifacts/claim-ledger.schema.json  does not require sources |
| NT-G17 | G17 | CHK-14 | paper contract frozen flag set by the agent | yes | artifacts/paper-contract.schema.json frozen is authoritative but not x-asmh-derived |
| NT-G18 | G18 | CHK-13 | numeric comparison without numerical-health fields | yes | G18: artifacts/scientific-replay-record.schema.json numeric_comparisons/* does not require numerics |
| NT-G19 | G19 | CHK-13 | judge calibration report without confusion counts (Wilson bound not computable) | yes | G19: artifacts/judge-calibration-report.schema.json  does not require confusion |
| NT-G21 | G21 | CHK-16 | design compiler used in phase 1 with no fallback (draft.2 phase dependency) | yes | design_compiler used in phase 1 (P07 DESIGN->IMPLEMENTATION) before phase 2 with no fallback |
| NT-G22c | G22 | CHK-09 | coverage mechanism marked CONTRACT_TESTED citing a test that does not exist | yes | P01 'Capability reopen record and convergence': test property:does_not_exist does not exist in the reference kernel or validator |
| NT-G22d | G22 | CHK-09 | coverage mechanism promoted to RUNTIME_VERIFIED on a document claim only | yes | P19 'Evidence bound to the exact subtask ques': RUNTIME_VERIFIED without runtime evidence |
| NT-G22e | G22 | CHK-09 | a G finding closed by a document change with no executable test | yes | G07: closed without executable tests (document-only closure) |
| NT-G20c | G20 | CHK-15 | I07 MISMATCH->RECONCILED back to a prose-only guard (reviewer 2, A2) | yes | guard-predicates.yaml defines unused predicate mismatch_resolution_recorded |
| NT-G20d | G20 | CHK-15 | I02 CONFIRMED without the executor's receipt (reviewer 3, AT3-02) | yes | guard-predicates.yaml defines unused predicate executor_response_recorded |
| NT-G20e | G20 | CHK-15 | I04 CONFIRMED without the reconciler observing PRESENT (reviewer 3, AT3-02) | yes | guard-predicates.yaml defines unused predicate observed_present |
| NT-G06g | G06 | CHK-15 | Q05 withdraw of an APPROVED requirement with no owner check (reviewer 3, AT3-03) | yes | Q05: human-only transition to WITHDRAWN has no named guard predicate (who may take it is prose) |
| NT-G06i | G06 | CHK-15 | Q04 SUPERSEDED although no new version is APPROVED (reviewer 3, AT3-03) | yes | guard-predicates.yaml defines unused predicate new_version_approved |
| NT-H11 | H11 | CHK-09 | H11 claimed closed with its positive controls removed | yes | H11: kernel negative RV7-H11-b not among its existing tests |
| NT-R10a | STRUCT | CHK-09 | a requirement id defined twice (review round 10 found FR-SM-14 in two files) | yes | duplicate requirement id FR-CP-01 |
| NT-J08 | J08 | CHK-09 | J08 (formal model) claimed CLOSED_KERNEL_TESTED | yes | J08: must not be marked closed or kernel-complete (audit directive) |
| NT-APV1 | APV | CHK-09 | Autonomous Product Validation claimed RUNTIME_VERIFIED on the simulated product | yes | APV: claimed runtime-verified without a real product run |
| NT-APV2 | APV | CHK-09 | a seeded-defect test listed for APV does not exist | yes | APV: the nine seeded-defect tests are not all listed |
| NT-FID1 | FID | CHK-09 | a fidelity card marked WEAKENED without an approved change proposal | yes | P10 card 'Project-level metrics: build success, in': WEAKENED without an approved change proposal (id, approved_by, decision_ref) |
| NT-FID2 | FID | CHK-09 | a prior mechanism of a paper left without a fidelity card | yes | P06 'Structured engineer feedback routed to i': prior mechanism has no fidelity card |
| NT-FID3 | FID | CHK-09 | a mechanism without a fidelity rating | yes | P02 'Lean runtime as default first adapter': missing or bad fidelity rating None |
| NT-FID4 | FID | CHK-09 | a fidelity card links a test that does not exist | yes | P22 card 'ATTRIBUTE then ROLLBACK: intersect predi': test K-P22-nonexistent does not exist |
| NT-FID5 | FID | CHK-09 | an ADAPTED card without a deviation | yes | P24 card 'Per-runtime tool-behaviour probes': ADAPTED must state its deviation |
| NT-FID6 | FID | CHK-09 | coverage rating disagrees with the worst covering card verdict | yes | P13 'Trajectory-level temporal constraints (B': coverage says PRESERVED, cards say IMPROVED |
| NT-J11 | J11 | CHK-09 | J11 (real research-to-code slice) claimed RUNTIME_VERIFIED | yes | J11: bad or runtime test scope RUNTIME_VERIFIED (nothing is IMPLEMENTED or RUNTIME_VERIFIED) |
| NT-J01 | J01 | CHK-09 | J01 closed with a test id that does not exist | yes | J01: test FA-J01-zz does not exist |
| NT-J03 | J03 | CHK-09 | J03 closed with its positive control removed | yes | J03: closed without a positive control |
| NT-H24 | H24 | CHK-09 | H24 (real vertical slices) claimed CLOSED_CONTRACT_TESTED with no executable test | yes | H24: CLOSED_KERNEL_TESTED without kernel-path negative tests |
