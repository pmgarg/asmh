"""Provenance, threshold and comparator registers of the runtime verification and gate code (S1.17.14; FR-SM-16, LLD C02.24,
final audit J07). The runtime counterpart of the reference kernel's authority.PROVENANCE_STORES, THRESHOLD_SITES and COMPARATORS.

Class-level tests (tests/dev/test_registers.py) hold the registers to the code:

* STR-11 store provenance: every store listed here refuses writes from origins it does not list, and its consumers grant
  authority only for the origins they list.
* STR-12 threshold authority: every POLICY threshold, attacked with loosening data values, never loosens the decision.
* STR-13 fail-open comparators: every registered decision function returns a non-positive result for unknown, non-finite and
  wrongly-typed input. The test has one probe per entry and fails when an entry has no probe.
* Unregistered sites: an AST scan of the scanned packages finds every function that can return a positive decision literal;
  each must be registered in COMPARATORS or listed in NOT_DECISIONS with the reason. A new gating site without an entry fails
  the test (and so review).

Entries are "<module path under asmh>:<qualified name>". Scope: the packages in SCANNED_PACKAGES (workstream D). Sites in other
packages are registered by their owners in the same form.
"""
from __future__ import annotations

SCANNED_PACKAGES = ("asmh/verify", "asmh/gates", "asmh/sched/integration")

# Literals that mean "positive" in a decision this code can return (the AST scan looks for them in return statements).
POSITIVE_LITERALS = frozenset({"PASS", "COMPATIBLE", "CALIBRATED", "CLOSED", "NOT_RECURRED", "REPLAYED_CONSISTENT", "COMPLETE",
                               "SATISFIED", "VERIFIED", "GRANTED", "APPROVED", "ACCEPTED", "MATCH", "ELIGIBLE", "ALLOW", "JUDGE",
                               "SUFFICIENT", "WAIVED", "CONFIRMED", "VALID", "READY"})
# (the gate state literal for "does not apply" is guarded separately: tools/check_gate_state_writers.py allows one producer)

# VER-08: decision functions with no caller on a running path: their callers are the release and promotion stages (phase 4). Each
# works on its own and is tested; none of them holds anything back in a plane today, so no status may count them as working there.
RELEASE_TIME_ONLY = (
    "verify.validation:VerifierValidation.level_usable", "verify.validation:VerifierValidation.promotable",
    "verify.product_validation:assurance_report")

# ------------------------------------------------------------------------------------------------ type 5: store provenance
PROVENANCE_STORES = {
    "verify.product_store:ProductEvidenceStore": {
        "origins": {"CONTROLLER": "the product-validation controller (put); append-only, hash-chained access log"},
        "consumers": {"verify.product_validation:ProductValidationService": {"CONTROLLER"}},
        "write_rules": "put is refused to every principal but the controller; an id is written once"},
    "verify.manifest:RuntimeManifestRegistry": {
        "origins": {"PROJECT_DATA": "the runtime manifest (untrusted data, checked by every reference rule before registration)",
                    "HUMAN_QA": "obligation attestations by a human with the trusted qa role"},
        "consumers": {"verify.manifest:require_active": {"PROJECT_DATA(registered, current requirements digest)"},
                      "verify.manifest:RuntimeManifestRegistry.problems": {"HUMAN_QA(attested obligation digest)"}},
        "write_rules": "attestations need the qa role from the trusted role store; a version never narrows an earlier one"},
    "verify.validation:VerifierValidation": {
        "origins": {"CONTROLLER": "validation reports derived from the controller's own verifier runs on the suite (SR-18)"},
        "consumers": {"verify.validation:VerifierValidation.promotable": {"CONTROLLER(latest report of the same verifier version)"},
                      "verify.validation:VerifierValidation.level_usable": {"CONTROLLER(latest report of the same verifier version)"}},
        "write_rules": "status, FNR and FPR are derived; no caller supplies them"},
    "verify.judges:JudgeRegistry": {
        "origins": {"HUMAN_LABELLER": "calibration item sets (human with qa, reviewer or owner role)",
                    "CONTROLLER": "calibration reports and revocations"},
        "consumers": {"verify.judges:JudgeRegistry.qualification": {"CONTROLLER(latest report or revocation of the same key)"},
                      "verify.judges:JudgeRegistry.calibrate": {"HUMAN_LABELLER(registered after the latest failure, not reused)"}},
        "write_rules": "item sets only by labeller roles; reports derived (SR-02); a revocation is the newest record of its key"},
    "verify.protected_store:ProtectedTestStore": {
        "origins": {"CONTROLLER": "admitted protected tests (sr15_problems), review records by human reviewers"},
        "consumers": {"verify.protected_store:ProtectedTestStore.usable_for_pass": {"CONTROLLER(ACCEPTED, current, reviewed if critical)"}},
        "write_rules": "agents never read bodies; a requirement change makes entries stale"},
    "verify.recovery:DiagnosisBook": {
        "origins": {"RULE": "deterministic rule labels from observed failures", "HUMAN": "canonical labels from trusted human roles"},
        "consumers": {"verify.recovery:recovery_allows_retry": {"RULE", "HUMAN"}},
        "write_rules": "agent-submitted labels are dropped (canonical_labels)"},
    "verify.integration:IntegrationVerification": {
        "origins": {"CONTROLLER": "verify_merge_tree: the verifier service's result on Git's merge tree of (target head, candidate)"},
        "consumers": {"verify.integration:integration_current": {"CONTROLLER(same candidate, same target head, same tree)"}},
        "write_rules": "only the integration controller records it; the tree is recomputed before use"},
    "gates.evaluator:GateRecords": {
        "origins": {"EVIDENCE_STORE": "signed evidence resolved by the evidence store (signature_verified, trusted verifier)"},
        "consumers": {"gates.evaluator:evaluate_gate": {"EVIDENCE_STORE(CURRENT, signed, trusted verifier)"}},
        "write_rules": "status is derived by the store, never taken from the signed record"},
    "gates.service:StoreEvidence": {
        "origins": {"EVIDENCE_STORE": "B's EvidenceStore: DSSE signature re-verified on every read, signer authorised by the trust policy"},
        "consumers": {"gates.service:GateService.evaluate": {"EVIDENCE_STORE(current source commit, derived status)"}},
        "write_rules": "only append_evidence of a verified envelope; status is derived from the versions in force now"},
    "verify.signed_evidence:StoreHeldEvidence": {
        "origins": {"EVIDENCE_STORE": "evd_ references resolved through B's EvidenceStore (re-verified, derived status)",
                    "CONTROLLER": "trace links and job inputs the controller holds (HeldEvidence)"},
        "consumers": {"verify.rubrics:RubricScorer.submit": {"EVIDENCE_STORE(current, signed, same digest)", "CONTROLLER"},
                      "verify.rubrics:RubricScorer.recheck": {"EVIDENCE_STORE(current, signed, same digest)", "CONTROLLER"}},
        "write_rules": "an evd_ reference the store does not hold or rejects is not citable; the judge never adds evidence"},
}

# ------------------------------------------------------------------------------------------------ type 6: threshold authority
# site: (source, policy name, tighter direction). POLICY = asmh.verify.policy.POLICY (versioned, POLICY_VERSION); data only tightens.
THRESHOLD_SITES = {
    "verify.judges:derive_calibration.min_kappa": ("POLICY", "calibration_min_kappa", "higher"),
    "verify.judges:derive_calibration.max_fpr": ("POLICY", "calibration_max_fpr", "lower"),
    "verify.judges:derive_calibration.max_fnr": ("POLICY", "calibration_max_fnr", "lower"),
    "verify.judges:derive_calibration.max_abstain_rate": ("POLICY", "calibration_max_abstain_rate", "lower"),
    "verify.validation:derive_verifier_validation.max_fnr_mandatory": ("POLICY", "verifier_max_fnr_mandatory", "lower"),
    "verify.validation:derive_verifier_validation.max_fpr": ("POLICY", "verifier_max_fpr", "lower"),
    "verify.service:VerifierService._level3.min_mutation_score": ("POLICY", "verifier_min_mutation_score", "higher"),
    "verify.mutation:MAX_MUTANTS": ("CONTROLLER_RECORD", None, None),
    "verify.judges:MAX_VALID_DAYS": ("CONTROLLER_RECORD", None, None),
    "verify.judges:RISK_CLASSES_NEEDING_BREAKDOWN": ("CONTROLLER_RECORD", None, None),
    "verify.journeys:Explorer.budget": ("CONTROLLER_RECORD", None, None),
    "verify.journeys:EXPLORE_ACTIONS_PER_SURFACE": ("CONTROLLER_RECORD", None, None),
    "verify.journeys:EXPLORE_MAX_ACTIONS": ("CONTROLLER_RECORD", None, None),
    "verify.oracles:NUMERICAL.tolerance": ("HUMAN_APPROVED", None, None),          # in a QA-attested obligation
    "verify.oracles:PERFORMANCE.limit": ("HUMAN_APPROVED", None, None),            # in a QA-attested obligation
    "gates.evaluator:evaluate_gate.threshold": ("HUMAN_APPROVED", None, None),     # human-maintained gate catalogue
    "verify.recovery:classifier_accuracy.threshold": ("OWNER_PENDING", None, None),   # AT-FR-VR-08: value not yet set by the owner
    "verify.product_runtime:application-runtime-manifest.resource_budgets": ("HUMAN_APPROVED", None, None),  # declared (R13)
    "verify.rubrics:derive.pass_threshold": ("RUBRIC_ARTIFACT", None, None),   # versioned rubric, K5 [0, 1]; mandatory never averaged
    "verify.recovery:MAX_UNKNOWN_DIAGNOSES": ("CONTROLLER_RECORD", None, None),  # owner direction 2026-12-12
    "verify.test_plan:risk_priority": ("CONTROLLER_RECORD", None, None),             # likelihood x impact table
    "verify.test_plan:WEB_SAAS_CHECK_ITEMS": ("CONTROLLER_RECORD", None, None),      # check -> profile gate item         # reference rounds 5-6 passing-claim score
}

# ------------------------------------------------------------------------------------------------ type 7: fail-open comparators
COMPARATORS = {
    "verify.scientific.rules:validate_before_freeze": "PASS",
    "verify.oracles:evaluate": "PASS",
    "verify.oracles:judged_verdict": "PASS",
    "verify.oracles:execution_score": "1.0",
    "verify.oracles:check_spec_errors": "no errors",
    "verify.oracles:resource_verdict": "PASS",
    "verify.journeys:derive_product_verdict": "PASS",
    "verify.journeys:exercised": True,
    "verify.journeys:regressions": "NOT_RECURRED",
    "verify.journeys:Explorer.run": "complete",
    "verify.journeys:values_kept": True,
    "verify.journeys:journey_restart_ops": "covered",
    "verify.product_runtime:runtime_verdict": "PASS",
    "verify.product_runtime:sandbox_isolated": "no problems",
    "verify.product_validation:ProductValidationService.validation_ok": True,
    "verify.product_validation:ProductValidationService.apv_items": "PASS items",
    "verify.product_validation:_recurrence": "NOT_RECURRED",
    "verify.manifest:runtime_manifest_current": True,
    "verify.judges:derive_calibration": "CALIBRATED",
    "verify.judges:JudgeRegistry.qualification": True,
    "verify.judges:JudgeRegistry.route": "JUDGE",
    "verify.judges:judge_identity": "equal",
    "verify.judges:family_key": "equal",
    "verify.obligations:verification_outcome": "PASS",
    "verify.service:_suite_outcome": "PASS",
    "verify.service:VerifierService._level4": "PASS",    # checkpoint 19 S1.9.6: only a decided human semantic review
    "verify.service:level_gaps": "no gaps",              # checkpoint 19 S1.9.6: selected levels 1, 3-5 decide PASS
    "verify.recovery_qualification:accuracy_report": "qualifying",   # S1.9.5: only real, human-labelled, owner threshold
    "verify.protected_store:ProtectedTestStore.usable_for_pass": True,
    "verify.integration:integration_current": True,
    # phase 2 (S2.8.1, S2.8.3, S2.7.4)
    "verify.phase2_product:session_verdict": "PASS",
    "verify.regression_scenarios:replay_native": "NOT_RECURRED",
    "verify.abi_analyzer:classify_abidiff": "COMPATIBLE",
    "verify.integration:merge_tree_passes": True,
    "verify.system:SystemVerification._judge": "PASS",
    "verify.disk:judge": "PASS",                       # CR-0022: the controller's disk observation decision
    "verify.recovery:recovery_allows_retry": True,
    "verify.monitor:audit_run": "PASS",
    "verify.mutation:mutation_outcome": "PASS",
    "verify.validation:derive_verifier_validation": "VALID",
    "verify.validation:_detected": True,
    "verify.validation:VerifierValidation.promotable": True,
    "verify.validation:VerifierValidation.level_usable": "READY",
    "verify.test_plan:profile_check_outcomes": "PASS",
    "verify.test_plan:profile_gate_evidence_outcomes": "PASS",
    "verify.test_plan:plan_current": True,
    "verify.test_plan:plan_problems": "PASS",           # checkpoint 24: the release-scope run's plan outcome
    "verify.threat_model:spec_threat_model_ready": True,
    "verify.threat_model:ThreatModelRegistry.current": "a current record",
    "verify.rubrics:item_verdict": "PASS",
    "verify.rubrics:RubricScorer.submit": "verdict PASS",
    "verify.rubrics:RubricScorer.outcome": "PASS",
    "verify.rubrics:RubricScorer.recheck": "(True, ...) passes now",
    "verify.behaviour:judge": "PASS per expectation",
    "verify.testhost_tests:judge": "PASS",
    "verify.native_verify:NativeSession.own_tests": "PASS",
    "verify.cxx_profile:run_check": "outcome PASS",
    "verify.performance_calibration:PerformanceCalibrations.judge": "PASS",
    "verify.http_timing:HttpTimingCalibrations.judge_answers": "PASS",
    "verify.product_timing:ProductAnswers.judge_requests": "PASS",
    "gates.evaluator:evaluate_gate": "PASS",
    "gates.evaluator:guard_facts": "gate_items_pass",
    "gates.evaluator:transition_for": "to PASS",
    "gates.applicability:applies": "applies=False (the gate does not apply)",
    "gates.approvals:approval_current": "no problems",
}

# Functions the scan finds that return a positive literal but decide nothing on their own (reason given).
NOT_DECISIONS = {
    "verify.allowed_skips:mandatory_requirements": "selects the APPROVED mandatory requirements a skip is compared with (verify.allowed_skips:refusal); it "
                                            "decides nothing",
    "verify.approved_records:methods_in_force": "which approvals of the verification methods have not ended, for the plane to show or to name as ended; the "
                                                "controller checks signature, time and its own ledger (verify.controller_approved.methods_in_force)",
    "verify.approved_records:shown_records": "picks from the plane's log what it shows to the verification controller; the controller verifies the "
                                             "signatures itself and decides (verify.controller_approved)",
    "verify.reference_run:reference_runs": "whether a test sees a bound; one input of verify.test_analysis:vacuity_verdict, which decides. A "
                                           "run without a result leaves OPEN, a question, never SEES (tests/dev/test_reference_run.py)",
    "verify.reference_run:reference_runs.of": "one run of reference_runs: whether its outcome is PASS",
    "verify.test_analysis:_ran": "names a run without a result UNAVAILABLE; a PASS here is held against the test (VACUOUS), never for it",
    "verify.recovery_qualification:_main": "CLI exit code for the person running a report; the decision is "
                                           "verify.recovery_qualification:accuracy_report (registered)",
    "verify.qualification:_main": "CLI exit code (0 when the report is VALID) for the person running a suite; the "
                                  "decision is verify.qualification:qualification_problems over the written result",
    "verify.rubrics:_is_pass_band": "reads a band's meaning; reached only through verify.rubrics:item_verdict (registered)",
    "verify.trace_facts:stated_behaviour": "what one run showed of one contract, a fact of a trace link; the item is decided by verify.trace_facts:trace_items "
                                           "and signed by verify.controller_gates",
    "verify.mutation:threshold_met": "the score of level 3 computed again for SEC-2, reached only through verify.gate_checks:adversarial; probed in "
                                     "tests/dev/test_security_obligations.py",
    "verify.gate_checks:adversarial": "one item of a release, SEC-2; the control plane and verify.controller_release_gates ask it, the latter signs it; probed in "
                                      "tests/dev/test_security_obligations.py, tests/dev/test_controller_release_product.py",
    "verify.controller_release_gates:_requirements": "one item of a release, REQ-1; signed with the others by verify.controller_gates and probed in "
                                                     "tests/dev/test_controller_release_product.py",
    "verify.behaviour:_transitions": "per-kind evaluator reached only through verify.behaviour:judge (registered)",
    "verify.behaviour:_messages": "as above",
    "verify.behaviour:_flows": "as above",
    "verify.behaviour:_concurrent": "as above",
    "verify.manifest:judges_cli_output": "evaluates an oracle against a silent command, where a pass counts against the check",
    "verify.behaviour:_wire": "as above, for a conversation on a TCP connection",
    "verify.behaviour:_by_argument": "one conversation, reached only through verify.behaviour:_wire",
    "verify.testhost_tests:_judge_check": "one check of a test, reached only through verify.testhost_tests:judge (registered)",
    "verify.testhost_tests:_judge_command": "one check of a command test, reached only through verify.testhost_tests:judge (registered)",
    "verify.testhost_tests:_prints": "a null command's answer (CR-0024 vacuity): input of judge, where a pass counts against the test",
    "verify.testhost_tests:_returns": "a null library's answer (CR-0024 vacuity): input of judge, where a pass counts against the test",
    "verify.testhost_tests:_throws": "as above",
    "verify.testhost_tests:_fast_enough": "as above: a performance check never makes a test non-vacuous",
    "verify.native_verify:NativeSession._performance": "a level 3 mutant is not timed; verify.testhost_tests:judge decides (registered)",
    "sched.integration.worker:merge_checks.quality_targets": "returns refusal reasons only ('APPROVED' filters the requirements read)",
    "verify.test_jobs:ProtectedTestJobs._uncovered": "names the further tests to order for an obligation that has its first one; the "
                                                     "readiness decision is verify.test_jobs:suite_status over the store",
    "verify.test_jobs:ProtectedTestJobs._unexercised": "returns the criteria that still lack a usable test (what to order); the "
                                                       "readiness decision is verify.test_jobs:suite_status over the store",
    "verify.env_currency:EnvironmentChange._finish": "completes a re-pin the owner's GRANTED escalation already decided (SW3-10); recover_environment checks it",
    "verify.product_validation:ProductValidationService._not_recurred": "selects committed PASS sessions; close_ticket still needs a person's decision",
    "verify.oracles:_left_out": "FR-06-1: true makes the verdict FAIL, never a pass",
    "verify.oracles:_expected_output": "per-type evaluator reached only through verify.oracles:evaluate (registered)",
    "verify.oracles:_numerical": "as above",
    "verify.oracles:_property": "as above",
    "verify.oracles:_state_machine": "as above",
    "verify.oracles:_protocol": "as above",
    "verify.oracles:_temporal": "as above",
    "verify.oracles:_performance": "as above",
    "verify.oracles:_visual": "as above",
    "verify.oracles:_security": "as above",
    "verify.oracles:_differential": "as above",
    **{f"verify.cli_runtime:CliSandbox.{m}": "an observation of a command-line product, as the ProductSandbox ones below"
       for m in ("_install", "_logs", "_probe", "_start")},
    **{f"verify.testhost_runtime:TestHostSandbox.{m}": "an observation of a library behind the test host, as the ones below"
       for m in ("_compile_host", "_probe", "_start")},
    "verify.product_runtime:ProductSandbox._build": "an observation of the product; runtime_verdict and derive_product_verdict decide",
    "verify.product_validation:ReleasedSandbox._build": "an observation too: the build result of the release file is there; the same verdicts decide",
    "verify.product_runtime:ProductSandbox._install": "as above",
    "verify.product_runtime:ProductSandbox._cli": "as above (CR-0017: a declared CLI command; the journey decides)",
    "verify.product_runtime:ProductSandbox._wait_started": "as above",
    "verify.product_runtime:ProductSandbox._restart": "as above",
    "verify.product_runtime:ProductSandbox._probe": "as above",
    "verify.product_runtime:ProductSandbox._dependency": "as above",
    "verify.product_runtime:ProductSandbox._click": "as above",
    "verify.product_runtime:ProductSandbox._db": "as above",
    "verify.product_validation:ProductValidationService.apv_items.item": "inner helper of apv_items (registered)",
    "sched.integration.worker:merge_checks": "factory of the MergeChecks ports; IntegrationController.merge_decision decides",
    "sched.integration.worker:monitor_findings": "returns the NON-PASS monitor verdicts (findings), never a pass",
    "verify.integration:j03_undecided": "cp22 Fverify-05: classifies a merge-tree record that is NOT PASS (the verifier's "
                                        "gap: WAIT and re-verify, or a candidate failure: PLAN); it never makes a record "
                                        "pass: verify.integration:integration_current decides (registered)",
    "sched.integration.worker:IntegrationWorker._settle": "reports the reconcile outcome (verify.integration:reconcile "
                                                          "compares the trees); decides nothing itself",
    "verify.regression:last_good_history": "CR-0026: 'VERIFIED' is the reason text of a history read, not a pass: it "
                                           "returns the set of protected tests the last-good passed, which can only "
                                           "turn TEST_FAILED into PASS_TO_PASS_FAILED (both REPAIR; never a pass, never "
                                           "a gate). Fail-closed probes (ABSENT, EMPTY, OLDER COPY, ALTERED, ALTERNATE "
                                           "PATH/ROOT): tests/dev/test_cp26_at_fr_vr_09_regression.py",
    "verify.regression:_verified_tests": "CR-0026 addendum: the shared history read of last_good_history and "
                                         "start_history (the tests an accepted attempt passed with signed, unrevoked "
                                         "PASS evidence); 'VERIFIED' is reason text, never a pass or a gate: it can "
                                         "only turn TEST_FAILED into PASS_TO_PASS_FAILED (both REPAIR). Probes: "
                                         "tests/dev/test_cp26_at_fr_vr_09_regression.py",
}
