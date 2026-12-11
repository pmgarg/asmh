"""Authority registers (draft.4 structural fix, root-cause types 3 and 4). Checked by structural_tests STR-07 and STR-08.

Type 3: an agent can write any field of its proposal that the schema does not mark x-asmh-derived. CLAIM_CONTROLS lists every such field
whose name suggests a status, verdict, approval or quality (STR-07 enumerates them from the proposal schemas, so a new field fails the
test until it is registered here) and states the control that keeps it from granting authority:

  RE_DERIVED        the controller recomputes the value and ignores or refuses the agent's (named rule)
  MUST_EQUAL        the agent's value is refused unless it equals the controller-derived value (named rule)
  BOUND_APPROVAL    the value only takes effect with a GRANTED approval bound to exactly this item (digest_of view)
  CONTROLLER_HISTORY the decision uses the controller's own history, which only grows, not the agent's current value
  RESTRICTS_ONLY    any value the agent can write can only make the outcome stricter
  ROLE_OUTPUT       the field is the output of an independent assurance job (verifier role), which is what the field is for
  HUMAN_APPROVED    the value is shown to a human who approves the record (the approval binds its digest)
  CONST             the schema allows only one value
  UNUSED            no guard or controller decision reads the field (STR-07 lists it so that a later use must be justified)
  OPEN              no structural control yet; the gap is stated in findings-h root_cause.limits (honest register, not a pass)

Review round 10 (T3-b) showed that the field list was found by NAME only, so authority-bearing fields with other names (obligation tier,
spike subtask_id, source repository, interface version) were missing. STR-07 now also enumerates the identity-bearing names in
structural_tests.IDENTITY_NAMES; fields named `version` are registered only where a decision compares them (EXPLICIT_FIELDS), because
the other `version` fields are references that the controller resolves against its own store.

Type 4: GRANTED_USES lists every function that reads an approval's GRANTED state. AUTHORITY uses must compare the approval's binding
with the current digest of its subject (directly or through approval_ok); NON_AUTHORITY uses only invalidate or deduplicate.
"""

CONTROL_KINDS = {"OPEN", "UNUSED", "RE_DERIVED", "MUST_EQUAL", "BOUND_APPROVAL", "CONTROLLER_HISTORY", "RESTRICTS_ONLY", "ROLE_OUTPUT", "HUMAN_APPROVED", "CONST"}

CLAIM_CONTROLS = {
    # ---- review round 10 (T3-b): identity-bearing fields
    "design-compilation-submit.compilation.test_obligations[].tier": ("RESTRICTS_ONLY", "tier 2 only adds controller observation; SR-01 refuses a compilation in which an approved criterion realised by an interface has no tier-2 obligation"),
    "spike-report-submit.report.subtask_id": ("MUST_EQUAL", "SR-16: must name a SPIKE subtask of the task's committed plan, one live report per subtask, and one experiment cannot back two subtasks (RV10-H07-a); replay re-checks the plan node digest"),
    "research-evidence-add.claim_ledger.sources[].identity.repository": ("RE_DERIVED", "derive_source counts a repository as PRIMARY_SOURCE_CODE only when the controller indexed it (origin INDEXED), never a builder candidate (RV10-H03-a)"),
    "research-evidence-add.claim_ledger.sources[].origin_experiment": ("RE_DERIVED", "derive_source counts it only when it names a REPLAYED_CONSISTENT spike report of this task"),
    "research-evidence-add.claim_ledger.claims[].subtask_ids": ("RESTRICTS_ONLY", "draft.5 (J05): a link counts only when the independent claim check also found the claim ANSWERS that subtask under its current definition (claim_answers); the agent's link alone can only narrow what counts (FA-J05-a to d)"),
    "research-evidence-add.claim_ledger.claims[].answers[].subtask_id": ("RE_DERIVED", "draft.5 (J05): commit_research_evidence_add drops any agent-supplied answers; the controller writes them only from ANSWERS verdicts of the independent claim check (FA-J05-d)"),
    "claim-verdict-submit.relevance[].subtask_id": ("ROLE_OUTPUT", "draft.5 (J05): submitted only by the independent CLAIM_CHECK job; bound by the controller to the subtask's current spec digest"),
    "claim-verdict-submit.relevance[].verdict": ("ROLE_OUTPUT", "draft.5 (J05): submitted only by the independent CLAIM_CHECK job; ANSWERS is the only value that lets a claim count for a subtask"),
    "interface-contract-update.contract.interface.semantics.version": ("RE_DERIVED", "interface_change compares versions as canonical dotted integers (canon.version); a breaking change needs a strictly higher version and review"),
    "design-compilation-submit.compilation.interfaces[].semantics.version": ("RE_DERIVED", "interface_change (shared with interface_contract.update) compares canonical versions"),
    "constraint-add.priority": ("HUMAN_APPROVED", "an agent-added constraint is PROPOSED; every constraint digest is part of what the owner's SPEC approval binds (digest_of requirement)"),
    "requirement-draft.priority": ("HUMAN_APPROVED", "a drafted requirement takes effect only through the owner's SPEC approval of its content"),
    "requirement-derive.priority": ("HUMAN_APPROVED", "a derived requirement takes effect only through the owner's SPEC approval (SR-14)"),
    "elicitation-report-submit.report.ambiguities[].severity": ("UNUSED", "the elicitation report is stored for the owner; no guard reads it"),
    "claim-verdict-submit.report_statements[].verdict": ("ROLE_OUTPUT", "submitted only by the independent CLAIM_CHECK verification job; SR-13 re-derives the audit from it and the ledger"),
    "design-compilation-submit.compilation.interfaces[].reuse.decision": ("RE_DERIVED", "SR-27: the controller derives REUSE/ADAPT/NEW against the catalogue (commit_design_compilation_submit) and ignores the agent's decision"),
    "interface-contract-update.contract.interface.reuse.decision": ("RE_DERIVED", "SR-27 compatibility is derived against the compilation and the brownfield catalogue"),
    "elicitation-report-submit.report.rounds[].questions[].status": ("UNUSED", "the elicitation report is stored for the owner; no guard reads it (requirements derive from the discovery report the owner approves at P02)"),
    "elicitation-report-submit.report.ambiguities[].status": ("UNUSED", "the elicitation report is stored for the owner; no guard reads it (requirements derive from the discovery report the owner approves at P02)"),
    "elicitation-report-submit.report.conflicts[].status": ("UNUSED", "the elicitation report is stored for the owner; no guard reads it (requirements derive from the discovery report the owner approves at P02)"),
    "paper-contract-submit.contract.units[].status": ("BOUND_APPROVAL", "only DESCOPED has an effect, and freeze_paper_contract requires a GRANTED approval for ('unit', contract, unit_id) bound to the unit's definition"),
    "paper-contract-submit.contract.units[].descope_approval": ("BOUND_APPROVAL", "names the approval; the approval itself must be GRANTED, for this unit, and bound to its definition"),
    "paper-contract-submit.contract.freeze_validation.status": ("RE_DERIVED", "freeze_paper_contract recomputes validate_before_freeze and overwrites it; `frozen` in a submission is refused (SR-03)"),
    "research-evidence-add.claim_ledger.claims[].materiality": ("RESTRICTS_ONLY", "DECISIVE raises the evidence bar; a recommendation must match a DECISIVE SUPPORTED claim, and the audit binds materiality (audit_claims_digest)"),
    "research-evidence-add.claim_ledger.sources[].quality": ("RE_DERIVED", "derive_source sets quality from the curated catalog and the gateway's fetch record"),
    "research-evidence-add.claim_ledger.sources[].fresh": ("RE_DERIVED", "derive_source sets freshness from the fetched locator and the catalog version"),
    "research-plan-update.plan.subtasks[].status": ("CONTROLLER_HISTORY", "has-run is taken from ran_subtasks (controller history); SUCCEEDED counts only with accepted evidence or a replayed spike; WAIVED needs a bound approval"),
    "research-plan-update.plan.subtasks[].waiver": ("BOUND_APPROVAL", "waiver.approval must be GRANTED for ('subtask', plan, id) and bind the subtask's current definition"),
    "research-plan-update.plan.subtasks[].waiver.approval": ("BOUND_APPROVAL", "as above"),
    "research-plan-update.plan.reflections[].verdict": ("RESTRICTS_ONLY", "self-review discipline (P19): it can only block execution of an action (SR-09), never resolve research"),
    "research-plan-update.plan.reflections[].outcomes[].result": ("RESTRICTS_ONLY", "as above"),
    "research-report-submit.report.extracted_statements[].verdict": ("RE_DERIVED", "replaced by the independent CLAIM_CHECK job's statements before the audit (claim_verdict.submit)"),
    "research-report-submit.report.audit.status": ("MUST_EQUAL", "SR-13: refused unless equal to the derived audit; the authoritative audit is the controller's (artifact field, not the record)"),
    "task-graph-update.add_tasks[].repairs_incident": ("CONTROLLER_HISTORY", "round 8, K10: accepted only when the proposing task is the open incident's own OPERATIONS task (incident.repair_task, set by the control plane when the incident opened); otherwise refused"),
    "task-graph-update.add_tasks[].risk_class": ("RESTRICTS_ONLY", "release and staging decisions use the project's risk class (derived at intake); a task's risk class is advisory for scheduling"),
    "trace-link-discover.link[].validation.status": ("CONST", "schema const PROPOSED; validate_link computes the validation"),
    "trace-link-propose.link[].validation.status": ("CONST", "schema const PROPOSED; validate_link computes the validation"),
}

GRANTED_USES = {
    ("predicates.py", "approval_ok"): ("AUTHORITY", "the digest-bound check itself"),
    ("kernel.py", "commit_research_plan_update"): ("AUTHORITY", "waiver: subject ('subtask', plan, id) and binding of the subtask definition (_waiver_ok)"),
    ("kernel.py", "_waiver_ok"): ("AUTHORITY", "as above"),
    ("kernel.py", "freeze_paper_contract"): ("AUTHORITY", "descope: subject ('unit', contract, id) and binding of the unit definition"),
    ("kernel.py", "accept_adr"): ("AUTHORITY", "RISK_ACCEPTANCE bound to the ADR digest"),
    ("kernel.py", "derive_depth"): ("AUTHORITY", "DISCOVERY approval bound to the discovery report digest"),
    ("kernel.py", "depth"): ("AUTHORITY", "approval_ok on the project plus the named override approval"),
    ("kernel.py", "resolve_mismatch"): ("NON_AUTHORITY", "prevents a second escalation for the same intent"),
    ("kernel.py", "eff_invalidation_fan_out"): ("NON_AUTHORITY", "invalidates GRANTED or REQUESTED approvals of a changed subject (A04)"),
    ("kernel.py", "_admission_decision"): ("AUTHORITY", "dependency REVIEW: subject ('dependency', name, version|scope) and binds == digest of the dependency view (draft.6 r2, P17; round 4: one admission decision used at proposal and re-decided at merge)"),
    ("kernel.py", "_endpoint_current"): ("NON_AUTHORITY", "trace endpoint currency (an APPROVAL node is current at its stated version)"),
}

# ------------------------------------------------------------------------------------------------ draft.5 (final audit J07): three more classes
# Type 5, store provenance. Every store that holds both controller-made and agent-influenced entries tags each entry with an origin the
# controller sets; every consumer that grants quality or authority from the store names the origins it accepts. STR-11 attacks each pair.
PROVENANCE_STORES = {
    "interface_catalogue": {"origins": {"INDEXED": "index_repository (brownfield commit)"},
                            "consumers": {"Kernel.commit_interface_contract_update": {"INDEXED"}, "Kernel.design_compilation(known interfaces)": {"INDEXED"}},
                            "write_rules": "review round 17 (RV17-J01-c): one definition per id; a re-index replaces it only when interface_change is COMPATIBLE, otherwise a PENDING_REVIEW interface-contract"},
    "code": {"origins": {"INDEXED": "controller index of an existing commit (index_repository)", "CANDIDATE": "builder workspace snapshot at completion (_complete_run)"},
             "consumers": {"derive_source": {"INDEXED"}, "admit_repair_ticket": {"INDEXED", "CANDIDATE(same task)"}, "resolve(CODE_FILE)": {"INDEXED", "CANDIDATE"}},
             "write_rules": "a candidate ref can never overwrite an entry of another origin or owner; an index can never overwrite a candidate"},
    "evidence": {"origins": {"CONTROLLER": "record_evidence by the verification controller"}, "consumers": {"derive_obligations": {"CONTROLLER"}, "Kernel._feasibility_verdict": {"CONTROLLER(obligation == constraint)"}},
                 "write_rules": "no agent-reachable operation writes evidence (STR-01 classification)"},
    "artifacts(feasibility evidence)": {"origins": {"CONTROLLER": "feasibility-check (record_feasibility_check) and spike-report replayed by the controller"},
                 "consumers": {"Kernel._feasibility_verdict": {"feasibility-check(same constraint)", "spike-report REPLAYED_CONSISTENT (subtask in established_by)"}},
                 "write_rules": "review round 11 (RV11-J02-a/b, RV11-J07-a): no other artifact type (ADR, interface contract, any ACCEPTED agent artifact) counts as feasibility evidence"},
    "artifacts(product validation)": {"origins": {"CONTROLLER": "product-validation-session and defect-ticket written only by validate_product / close_defect_ticket; application-runtime-manifest written by register_runtime_manifest (untrusted DATA, checked for coverage, action and check steps, and no narrowing)",
                 "PRODUCT_GROUND_TRUTH": "pages, operations and dependencies the running product itself reports (sitemap, dependency report), never the manifest"},
                 "consumers": {"Kernel.product_validation_ok": {"CONTROLLER(session for the same subject and stage, current manifest, requirements and environment)"},
                               "Kernel.close_defect_ticket": {"CONTROLLER(later PASS session, same stage and subject, NOT_RECURRED)"},
                               "gate APV-1..3, guard L07, authorise_merge and I01": {"CONTROLLER"}},
                 "write_rules": "review round 12 (RV12-APV-a..d, RV12-J07-a): no agent-reachable operation writes these artifacts; manifest versions never narrow while their criteria are mandatory"},
    "artifacts(integration and calibration)": {"origins": {"CONTROLLER": "integration-verification (verify_integration, CI result of the exact tree); judge-calibration-report (calibrate_judge); calibration-item-set (register_calibration_items, human session)"},
                 "consumers": {"Kernel.current_integration": {"CONTROLLER"}, "Kernel.judge_qualification": {"CONTROLLER(latest report of the same family and configuration)"}},
                 "write_rules": "review round 12 (RV12-J07-a, RV12-J04): requalification after a failure uses only item sets registered after it, with no reused item"},
    "claim-ledger.answers": {"origins": {"CLAIM_CHECK": "independent claim check relevance verdicts (J05)"}, "consumers": {"accepted_subtasks": {"CLAIM_CHECK"}, "derive_outcome": {"CLAIM_CHECK"}},
                             "write_rules": "research_evidence.add drops any agent-supplied answers"},
}

# Type 6, threshold authority. Every threshold a decision reads; source POLICY means semantic.POLICY (versioned); data may only tighten.
THRESHOLD_SITES = {
    "calibrate_judge.valid_for": ("CONTROLLER_RECORD", None, None),      # 1..90 days            # review round 17 (RV17-J07-c)
    "Kernel.JUDGE_RISK_CLASSES_NEEDING_BREAKDOWN": ("CONTROLLER_RECORD", None, None),   # HIGH, CRITICAL
    # review round 18 (RV18-J02-c): the target is CALLER DATA frozen in the basis (no approval of its own); it gains human authority only
    # through the architect's REVIEW of the comparison that cites the basis digest (guard P07 requires that REVIEW)
    "architecture-basis.constraint.target": ("CALLER_DATA_REVIEWED_VIA_COMPARISON", None, None),       # spike counts only against a frozen target (RV17-J02-a)
    "derive_spike.rel_tol": ("POLICY", "spike_rel_tol_max", "lower"),
    "derive_calibration.min_kappa": ("POLICY", "calibration_min_kappa", "higher"),
    "derive_calibration.max_fpr": ("POLICY", "calibration_max_fpr", "lower"),
    "derive_calibration.max_fnr": ("POLICY", "calibration_max_fnr", "lower"),
    "derive_calibration.max_abstain_rate": ("POLICY", "calibration_max_abstain_rate", "lower"),
    "sr23_optimisation.min_meaningful_improvement": ("POLICY", "harness_min_meaningful_improvement", "higher"),
    "derive_verifier_validation.max_fnr_mandatory": ("POLICY", "verifier_max_fnr_mandatory", "lower"),
    "derive_verifier_validation.max_fpr": ("POLICY", "verifier_max_fpr", "lower"),
    "derive_rubric_verdict.pass_threshold": ("CONTROLLER_RECORD", None, None),       # rubrics are created by the controller only
    "derive_replay.tolerance": ("HUMAN_APPROVED", None, None),                         # frozen paper contract; tolerances approved by an expert (SR-03)
    "sr05_gates.threshold": ("HUMAN_APPROVED", None, None),                            # gate catalogue is human-maintained configuration
    "product_validation.Explorer.budget": ("CONTROLLER_RECORD", None, None),           # exploration action budget set by the controller (review round 12, RV12-J07-c)
    "product_validation.EXPLORE_ACTIONS_PER_SURFACE": ("CONTROLLER_RECORD", None, None),   # per-surface action allowance (review round 13, RV13-J07-a)
    "product_validation.EXPLORE_MAX_ACTIONS": ("CONTROLLER_RECORD", None, None),            # hard cap; exhaustion = incomplete exploration (UNVERIFIABLE)
    "application-runtime-manifest.resource_budgets": ("HUMAN_APPROVED", None, None),   # declared, NOT evaluated by the reference kernel (open risk R13)
}

# Type 7, fail-open comparators. Every function that can return a positive compatibility, eligibility or authority decision; for input it
# does not understand it must return a non-positive value. STR-13 feeds each one unknown and unsupported inputs.
COMPARATORS = {
    "compat.compare": "COMPATIBLE",
    "semantic.schema_compat": "COMPATIBLE",
    "semantic._schemas_equivalent": True,
    "semantic.derive_flow_compat": "COMPATIBLE",
    "semantic.derive_interface_reuse": ("REUSE", "ADAPT"),
    "Kernel._feasibility_verdict": "PASS",
    "semantic.derive_spike": "REPLAYED_CONSISTENT",
    "semantic.derive_calibration": "CALIBRATED",
    "Kernel.judge_qualification": True,
    "semantic.claim_answers": True,
    "semantic.answered_unknowns": "non-empty",
    "semantic.numeric_pass": True,
    "product_validation.derive_product_verdict": "PASS",
    "Kernel.product_validation_ok": True,
    "Kernel.current_product_validation": "a session",
    "Kernel.close_defect_ticket": "CLOSED",
    "Kernel.current_integration": "a verification",
    "semantic.derive_coverage": "COMPLETE",
    # review round 14 (RV14-J07-a/b, RV13-J07-b): further positive-decision sites
    "semantic.signature_change_verdicts": "all COMPATIBLE",
    "product_validation.exercised": True,
    "product_validation.regressions": "NOT_RECURRED",
    "product_validation.Explorer.run": "complete",
    # review round 17 (RV17-J07-a): identity and equality forms that decide REUSE, 'unchanged' or which calibration qualifies a judge
    "semantic._ident": "equal",
    "semantic._sig_equivalent": True,
    "Kernel.interface_change": "all COMPATIBLE",
    "Kernel._judge_identity": "equal",
    "Kernel._spike_meets": "PASS",
    "product_validation.needs_restart_check": False,
    # review round 18 (RV18-J01, RV18-J04-b, RV18-APV-b, RV18-J07-a)
    "compat.safe_pattern": True,
    "compat.well_formed": True,
    "product_validation.values_kept": True,
    "Kernel._family": "equal",
    # review round 19 (RV19-J01-a, RV19-APV-c)
    "compat._exact_numbers": True,
    "product_validation.journey_restart_ops": "covered",
    # review round 21 (RV21-J07-b, RV21-J01, RV21-APV): the structural decision functions of the expected-state model and the total
    # interface comparison
    "product_validation.ShadowModel.diff": "no discrepancy",
    "product_validation.ShadowModel.apply": "an id",
    "product_validation.effect_of": "a write effect",
    "product_validation.run_journeys": "PASS",
    "semantic.interface_part_verdicts": "no changed part",
}
