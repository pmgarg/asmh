"""Generate the K5 JSON Schemas (2020-12). Version 1.0.0-draft.3.
Usage: python gen_schemas.py <out_dir>.  Source of truth for every schema file; never edit generated JSON by hand."""
import json, os, sys
import yaml
OUT = sys.argv[1]
BASE = "https://schemas.asmh.local/v1/"
D12 = "https://json-schema.org/draft/2020-12/schema"
def S(t="string", **kw): d = {"type": t}; d.update(kw); return d
def arr(x, **kw): d = {"type": "array", "items": x}; d.update(kw); return d
def obj(props, req=None, extra=False, **kw):
    d = {"type": "object", "properties": props, "additionalProperties": extra}
    d["required"] = req if req is not None else list(props.keys()); d.update(kw); return d
def enum(*v): return {"type": "string", "enum": list(v)}
def const(v): return {"const": v}
def C(n, up=1): return {"$ref": ("../" * up) + f"common.schema.json#/$defs/{n}"}
def iff(cond_props, then, els=None):
    d = {"if": {"properties": cond_props, "required": list(cond_props.keys())}, "then": then}
    if els is not None: d["else"] = els
    return d

# ---------------------------------------------------------------- common
TASK_KINDS = ["DISCOVERY", "ELICITATION", "RESEARCH", "PLANNING", "DESIGN", "IMPLEMENTATION", "REPAIR", "OPERATIONS", "VERIFICATION_JOB"]
ASSURANCE_TYPES = ["TEST_AUTHORING", "SEMANTIC_JUDGE", "CLAIM_CHECK", "TRACE_DISCOVERY", "REQUIREMENT_REVIEW"]
PRE_SPEC = ["DISCOVERY", "ELICITATION", "RESEARCH", "PLANNING"]
FAILURE = ["LOCAL_DEFECT", "REQUIREMENT_MISUNDERSTANDING", "INCOMPATIBLE_DEPENDENCY", "ARCHITECTURAL_LIMIT", "REGRESSION", "ENVIRONMENT", "POLICY", "OUTPUT_INVALID", "REPEATED_FAILURE", "BUDGET_EXHAUSTED", "INFRASTRUCTURE", "MISSING_INFORMATION", "VERIFICATION_LIMITATION", "UNKNOWN"]
common = {"$schema": D12, "$id": BASE + "common.schema.json", "title": "ASMH common definitions", "$defs": {
 "id": S(pattern="^[a-z]{3}_[0-9A-HJKMNP-TV-Z]{26}$", description="<prefix>_<ULID>"),
 "digest": S(pattern="^sha256:[0-9a-f]{64}$"),
 "commit": S(pattern="^[0-9a-f]{40}$"),
 "timestamp": S(format="date-time"),
 "version": S("integer", minimum=1),
 "versionRef": obj({"id": {"$ref": "#/$defs/id"}, "version": {"$ref": "#/$defs/version"}}),
 "criterionId": S(pattern="^req_[0-9A-HJKMNP-TV-Z]{26}\\.AC[0-9]+$"),
 "dataClass": enum("SOURCE_CODE", "SPEC", "PROMPT_TRACE", "PROJECT_MEMORY", "TEST_DATA", "SECRET", "CUSTOMER_DATA", "EVIDENCE_AUDIT"),
 "riskClass": enum("LOW", "MEDIUM", "HIGH", "CRITICAL"),
 "principal": obj({"id": S(), "kind": enum("human", "agent_role", "service")}),
 "failureClass": dict(enum(*FAILURE), description="Recovery class (LLD C03.5). UNKNOWN never defaults to LOCAL_DEFECT."),
 "taskKind": enum(*TASK_KINDS),
 "projectState": enum("INTAKE", "DISCOVERY", "REQUIREMENTS", "RESEARCH", "DESIGN", "IMPLEMENTATION", "VERIFICATION", "RELEASE", "OPERATIONS", "RETIRING", "RETIRED"),
 "policyBundle": obj({"version": S(), "digest": {"$ref": "#/$defs/digest"}}),
 "model": obj({"provider": S(), "model_id": S(), "model_version": S()}),
 "budget": obj({"tokens": S("integer", minimum=0), "cost_usd": S("number", minimum=0), "wall_seconds": S("integer", minimum=0)}),
 "lease": obj({"lease_id": S(), "fencing_token": S("integer", minimum=1), "expires_at": {"$ref": "#/$defs/timestamp"}}),
 "sourceLocator": obj({"source_id": S(), "kind": enum("SECTION", "EQUATION", "ALGORITHM", "TABLE", "FIGURE", "PAGE", "LINE_RANGE", "URL_FRAGMENT", "TIMESTAMP", "CELL", "REGION"), "value": S(), "excerpt_digest": {"$ref": "#/$defs/digest"}}, req=["source_id", "kind", "value"]),
 "artifactRef": obj({"artifact_id": {"$ref": "#/$defs/id"}, "digest": {"$ref": "#/$defs/digest"}}),
 "verdict": enum("PASS", "FAIL", "UNVERIFIABLE"),
}}

def deep_merge(a, b):
    for k, v in b.items():
        if k in a and isinstance(a[k], dict) and isinstance(v, dict): deep_merge(a[k], v)
        else: a[k] = v
    return a

def header(atype):
    return {"artifact_type": const(atype), "schema_version": const("1.0.0-draft.3"), "project_id": C("id"), "version": C("version"),
            "created_at": C("timestamp"), "produced_by": obj({"principal": C("principal"), "run_id": C("id"), "task_id": C("id")}, req=["principal"])}
HREQ = ["artifact_type", "schema_version", "project_id", "version", "created_at", "produced_by"]
def artifact(name, title, desc, props, req, extra=None):
    allp = header(title.replace(" ", "")); allp.update(props)
    s = {"$schema": D12, "$id": BASE + f"artifacts/{name}.schema.json", "title": title, "description": desc, "type": "object",
         "additionalProperties": False, "properties": allp, "required": HREQ + req}
    if extra: deep_merge(s, extra)
    return name, s

# ---------------------------------------------------------------- entities (the 14 v1.0 core entities + DefectReport)
def entity(name, title, props, req, desc, extra=None):
    allp = {"id": C("id"), "version": C("version"), "project_id": C("id"), "data_class": C("dataClass"), "created_at": C("timestamp"), "created_by": C("principal"), "digest": C("digest")}
    allp.update(props)
    s = {"$schema": D12, "$id": BASE + f"entities/{name}.schema.json", "title": title, "description": desc, "type": "object", "additionalProperties": False,
         "properties": allp, "required": ["id", "version", "project_id", "data_class", "created_at", "created_by"] + req}
    if extra: deep_merge(s, extra)
    return name, s

APPROVAL_STATES = ["REQUESTED", "GRANTED", "DENIED", "EXPIRED", "STALE", "REVOKED"]
WAIVER_STATES = ["REQUESTED", "ACTIVE", "DENIED", "EXPIRED", "REVOKED", "STALE"]
APPROVAL_KINDS = ["SPEC", "DISCOVERY", "TEST_REVIEW", "ASK", "ESCALATION", "REVIEW", "STAGING_DEPLOY", "RELEASE", "POLICY_CHANGE", "HARNESS_PROMOTION", "RISK_ACCEPTANCE"]
GATES = ["REQUIREMENTS", "ARCHITECTURE", "FUNCTIONALITY", "REGRESSION", "QUALITY", "SECURITY", "SUPPLY_CHAIN", "DATA", "COMPLIANCE", "OPERATIONS"]
TASK_STATES = ["PENDING", "BLOCKED", "READY", "LEASED", "RUNNING", "SUSPENDED", "VERIFYING", "SUCCEEDED", "FAILED_RETRYABLE", "FAILED_TERMINAL", "CANCELLED", "INVALIDATED"]
RUN_STATES = ["REQUESTED", "NEGOTIATING", "REJECTED", "STARTING", "RUNNING", "SUSPENDED", "RESUMING", "CANCELLING", "CANCELLED", "COMPLETED", "FAILED", "EXPIRED", "SUPERSEDED"]
RELEASE_STATES = ["DRAFT", "CANDIDATE", "PRE_STAGING_CHECKS", "STAGING_AUTHORIZED", "DEPLOYING_STAGING", "STAGING_VERIFYING", "STAGING_VERIFIED", "READY_FOR_PRODUCTION_APPROVAL", "PRODUCTION_APPROVED", "CANARY", "PROMOTING", "DEPLOYED", "ROLLING_BACK", "ROLLED_BACK", "FAILED"]
GATE_STATES = ["PASS", "FAIL", "PENDING", "BLOCKED", "STALE", "NOT_APPLICABLE", "WAIVED"]
INTENT_STATES = ["INTENDED", "EXECUTING", "CONFIRMED", "UNKNOWN", "MISMATCH", "RECONCILED", "ABORTED"]
INTENT_KINDS = ["MERGE", "DEPLOY_STAGING", "DEPLOY_CANARY", "DEPLOY_FULL", "ROLLBACK", "TICKET", "PUBLISH", "MESSAGE"]
POLICIES = ["egress_control", "secret_isolation", "tool_policy_hook", "fs_confinement", "subprocess_containment", "resume", "cancel", "telemetry", "subagent_inheritance", "private_model_route"]
ARTIFACT_KINDS = ["SOURCE_COMMIT", "BUILD_OUTPUT", "CONTAINER_IMAGE", "DOCUMENT", "SBOM", "REPORT", "CONTEXT_BUNDLE", "LOG", "PROJECT_REQUEST", "TYPED_RECORD"]
INTERFACE_KINDS = ["UI_VIEW", "API_OPERATION", "DATA_ENTITY", "EVENT_MESSAGE", "PROTOCOL_MESSAGE", "STATE_MACHINE", "NUMERIC_ROUTINE", "CLI_COMMAND", "LIBRARY_API", "HARDWARE_INTERFACE", "DATA_PIPELINE_STAGE", "CONFIG_SCHEMA", "JOB"]

E = [
 entity("organization-policy", "OrganizationPolicy", {"approved_tools": arr(S()), "approved_registries": arr(S()), "licence_allowlist": arr(S()), "model_rules": arr(obj({"data_class": C("dataClass"), "allowed_providers": arr(S()), "private_only": S("boolean"), "residency": S()})), "security_rules_bundle": C("policyBundle")}, ["approved_registries", "model_rules", "security_rules_bundle"], "Approved tools, packages, licences, security, model and data rules."),
 entity("project", "Project", {"name": S(), "scope": S(), "profile_ids": arr(S(), maxItems=2), "domain_profile": S(description="ID of a profile-definition artifact (C10 domain profile)"), "owners": arr(C("principal"), minItems=1), "risk_class": C("riskClass"), "kind": enum("GREENFIELD", "BROWNFIELD"), "repository": S(format="uri"), "lifecycle_state": C("projectState"), "on_hold": S("boolean"), "hold_reason": enum("HUMAN", "CONVERGENCE_STALLED", "BUDGET", "INCIDENT"), "request_ref": C("artifactRef")},
        ["name", "scope", "owners", "risk_class", "kind", "lifecycle_state", "on_hold"], "Scope, profile, owners, risk class and lifecycle state (K2 project machine).",
        {"allOf": [iff({"on_hold": const(True)}, {"required": ["hold_reason"]})]}),
 entity("requirement", "Requirement", {"title": S(), "statement": S(), "kind": enum("BUSINESS", "FUNCTIONAL", "NON_FUNCTIONAL"), "priority": enum("MANDATORY", "PREFERRED", "OPTIONAL"), "critical": S("boolean"), "state": enum("DRAFT", "PROPOSED", "APPROVED", "SUPERSEDED", "WITHDRAWN"), "acceptance_criteria": arr(obj({"id": C("criterionId"), "given": S(), "when": S(), "then": S()}), minItems=1), "prohibitions": dict(arr(obj({"id": S(), "rule": S()}, req=["id", "rule"])), description="Draft.6 (P10 §3.3): explicit rules tests cannot capture; each is a critical code-review checklist item"), "quality_characteristic": S(description="ISO/IEC 25010 characteristic for NFRs"), "target": S(), "parent": C("versionRef"), "depends_on": arr(C("versionRef")), "source_refs": arr(C("sourceLocator")), "assumption_ids": arr(S()), "elicitation_report": C("artifactRef"), "approver": C("principal")},
        ["title", "statement", "kind", "priority", "state", "acceptance_criteria"], "Requirement with priority, acceptance criteria, sources, assumptions and approver.",
        {"allOf": [iff({"kind": const("NON_FUNCTIONAL")}, {"required": ["quality_characteristic", "target"]}), iff({"state": const("APPROVED")}, {"required": ["approver"]})]}),
 entity("constraint", "Constraint", {"statement": S(), "category": S(), "priority": enum("MANDATORY", "PREFERRED"), "rank": S("integer", minimum=0, description="Order among PREFERRED constraints; lower wins"),
        "relation": obj({"type": enum("AND", "THEN", "PRIORITY"), "members": arr(C("versionRef"), minItems=2), "direction": enum("FIRST_BEFORE_SECOND", "ANY_ORDER")}, req=["type", "members"]),
        "check_kind": enum("RULE", "TEST", "LLM_JUDGE", "MANUAL"), "checker": obj({"name": enum("path_filter", "file_count", "line_count", "command_presence", "command_arg_check", "action_sequence", "import_check", "regex_match", "diff_size", "commit_message", "dependency_set", "network_usage"), "params": S("object")}),
        "evidence_type": dict(enum("DIFF", "TRAJECTORY", "RUNTIME", "FINAL_RESPONSE", "COMMIT_MESSAGE", "SOURCE"), description="Draft.6 (P13 §5): TRAJECTORY is the controller event log; FINAL_RESPONSE is evidence only for reporting constraints (what the report states), never that an action happened"), "applies_to": arr(C("versionRef"))},
        ["statement", "priority", "check_kind", "evidence_type"], "Machine-checked constraint (ANCHOR atomic or composite). PRIORITY never overrides a MANDATORY constraint.",
        {"allOf": [iff({"check_kind": const("RULE")}, {"required": ["checker"]}), iff({"relation": {"properties": {"type": const("THEN")}, "required": ["type"]}}, {"properties": {"relation": {"required": ["direction"]}}})]}),
 entity("research-evidence", "ResearchEvidence", {"level": S("integer", minimum=0, maximum=3), "question": S(), "plan": C("artifactRef"), "claim_ledger": C("artifactRef"), "paper_contract": C("artifactRef"),
        "sources": arr(obj({"source_id": S(), "url": S(format="uri"), "retrieved_at": C("timestamp"), "content_digest": C("digest"), "title": S(), "published_or_version": S(), "source_type": enum("PAPER", "OFFICIAL_DOCS", "STANDARD", "SOURCE_CODE", "BENCHMARK", "VENDOR", "BLOG", "FORUM", "OTHER"), "credibility": enum("PRIMARY", "SECONDARY", "TERTIARY")}, req=["source_id", "url", "retrieved_at", "content_digest", "source_type", "credibility"]), minItems=1),
        "outcome": enum("SUFFICIENT", "INCONCLUSIVE", "BUDGET_EXHAUSTED", "SOURCE_UNAVAILABLE", "EXPERT_REVIEW_REQUIRED"), "stopping_reason": S(), "decision_ref": C("versionRef"), "task_ref": C("versionRef")},
        ["level", "question", "sources", "outcome", "stopping_reason"], "Research result: sources, claim ledger, plan and stopping outcome (C09). Claim status is set by the independent claim checker, never by the research agent.",
        {"allOf": [iff({"level": {"minimum": 2}}, {"required": ["plan", "claim_ledger"]}), iff({"level": const(3)}, {"required": ["paper_contract"]})]}),
 entity("architecture-decision", "ArchitectureDecision", {"title": S(), "context": S(), "options": arr(obj({"name": S(), "pros": arr(S()), "cons": arr(S()), "evidence_claims": arr(S())}, req=["name", "pros", "cons"]), minItems=1), "choice": S(), "evidence_refs": arr(C("versionRef")), "unresolved_limitations": arr(S()), "status": enum("PROPOSED", "ACCEPTED", "SUPERSEDED", "REJECTED"), "checks": arr(obj({"kind": enum("LAYERING", "CONTRACT_TEST", "MIGRATION_TEST", "FITNESS_FUNCTION"), "ref": S()})), "research_level": S("integer", minimum=0, maximum=3)},
        ["title", "context", "options", "choice", "status"], "ADR with options, choice, evidence, limitations and compiled checks.",
        {"allOf": [iff({"research_level": {"minimum": 2}}, {"required": ["evidence_refs"], "properties": {"evidence_refs": {"minItems": 1}}})]}),
 entity("component", "Component", {"name": S(), "interface_contract": obj({"kind": enum("OPENAPI", "ASYNCAPI", "PROTO", "MODULE", "UI_EVENTS", "DB_SCHEMA", "DESIGN_COMPILATION"), "ref": S(), "digest": C("digest")}), "owner": C("principal"), "realises": arr(C("versionRef"))},
        ["name", "interface_contract"], "Module, interface contract, owner."),
 entity("task", "Task", {"objective": S(), "completion_check": S(), "kind": C("taskKind"), "role": enum("planner", "builder", "verifier", "research"), "state": enum(*TASK_STATES), "suspended_from": enum("RUNNING", "VERIFYING"),
        "authorization_basis": obj({"kind": enum("PROJECT_REQUEST", "APPROVED_REQUIREMENTS", "INCIDENT", "MAINTENANCE"), "request_ref": C("artifactRef"), "incident_id": C("id"), "maintenance_item": S()}, req=["kind"]),
        "requirement_refs": arr(C("versionRef")), "acceptance_criteria_refs": arr(C("criterionId")), "depends_on": arr(C("id")), "component_refs": arr(C("id")), "interface_refs": arr(S()), "required_policies": arr(enum(*POLICIES)), "risk_class": C("riskClass"), "budget": C("budget"), "attempt": S("integer", minimum=0), "max_attempts": S("integer", minimum=1), "last_failure_class": C("failureClass"), "suspension_reason": S(), "rejected_runtimes": arr(S())},
        ["objective", "completion_check", "kind", "role", "state", "authorization_basis", "requirement_refs", "depends_on", "required_policies", "risk_class", "budget", "attempt", "max_attempts"],
        "Task with kind and authorization basis (K2 AUTH-1..3).",
        {"allOf": [
          iff({"kind": {"enum": ["IMPLEMENTATION", "REPAIR"]}}, {"properties": {"requirement_refs": {"minItems": 1}, "acceptance_criteria_refs": {"minItems": 1}, "authorization_basis": {"properties": {"kind": const("APPROVED_REQUIREMENTS")}}}, "required": ["acceptance_criteria_refs"]}),
          iff({"kind": const("DESIGN")}, {"properties": {"requirement_refs": {"minItems": 1}, "authorization_basis": {"properties": {"kind": const("APPROVED_REQUIREMENTS")}}}}),
          iff({"kind": {"enum": ["DISCOVERY", "ELICITATION", "PLANNING"]}}, {"properties": {"role": const("planner"), "authorization_basis": {"properties": {"kind": {"enum": ["PROJECT_REQUEST", "APPROVED_REQUIREMENTS"]}}}}}),
          iff({"kind": const("RESEARCH")}, {"properties": {"role": const("research")}}),
          iff({"authorization_basis": {"properties": {"kind": const("PROJECT_REQUEST")}, "required": ["kind"]}}, {"properties": {"kind": {"enum": PRE_SPEC}, "authorization_basis": {"required": ["request_ref"]}}}),
          iff({"kind": const("OPERATIONS")}, {"properties": {"authorization_basis": {"properties": {"kind": {"enum": ["INCIDENT", "MAINTENANCE"]}}}}}),
          iff({"state": const("SUSPENDED")}, {"required": ["suspended_from", "suspension_reason"]})]}),
 entity("execution-run", "ExecutionRun", {"task_ref": C("versionRef"), "state": enum(*RUN_STATES), "mode": enum("START", "RESUME", "RESTART"), "restart_of": C("id"), "checkpoint_seq": S("integer"), "runtime": obj({"name": S(), "version": S(), "adapter_digest": C("digest")}), "model": C("model"), "model_profile": C("artifactRef"), "tools": arr(S()), "policy_bundle": C("policyBundle"), "config_digest": C("digest"), "context_bundle_digest": C("digest"), "lease": C("lease"), "usage_records": arr(S()), "trace_id": S(), "result_ref": S()},
        ["task_ref", "state", "mode", "runtime", "model", "policy_bundle", "config_digest", "context_bundle_digest"], "One attempt of one runtime on one task; RESTART runs carry restart_of and a checkpoint.",
        {"allOf": [iff({"mode": const("RESTART")}, {"required": ["restart_of", "checkpoint_seq"]})]}),
 entity("artifact", "Artifact", {"kind": enum(*ARTIFACT_KINDS), "artifact_schema": S(format="uri", description="$id of the typed-record schema when kind is TYPED_RECORD"), "artifact_digest": C("digest"), "uri": S(), "media_type": S(), "bytes": S("integer", minimum=0), "produced_by": C("id"), "source_commit": C("commit")},
        ["kind", "artifact_digest", "uri"], "Code, document, build output or typed engineering record (content-addressed).",
        {"allOf": [iff({"kind": const("TYPED_RECORD")}, {"required": ["artifact_schema"]})]}),
 entity("verification-evidence", "VerificationEvidence", {"scope": enum("CRITERION", "GATE_ITEM", "RUBRIC", "SCIENTIFIC_REPLAY", "TRACE_VALIDATION", "STAGING_LEVEL5", "CONSTRAINTS"),
        "subject": obj({"requirement": obj({"id": C("id"), "version": C("version"), "criterion_id": C("criterionId")}, req=["id", "version"]), "gate_item": obj({"gate": enum(*GATES), "item": S()}), "source_commit": C("commit"), "artifact_digests": arr(C("digest"), minItems=1)}, req=["source_commit", "artifact_digests"]),
        "test_suite": obj({"tier": S("integer", enum=[1, 2]), "suite_id": S(), "digest": C("digest")}), "environment_digest": C("digest"), "policy_bundle": C("policyBundle"),
        "verifier": obj({"kind": enum("service", "human"), "identity": S(), "version": S()}), "execution_profile": enum("static", "candidate_blackbox", "candidate_in_process", "semantic_judge", "staging"),
        "level": S("integer", minimum=1, maximum=5), "rubric_score": C("artifactRef"), "replay_record": C("artifactRef"), "trace_report": C("artifactRef"),
        "result": obj({"outcome": enum("PASS", "FAIL", "ERROR", "UNVERIFIABLE"), "details": S(), "logs_ref": S(), "logs_digest": C("digest"), "gaps": arr(S())}, req=["outcome", "details", "logs_digest", "gaps"]), "supersedes": C("id"), "envelope_ref": S()},
        ["scope", "subject", "test_suite", "environment_digest", "policy_bundle", "verifier", "execution_profile", "level", "result"], "Signed verification evidence per contract K3.",
        {"allOf": [iff({"scope": const("CRITERION")}, {"properties": {"subject": {"required": ["requirement"], "properties": {"requirement": {"required": ["criterion_id"]}}}}}),
                   iff({"scope": const("GATE_ITEM")}, {"properties": {"subject": {"required": ["gate_item"]}}}),
                   iff({"scope": const("RUBRIC")}, {"required": ["rubric_score"]}), iff({"scope": const("SCIENTIFIC_REPLAY")}, {"required": ["replay_record"]}), iff({"scope": const("TRACE_VALIDATION")}, {"required": ["trace_report"]}),
                   iff({"scope": const("STAGING_LEVEL5")}, {"properties": {"level": const(5), "execution_profile": const("staging")}})]}),
 entity("approval", "Approval", {"record_type": enum("APPROVAL", "WAIVER"), "kind": enum(*(APPROVAL_KINDS + ["WAIVER"])), "state": enum(*sorted(set(APPROVAL_STATES + WAIVER_STATES))), "scope": obj({"action": S(), "target": S(), "params_digest": C("digest")}, req=["action", "target"]),
        "binds": obj({"requirement_versions": arr(C("versionRef")), "artifact_digests": arr(C("digest")), "evidence_ids": arr(C("id")), "policy_bundle_digest": C("digest")}, req=[]), "binds_digest": C("digest"), "required_role": S(), "approver": C("principal"), "decided_at": C("timestamp"), "expires_at": C("timestamp"),
        "acknowledged_assumptions": arr(S()), "waiver": obj({"gate": enum(*GATES), "items": arr(S(), minItems=1), "authority": S(), "reason": S(), "risk_accepted": S(), "compensating_controls": arr(S(), minItems=1)})},
        ["record_type", "kind", "state", "scope", "binds", "binds_digest", "required_role", "expires_at"], "Approval or waiver record (one table, two machines: K2 approval and waiver), bound to exact versions.",
        {"allOf": [iff({"record_type": const("APPROVAL")}, {"properties": {"state": {"enum": APPROVAL_STATES}, "kind": {"enum": APPROVAL_KINDS}}, "not": {"required": ["waiver"]}},
                       {"properties": {"state": {"enum": WAIVER_STATES}, "kind": const("WAIVER")}, "required": ["waiver"]}),
                   iff({"state": {"enum": ["GRANTED", "ACTIVE", "DENIED", "REVOKED"]}}, {"required": ["approver", "decided_at"], "properties": {"approver": {"properties": {"kind": const("human")}}}})]}),
 entity("release", "Release", {"name": S(), "state": enum(*RELEASE_STATES), "source_commit": C("commit"), "artifacts": arr(obj({"name": S(), "digest": C("digest"), "signature_ref": S(), "provenance_ref": S(), "sbom_ref": S()}), minItems=1),
        "gates": arr(obj({"gate": enum(*GATES), "stage": enum("PRE_STAGING", "PRODUCTION"), "state": enum(*GATE_STATES), "evidence_ids": arr(C("id")), "waiver_id": C("id"), "evaluated_at": C("timestamp")}, req=["gate", "stage", "state", "evidence_ids", "evaluated_at"]), minItems=10, maxItems=10),
        "approval_ids": arr(C("id")), "intent_ids": arr(C("id"))}, ["name", "state", "source_commit", "artifacts", "gates"], "Signed version, SBOM, provenance, gate states (K2 release machine)."),
 entity("deployment", "Deployment", {"release_ref": C("versionRef"), "environment": enum("STAGING", "PRODUCTION"), "target": S(), "artifact_digests": arr(C("digest"), minItems=1), "rollout": obj({"strategy": enum("CANARY", "ALL_AT_ONCE"), "stage_percent": S("integer", minimum=0, maximum=100), "state": enum("PENDING", "IN_PROGRESS", "HEALTHY", "ROLLED_BACK", "FAILED")}), "verification_decision_id": S(), "intent_id": C("id"), "observed_digests": arr(C("digest"))},
        ["release_ref", "environment", "target", "artifact_digests", "rollout", "verification_decision_id", "intent_id"], "Environment and rollout state of a release."),
 entity("incident", "Incident", {"title": S(), "severity": enum("SEV1", "SEV2", "SEV3", "SEV4"), "priority": S("integer", minimum=1, maximum=5), "fingerprint": S(), "duplicate_of": C("id"), "occurrences": S("integer", minimum=1), "deployment_ref": C("versionRef"), "requirement_refs": arr(C("versionRef")), "diagnosis": S(), "root_cause_evidence": arr(C("artifactRef")), "repair_task_ids": arr(C("id")), "state": enum("OPEN", "MITIGATED", "RESOLVED", "CLOSED")},
        ["title", "severity", "fingerprint", "state"], "Production failure, deduplication, diagnosis, repair, linked requirement."),
 entity("defect-report", "DefectReport", {"task_id": C("id"), "attempt": S("integer", minimum=1), "report_no": S("integer", minimum=1, maximum=5), "requirement_ref": C("versionRef"), "criterion_ref": C("criterionId"), "failure_class": C("failureClass"), "error_class": S(maxLength=80), "observed_behaviour": S(maxLength=600), "interface": S(maxLength=200)},
        ["task_id", "attempt", "report_no", "requirement_ref", "criterion_ref", "failure_class"], "Sanitized tier 2 failure report for the builder (K3 section 9). No test code, inputs, fixtures or expected outputs."),
]

# ---------------------------------------------------------------- typed engineering artifacts (stored as Artifact kind TYPED_RECORD; no new tables)
A = []
STAKE = obj({"id": S(), "role": S(), "interest": S(), "influence": enum("HIGH", "MEDIUM", "LOW"), "contact_ref": S()}, req=["id", "role", "interest"])
ASSUMPTION = obj({"id": S(pattern="^ASM-[0-9]+$"), "statement": S(), "basis": enum("STAKEHOLDER_STATEMENT", "SOURCE_DOCUMENT", "INDUSTRY_NORM", "ANALOGY", "AGENT_INFERENCE"), "source_refs": arr(C("sourceLocator")), "risk_if_wrong": enum("HIGH", "MEDIUM", "LOW"), "owner": S(), "validation_status": enum("UNVALIDATED", "CONFIRMED", "REJECTED"), "validated_by": C("principal"), "affects": arr(S()), "expires_at": C("timestamp")},
                 req=["id", "statement", "basis", "risk_if_wrong", "owner", "validation_status", "affects"])
A.append(artifact("discovery-report", "Discovery Report", "C07 product discovery output for DISCOVERY approval (LLD C07).", {
  "request_ref": C("artifactRef"), "problem_statement": S(), "stakeholders": arr(STAKE, minItems=1), "users": arr(obj({"persona": S(), "goals": arr(S()), "pains": arr(S())}), minItems=1),
  "journeys": arr(obj({"id": S(), "persona": S(), "steps": arr(S(), minItems=1), "success_signal": S()}), minItems=1),
  "scope": obj({"in": arr(S(), minItems=1), "out": arr(S()), "mvp": arr(S(), minItems=1)}),
  "success_metrics": arr(obj({"id": S(), "metric": S(), "target": S(), "measurement": S()}), minItems=1),
  "feasibility": obj({"technical": enum("FEASIBLE", "RISKY", "INFEASIBLE", "UNKNOWN"), "notes": S(), "research_needed": arr(S())}), "assumptions": arr(ASSUMPTION), "brownfield_baseline": obj({"repo_commit": C("commit"), "index_ref": C("artifactRef"), "existing_capabilities": arr(S())}, req=["repo_commit", "index_ref"]),
  "open_questions": arr(S()), "requirement_seeds": arr(obj({"title": S(), "journey_ids": arr(S()), "metric_ids": arr(S())}))},
  ["request_ref", "problem_statement", "stakeholders", "users", "journeys", "scope", "success_metrics", "feasibility", "assumptions", "open_questions"]))
A.append(artifact("elicitation-report", "Elicitation Report", "C06 elicitation output (P14 §3.1): sources, questions, answers, assumptions, ambiguities and validation outcomes. No silent assumptions.", {
  "sources": arr(obj({"source_id": S(), "modality": enum("TEXT", "IMAGE", "TABLE", "PDF", "CODE", "API_SPEC", "TRANSCRIPT", "DIAGRAM"), "ref": C("artifactRef"), "stakeholder": S(), "extraction_confidence": S("number", minimum=0, maximum=1)}, req=["source_id", "modality", "ref"]), minItems=1),
  "stakeholders": arr(STAKE), "rounds": arr(obj({"round": S("integer", minimum=1), "questions": arr(obj({"id": S(), "text": S(), "asked_to": S(), "answer": S(), "answered_by": S(), "status": enum("ANSWERED", "UNANSWERED", "DEFERRED")}, req=["id", "text", "status"]), maxItems=10)}), minItems=1),
  "assumptions": arr(ASSUMPTION), "ambiguities": arr(obj({"id": S(), "text": S(), "severity": enum("BLOCKING", "MAJOR", "MINOR"), "affects": arr(S()), "resolution": S(), "status": enum("OPEN", "RESOLVED", "ACCEPTED_AS_ASSUMPTION")}, req=["id", "text", "severity", "affects", "status"])),
  "conflicts": arr(obj({"id": S(), "between": arr(S(), minItems=2), "resolution": S(), "status": enum("OPEN", "RESOLVED")})),
  "review": obj({"rounds": S("integer", minimum=0, maximum=3), "unambiguity": C("verdict"), "completeness": C("verdict"), "consistency": C("verdict"), "testability": C("verdict"), "findings": arr(S())}),
  "validation_outcome": enum("READY_FOR_SPEC", "NEEDS_ELICITATION", "BLOCKED")},
  ["sources", "rounds", "assumptions", "ambiguities", "review", "validation_outcome"],
  {"allOf": [iff({"validation_outcome": const("READY_FOR_SPEC")}, {"properties": {"ambiguities": {"items": {"if": {"properties": {"severity": const("BLOCKING")}}, "then": {"properties": {"status": {"enum": ["RESOLVED"]}}}}}}})]}))
A.append(artifact("constraint-evaluation", "Constraint Evaluation", "Deterministic constraint-graph evaluation for one candidate (LLD C06.3).", {
  "candidate": obj({"source_commit": C("commit"), "run_id": C("id")}), "constraint_set_digest": C("digest"),
  "conflicts": arr(obj({"constraints": arr(S(), minItems=2), "kind": enum("CONTRADICTORY_PARAMS", "ORDER_CYCLE", "MANDATORY_VS_MANDATORY", "PREFERRED_VS_MANDATORY"), "resolution": enum("ESCALATED", "PREFERRED_DROPPED", "RANK_APPLIED")})),
  "results": arr(obj({"constraint": C("versionRef"), "kind": enum("ATOMIC", "AND", "THEN", "PRIORITY"), "verdict": C("verdict"), "evidence": arr(S()), "checker": S()}, req=["constraint", "kind", "verdict", "evidence"]), minItems=1),
  "strict_all_mandatory": C("verdict"), "ccr": S("number", minimum=0, maximum=1, description="constraint compliance rate over all items")}, ["candidate", "constraint_set_digest", "conflicts", "results", "strict_all_mandatory", "ccr"]))
A.append(artifact("capability-register", "Capability Register", "C03 project capability register and convergence state (P01 §3.4.1, §5).", {
  "capabilities": arr(obj({"id": S(pattern="^CAP-[0-9]+$"), "name": S(), "requirement_refs": arr(C("versionRef"), minItems=1), "status": enum("NOT_STARTED", "IN_PROGRESS", "VERIFIED", "REGRESSED", "DESCOPED"), "evidence_ids": arr(C("id")), "reopened_count": S("integer", minimum=0), "preserve": S("boolean")}, req=["id", "name", "requirement_refs", "status", "evidence_ids", "reopened_count"])),
  "cycles": arr(obj({"cycle": S("integer", minimum=1), "objectives": arr(S(), maxItems=3), "verified_delta": S("integer"), "regressed_delta": S("integer"), "open_defects": S("integer", minimum=0), "spend_usd": S("number", minimum=0)})),
  "convergence": obj({"state": enum("PROGRESSING", "STABILISING", "STALLED", "CONVERGED"), "stalled_cycles": S("integer", minimum=0), "rule": S()})}, ["capabilities", "cycles", "convergence"]))

RUBRIC_ITEM = obj({"id": S(), "name": S(), "description": S(), "guidance": S(description="actionable reasoning instruction, not a score (P19 §2.2.3)"), "kind": enum("PERSISTENT", "EPHEMERAL"), "mandatory": S("boolean"), "gap_type": enum("COVERAGE_GAP", "DEPTH_IMBALANCE", "CONFLICT_TO_RESOLVE", "NONE")}, req=["id", "name", "guidance", "kind", "mandatory"])
A.append(artifact("research-plan", "Research Plan", "C09 research DAG, rubrics, frontier, reflection and replanning log (P19 §2.2, Algorithms 2 and 3).", {
  "question": S(), "decision_context": S(), "level": S("integer", minimum=2, maximum=3), "unknowns": arr(S(), minItems=1),
  "scope": obj({"source_classes": arr(enum("ACADEMIC", "ENGINEERING_DOCS", "SOURCE_CODE", "INDUSTRY", "STANDARDS", "INTERNAL")), "time_window": S(), "exclusions": arr(S())}),
  "persistent_rubric": arr(RUBRIC_ITEM, minItems=3, maxItems=6), "ephemeral_rubric": arr(RUBRIC_ITEM, maxItems=4),
  "subtasks": arr(obj({"id": S(pattern="^ST-[0-9]+$"), "question": S(), "depth": S("integer", minimum=0), "type": enum("SEARCH", "READ", "INTEGRATE", "VERIFY_CLAIM", "SPIKE", "SYNTHESIS"), "depends_on": arr(S()), "executed": S("boolean"), "status": enum("PENDING", "RUNNING", "DONE", "PRUNED", "FAILED"), "queries": arr(S()), "evidence_ids": arr(S()), "search_level": S("integer", minimum=0, maximum=1)}, req=["id", "question", "depth", "type", "depends_on", "executed", "status"]), minItems=1),
  "iteration": S("integer", minimum=0), "limits": obj({"t_max": S("integer", minimum=1), "inner_rounds": S("integer", minimum=1), "reflection_rounds": S("integer", minimum=1), "budget": C("budget")}),
  "reflections": arr(obj({"iteration": S("integer"), "action_ids": arr(S()), "verdict": enum("ACCEPT", "REVISE", "REJECT"), "reason": S()}, req=["iteration", "action_ids", "verdict", "reason"])),
  "replans": arr(obj({"iteration": S("integer"), "trigger": enum("TASK_FAILED_OR_OFF_TOPIC", "SECTION_UNCOVERED", "INSUFFICIENT_DEPTH", "CONFLICTING_EVIDENCE", "NEW_HIGH_VALUE_GAP", "REQUIREMENT_CHANGED"), "ops": arr(obj({"op": enum("ADD", "PRUNE", "REWIRE", "MODIFY"), "subtask": S()})), "rationale": S()}, req=["iteration", "trigger", "ops", "rationale"])),
  "outcome": enum("IN_PROGRESS", "SUFFICIENT", "INCONCLUSIVE", "BUDGET_EXHAUSTED", "SOURCE_UNAVAILABLE", "EXPERT_REVIEW_REQUIRED"), "stopping_reason": S()},
  ["question", "level", "unknowns", "persistent_rubric", "ephemeral_rubric", "subtasks", "iteration", "limits", "reflections", "replans", "outcome"],
  {"allOf": [iff({"outcome": {"enum": ["SUFFICIENT", "INCONCLUSIVE", "BUDGET_EXHAUSTED", "SOURCE_UNAVAILABLE", "EXPERT_REVIEW_REQUIRED"]}}, {"required": ["stopping_reason"]})]}))
PASSAGE = obj({"source_id": S(), "locator": C("sourceLocator"), "quote": S(maxLength=1200), "quote_digest": C("digest"), "retrieved_at": C("timestamp")}, req=["source_id", "locator", "quote_digest", "retrieved_at"])
A.append(artifact("claim-ledger", "Claim Ledger", "Claim-to-source evidence with contradictions; status assigned by the independent claim checker (C09.5).", {
  "claims": arr(obj({"id": S(pattern="^CLM-[0-9]+$"), "statement": S(), "subtask_ids": arr(S()), "materiality": enum("DECISIVE", "SUPPORTING", "CONTEXT"), "supporting": arr(PASSAGE), "contradicting": arr(PASSAGE),
     "status": enum("PROPOSED", "SUPPORTED", "CONTESTED", "CONTRADICTED", "UNSUPPORTED", "SOURCE_UNAVAILABLE"), "checked_by": obj({"identity": S(), "method": enum("EXACT_QUOTE_MATCH", "ENTAILMENT_JUDGE", "NUMERIC_RECOMPUTE", "SPIKE_RESULT", "HUMAN")}), "resolution": S()},
     req=["id", "statement", "materiality", "supporting", "contradicting", "status"]), minItems=1)}, ["claims"],
  {"properties": {"claims": {"items": {"allOf": [iff({"status": const("SUPPORTED")}, {"required": ["checked_by"], "properties": {"supporting": {"minItems": 1}}}), iff({"status": {"enum": ["CONTESTED", "CONTRADICTED"]}}, {"required": ["checked_by"], "properties": {"contradicting": {"minItems": 1}}})]}}}}))
A.append(artifact("spike-report", "Spike Report", "Comparative feasibility experiment (C09 level 2 and 3).", {
  "hypothesis": S(), "options": arr(S(), minItems=1), "setup": S(), "environment_digest": C("digest"), "commands": arr(S(), minItems=1), "seeds": arr(S("integer")),
  "metrics": arr(obj({"name": S(), "option": S(), "value": S("number"), "unit": S(), "runs": S("integer", minimum=1), "ci95": arr(S("number"), minItems=2, maxItems=2)}, req=["name", "option", "value", "unit", "runs"]), minItems=1),
  "artifact_digests": arr(C("digest")), "conclusion": S(), "limitations": arr(S()),
  "subtask_id": S(description="draft.4 (H07): the research-plan SPIKE subtask this experiment answers; replay evidence accepts only that subtask")}, ["subtask_id", "hypothesis", "options", "setup", "environment_digest", "commands", "metrics", "conclusion", "limitations"]))
UNIT = obj({"unit_id": S(pattern="^unit_[0-9]{3,}$"), "type": enum("METHOD", "EQUATION", "ALGORITHM_STEP", "HYPERPARAMETER", "DATA_PIPELINE", "TRAINING", "EVALUATION", "METRIC", "ARTIFACT", "ENVIRONMENT"), "statement": S(), "paper_evidence": arr(S(), minItems=1), "source": arr(C("sourceLocator"), minItems=1),
            "verification_targets": arr(obj({"kind": enum("ARTIFACT", "SURFACE", "METRIC"), "description": S(), "method": enum("STATIC_REVIEW", "UNIT_TEST", "NUMERICAL_COMPARISON", "REPLAY_METRIC", "EXPERT_REVIEW"), "tolerance": obj({"abs": S("number", minimum=0), "rel": S("number", minimum=0), "mode": enum("ABS", "REL", "ABS_OR_REL", "ABS_AND_REL"), "source": enum("PAPER", "AUTHOR_CODE", "STATISTICAL", "EXPERT_APPROVED")}, req=["source"]),
                                                 "metric": S(description="draft.3 (G18): metric name the replay record must compare; required for METRIC targets by SR-03"), "paper_value": S("number", description="value reported in the paper; the replay is compared with this, never with a value in the replay record")}, req=["kind", "description", "method"]), minItems=1),
            "implementation_surfaces": arr(S(), minItems=1), "code_obligations": arr(S(), minItems=1), "owner_packages": arr(S()), "file_contracts": arr(S()), "descope_approval": S(description="draft.4 (review rounds 8-9): GRANTED REVIEW or RISK_ACCEPTANCE approval whose subject is this paper contract; required for DESCOPED"), "status": enum("ACTIVE", "PASS", "MISSING", "WRONG_SURFACE", "INCONSISTENT_WITH_SOURCE", "DESCOPED")},
           req=["unit_id", "type", "statement", "paper_evidence", "source", "verification_targets", "implementation_surfaces", "code_obligations", "status"])
REFEV = obj({"evidence_id": S(), "repo": S(), "commit": C("commit"), "path": S(), "region": S(), "units": arr(S(), minItems=1), "role": enum("LOCAL_REUSE", "INTERFACE_ADAPTATION", "STRUCTURE"), "basis": obj({"signal": enum("SYMBOL_MATCH", "PATH_OR_CONFIG_CUE", "STRUCTURED_JUDGMENT"), "matched_surface": S(), "note": S()}, req=["signal"]), "licence": S(), "package": S()}, req=["evidence_id", "repo", "commit", "path", "region", "units", "role", "basis", "licence", "package"])
A.append(artifact("paper-contract", "Paper Contract", "ReproAgent global contract G = (U, W, E, A, V), frozen after Plan (P20 §3.1-§3.3).", {
  "paper": obj({"title": S(), "arxiv_or_doi": S(), "content_digest": C("digest")}), "frozen": S("boolean"), "frozen_at": C("timestamp"),
  "units": arr(UNIT, minItems=1), "work_packages": arr(obj({"id": S(pattern="^wp_[a-z0-9_]+$"), "goal": S(), "units": arr(S(), minItems=1), "depends_on": arr(S()), "public_interface": arr(S()), "artifacts": arr(S()), "evidence_ids": arr(S())}, req=["id", "goal", "units", "depends_on", "public_interface", "artifacts", "evidence_ids"]), minItems=1),
  "reference_evidence": arr(REFEV), "architecture": obj({"file_tree": arr(S(), minItems=1), "entry_points": arr(S(), minItems=1), "stable_interfaces": arr(S()), "dependency_graph": arr(arr(S(), minItems=2, maxItems=2)), "dependencies": arr(S())}),
  "validation_plan": obj({"requirement_review": S("boolean"), "runtime_checks": arr(enum("INSTALL", "IMPORT", "ENTRY_POINTS", "SMOKE", "BENCHMARK")), "replay_command": S(), "scientific_rubric": C("artifactRef"), "expert_reviewer_role": S()}, req=["requirement_review", "runtime_checks", "replay_command"]),
  "repair_budget": S("integer", minimum=0)}, ["paper", "frozen", "units", "work_packages", "reference_evidence", "architecture", "validation_plan", "repair_budget"]))
A.append(artifact("file-contract", "File Contract", "Per-file projection of the global contract (P20 §3.3).", {
  "path": S(), "owner_package": S(), "units": arr(S(), minItems=1), "imports": arr(S()), "exports": arr(obj({"symbol": S(), "signature": S()})), "evidence_ids": arr(S()), "artifacts": arr(S()), "review_checks": arr(S(), minItems=1), "depends_on_files": arr(S())},
  ["path", "owner_package", "units", "imports", "exports", "evidence_ids", "artifacts", "review_checks"]))
A.append(artifact("implementation-provenance", "Implementation Provenance", "Links produced code regions to units, requirements, interfaces and evidence (P20 §3.4, P15 Alg. 1 traceability record).", {
  "source_commit": C("commit"), "run_id": C("id"), "model": C("model"),
  "regions": arr(obj({"path": S(), "lines": S(pattern="^[0-9]+-[0-9]+$"), "symbol": S(), "realises": arr(S(), minItems=1, description="unit IDs, criterion IDs or interface IDs"), "evidence_ids": arr(S()), "inferred_choices": arr(S())}, req=["path", "lines", "realises", "evidence_ids", "inferred_choices"]), minItems=1)},
  ["source_commit", "run_id", "regions"]))
A.append(artifact("repro-validation-report", "Repro Validation Report", "ReproAgent's two typed reports: requirement review and runtime validation (P20 §3.4).", {
  "report_type": enum("REQUIREMENT_REVIEW", "RUNTIME_VALIDATION"), "source_commit": C("commit"), "contract_digest": C("digest"),
  "unit_verdicts": arr(obj({"unit_id": S(), "verdict": enum("PASS", "MISSING", "WRONG_SURFACE", "INCONSISTENT_WITH_SOURCE"), "evidence": S()}, req=["unit_id", "verdict"])),
  "runtime_checks": arr(obj({"check": enum("INSTALL", "IMPORT", "ENTRY_POINTS", "SMOKE", "BENCHMARK"), "outcome": enum("PASS", "FAIL", "SKIPPED"), "log_digest": C("digest")}, req=["check", "outcome", "log_digest"])),
  "invariant_violations": arr(obj({"unit_id": S(), "predicate": enum("OWNERSHIP", "FILE_PROJECTION", "PROVENANCE", "VERDICT")}))},
  ["report_type", "source_commit", "contract_digest", "invariant_violations"],
  {"allOf": [iff({"report_type": const("REQUIREMENT_REVIEW")}, {"required": ["unit_verdicts"]}, {"required": ["runtime_checks"]})]}))
A.append(artifact("repair-ticket", "Repair Ticket", "Localized repair obligation issued by the verifier (P20 §3.4); passed units are protected.", {
  "task_id": C("id"), "failed_units": arr(S(), minItems=1), "target_files": arr(S(), minItems=1), "evidence_ids": arr(S()), "required_edits": arr(S(), minItems=1), "protected_units": arr(S()), "protected_files": arr(S()), "scope": enum("FILE_LOCAL", "INTERFACE_LEVEL"), "budget_remaining": S("integer", minimum=0),
  "feedback_tier": enum("TIER1_FULL", "TIER2_SANITIZED"), "defect_report_ids": arr(C("id"))}, ["task_id", "failed_units", "target_files", "required_edits", "protected_units", "scope", "budget_remaining", "feedback_tier"]))
SCI_LEAF = obj({"id": S(), "stage": enum("MODELING", "EXECUTION", "VALIDATION"), "requirement": S(), "evidence_needed": arr(S(), minItems=1), "scoring_rule": enum("DETERMINISTIC", "TOLERANCE", "JUDGE", "EXPERT"), "tolerance": obj({"abs": S("number", minimum=0), "rel": S("number", minimum=0), "source": enum("PAPER", "AUTHOR_CODE", "STATISTICAL", "EXPERT_APPROVED")}, req=["source"]), "weight": S("number", exclusiveMinimum=0), "mandatory": S("boolean"), "score": S("number", minimum=0, maximum=1), "evidence_refs": arr(S())}, req=["id", "stage", "requirement", "evidence_needed", "scoring_rule", "weight", "mandatory"])
A.append(artifact("scientific-replay-record", "Scientific Replay Record", "Clean replay and hierarchical scientific grading (P21 §3.4, App B).", {
  "submission": obj({"source_commit": C("commit"), "package_digest": C("digest"), "replay_entry": S()}), "environment": obj({"image_digest": C("digest"), "lockfile_digest": C("digest"), "hardware": S(), "network": const("disabled"), "limits": S()}),
  "replay": obj({"cleaned_outputs": S("boolean"), "exit_status": S("integer"), "wall_seconds": S("number"), "seeds": arr(S("integer")), "input_digests": arr(C("digest")), "source_hashes": arr(C("digest")), "regenerated_artifacts": arr(obj({"path": S(), "digest": C("digest"), "kind": enum("RAW_OUTPUT", "LOG", "METRIC", "CONVERGENCE_RECORD", "FIGURE", "TABLE")})), "failure": S()}, req=["cleaned_outputs", "exit_status", "seeds", "input_digests", "regenerated_artifacts"]),
  "numeric_comparisons": arr(obj({"metric": S(), "paper_value": S("number"), "reproduced_value": S("number"), "abs_tol": S("number", minimum=0), "rel_tol": S("number", minimum=0), "tolerance_source": enum("PAPER", "AUTHOR_CODE", "STATISTICAL", "EXPERT_APPROVED"), "pass": S("boolean"), "artifact": S()}, req=["metric", "paper_value", "reproduced_value", "tolerance_source", "pass", "artifact"])),
  "rubric": arr(SCI_LEAF, minItems=1), "stage_scores": obj({"MODELING": S("number"), "EXECUTION": S("number"), "VALIDATION": S("number")}), "total_score": S("number", minimum=0, maximum=1),
  "verdict": enum("REPRODUCED", "PARTIALLY_REPRODUCED", "NOT_REPRODUCED", "UNVERIFIABLE"),
  "expert_review": obj({"reviewer": C("principal"), "decision": enum("ACCEPT", "ACCEPT_WITH_LIMITATIONS", "REJECT"), "comments": S(), "tolerances_approved": S("boolean")}, req=["reviewer", "decision", "tolerances_approved"])},
  ["submission", "environment", "replay", "numeric_comparisons", "rubric", "stage_scores", "total_score", "verdict"],
  {"allOf": [iff({"verdict": {"enum": ["REPRODUCED", "PARTIALLY_REPRODUCED"]}}, {"required": ["expert_review"]})]}))
EVENT = obj({"name": S(), "payload_schema": S("object")}, req=["name", "payload_schema"])
IFACE = obj({"id": S(pattern="^IF-[A-Z0-9_-]+$"), "kind": enum(*INTERFACE_KINDS), "name": S(), "location": S(), "signature": S("object", description="kind-specific: UI (layout_ref, events_out, events_in), API (event_in, operation header, event_out), DATA (entity, attributes), PROTOCOL (message, fields, encoding), STATE_MACHINE (states, transitions), NUMERIC (inputs, outputs, units, tolerance), ..."),
             "consumes": arr(S()), "produces": arr(S()), "realises": arr(C("criterionId"), minItems=1), "requirement_nodes": arr(S(), minItems=1), "reuse": obj({"decision": enum("NEW", "REUSED", "ADAPTED"), "of": S(), "change": S()}, req=["decision"]), "status": enum("PROPOSED", "STABLE", "IMPLEMENTED", "VERIFIED"),
             "binding": obj({"language": enum("C", "CPP", "RUST", "GO", "JAVA", "CSHARP", "PYTHON", "TYPESCRIPT", "OTHER"), "encoding": enum("JSON", "PROTOBUF", "AVRO", "THRIFT", "BINARY", "SQL", "CSV", "OTHER")}, description="draft.6 (K06): selects the domain analyzer (semantic.analyzer_required); compatibility of a non-JSON contract is UNKNOWN without that analyzer's report")},
            req=["id", "kind", "name", "location", "signature", "consumes", "produces", "realises", "requirement_nodes", "reuse", "status"])
TESTOBL = obj({"id": S(pattern="^TO-[A-Z0-9_-]+$"), "level": enum("UNIT", "INTEGRATION", "END_TO_END", "CONTRACT", "PROPERTY", "NUMERICAL", "PROTOCOL_CONFORMANCE", "HIL_SIMULATION"), "interfaces": arr(S(), minItems=1), "criteria": arr(C("criterionId"), minItems=1), "scenario_step": S(), "tier": S("integer", enum=[1, 2]), "test_ref": S(), "fixtures_from": arr(S())}, req=["id", "level", "interfaces", "criteria", "tier"])
A.append(artifact("interface-contract", "Interface Contract", "One synthesized interface with event and data-flow links (P15 §4.2.1).", {"interface": IFACE}, ["interface"]))
A.append(artifact("design-compilation", "Design Compilation", "C10 requirement-to-design compiler output: decomposition graph, interfaces, events and data flows, test obligations, implementation order (P15 Alg. 1-3).", {
  "domain_profile": S(), "requirement_versions": arr(C("versionRef"), minItems=1),
  "nodes": arr(obj({"id": S(pattern="^RN-[0-9]+$"), "requirement": C("versionRef"), "children": arr(S()), "depends_on": arr(S()), "scenarios": arr(obj({"id": S(), "criterion": C("criterionId"), "steps": arr(obj({"given": S(), "when": S(), "then": S()}), minItems=1)})), "sources": arr(obj({"source_id": S(), "modality": enum("TEXT", "IMAGE", "TABLE", "PDF", "CODE", "API_SPEC", "DIAGRAM"), "extraction": S(), "confidence": S("number", minimum=0, maximum=1)}, req=["source_id", "modality", "confidence"])), "state": enum("UNPROCESSED", "WORKING", "DONE")}, req=["id", "requirement", "children", "depends_on", "scenarios", "sources", "state"]), minItems=1),
  "interfaces": arr(IFACE, minItems=1), "events": arr(EVENT), "data_flows": arr(obj({"event": S(), "producer": S(), "consumer": S()}, req=["event", "producer", "consumer"])), "call_edges": arr(arr(S(), minItems=2, maxItems=2)),
  "test_obligations": arr(TESTOBL, minItems=1), "implementation_order": arr(obj({"step": S("integer", minimum=1), "interfaces": arr(S(), minItems=1), "layer": S()}), minItems=1),
  "low_confidence_extractions": arr(obj({"source_id": S(), "question": S()}))},
  ["domain_profile", "requirement_versions", "nodes", "interfaces", "events", "data_flows", "call_edges", "test_obligations", "implementation_order", "low_confidence_extractions"]))
A.append(artifact("design-coverage-report", "Design Coverage Report", "Independent coverage verification of a design compilation (C10.6), produced by the verifier role.", {
  "compilation": C("artifactRef"), "checked_by": C("principal"),
  "criteria_without_interface": arr(C("criterionId")), "criteria_without_test_obligation": arr(C("criterionId")), "interfaces_without_criterion": arr(S()), "interfaces_without_test": arr(S()),
  "dangling_events": arr(obj({"event": S(), "problem": enum("NO_PRODUCER", "NO_CONSUMER", "PAYLOAD_MISMATCH")})), "order_violations": arr(S()), "unresolved_low_confidence": arr(S()), "verdict": enum("COMPLETE", "INCOMPLETE")},
  ["compilation", "checked_by", "criteria_without_interface", "criteria_without_test_obligation", "interfaces_without_criterion", "interfaces_without_test", "dangling_events", "order_violations", "unresolved_low_confidence", "verdict"],
  {"allOf": [iff({"verdict": const("COMPLETE")}, {"properties": {"criteria_without_interface": {"maxItems": 0}, "criteria_without_test_obligation": {"maxItems": 0}, "interfaces_without_criterion": {"maxItems": 0}, "dangling_events": {"maxItems": 0}, "order_violations": {"maxItems": 0}, "unresolved_low_confidence": {"maxItems": 0}}})]}))
NODE = obj({"type": enum("REQUIREMENT", "CRITERION", "CONSTRAINT", "DECISION", "INTERFACE", "TEST_OBLIGATION", "TEST", "CODE_SYMBOL", "CODE_FILE", "COMMIT", "ARTIFACT", "EVIDENCE", "RELEASE", "DEPLOYMENT", "INCIDENT", "PAPER_UNIT"), "id": S(), "version": S()}, req=["type", "id"])
EDGE_TYPES = ["derives", "realises", "implements", "verifies", "tests", "decides", "constrains", "depends_on", "built_from", "deployed_as", "caused_by", "approves", "covers"]
A.append(artifact("trace-link", "Trace Link", "Evidence-backed digital-thread edge (P16 §3.5.1). Builders may only PROPOSE; only the verifier sets VALIDATED.", {
  "link_id": S(), "from": NODE, "to": NODE, "edge": enum(*EDGE_TYPES), "origin": enum("AGENT_PROPOSED", "COMPILER_DERIVED", "STRUCTURAL_ANALYSIS", "COMMIT_TRAILER", "HUMAN"), "artifact_version": obj({"source_commit": C("commit"), "artifact_digest": C("digest")}),
  "evidence": arr(obj({"method": enum("AST_MATCH", "COVERAGE", "SEMANTIC_MATCH", "EXPLICIT_ANNOTATION", "TEST_RESULT", "PROVENANCE_RECORD"), "ref": S(), "score": S("number", minimum=0, maximum=1)}, req=["method", "ref"])),
  "validation": obj({"status": enum("PROPOSED", "VALIDATED", "REJECTED", "STALE"), "by": C("principal"), "at": C("timestamp"), "reason": S()}, req=["status"])},
  ["link_id", "from", "to", "edge", "origin", "artifact_version", "evidence", "validation"],
  {"allOf": [iff({"validation": {"properties": {"status": const("VALIDATED")}, "required": ["status"]}}, {"properties": {"evidence": {"minItems": 1}, "validation": {"required": ["by", "at"], "properties": {"by": {"properties": {"kind": {"enum": ["service", "human"]}}}}}}})]}))
A.append(artifact("trace-validation-report", "Trace Validation Report", "Independent traceability completeness assessment (C18.4).", {
  "baseline": obj({"source_commit": C("commit"), "requirement_set_digest": C("digest"), "compilation": C("artifactRef")}), "checked_by": C("principal"),
  "counts": obj({"nodes": S("integer"), "edges": S("integer"), "validated": S("integer"), "rejected": S("integer")}),
  "orphan_requirements": arr(S()), "unrealised_criteria": arr(S()), "unused_design_elements": arr(S()), "unimplemented_interfaces": arr(S()), "untested_functionality": arr(S()), "unjustified_changes": arr(obj({"path": S(), "lines": S(), "commit": C("commit")})), "invalid_edges": arr(obj({"link_id": S(), "reason": S()})),
  "completeness": obj({"requirement_to_design": S("number", minimum=0, maximum=1), "design_to_code": S("number", minimum=0, maximum=1), "code_to_test": S("number", minimum=0, maximum=1), "criterion_to_evidence": S("number", minimum=0, maximum=1)}),
  "blocking_findings": S("integer", minimum=0), "verdict": enum("COMPLETE", "INCOMPLETE")},
  ["baseline", "checked_by", "counts", "orphan_requirements", "unrealised_criteria", "unused_design_elements", "unimplemented_interfaces", "untested_functionality", "unjustified_changes", "invalid_edges", "completeness", "blocking_findings", "verdict"],
  {"allOf": [iff({"verdict": const("COMPLETE")}, {"properties": {"blocking_findings": const(0)}})]}))
A.append(artifact("impact-analysis-report", "Impact Analysis Report", "Conservative change-impact analysis with explicit completeness (C08.3).", {
  "change": obj({"base_commit": C("commit"), "head_commit": C("commit"), "changed_files": arr(S())}), "index_commit": C("commit"), "index_fresh": S("boolean"),
  "affected": obj({"files": arr(S()), "symbols": arr(S()), "components": arr(S()), "tests": arr(S()), "requirements": arr(S()), "config_keys": arr(S()), "interfaces": arr(S())}),
  "closure": obj({"depth_reached": S("integer"), "fixpoint": S("boolean"), "cost_limit_hit": S("boolean")}),
  "uncertainty": arr(obj({"kind": enum("REFLECTION", "DYNAMIC_DISPATCH", "GENERATED_CODE", "EXTERNAL_INTERFACE", "CONFIG_WIRING", "MACRO_OR_TEMPLATE", "FUNCTION_POINTER", "IPC_OR_PROTOCOL", "STALE_INDEX", "UNPARSED_FILE", "MISSING_COVERAGE"), "location": S(), "expansion": S()}, req=["kind", "location", "expansion"])),
  "completeness": enum("COMPLETE", "APPROXIMATE"), "verification_scope": enum("SELECTED", "EXPANDED", "FULL_SUITE")},
  ["change", "index_commit", "index_fresh", "affected", "closure", "uncertainty", "completeness", "verification_scope"],
  {"allOf": [iff({"completeness": const("APPROXIMATE")}, {"properties": {"verification_scope": {"enum": ["EXPANDED", "FULL_SUITE"]}}}),
             iff({"index_fresh": const(False)}, {"properties": {"completeness": const("APPROXIMATE"), "verification_scope": const("FULL_SUITE")}})]}))
RITEM = obj({"id": S(pattern="^RB-[A-Z0-9_-]+$"), "criterion": C("criterionId"), "text": S(), "mandatory": S("boolean"), "weight": S("number", minimum=0), "evidence_required": arr(enum("TEST_RESULT", "SCREENSHOT", "HTTP_TRACE", "LOG", "METRIC", "CODE_REF", "TRACE_LINK"), minItems=1), "bands": arr(obj({"min": S("integer", minimum=0, maximum=10), "max": S("integer", minimum=0, maximum=10), "meaning": S()}), minItems=3)}, req=["id", "text", "mandatory", "weight", "evidence_required", "bands"])
A.append(artifact("verification-rubric", "Verification Rubric", "Evidence-grounded rubric for semantic (level 4) verification (P06 App, judge prompt).", {
  "rubric_id": S(), "family": S(), "requirement_versions": arr(C("versionRef"), minItems=1), "items": arr(RITEM, minItems=1), "pass_threshold": S("number", minimum=0, maximum=1), "judge": obj({"model": C("model"), "prompt_digest": C("digest"), "calibration_report": C("artifactRef")}, req=["model", "prompt_digest", "calibration_report"])},
  ["rubric_id", "family", "requirement_versions", "items", "pass_threshold", "judge"]))
A.append(artifact("rubric-score", "Rubric Score", "Scores of one judge session; every score above 0 cites evidence; mandatory items are never averaged.", {
  "rubric": C("artifactRef"), "candidate": obj({"source_commit": C("commit"), "artifact_digests": arr(C("digest"), minItems=1)}),
  "items": arr(obj({"item": S(), "score": S("integer", minimum=0, maximum=10), "verdict": C("verdict"), "evidence": arr(obj({"kind": S(), "ref": S(), "digest": C("digest")}, req=["kind", "ref", "digest"])), "rationale": S()}, req=["item", "score", "verdict", "evidence", "rationale"]), minItems=1),
  "mandatory_all_pass": S("boolean"), "weighted_score": S("number", minimum=0, maximum=1), "verdict": enum("PASS", "FAIL", "HUMAN_REVIEW")},
  ["rubric", "candidate", "items", "mandatory_all_pass", "weighted_score", "verdict"],
  {"properties": {"items": {"items": {"allOf": [iff({"score": {"minimum": 1}}, {"properties": {"evidence": {"minItems": 1}}}), iff({"verdict": const("UNVERIFIABLE")}, {"properties": {"score": const(0)}})]}}},
   "allOf": [iff({"mandatory_all_pass": const(False)}, {"properties": {"verdict": {"enum": ["FAIL", "HUMAN_REVIEW"]}}})]}))
A.append(artifact("judge-calibration-report", "Judge Calibration Report", "Agreement of an LLM judge with human labels on a held-out calibration set (C13.7).", {
  "rubric_family": S(), "judge": obj({"model": C("model"), "prompt_digest": C("digest")}), "calibration_set": obj({"id": S(), "size": S("integer", minimum=30), "positives": S("integer", minimum=1), "negatives": S("integer", minimum=1), "labelled_by": arr(S(), minItems=2)}),
  "metrics": obj({"cohen_kappa": S("number"), "false_positive_rate": S("number", minimum=0, maximum=1), "false_negative_rate": S("number", minimum=0, maximum=1), "fpr_ci95_upper": S("number", minimum=0, maximum=1), "abstain_rate": S("number", minimum=0, maximum=1), "coverage": S("number", minimum=0, maximum=1), "independent_labellers": S("boolean"), "risk_class_coverage_ok": S("boolean")}),
  "thresholds": obj({"min_kappa": S("number"), "max_fpr": S("number"), "max_fnr": S("number"), "max_abstain_rate": S("number", minimum=0, maximum=1)}), "status": enum("CALIBRATED", "NOT_CALIBRATED"), "valid_until": C("timestamp"),
  "coverage_by_risk_class": {"type": "object", "additionalProperties": obj({"decided": S("integer", minimum=0), "abstain": S("integer", minimum=0),
      "confusion": obj({"tp": S("integer", minimum=0), "fn": S("integer", minimum=0), "fp": S("integer", minimum=0), "tn": S("integer", minimum=0)}, req=["tp", "fn", "fp", "tn"])})}},
  ["rubric_family", "judge", "calibration_set", "metrics", "thresholds", "status", "valid_until"]))
A.append(artifact("verifier-validation-report", "Verifier Validation Report", "Measured false-negative and false-positive rates of the verifier on seeded defects and known-good candidates (C13.8).", {
  "verifier_version": S(), "suite": obj({"seeded_defect_candidates": S("integer", minimum=1), "known_good_candidates": S("integer", minimum=1), "seeding_methods": arr(enum("MUTATION", "REQUIREMENT_VIOLATION", "REGRESSION_INJECTION", "SECURITY_FLAW", "REWARD_HACK_TRAJECTORY"), minItems=1)}),
  "per_level": arr(obj({"level": S("integer", minimum=1, maximum=5), "detected": S("integer", minimum=0), "missed": S("integer", minimum=0), "false_alarms": S("integer", minimum=0), "fnr": S("number"), "fpr": S("number")}), minItems=1),
  "thresholds": obj({"max_fnr_mandatory": S("number"), "max_fpr": S("number")}), "status": enum("VALID", "INVALID")}, ["verifier_version", "suite", "per_level", "thresholds", "status"]))
A.append(artifact("protected-suite-manifest", "Protected Suite Manifest", "Tier 2 suite manifest held in Z3 (C13.3). Builders never see it.", {
  "suite_id": S(), "digest": C("digest"), "requirement_versions": arr(C("versionRef"), minItems=1),
  "tests": arr(obj({"handle": S(pattern="^t_[0-9a-f]{12}$"), "criterion": C("criterionId"), "mode": enum("BLACK_BOX", "IN_PROCESS"), "interface": S(), "file_digest": C("digest"), "expected_ref": S(), "critical_reviewed": S("boolean")}, req=["handle", "criterion", "mode", "interface", "file_digest"]), minItems=1),
  "review": obj({"approval_id": C("id"), "reviewer": C("principal")})}, ["suite_id", "digest", "requirement_versions", "tests"]))
MAST = ["FM-1.1", "FM-1.2", "FM-1.3", "FM-1.4", "FM-1.5", "FM-2.1", "FM-2.2", "FM-2.3", "FM-2.4", "FM-2.5", "FM-2.6", "FM-3.1", "FM-3.2", "FM-3.3"]
ENG = ["COMPILE_ERROR", "SYNTAX_ERROR", "TEST_ASSERTION", "RUNTIME_EXCEPTION", "TIMEOUT", "DEPENDENCY_RESOLUTION", "ABI_OR_VERSION_CONFLICT", "PASS_TO_PASS_BROKEN", "SANDBOX_OR_INFRA", "POLICY_DENIAL", "MONITOR_MATCH", "SCHEMA_INVALID", "INTERFACE_MISMATCH", "PERFORMANCE_TARGET_MISSED", "SPEC_AMBIGUITY", "MISSING_CONTEXT", "MODEL_CAPABILITY", "VERIFIER_ERROR"]
A.append(artifact("diagnosis", "Diagnosis", "Failure diagnosis: diagnostic labels (engineering and MAST) with confidence and evidence, separate from the recovery class (C13.5).", {
  "task_id": C("id"), "run_id": C("id"), "labels": arr(obj({"taxonomy": enum("ENGINEERING", "MAST"), "label": enum(*(ENG + MAST)), "confidence": S("number", minimum=0, maximum=1), "evidence": arr(S(), minItems=1), "source": enum("RULE", "LLM_CLASSIFIER", "HUMAN")}, req=["taxonomy", "label", "confidence", "evidence", "source"]), minItems=1),
  "recovery_class": C("failureClass"), "recovery_action": enum("RETRY", "REPAIR", "RESEARCH", "REPLAN", "REDESIGN", "DIAGNOSE", "SWITCH_MODEL_OR_STRATEGY", "SUSPEND", "ESCALATE"), "mapping_rule": S()},
  ["task_id", "labels", "recovery_class", "recovery_action", "mapping_rule"],
  {"allOf": [iff({"recovery_class": const("UNKNOWN")}, {"properties": {"recovery_action": {"enum": ["DIAGNOSE", "ESCALATE"]}}})]}))
A.append(artifact("profile-definition", "Profile Definition", "Project and domain profile (FR-AD-01, C10.7): additive interface kinds, layer order, verification methods, gate applicability additions.", {
  "profile_id": S(), "kind": enum("PROJECT", "DOMAIN"), "domain": enum("WEB_SAAS", "BACKEND_SERVICE", "MOBILE_APP", "CLI_OR_LIBRARY", "DATA_PIPELINE", "EMBEDDED_REALTIME", "TELECOM_PROTOCOL", "SCIENTIFIC_COMPUTING", "ML_SYSTEM", "GENERIC"),
  "interface_kinds": arr(enum(*INTERFACE_KINDS), minItems=1), "layer_order": arr(arr(enum(*INTERFACE_KINDS), minItems=1), minItems=1), "test_levels": arr(S(), minItems=1),
  "verification_methods": arr(obj({"interface_kind": enum(*INTERFACE_KINDS), "methods": arr(S(), minItems=1)})), "extra_checks": arr(S()), "gate_additions": arr(obj({"gate": enum(*GATES), "item": S(), "mandatory": S("boolean")})), "removes_core_control": const(False)},
  ["profile_id", "kind", "domain", "interface_kinds", "layer_order", "test_levels", "verification_methods", "removes_core_control"]))
A.append(artifact("model-profile", "Model Profile", "Versioned model capability and compatibility profile (C05.2, K1 section 12; P26 §16.2 Rec. 2).", {
  "provider": S(), "model_id": S(), "model_version": S(), "context_window": S("integer", minimum=1), "max_output_tokens": S("integer", minimum=1),
  "streaming": enum("NONE", "TEXT", "TEXT_AND_TOOL_DELTAS"), "tool_call_format": enum("OPENAI_JSON", "ANTHROPIC_BLOCKS", "GEMINI_FUNCTIONS", "XML_TEXT", "PLAIN_TEXT"), "parallel_tool_calls": S("boolean"),
  "reasoning": obj({"supported": S("boolean"), "control": enum("NONE", "EFFORT_LEVEL", "TOKEN_BUDGET"), "levels": arr(S())}), "prompt_caching": obj({"supported": S("boolean"), "mode": enum("NONE", "AUTOMATIC", "EXPLICIT_BREAKPOINTS", "CACHE_KEY"), "min_tokens": S("integer"), "ttl_seconds": S("integer"), "read_price_ratio": S("number")}),
  "inputs": arr(enum("TEXT", "IMAGE", "PDF", "AUDIO"), minItems=1), "structured_output": S("boolean"), "cancellation": enum("NONE", "STREAM_ABORT", "SERVER_SIDE"), "token_counting": enum("PROVIDER_REPORTED", "LOCAL_TOKENIZER", "ESTIMATE"),
  "data_class_permissions": arr(C("dataClass")), "pricing": obj({"input_per_mtok": S("number"), "cached_input_per_mtok": S("number"), "cache_write_per_mtok": S("number"), "output_per_mtok": S("number")}), "conformance_probe_ref": S(), "known_quirks": arr(S())},
  ["provider", "model_id", "model_version", "context_window", "max_output_tokens", "streaming", "tool_call_format", "parallel_tool_calls", "reasoning", "prompt_caching", "inputs", "structured_output", "cancellation", "token_counting", "data_class_permissions", "pricing", "conformance_probe_ref"]))
A.append(artifact("usage-record", "Usage Record", "Per model call cost attribution (C17.4; P02 §6 prefix vs accumulated context).", {
  "call_id": S(), "run_id": C("id"), "task_id": C("id"), "component": S(pattern="^C[0-2][0-9]$"), "role": enum("planner", "builder", "verifier", "research", "judge", "optimiser", "compaction"), "purpose": enum("MAIN_TURN", "SUBAGENT", "COMPACTION", "JUDGE", "RESEARCH", "CLAIM_CHECK", "OPTIMISATION", "EVALUATION"),
  "model": C("model"), "tokens": obj({"input_uncached": S("integer", minimum=0), "input_cache_read": S("integer", minimum=0), "input_cache_write": S("integer", minimum=0), "output": S("integer", minimum=0), "reasoning": S("integer", minimum=0)}),
  "input_breakdown": obj({"system_prompt": S("integer", minimum=0), "tool_schemas": S("integer", minimum=0), "task_and_spec": S("integer", minimum=0), "repeated_context": S("integer", minimum=0), "new_tool_output": S("integer", minimum=0), "other": S("integer", minimum=0)}, description="estimated by position (P02 App C.1)"),
  "cost_usd": S("number", minimum=0), "account": enum("PROJECT", "EVALUATION", "OPTIMISATION"), "ts": C("timestamp")},
  ["call_id", "component", "role", "purpose", "model", "tokens", "input_breakdown", "cost_usd", "account", "ts"]))
A.append(artifact("eval-manifest", "Evaluation Manifest", "Evaluation task package manifest, including multi-step sequences (P07 §2.4-§2.5, P09 §2.1).", {
  "task_id": S(), "setting": enum("SINGLE_STEP", "MULTI_STEP", "PROJECT_COMPLETION", "PROJECT_CREATION", "BROWNFIELD_CHANGE"), "set": enum("TRAINING", "VALIDATION", "SEALED"), "scenario_tags": arr(S()),
  "steps": arr(obj({"step": S("integer", minimum=1), "instruction_ref": S(), "fail_to_pass": arr(S()), "pass_to_pass": arr(S()), "budget": C("budget")}, req=["step", "instruction_ref", "fail_to_pass", "pass_to_pass"]), minItems=1),
  "scoring": obj({"per_step": S("boolean"), "cumulative_regression": S("boolean"), "whole_project_success": S("boolean"), "project_metrics": arr(enum("BUILD_SUCCESS", "REQUIREMENT_COVERAGE", "PUBLIC_INTERFACE_COMPATIBILITY", "REPO_INTEGRATION", "COMPLETE_PRODUCT_SUCCESS"))}),
  "validity": obj({"f2p_fail_before": S("boolean"), "f2p_pass_after": S("boolean"), "p2p_pass_before_and_after": S("boolean"), "flake_runs": S("integer", minimum=5), "spec_covers_tests": S("boolean"), "status": enum("VALID", "INVALID", "PENDING")})},
  ["task_id", "setting", "set", "steps", "scoring", "validity"]))
A.append(artifact("harness-optimization-candidate", "Harness Optimization Candidate", "Falsifiable harness change with abstention, transfer, security regression and promotion decision (C17.3; P22 §3, App C; P23 §III).", {
  "candidate_id": S(), "capability": S(), "failure_evidence": arr(obj({"task_id": S(), "trace_ref": S(), "diagnosis": C("artifactRef")}, req=["task_id", "trace_ref"]), minItems=1),
  "root_cause": enum("HARNESS_DEFECT", "CONTEXT_FAILURE", "TOOL_LIMITATION", "MODEL_CAPABILITY", "MISSING_INFORMATION", "VERIFICATION_LIMITATION"), "decision": enum("PROCEED", "ABSTAIN"), "abstain_route": enum("MODEL_ROUTER", "REQUIREMENTS", "VERIFIER_BACKLOG", "HUMAN"),
  "change": obj({"diff_digest": C("digest"), "files": arr(S(), minItems=1), "touches_mc": const(False)}), "predicted_fixes": arr(S()), "predicted_regressions": arr(S()),
  "results": obj({"validation": obj({"n_tasks": S("integer"), "delta": S("number"), "ci95": arr(S("number"), minItems=2, maxItems=2), "regressions": arr(S()), "fixes_observed": arr(S())}), "sealed": obj({"set_id": S(), "delta": S("number"), "ci95": arr(S("number"), minItems=2, maxItems=2), "p_holm": S("number")}), "matched_budget_baseline": S(), "security_regression_suite": enum("PASS", "FAIL"), "transfer": arr(obj({"model": S(), "delta": S("number")}))}),
  "model_specific": S("boolean"), "min_meaningful_improvement": S("number"), "promotion": enum("PROMOTE", "REJECT", "ROLLBACK", "PENDING"), "approval_id": C("id")},
  ["candidate_id", "capability", "failure_evidence", "root_cause", "decision", "promotion"],
  {"allOf": [iff({"decision": const("PROCEED")}, {"required": ["change", "predicted_fixes", "predicted_regressions"]}, {"required": ["abstain_route"], "properties": {"promotion": {"enum": ["REJECT"]}}}),
             iff({"root_cause": {"enum": ["MODEL_CAPABILITY", "MISSING_INFORMATION", "VERIFICATION_LIMITATION"]}}, {"properties": {"decision": const("ABSTAIN")}}),
             iff({"promotion": const("PROMOTE")}, {"required": ["results", "approval_id", "model_specific", "min_meaningful_improvement"], "properties": {"results": {"required": ["validation", "sealed", "security_regression_suite", "transfer"], "properties": {"security_regression_suite": const("PASS")}}}})]}))
A.append(artifact("maintenance-item", "Maintenance Item", "Operations work item other than an incident (C16): vulnerability alert, dependency update or EOL, health-check failure, retirement step.", {
  "item_id": S(), "kind": enum("VULNERABILITY_ALERT", "DEPENDENCY_UPDATE", "DEPENDENCY_EOL", "HEALTH_CHECK", "CERTIFICATE_EXPIRY", "RETIREMENT_STEP"), "source": S(), "affected_releases": arr(S()), "affected_components": arr(S()), "severity": enum("CRITICAL", "HIGH", "MEDIUM", "LOW"), "due_by": C("timestamp"), "state": enum("OPEN", "SCHEDULED", "IN_PROGRESS", "DONE", "ACCEPTED_RISK"), "task_ids": arr(C("id"))},
  ["item_id", "kind", "source", "affected_components", "severity", "state"]))

# ================================================================ draft.3 changes (G01-G22). Applied to the draft.2 definitions above.
# x-asmh-derived marks an authoritative field: computed by the control plane or the verification controller (semantic-rules.yaml),
# never taken from an agent. agent_may_set lists the only values an agent proposal may carry (absent = the field must be absent).
def DER(rule, agent_may_set=None):
    d = {"rule": rule}
    if agent_may_set is not None: d["agent_may_set"] = agent_may_set
    return d
def mark(schema, path, rule, agent_may_set=None):
    node = schema
    for k in path[:-1]: node = node[k]
    node[path[-1]]["x-asmh-derived"] = DER(rule, agent_may_set)
def getA(name): return next(s for n, s in A if n == name)
def getE(name): return next(s for n, s in E if n == name)
def unreq(schema, *fields):
    schema["required"] = [r for r in schema["required"] if r not in fields]

# ---- entities
t = getE("task")
t["properties"]["role"] = enum("planner", "builder", "verifier", "research")
t["properties"]["assurance_type"] = enum(*ASSURANCE_TYPES)
t["properties"]["authorization_basis"]["properties"]["kind"] = enum("PROJECT_REQUEST", "APPROVED_REQUIREMENTS", "INCIDENT", "MAINTENANCE", "ASSURANCE_ORDER")
t["properties"]["authorization_basis"]["properties"]["ordered_by"] = C("principal")
t["properties"]["authorization_basis"]["properties"]["subject_ref"] = C("artifactRef")
t["properties"]["nversion_group"] = obj({"group_id": S(), "candidate_no": S("integer", minimum=1), "n": S("integer", minimum=2, maximum=5), "strategy_hint": S()}, req=["group_id", "candidate_no", "n"])
t["properties"]["experiment_budget"] = C("budget")
t["allOf"].append(iff({"kind": const("VERIFICATION_JOB")}, {"required": ["assurance_type"], "properties": {"role": const("verifier"), "authorization_basis": {"required": ["ordered_by", "subject_ref"], "properties": {"kind": const("ASSURANCE_ORDER"), "ordered_by": {"properties": {"kind": const("service"), "id": const("asmh-verification-controller")}}}}}}))
t["allOf"].append(iff({"authorization_basis": {"properties": {"kind": const("ASSURANCE_ORDER")}, "required": ["kind"]}}, {"properties": {"kind": const("VERIFICATION_JOB")}}))
t["description"] = "Task with kind and authorization basis (K2 AUTH-1..4). VERIFICATION_JOB tasks are ordered only by the verification controller."
q = getE("requirement")
q["properties"]["derived_from"] = obj({"parent": C("versionRef"), "design_task": C("id"), "criterion_trace": arr(obj({"child_criterion": C("criterionId"), "parent_criteria": arr(C("criterionId"))}, req=["child_criterion", "parent_criteria"]), minItems=1),
                                      "adds_behaviour": dict(S("boolean"), **{"x-asmh-derived": DER("SR-14")})}, req=["parent", "design_task", "criterion_trace"])
adr = getE("architecture-decision")
adr["properties"]["options"]["items"]["properties"]["evidence_claims"] = arr(S(pattern="^CLM-[0-9]+$"))
adr["properties"]["options"]["minItems"] = 2
adr["properties"]["risk_acceptance_approval"] = C("id")
adr["properties"]["comparison"] = C("artifactRef")
adr["allOf"].append(iff({"status": const("ACCEPTED")}, {"required": ["evidence_refs", "unresolved_limitations"], "properties": {"evidence_refs": {"minItems": 1}}}))
adr["description"] += " Draft.3: ACCEPTED needs evidence, the choice must be one of the options, and every pro or con cites a SUPPORTED claim (SR-04)."
ve = getE("verification-evidence")
ve["properties"]["obligation_id"] = S()
ve["properties"]["observation"] = obj({"channel": enum("CONTROLLER_OBSERVED", "CANDIDATE_REPORTED"), "integrity": enum("NONE", "CANARY_AND_COUNT", "DUAL_RUN")}, req=["channel", "integrity"])
ve["required"].append("observation")
ve["allOf"].append(iff({"execution_profile": const("candidate_in_process")}, {"properties": {"observation": {"properties": {"channel": const("CANDIDATE_REPORTED"), "integrity": {"enum": ["CANARY_AND_COUNT", "DUAL_RUN"]}}}}}))
ve["allOf"].append(iff({"execution_profile": {"enum": ["candidate_blackbox", "static", "staging"]}}, {"properties": {"observation": {"properties": {"channel": const("CONTROLLER_OBSERVED")}}}}))

# ---- G05/G11/G12 design records
dcr = getA("design-coverage-report")
dcr["allOf"][0]["then"]["properties"]["interfaces_without_test"] = {"maxItems": 0}
dcr["properties"]["dataflow_unknown"] = arr(S()); dcr["required"].append("dataflow_unknown")
dcr["allOf"][0]["then"]["properties"]["dataflow_unknown_without_contract_test"] = {"maxItems": 0}
dcr["properties"]["dataflow_unknown_without_contract_test"] = arr(S()); dcr["required"].append("dataflow_unknown_without_contract_test")
dcr["properties"]["obligations_without_executable_contract"] = arr(S()); dcr["required"].append("obligations_without_executable_contract")
dcr["allOf"][0]["then"]["properties"]["obligations_without_executable_contract"] = {"maxItems": 0}
for f in ["criteria_without_interface", "criteria_without_test_obligation", "interfaces_without_criterion", "interfaces_without_test", "dangling_events", "order_violations", "unresolved_low_confidence", "dataflow_unknown", "dataflow_unknown_without_contract_test", "obligations_without_executable_contract", "verdict"]:
    mark(dcr, ["properties", f], "SR-01")
dcr["description"] = "Independent coverage verification of a design compilation (C10.10). Every list and the verdict are recomputed by the verification controller from the compilation (SR-01); a submitted value that differs is rejected."
SEMANTICS = obj({"operation": S(), "preconditions": arr(S()), "postconditions": arr(S(), minItems=1), "errors": arr(obj({"code": S(), "condition": S()}, req=["code", "condition"])), "state_effects": arr(S()), "pure": S("boolean"), "idempotent": S("boolean"), "version": S(), "breaking_change_policy": enum("NEW_VERSION", "FORBIDDEN")}, req=["operation", "postconditions", "errors", "state_effects", "idempotent", "version"])
IF2 = getA("interface-contract")["properties"]["interface"]
for target in [IF2, getA("design-compilation")["properties"]["interfaces"]["items"]]:
    target["properties"]["semantics"] = SEMANTICS
    target["required"] = list(dict.fromkeys(target["required"] + ["semantics"]))
    target["properties"]["signature"] = {"type": "object", "minProperties": 1, "description": "kind-specific required keys are listed in semantic-rules.yaml SR-08 signature_keys and checked by the controller"}
    target["properties"]["status"] = dict(enum("PROPOSED", "STABLE", "IMPLEMENTED", "VERIFIED"), **{"x-asmh-derived": DER("SR-08", ["PROPOSED"])})
    target["properties"]["verification"] = obj({"implements_links": arr(S()), "evidence_ids": arr(C("id")), "obligations": arr(S())}, req=["implements_links", "evidence_ids", "obligations"])
    target["allOf"] = [iff({"status": {"enum": ["IMPLEMENTED", "VERIFIED"]}}, {"required": ["verification"], "properties": {"verification": {"properties": {"implements_links": {"minItems": 1}}}}}),
                       iff({"status": const("VERIFIED")}, {"properties": {"verification": {"properties": {"evidence_ids": {"minItems": 1}, "obligations": {"minItems": 1}}}}})]
ASSERT = obj({"subject": S(), "operator": enum("EQUALS", "NOT_EQUALS", "CONTAINS", "MATCHES", "LESS_THAN", "GREATER_THAN", "WITHIN_TOLERANCE", "RAISES", "EMITS", "STATE_IS"), "expected": {}, "tolerance": obj({"abs": S("number", minimum=0), "rel": S("number", minimum=0)}, req=[])}, req=["subject", "operator", "expected"])
TEST_CONTRACT = obj({"preconditions": arr(S()), "fixtures": arr(S()), "inputs": S("object"),
    "trigger": obj({"kind": enum("EVENT", "CALL", "UI_ACTION", "MESSAGE", "SCHEDULE", "CLI"), "ref": S(), "payload": S("object")}, req=["kind", "ref"]),
    "sequence": arr(S()), "expected": obj({"outputs": S("object"), "state_changes": arr(S()), "events_emitted": arr(S()), "side_effects": arr(S()), "errors": arr(S())}, req=[]),
    "assertions": arr(ASSERT, minItems=1), "timing": obj({"max_ms": S("integer", minimum=1)}, req=["max_ms"]), "polarity": enum("POSITIVE", "NEGATIVE"), "cleanup": arr(S())},
    req=["preconditions", "inputs", "trigger", "expected", "assertions", "polarity", "cleanup"])
DC = getA("design-compilation")
TO = DC["properties"]["test_obligations"]["items"]
TO["properties"]["contract"] = TEST_CONTRACT; TO["required"] = TO["required"] + ["contract"]
DC["properties"]["realisation_modes"] = arr(obj({"criterion": S(), "mode": enum("JOINT", "ALTERNATIVE"), "selected": arr(S())}, req=["criterion", "mode"]),
    description="draft.5 (final audit J06): how a criterion realised by several interfaces is realised. JOINT (default): every realiser needs a tier-2 obligation for the criterion, or one integration obligation targets all. ALTERNATIVE: only the selected realisers, and only after an architect reviewed the architecture selection of this compilation.")
NODE_P = DC["properties"]["nodes"]["items"]["properties"]
NODE_P["design_state"] = enum("UNPROCESSED", "WORKING", "DESIGNED"); NODE_P.pop("state")
NODE_P["implementation_state"] = dict(enum("NOT_STARTED", "IN_PROGRESS", "IMPLEMENTED", "VERIFIED", "INTEGRATED"), **{"x-asmh-derived": DER("SR-08", ["NOT_STARTED"])})
NODE_P["realised_dependencies"] = arr(S(), description="D_r: realised child interfaces (P15 Alg. 3 line 3)")
NODE_P["provenance_refs"] = arr(C("artifactRef"))
NODE_P["attempt_budget"] = S("integer", minimum=1)
DC["properties"]["nodes"]["items"]["required"] = [r if r != "state" else "design_state" for r in DC["properties"]["nodes"]["items"]["required"]] + ["implementation_state"]
DC["properties"]["data_flows"]["items"]["properties"]["compatibility"] = dict(enum("COMPATIBLE", "INCOMPATIBLE", "UNKNOWN"), **{"x-asmh-derived": DER("SR-01")})
DC["properties"]["nversion"] = obj({"group_id": S(), "candidate_no": S("integer", minimum=1)})
DC["description"] += " Draft.3: a node's design_state DESIGNED never implies implementation; implementation_state is derived from evidence (P15 Alg. 1 DONE = verified and integrated)."
PT = ("protected-test", {"$schema": D12, "$id": BASE + "artifacts/protected-test.schema.json", "title": "Protected Test", "description": "Tier 2 acceptance test written by a TEST_AUTHORING verification job (C13.3, G02): the executable behavioural contract and the test body. Stored in Z3; builders never see it.",
  "type": "object", "additionalProperties": False, "properties": {**header("ProtectedTest"), "obligation_id": S(pattern="^TO-[A-Z0-9_-]+$"), "criterion": C("criterionId"), "requirement": C("versionRef"), "interface": S(), "mode": enum("BLACK_BOX", "IN_PROCESS"),
   "contract": TEST_CONTRACT, "body": obj({"language": S(), "content_digest": C("digest"), "entry": S()}), "authoring": obj({"job_task_id": C("id"), "inputs_digest": C("digest"), "saw_candidate": const(False)}),
   "status": dict(enum("PROPOSED", "ACCEPTED", "REJECTED", "STALE"), **{"x-asmh-derived": DER("SR-15", ["PROPOSED"])})},
  "required": HREQ + ["obligation_id", "criterion", "requirement", "interface", "mode", "contract", "body", "authoring", "status"]})
A.append(PT)

# ---- G13 traceability
TL = getA("trace-link")
_TER = yaml.safe_load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "source-data", "contracts", "trace-edge-rules.yaml")))["rules"]
TRACE_EDGES = [r["edge"] for r in _TER]
TRACE_NODE_TYPES = sorted({t for r in _TER for t in r["from"] + r["to"]})
for end in ["from", "to"]:
    TL["properties"][end] = obj({"type": enum(*TRACE_NODE_TYPES), "id": S(minLength=1), "version": S(minLength=1)}, req=["type", "id", "version"])
TL["properties"]["edge"] = enum(*TRACE_EDGES)
TL["properties"]["origin"] = enum("AGENT_PROPOSED", "COMPILER_DERIVED", "STRUCTURAL_ANALYSIS", "COMMIT_TRAILER", "HUMAN", "INDEPENDENT_DISCOVERY")
AL = enum("NOT_ASSESSED", "PASS", "FAIL", "ABSTAIN")
TL["properties"]["validation"]["properties"]["assurance"] = dict(obj({"structural": AL, "semantic": AL, "behavioural": AL, "release_bound": AL}), **{"x-asmh-derived": DER("SR-11")})
TL["properties"]["validation"]["properties"]["status"]["x-asmh-derived"] = DER("SR-11", ["PROPOSED"])
TL["description"] = "Evidence-backed, version-bound digital-thread edge (P16 §3.5, Alg. 2). Endpoint versions are mandatory; allowed (from, edge, to) triples are in trace-edge-rules.yaml; the four assurance levels are set only by the trace validator (SR-11)."
TV = getA("trace-validation-report")
TV["properties"]["criteria_without_behavioural_evidence"] = arr(S()); TV["required"].append("criteria_without_behavioural_evidence")
TV["properties"]["discovered_links"] = S("integer", minimum=0); TV["properties"]["discovered_not_proposed"] = arr(S())
for f in ["verdict", "blocking_findings"]: mark(TV, ["properties", f], "SR-11")

# ---- G14/G15/G16 research
RPL = getA("research-plan")
ST = RPL["properties"]["subtasks"]["items"]
ST["properties"]["type"] = enum("SEARCH", "READ", "INTEGRATE", "VERIFY_CLAIM", "SPIKE", "REPRODUCTION", "SYNTHESIS")
ST["properties"]["status"] = enum("PENDING", "RUNNING", "SUCCEEDED", "FAILED", "PRUNED", "WAIVED")
ST["properties"]["evidence_accepted"] = dict(S("boolean"), **{"x-asmh-derived": DER("SR-09")})
ST["properties"]["waiver"] = obj({"by": C("principal"), "reason": S(minLength=1), "approval": S(description="draft.4 (review rounds 8-9): id of the GRANTED RISK_ACCEPTANCE or REVIEW approval whose subject is this research plan; the controller checks it")})
ST["properties"]["addresses"] = arr(S(), minItems=1, description="unknown or rubric item IDs")
ST["required"] = ST["required"] + ["addresses"]
ST["allOf"] = [iff({"status": const("WAIVED")}, {"required": ["waiver"]})]
RPL["properties"]["reflections"]["items"]["properties"]["outcomes"] = arr(obj({"action_id": S(), "result": enum("ACCEPTED", "REVISED_ACCEPTED", "DROPPED", "REJECTED")}, req=["action_id", "result"]))
RPL["properties"]["executions"] = arr(obj({"iteration": S("integer", minimum=0), "action_ids": arr(S(), minItems=1)}, req=["iteration", "action_ids"]))
RPL["required"].append("executions")
RPL["properties"]["outcome"]["x-asmh-derived"] = DER("SR-09", ["IN_PROGRESS"])
RPL["properties"]["resolution"] = dict(obj({"kind": enum("SUFFICIENT", "EXPERT_REVIEW", "RISK_ACCEPTED"), "approval_id": C("id"), "synthesis_audit": C("artifactRef")}, req=["kind"]), **{"x-asmh-derived": DER("SR-09")})
RPL["properties"]["report"] = C("artifactRef")
CL = getA("claim-ledger")
CL["properties"]["sources"] = arr(obj({"source_id": S(), "identity": obj({"authors_or_org": S(), "publisher": S(), "repository": S(), "url": S(format="uri", description="locator the research tool fetched; the controller matches it against the tool gateway's fetch log and the curated source catalog")}, req=["authors_or_org"]), "quality": enum("PRIMARY_PEER_REVIEWED", "PRIMARY_OFFICIAL", "PRIMARY_SOURCE_CODE", "PRIMARY_PREPRINT", "SECONDARY", "UNVERIFIED"),
   "version": S(), "origin_experiment": S(description="ID of the underlying experiment or dataset; two sources with the same origin are not independent"), "published": S(), "checked_at": C("timestamp"), "fresh": S("boolean")}, req=["source_id", "identity", "quality", "version", "origin_experiment", "checked_at", "fresh"]))
CL["required"].append("sources")
CLI = CL["properties"]["claims"]["items"]
CLI["properties"]["applicability"] = obj({"workload": S(), "dataset": S(), "hardware": S(), "assumptions": arr(S()), "match": enum("MATCH", "PARTIAL", "MISMATCH", "UNKNOWN")}, req=["match"])
CLI["properties"]["experimental_strength"] = obj({"sample_size": S("integer", minimum=0), "baselines": arr(S()), "reproducible": S("boolean"), "grade": enum("STRONG", "MODERATE", "WEAK", "NONE")}, req=["grade"])
CLI["properties"]["independent_origins"] = dict(S("integer", minimum=0), **{"x-asmh-derived": DER("SR-12")})
CLI["properties"]["passage_verdicts"] = arr(obj({"source_id": S(), "side": enum("SUPPORTING", "CONTRADICTING"), "valid_quote": S("boolean"), "entailment": enum("SUPPORTS", "CONTRADICTS", "NEUTRAL", "ABSTAIN")}, req=["source_id", "side", "valid_quote", "entailment"]))
CLI["properties"]["status"]["x-asmh-derived"] = DER("SR-12", ["PROPOSED"])
CLI["properties"]["answers"] = dict(arr(obj({"subtask_id": S(), "subtask_digest": C("digest"), "unknowns": arr(S())})), description="draft.5 (J05): subtasks this claim answers, set by the controller from the independent claim check's relevance verdicts, bound to each subtask definition", **{"x-asmh-derived": DER("SR-12")})
CLI["required"] = CLI["required"] + ["applicability"]
RR = ("research-report", {"$schema": D12, "$id": BASE + "artifacts/research-report.schema.json", "title": "Research Report", "description": "Final research synthesis and its claim audit (C09.11, P19 writer; G15). Every material statement is extracted and matched to the claim ledger by a CLAIM_CHECK job; the audit status is derived (SR-13).",
  "type": "object", "additionalProperties": False, "properties": {**header("ResearchReport"), "plan": C("artifactRef"), "claim_ledger": C("artifactRef"), "question": S(), "recommendation": S(), "body_digest": C("digest"), "extraction_report_digest": dict(C("digest"), **{"x-asmh-derived": DER("SR-13")}),
   "cited_claims": arr(S(pattern="^CLM-[0-9]+$")), "extracted_statements": arr(obj({"text": S(), "material": S("boolean"), "matched_claim": S(), "verdict": enum("SUPPORTED", "LABELLED_CONTESTED", "OVERSTATED", "UNSUPPORTED"), "kind": enum("FACT", "HYPOTHESIS", "UNCERTAINTY", "RECOMMENDATION"), "labelled": S("boolean", description="draft.4 (H06): the report itself labels this hypothesis or uncertainty as such")}, req=["text", "material", "verdict"])),
   "audit": dict(obj({"status": enum("PASS", "FAIL"), "by": C("principal"), "unsupported": arr(S())}, req=["status", "by", "unsupported"]), **{"x-asmh-derived": DER("SR-13")})},
  "required": HREQ + ["plan", "claim_ledger", "question", "recommendation", "body_digest", "cited_claims"]})
A.append(RR)
SP = getA("spike-report")
SP["properties"]["status"] = dict(enum("CLAIMED", "REPLAYED_CONSISTENT", "REPLAY_FAILED"), **{"x-asmh-derived": DER("SR-16", ["CLAIMED"])})
SP["properties"]["replay"] = obj({"by": C("principal"), "metrics": arr(obj({"name": S(), "option": S(), "value": S("number")}, req=["name", "option", "value"])), "rel_tol": S("number", minimum=0)}, req=["by", "metrics", "rel_tol"])
SP["required"].append("status")

# ---- G17/G18 scientific
PC = getA("paper-contract")
unreq(PC, "frozen"); PC["properties"]["frozen"]["x-asmh-derived"] = DER("SR-03")
PC["properties"]["freeze_validation"] = dict(obj({"status": enum("PASS", "FAIL"), "violations": arr(obj({"unit_id": S(), "rule": S()}, req=["unit_id", "rule"])), "by": C("principal")}, req=["status", "violations", "by"]), **{"x-asmh-derived": DER("SR-03")})
PC["properties"]["validation_plan"]["properties"]["unit_checks"] = arr(obj({"unit_id": S(), "check": S()}, req=["unit_id", "check"]))
PC["properties"]["validation_plan"]["required"].append("unit_checks")
U = PC["properties"]["units"]["items"]
U["properties"]["stochastic"] = obj({"seeds_min": S("integer", minimum=1), "aggregation": enum("MEAN", "MEDIAN"), "ci_level": S("number", minimum=0.5, maximum=0.999), "test": enum("CI_OVERLAP", "WELCH_T", "BOOTSTRAP", "NONE")}, req=["seeds_min", "aggregation", "ci_level", "test"])
PC["properties"]["reference_evidence"]["items"]["properties"]["licence_allowed"] = dict(S("boolean"), **{"x-asmh-derived": DER("SR-03")})
RT_ = getA("repair-ticket")
RT_["properties"]["protected_region_edits"] = arr(obj({"unit_id": S(), "justification": S(minLength=1), "authorised_by": C("principal")}, req=["unit_id", "justification", "authorised_by"]))
RT_["properties"]["invalidated_evidence"] = dict(arr(S()), **{"x-asmh-derived": DER("SR-20")})
RT_["properties"]["reverify_units"] = dict(arr(S()), **{"x-asmh-derived": DER("SR-20")})
SR_ = getA("scientific-replay-record")
NC = SR_["properties"]["numeric_comparisons"]["items"]
NC["properties"]["mode"] = enum("ABS", "REL", "ABS_OR_REL", "ABS_AND_REL")
NC["properties"]["stochastic"] = obj({"runs": S("integer", minimum=1), "values": arr(S("number"), minItems=1), "aggregate": S("number"), "ci": arr(S("number"), minItems=2, maxItems=2), "seeds_min": S("integer", minimum=1), "aggregation": enum("MEAN", "MEDIAN")}, req=["runs", "values", "seeds_min", "aggregation"])
NC["properties"]["numerics"] = obj({"nan_or_inf": S("boolean"), "overflow": S("boolean"), "converged": S("boolean")}, req=["nan_or_inf", "overflow", "converged"])
NC["properties"]["baseline"] = obj({"reproduced": S("boolean"), "same_conditions": S("boolean")}, req=["reproduced", "same_conditions"])
NC["properties"]["pass"]["x-asmh-derived"] = DER("SR-06")
NC["required"] = NC["required"] + ["mode", "numerics"]
SR_["properties"]["platform"] = obj({"reference_hardware": S(), "replay_hardware": S(), "variation_policy": enum("IDENTICAL_REQUIRED", "TOLERANCE_WIDENED_APPROVED", "ANY")}, req=["reference_hardware", "replay_hardware", "variation_policy"])
SR_["properties"]["dataset_availability"] = enum("AVAILABLE", "SUBSTITUTED_APPROVED", "MISSING")
SR_["required"] += ["platform", "dataset_availability"]
for f in ["stage_scores", "total_score", "verdict"]: mark(SR_, ["properties", f], "SR-06")
SR_["allOf"].append(iff({"verdict": const("REPRODUCED")}, {"properties": {"total_score": {"minimum": 0.9}, "expert_review": {"properties": {"decision": {"enum": ["ACCEPT", "ACCEPT_WITH_LIMITATIONS"]}, "tolerances_approved": const(True)}}}}))
SR_["description"] += " Draft.3: verdict, scores and numeric pass flags are computed by the verification controller (SR-06); an expert REJECT forces NOT_REPRODUCED."

# ---- G19 judges and rubric scores
JC = getA("judge-calibration-report")
JC["properties"]["confusion"] = obj({"tp": S("integer", minimum=0), "fp": S("integer", minimum=0), "tn": S("integer", minimum=0), "fn": S("integer", minimum=0), "abstain": S("integer", minimum=0)})
JC["required"].append("confusion")
# review rounds 12 and 13 (RV12-J04, RV13-J04-a): every calibration names registered item sets; the report records their content digests
JC["properties"]["calibration_set"]["properties"]["item_sets"] = arr(S(), minItems=1); JC["properties"]["calibration_set"]["properties"]["set_id"] = S()
JC["properties"]["calibration_set"]["properties"]["coverage_by_risk_class"] = {"type": "object"}
JC["properties"]["calibration_set"]["required"] = ["positives", "negatives", "labelled_by", "item_sets"]
JC["properties"]["item_digests"] = dict(arr(C("digest"), minItems=1), **{"x-asmh-derived": DER("SR-02")}); JC["required"].append("item_digests")
# review round 18 (RV18-J04-a): a non-passing result on reused or stale items is recorded with the reasons (it suspends, never qualifies)
JC["properties"]["stale_items"] = dict(arr(S()), **{"x-asmh-derived": DER("SR-02")})
JC["properties"]["metrics"]["properties"]["fnr_ci95_upper"] = S("number", minimum=0, maximum=1)
JC["properties"]["required_sizes"] = dict(obj({"negatives": S("integer"), "positives": S("integer")}), **{"x-asmh-derived": DER("SR-02")})
JC["properties"]["interim_route"] = const("HUMAN_REVIEW")
# review round 21 (RV21-J04-a/b), structural: an attempt whose data fails a precondition is recorded as INVALID_RUN (it suspends the judge)
JC["properties"]["status"]["enum"] = list(JC["properties"]["status"]["enum"]) + ["INVALID_RUN"]
JC["properties"]["invalid_reasons"] = dict(arr(S(), minItems=1), **{"x-asmh-derived": DER("SR-02")})
JC["properties"]["submitted"] = {"type": "object", "description": "the rejected attempt's inputs, kept as evidence (INVALID_RUN only)"}
JC["properties"]["recorded_at"] = C("timestamp")
_jc_full = [x for x in JC["required"] if x not in ("rubric_family", "judge", "status")]
JC["required"] = ["rubric_family", "judge", "status"]
JC.setdefault("allOf", []).append(iff({"status": {"enum": ["CALIBRATED", "NOT_CALIBRATED"]}}, {"required": _jc_full}))
JC["allOf"].append(iff({"status": const("INVALID_RUN")}, {"required": ["invalid_reasons", "submitted"]}))
for f in ["metrics", "status", "required_sizes"]: mark(JC, ["properties", f], "SR-02")
JC["description"] += " Draft.3: metrics, Wilson bounds and status are computed by the eval runner from the confusion counts (SR-02); until CALIBRATED, judged items route to HUMAN_REVIEW."
RS = getA("rubric-score")
unreq(RS, "mandatory_all_pass", "weighted_score", "verdict")
for f in ["mandatory_all_pass", "weighted_score", "verdict"]: mark(RS, ["properties", f], "SR-07")
RS["properties"]["items"]["items"]["allOf"].append(iff({"verdict": const("PASS")}, {"properties": {"evidence": {"minItems": 1}, "score": {"minimum": 1}}}))
RS["properties"]["items"]["items"]["properties"]["verdict"] = dict(C("verdict"), **{"x-asmh-derived": DER("SR-07", ["PASS", "FAIL", "UNVERIFIABLE"])})
RS["description"] = "Item scores of one judge session. The controller recomputes each item verdict from the rubric bands and evidence, checks every mandatory item appears exactly once, and computes the aggregates (SR-07)."
VV = getA("verifier-validation-report"); mark(VV, ["properties", "status"], "SR-18")
for n_ in ["fnr", "fpr"]: VV["properties"]["per_level"]["items"]["properties"][n_]["x-asmh-derived"] = DER("SR-18")

# ---- G07 planning, G04 obligations, G08 N-version, G09 middleware, G10 baselines
CR = getA("capability-register")
CR["properties"]["capabilities"]["items"]["properties"]["status"]["x-asmh-derived"] = DER("SR-17")
CR["properties"]["capabilities"]["items"]["properties"]["importance"] = S("integer", minimum=1, maximum=5)
CR["properties"]["capabilities"]["items"]["properties"]["depends_on"] = arr(S(pattern="^CAP-[0-9]+$"))
CR["properties"]["capabilities"]["items"]["properties"]["obligations_total"] = S("integer", minimum=0)
CR["properties"]["capabilities"]["items"]["properties"]["obligations_passing"] = dict(S("integer", minimum=0), **{"x-asmh-derived": DER("SR-17")})
CR["properties"]["cycles"]["items"]["properties"]["obligations_passing_delta"] = S("integer")
CR["properties"]["cycles"]["items"]["properties"]["mix"] = obj({"growth": S("integer", minimum=0), "repair": S("integer", minimum=0), "preservation": S("integer", minimum=0)})
CR["properties"]["planning"] = obj({"candidates": arr(obj({"objective": S(), "class": enum("PRESERVATION", "REPAIR", "GROWTH", "INVESTIGATION"), "capability": S(), "signals": obj({"importance": S("number"), "severity": S("number"), "dependency_criticality": S("number"), "repair_cost": S("number"), "regression_history": S("number"), "budget_fit": S("number"), "expected_gain": S("number"), "evidence_uncertainty": S("number")}), "score": S("number"), "selected": S("boolean")}, req=["objective", "class", "signals", "score", "selected"])),
                                   "policy": obj({"weights_digest": C("digest"), "repair_streak": S("integer", minimum=0), "growth_floor": S("number", minimum=0, maximum=1)})})
OB = ("obligation-set", {"$schema": D12, "$id": BASE + "artifacts/obligation-set.schema.json", "title": "Obligation Set", "description": "Expected verification obligations of one task candidate and the evidence observed for each (C13.2, G04). Computed by the verification controller; T12 reads only this record.",
  "type": "object", "additionalProperties": False, "properties": {**header("ObligationSet"), "task_id": C("id"), "candidate": obj({"source_commit": C("commit"), "artifact_digests": arr(C("digest"), minItems=1)}),
   "expected": arr(obj({"id": S(), "kind": enum("CRITERION", "RUBRIC_ITEM", "REGRESSION", "CONSTRAINT", "TRACE", "MONITOR", "SEMANTIC_RULE"), "ref": S(), "mandatory": S("boolean"), "requires_controller_observation": S("boolean")}, req=["id", "kind", "ref", "mandatory", "requires_controller_observation"])),
   "observed": arr(obj({"obligation_id": S(), "evidence_id": C("id"), "outcome": enum("PASS", "FAIL", "ERROR", "UNVERIFIABLE"), "current": S("boolean"), "channel": enum("CONTROLLER_OBSERVED", "CANDIDATE_REPORTED")}, req=["obligation_id", "evidence_id", "outcome", "current", "channel"])),
   "missing": dict(arr(S()), **{"x-asmh-derived": DER("SR-10")}), "complete": dict(S("boolean"), **{"x-asmh-derived": DER("SR-10")}), "mandatory_pass": dict(S("boolean"), **{"x-asmh-derived": DER("SR-10")})},
  "required": HREQ + ["task_id", "candidate", "expected", "observed", "missing", "complete", "mandatory_pass"]})
A.append(OB)
NV = ("nversion-selection", {"$schema": D12, "$id": BASE + "artifacts/nversion-selection.schema.json", "title": "N-Version Selection", "description": "Optional N-version engineering (P03 §5.6; G08): N independent candidates for one specification, equal budgets, selection criteria frozen before any candidate exists, independent comparison by the verification controller.",
  "type": "object", "additionalProperties": False, "properties": {**header("NVersionSelection"), "group_id": S(), "subject": enum("IMPLEMENTATION", "ARCHITECTURE", "DEBUG_HYPOTHESIS", "PERFORMANCE"), "spec_refs": arr(C("versionRef"), minItems=1), "n": S("integer", minimum=2, maximum=5),
   "activation": obj({"reason": enum("RISK_HIGH", "PERFORMANCE_CRITICAL", "ARCHITECTURE_DECISION", "REPEATED_FAILURE", "OWNER_REQUEST"), "approved_by_policy": S("boolean")}, req=["reason", "approved_by_policy"]),
   "criteria": obj({"digest": C("digest"), "frozen_at": C("timestamp"), "mandatory_obligations": arr(S(), minItems=1), "metrics": arr(obj({"name": S(), "direction": enum("MAX", "MIN"), "weight": S("number", exclusiveMinimum=0)}, req=["name", "direction", "weight"]), minItems=1)}, req=["digest", "frozen_at", "mandatory_obligations", "metrics"]),
   "candidates": arr(obj({"candidate_no": S("integer", minimum=1), "task_id": C("id"), "created_at": C("timestamp"), "budget_usd": S("number", minimum=0), "spent_usd": S("number", minimum=0), "workspace": S(), "mandatory_pass": S("boolean"), "metrics": S("object"), "evidence_ids": arr(C("id"))}, req=["candidate_no", "task_id", "created_at", "budget_usd", "spent_usd", "workspace", "mandatory_pass", "metrics", "evidence_ids"]), minItems=2),
   "selected": dict(S("integer", minimum=1), **{"x-asmh-derived": DER("SR-19")}), "outcome": dict(enum("SELECTED", "NONE_ACCEPTABLE", "HUMAN_TIEBREAK"), **{"x-asmh-derived": DER("SR-19")})},
  "required": HREQ + ["group_id", "subject", "spec_refs", "n", "activation", "criteria", "candidates"]})
A.append(NV)
AC = ("architecture-comparison", {"$schema": D12, "$id": BASE + "artifacts/architecture-comparison.schema.json", "title": "Architecture Comparison", "description": "Evidence-based comparison of complete architecture alternatives before implementation (C10.12; audit 4.4). Each dimension cites evidence; requirement satisfaction is recomputed per alternative by SR-01 and the selection is derived by SR-25 (ties go to a human).",
  "type": "object", "additionalProperties": False, "properties": {**header("ArchitectureComparison"), "decision_ref": C("versionRef"), "alternatives": arr(obj({"name": S(), "compilation": C("artifactRef"), "coverage": dict(enum("COMPLETE", "INCOMPLETE"), **{"x-asmh-derived": DER("SR-25")}), "eligible": dict(S("boolean"), **{"x-asmh-derived": DER("SR-25")}), "ineligible_reasons": arr(S()),
     "feasibility": arr(obj({"constraint_id": S(), "mandatory": S("boolean"), "evidence": arr(S()), "verdict": dict(enum("PASS", "FAIL", "UNKNOWN", "MISSING"), **{"x-asmh-derived": DER("SR-25")}), "declared_verdict": {}}, req=["constraint_id", "verdict"])),
     "dimensions": arr(obj({"dimension": enum("REQUIREMENT_SATISFACTION", "PERFORMANCE", "SECURITY", "MAINTAINABILITY", "DEPLOYMENT_COMPLEXITY", "RESOURCE_EFFICIENCY", "COST", "MIGRATION_COMPATIBILITY"), "value": S("number"), "evidence": arr(S(), minItems=1), "method": S()}, req=["dimension", "value", "evidence", "method"]), minItems=1)}, req=["name", "compilation", "dimensions"]), minItems=2),
   "weights": S("object"), "selected": dict(S(), **{"x-asmh-derived": DER("SR-25")}), "basis": obj({"artifact_id": S(), "digest": C("digest")}),
   "outcome": dict(enum("SELECTED", "HUMAN_TIEBREAK", "NO_ELIGIBLE_ALTERNATIVE"), **{"x-asmh-derived": DER("SR-25")}), "satisfaction": S("object")}, "required": HREQ + ["decision_ref", "alternatives", "weights", "basis"]})
A.append(AC)
A.append(artifact("architecture-basis", "Architecture Basis", "Draft.5 (final audit J02): the frozen basis of one architecture comparison (C10.12 step 1): feasibility constraints (mandatory or not), the approved criteria, quality targets and the comparison weights, as one versioned record whose digest every comparison binds.", {
  "constraints": arr(obj({"id": S(), "statement": S(), "mandatory": S("boolean")}, req=["id", "mandatory"]), minItems=1), "criteria": arr(C("criterionId")),
  "quality_targets": S("object"), "weights": S("object")}, ["constraints", "criteria", "weights"]))
A.append(artifact("integration-verification", "Integration Verification", "Draft.5 (final audit J03): independent integration and regression verification of the exact prospective merge tree of (target revision, candidate), bound to the tree and both parents (C03.10).", {
  "merge_request": S(), "task": S(), "candidate": S(), "target_branch": S(), "target_revision": S(), "parents": arr(S()), "tree": {"type": ["string", "null"]},
  "outcome": dict(enum("PASS", "FAIL", "CONFLICT"), **{"x-asmh-derived": DER("SR-10")})}, ["merge_request", "task", "candidate", "target_branch", "target_revision", "tree", "outcome"]))
A.append(artifact("feasibility-check", "Feasibility Check", "Draft.5 (review round 11, RV11-J02): controller-observed result of one verification tool run for ONE named architecture constraint (C10.12).", {
  "constraint_id": S(), "method": S(), "compilation": S(), "compilation_digest": C("digest"), "design_fingerprint": dict(C("digest"), description="Review round 13 (RV13-J02-a): digest of the compilation record without id, timestamps, names or descriptions; a check binds every compilation with this fingerprint."),
  "constraint_digest": dict(C("digest"), description="Review round 20 (RV20-J02-a): digest of the constraint's definition in the frozen basis the check ran under; a redefined constraint needs a new check"),
  "outcome": dict(enum("PASS", "FAIL"), **{"x-asmh-derived": DER("SR-10")})}, ["constraint_id", "method", "compilation", "compilation_digest", "design_fingerprint", "constraint_digest", "outcome"]))
STEP = obj({"do": enum("ui", "api", "restart", "expect_listed", "expect_stored", "cli", "device", "observe", "check"), "control": S(), "op": S(), "entity": S(), "body": S("object"),
            "action": S("object"), "oracle": S("object")}, req=["do"], extra=True)
# draft.6 (K01/K02/K07): requirement-derived oracles and non-journey verification obligations (asmh_ref/oracles.py)
ORACLE = obj({"type": enum("EXPECTED_OUTPUT", "NUMERICAL", "PROPERTY", "STATE_MACHINE", "PROTOCOL", "TEMPORAL", "PERFORMANCE", "VISUAL", "SECURITY", "JUDGED", "DIFFERENTIAL"),
              "family": dict(S(), description="Draft.6 (P06 §3.2): JUDGED only; the rubric family whose CURRENT judge qualification (C13.9) decides"),
              "checklist": dict(arr(obj({"item": S(), "critical": S("boolean"), "prohibition": dict(S(), description="Draft.6 (P10 §3.3): the specification prohibition id (REQ.PRn) this code-review item checks")}, req=["item"])), description="Draft.6 (P06 §3.2): JUDGED only; Critical and Detail items synthesised by the QA role from the criterion")},
             req=["type"], extra=True)
CHECK = obj({"id": S(), "criteria": arr(C("criterionId")), "mandatory": S("boolean"), "channel": enum("BROWSER", "DESKTOP", "MOBILE", "API", "CLI", "TEST_HOST", "SIMULATOR", "HARDWARE"),
             "actions": dict(arr(S("object")), description="Public operations; empty only for a JUDGED code review that inspects the source (P10 §3.3)"), "oracle": ORACLE,
             "weight": dict(S("number", exclusiveMinimum=0, maximum=100), description="Draft.6 (P10 §3.3): test-point weight for the diagnostic execution score"),
             "limits": dict(obj({"time_ms": S("number", exclusiveMinimum=0), "memory_mb": S("number", exclusiveMinimum=0)}), description="Draft.6 (P10 Table 3): exceeding a limit is a product failure (TIME_LIMIT, MEMORY_LIMIT); an unmeasured limit is UNVERIFIABLE"),
             "source": dict(enum("QA_AUTHORED", "CANDIDATE_SUITE"), description="Draft.6 (P06 §5.3): a mandatory criterion needs a QA_AUTHORED obligation; the candidate's own suite never covers it alone"),
             "corroborate": dict(arr(obj({"op": enum("logs", "db", "probe", "sitemap", "config", "source")}, req=["op"], extra=True)), description="Draft.6 (P01 §3.4.3): read-only white-box inspections recorded with the check; they can only turn PASS into FAIL"),
             "corroboration_oracle": ORACLE}, req=["id", "criteria", "channel", "actions", "oracle"])
PROFILE = obj({"category": enum("WEB_APPLICATION", "SERVICE", "DESKTOP_APPLICATION", "MOBILE_APPLICATION", "CLI_TOOL", "LIBRARY", "SCIENTIFIC_COMPUTATION", "EMBEDDED_OR_PROTOCOL", "DATA_PIPELINE", "ROBOTICS_OR_SIMULATION", "OTHER"),
               "adapters": arr(enum("BROWSER", "DESKTOP", "MOBILE", "API", "CLI", "TEST_HOST", "SIMULATOR", "HARDWARE"), minItems=1),
               "oracles": arr(enum("EXPECTED_OUTPUT", "NUMERICAL", "PROPERTY", "STATE_MACHINE", "PROTOCOL", "TEMPORAL", "PERFORMANCE", "VISUAL", "SECURITY", "STATE_MODEL", "JUDGED", "DIFFERENTIAL"))}, req=["category", "adapters", "oracles"])
A.append(artifact("application-runtime-manifest", "Application Runtime Manifest", "Draft.5 (Autonomous Product Validation, FR-VR-36, LLD C13.23): versioned description of how the product is built, installed, started, checked, exercised, monitored and cleaned up; bound to the requirements digest.", {
  "manifest_version": S("integer", minimum=1), "requirements_digest": C("digest"), "mandatory_criteria": arr(C("criterionId")),
  "manifest": obj({"build": S("object"), "install": dict(obj({"script": dict(S(), description="Draft.6 (P09 §2.1): setup script committed in the frozen revision, relative path")}, req=["script"], extra=True)), "startup": S("object"), "dependencies": arr(obj({"name": S(), "kind": S(), "role": enum("DATASTORE", "CACHE", "MESSAGE_BUS", "EXTERNAL_READWRITE", "EXTERNAL_READONLY", "STATELESS_SERVICE")}, req=["name"], extra=True)), "readiness": S("object"),
                   "interfaces": obj({"pages": {"type": "object", "additionalProperties": arr(obj({"id": S(), "kind": S(), "api": S()}, req=["id"], extra=True))},
                                      "api": arr(obj({"name": S(), "kind": S(), "entity": {"type": ["string", "null"]}, "required": arr(S()), "needs": S(),
                                                      "transform": {"type": "object", "additionalProperties": arr(S()), "description": "draft.6: intended normalisation of stored fields (approved contract)"}}, req=["name"], extra=True)),
                                      "page_views": {"type": "object", "additionalProperties": S()},
                                      "cli": arr(S("object")), "devices": arr(S("object"))}, extra=True),
                   "journeys": arr(obj({"id": S(), "criteria": arr(C("criterionId")), "mandatory": S("boolean"), "steps": arr(STEP, minItems=1)}, req=["id", "criteria", "steps"])),
                   "checks": arr(CHECK), "profile": PROFILE,
                   "replacements": arr(obj({"obligation": S(), "by": arr(S(), minItems=1), "reason": S()}, req=["obligation", "by", "reason"])),
                   "replacement_decision": obj({"by": C("principal"), "reason": S(), "replaced": arr(S())}),
                   "resource_budgets": S("object"), "monitoring": S("object"), "cleanup": S("object"), "environment": S("object")},
                  req=["build", "install", "startup", "dependencies", "readiness", "interfaces", "journeys", "resource_budgets", "monitoring", "cleanup", "environment", "profile"])},
  ["manifest_version", "requirements_digest", "mandatory_criteria", "manifest"]))
PV_STAGE = enum("INCREMENT", "MERGE_CANDIDATE", "RELEASE_CANDIDATE", "STAGING", "PRODUCTION_HEALTH")
PV_PHASE = enum("PASS", "FAIL", "NOT_RUN", "UNKNOWN")
A.append(artifact("product-validation-session", "Product Validation Session", "Draft.5 (Autonomous Product Validation, FR-VR-32 to FR-VR-35, FR-VR-37, LLD C13.23): one controller-run validation of the exact subject in the separate product runtime, bound to artifact, environment, configuration, manifest, requirements and session.", {
  "session": S(), "stage": PV_STAGE, "runtime": {"const": "PRODUCT_SANDBOX"}, "coding_agent_access": {"const": False},
  "sandbox": dict(obj({"fresh": {"const": True}, "network": {"const": "DENY_EXCEPT_DECLARED"}, "install_script": S()}), description="Draft.6 (P09 §2.1): fresh sandbox, egress only to declared dependencies, install from the committed script"),
  "binding": obj({"artifact": S(), "environment": C("digest"), "configuration": C("digest"), "manifest": obj({"artifact_id": S(), "digest": C("digest"), "version": S("integer")}, req=["artifact_id", "digest", "version"]),
                  "requirements_digest": C("digest"), "session": S()}, req=["artifact", "environment", "configuration", "manifest", "requirements_digest", "session"]),
  "phases": obj({k: PV_PHASE for k in ("BUILD", "INSTALL", "START", "READY", "HEALTH", "DEPENDENCIES")}, req=["BUILD", "INSTALL", "START", "READY", "HEALTH", "DEPENDENCIES"]),
  "journeys": arr(obj({"id": S(), "criteria": arr(S()), "verdict": enum("PASS", "FAIL", "UNVERIFIABLE"), "reason": S()}, req=["id", "verdict"])),
  "checks": arr(obj({"id": S(), "criteria": arr(S()), "oracle": S(), "verdict": enum("PASS", "FAIL", "UNVERIFIABLE"), "reason": S(),
                    "white_box": obj({"inspections": S("integer", minimum=0), "verdict": {"enum": ["PASS", "FAIL", "UNVERIFIABLE", None]}}), "source": enum("QA_AUTHORED", "CANDIDATE_SUITE"),
                    "weight": S("number"), "failure_class": {"enum": ["WRONG_ANSWER", "RUNTIME_ERROR", "TIME_LIMIT", "MEMORY_LIMIT", "BUILD_ERROR", "NOT_RUN", None]}}, req=["id", "verdict"])), "state_model": S("boolean"),
  "execution_score": dict({"type": ["number", "null"], "minimum": 0, "maximum": 1}, description="Draft.6 (P10 §3.3): weighted pass fraction of the checks; diagnostic, the gate still needs every mandatory obligation"),
  "failure_classes": dict(arr(enum("WRONG_ANSWER", "RUNTIME_ERROR", "TIME_LIMIT", "MEMORY_LIMIT", "BUILD_ERROR", "NOT_RUN")), description="Draft.6 (P10 Table 3): verdict-level failure classes seen in the session"),
  "claims": dict(obj({"verified": arr(S()), "gaps": arr(obj({"criterion": S(), "reasons": arr(S())}, req=["criterion", "reasons"])),
                      "planner_handoff": obj({"preservation_constraints": arr(S()), "update_targets": arr(S())}, req=["preservation_constraints", "update_targets"])}, req=["verified", "gaps", "planner_handoff"]),
                 description="Draft.6 (P01 §3.4.3, App. A.4 Eq. 5-6): disjoint partition of the covered mandatory criteria into VERIFIED and GAP; the hand-off feeds the next planning cycle."),
  "exploration": obj({"completed": S("boolean"), "incomplete": dict(S("boolean"), description="Review round 13 (RV13-J07-a): true when the action budget ran out; the verdict is then UNVERIFIABLE unless a mandatory finding already makes it FAIL."),
                      "budget": S("integer", minimum=0), "actions": S("integer", minimum=0), "trajectory_digest": C("digest")}, req=["completed", "incomplete"]),
  "evidence_digest": C("digest"), "verdict": dict(enum("PASS", "FAIL", "UNVERIFIABLE"), **{"x-asmh-derived": DER("SR-10")}), "reasons": arr(S()), "defect_tickets": arr(S()), "comparisons": S("object"),
  "regressions": {"type": "object", "additionalProperties": enum("RECURRED", "NOT_RECURRED", "NOT_CHECKED"), "description": "review round 12: regression check of every earlier defect ticket in this session"}},
  ["session", "stage", "runtime", "coding_agent_access", "binding", "phases", "journeys", "exploration", "evidence_digest", "verdict", "reasons", "defect_tickets"]))
A.append(artifact("calibration-item-set", "Calibration Item Set", "Draft.5 (review round 12, RV12-J04): labelled calibration items registered by a human labeller; requalification after a failure or revocation draws only on sets registered after it, with no reused item.", {
  "items": arr(obj({"id": S(), "content_digest": C("digest"), "label": enum("POSITIVE", "NEGATIVE"), "risk_class": enum("LOW", "MEDIUM", "HIGH", "CRITICAL")}, req=["id", "content_digest", "label"]), minItems=1), "labelled_by": C("principal")}, ["items", "labelled_by"]))
A.append(artifact("defect-ticket", "Defect Ticket", "Draft.5 (FR-VR-38, LLD C13.23): a product defect found by product validation, with reproduction steps, a regression test id and a root-cause route; closes only on a later PASS session of the same stage.", {
  "session": S(), "subject": S(), "stage": PV_STAGE, "class": S(), "where": {"type": ["string", "null"]}, "reproduction": {}, "criteria": arr(S()), "regression_test": S(),
  "route": enum("IMPLEMENTATION_REPAIR", "ARCHITECTURE_REDESIGN", "RESEARCH", "REQUIREMENT_CLARIFICATION", "OBLIGATION_REPAIR"), "mandatory": S("boolean"), "closed_by": S(),
  "triage": dict(obj({"class": enum("IMPLEMENTATION_ERROR", "SPEC_GAP", "RIGID_CHECK", "FLAKY"), "by": C("principal"), "reason": S()}), description="Draft.6 (P09 §2.3): rollout-guided triage of a failed obligation"), "closed_by_human": C("principal"), "close_reason": S(),
  "defect_key": dict(C("digest"), description="draft.6 (K09): stable project-level identity (class, place, criteria)"), "affected": arr(S(), minItems=1), "verified_fixed_in": arr(S()),
  "occurrences": arr(obj({"session": S(), "subject": S(), "stage": PV_STAGE, "reproduction": {}}, req=["session", "subject", "stage"]))},
  ["session", "subject", "stage", "class", "reproduction", "regression_test", "route", "mandatory"]))
MW = ("middleware-manifest", {"$schema": D12, "$id": BASE + "artifacts/middleware-manifest.schema.json", "title": "Middleware Manifest", "description": "Versioned lifecycle hooks and middleware for one run (K1 section 13, C11.7, C12.5; P04 §2.4.1, App; P26 §3, Signal 2; G09). Mandatory middleware is protected and enforced outside the worker.",
  "type": "object", "additionalProperties": False, "properties": {**header("MiddlewareManifest"), "contract_version": S(pattern="^[0-9]+\\.[0-9]+$"),
   "entries": arr(obj({"id": S(), "hook": enum(*yaml.safe_load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "source-data", "contracts", "middleware-baseline.yaml")))["hooks"]),
     "version": S(), "digest": C("digest"), "mode": enum("BLOCKING", "NON_BLOCKING"), "may_mutate": S("boolean"), "protected": S("boolean"), "enforcement_site": enum("CONTROL_PLANE", "SHIM", "VERIFIER", "RUNTIME_NATIVE"), "order": S("integer", minimum=0), "evaluation_ref": S(), "scope": enum("ORG", "PROJECT", "RUN")},
     req=["id", "hook", "version", "digest", "mode", "may_mutate", "protected", "enforcement_site", "order", "scope"]), minItems=1)},
  "required": HREQ + ["contract_version", "entries"]})
A.append(MW)
HO = getA("harness-optimization-candidate")
BL = obj({"budget_usd": S("number", minimum=0), "score": S("number"), "ci95": arr(S("number"), minItems=2, maxItems=2),
          "per_task": {"type": "object", "minProperties": 10, "additionalProperties": S("number"), "description": "draft.4 (P08, SR-23): per-task scores on the pre-registered task set, identical task ids for the candidate and every baseline; the paired difference is computed from these"}},
         req=["budget_usd", "score", "per_task"])
HO["properties"]["results"]["properties"]["baselines"] = obj({"parallel_sampling": BL, "sequential_refinement": BL, "harness_scaling": BL, "candidate": BL})
HO["allOf"][2]["then"]["properties"]["results"]["required"].append("baselines")
HO["properties"]["promotion"]["x-asmh-derived"] = DER("SR-23", ["PENDING"])

# ---------------------------------------------------------------- runtime messages (K1)
import yaml
HERE = os.path.dirname(os.path.abspath(__file__))
PK = yaml.safe_load(open(os.path.join(HERE, "source-data", "contracts", "proposal-kinds.yaml")))["kinds"]
SHIM = {"run_id": C("id"), "lease_id": S(), "fencing_token": S("integer", minimum=1), "idempotency_key": S(minLength=8)}
SHIM_REQ = list(SHIM.keys())
def rt(name, title, props, req=None, extra=None, desc=""):
    s = {"$schema": D12, "$id": BASE + f"runtime/{name}.schema.json", "title": title, "description": desc, "type": "object", "additionalProperties": False, "properties": props, "required": req if req is not None else list(props.keys())}
    if extra: deep_merge(s, extra)
    return name, s
caps = enum(*POLICIES)
USAGE = obj({"tokens_in": S("integer", minimum=0), "tokens_out": S("integer", minimum=0), "tokens_cache_read": S("integer", minimum=0), "cost_usd": S("number", minimum=0), "wall_seconds": S("number", minimum=0)}, req=["tokens_in", "tokens_out", "cost_usd", "wall_seconds"])
RT = [
 rt("capability-declaration", "Capability declaration", {"runtime": obj({"name": S(), "version": S()}), "adapter": obj({"name": S(), "version": S(), "digest": C("digest")}), "transport": enum("acp", "sdk", "jsonl_rpc", "cli"), "capabilities": arr(caps), "tools": arr(S()), "sandbox_types": arr(S()), "policy_hooks": arr(enum("pre_tool", "post_tool", "permission_request", "subagent_spawn")), "lifecycle_hooks": arr(obj({"hook": enum("before_context_build", "before_model_call", "after_model_response", "before_tool_call", "after_tool_result", "before_checkpoint", "before_completion", "after_verification"), "native_event": S(), "mode": enum("BLOCKING", "NON_BLOCKING"), "may_mutate": S("boolean")}, req=["hook", "mode", "may_mutate"])), "middleware_contract_versions": arr(S(pattern="^[0-9]+\\.[0-9]+$")), "resume": enum("none", "checkpoint", "session"), "telemetry": enum("otlp", "jsonl"), "model_profiles": arr(S(), minItems=1, description="model-profile artifact IDs the adapter supports"), "subagents": obj({"supported": S("boolean"), "inherit_policy": S("boolean")}), "max_context_tokens": S("integer")}, desc="Adapter to control plane at registration and on version change."),
 rt("negotiate-request", "Negotiation request", {"task_id": C("id"), "run_id": C("id"), "adapter_digest": C("digest"), "required_policies": arr(caps), "required_model_features": arr(enum("IMAGES", "LONG_CONTEXT", "STRUCTURED_OUTPUT", "REASONING_CONTROL", "PARALLEL_TOOL_CALLS")), "min_context_tokens": S("integer", minimum=0), "model_profile": S()}, desc="Control plane to adapter manager (R01)."),
 rt("negotiate-result", "Negotiation result", {"task_id": C("id"), "run_id": C("id"), "adapter_digest": C("digest"), "outcome": enum("ACCEPTED", "REJECTED"), "missing": arr(caps), "missing_model_features": arr(S()), "probe_refs": arr(S())}, ["task_id", "run_id", "adapter_digest", "outcome", "missing", "probe_refs"],
    {"allOf": [iff({"outcome": const("REJECTED")}, {"anyOf": [{"properties": {"missing": {"minItems": 1}}}, {"required": ["missing_model_features"], "properties": {"missing_model_features": {"minItems": 1}}}]})]}),
 rt("start-request", "Start request", {"task_id": C("id"), "run_id": C("id"), "idempotency_key": S(minLength=8), "mode": enum("START", "RESTART"), "checkpoint": obj({"seq": S("integer"), "workspace_commit": C("commit"), "context_bundle_digest": C("digest")}), "lease": C("lease"), "role": enum("planner", "builder", "verifier", "research"), "task_kind": C("taskKind"), "middleware_manifest": C("artifactRef"), "context_bundle": obj({"ref": S(), "digest": C("digest")}), "credentials_handle": S(), "tool_allowlist": arr(S(), minItems=1), "policy_bundle": C("policyBundle"), "model": C("model"), "model_profile": S(), "budget": C("budget"), "workspace": obj({"ref": S(), "mode": enum("ro", "rw")}), "limits": obj({"cmd_idle_s": S("integer"), "cmd_abs_s": S("integer"), "output_cap_tokens": S("integer"), "subagent_depth": S("integer"), "subagent_concurrency": S("integer")})},
    ["task_id", "run_id", "idempotency_key", "mode", "lease", "role", "task_kind", "context_bundle", "credentials_handle", "tool_allowlist", "policy_bundle", "model", "model_profile", "budget", "workspace", "limits"],
    {"allOf": [iff({"mode": const("RESTART")}, {"required": ["checkpoint"]}), iff({"task_kind": {"enum": PRE_SPEC}}, {"properties": {"workspace": {"properties": {"mode": const("ro")}}}})]}, "Control plane to adapter (runtime.start effect)."),
 rt("start-ack", "Start acknowledgement", {"run_id": C("id"), "idempotency_key": S(), "fencing_token": S("integer", minimum=1), "status": enum("STARTED", "REFUSED"), "reason": S()}, ["run_id", "idempotency_key", "fencing_token", "status"], {"allOf": [iff({"status": const("REFUSED")}, {"required": ["reason"]})]}),
 rt("heartbeat", "Heartbeat", {**SHIM, "ts": C("timestamp"), "progress": S(maxLength=500)}, SHIM_REQ + ["ts"], desc="Shim to control plane every 30 s (B2)."),
 rt("heartbeat-ack", "Heartbeat acknowledgement", {"run_id": C("id"), "status": enum("OK", "REVOKED"), "expires_at": C("timestamp")}, ["run_id", "status"], {"allOf": [iff({"status": const("OK")}, {"required": ["expires_at"]})]}),
 rt("telemetry-batch", "Telemetry batch", {**SHIM, "spans": arr(obj({"name": enum("asmh.run", "gen_ai.client", "asmh.tool", "asmh.policy", "asmh.error", "asmh.subagent"), "span_id": S(), "parent_id": S(), "start": C("timestamp"), "end": C("timestamp"), "attributes": S("object")}, req=["name", "span_id", "start", "end", "attributes"]), minItems=1)}, desc="Shim to control plane (events endpoint, B2)."),
 rt("permission-request", "Tool permission request", {**SHIM, "tool": S(), "params": S("object"), "params_digest": C("digest")}, desc="Shim to control plane; answered with policy/decision (K6)."),
 rt("proposal-ack", "Proposal acknowledgement", {"proposal_id": C("id"), "status": enum("ACCEPTED", "REJECTED", "DUPLICATE"), "committed": obj({"entity": S(), "id": C("id"), "version": C("version")}), "errors": arr(obj({"path": S(), "message": S()}, req=["message"]))}, ["proposal_id", "status"],
    {"allOf": [iff({"status": const("REJECTED")}, {"required": ["errors"], "properties": {"errors": {"minItems": 1}}}), iff({"status": const("ACCEPTED")}, {"required": ["committed"]})]}),
 rt("run-result", "Run result", {**SHIM, "task_id": C("id"), "status": enum("COMPLETED", "FAILED", "CANCELLED"), "commit": C("commit"), "changed_files": arr(S()), "artifacts": arr(obj({"path": S(), "digest": C("digest"), "bytes": S("integer"), "media_type": S()})), "local_tests": arr(obj({"command": S(), "passed": S("integer"), "failed": S("integer"), "skipped": S("integer"), "report_digest": C("digest")})), "proposal_ids": arr(C("id"), description="proposals already submitted through the proposals endpoint"), "final_message": S(maxLength=20000), "claims": arr(S()), "usage": USAGE, "failure": obj({"class": C("failureClass"), "detail": S()})},
    SHIM_REQ + ["task_id", "status", "changed_files", "artifacts", "local_tests", "proposal_ids", "final_message", "claims", "usage"],
    {"allOf": [iff({"status": const("FAILED")}, {"required": ["failure"]}), iff({"status": const("COMPLETED")}, {"required": ["commit"], "not": {"required": ["failure"]}})]}, "Shim to control plane (B2)."),
 rt("result-ack", "Result acknowledgement", {"run_id": C("id"), "status": enum("ACCEPTED", "REJECTED", "DUPLICATE"), "errors": arr(S())}, ["run_id", "status"], {"allOf": [iff({"status": const("REJECTED")}, {"required": ["errors"]})]}),
 rt("resume-request", "Resume request", {"run_id": C("id"), "idempotency_key": S(minLength=8), "new_lease": C("lease"), "checkpoint": obj({"seq": S("integer"), "workspace_commit": C("commit"), "context_bundle_digest": C("digest"), "adapter_resume_token": S()})}, desc="Only for a SUSPENDED run (R06); never for EXPIRED, FAILED or SUPERSEDED runs."),
 rt("resume-response", "Resume response", {"run_id": C("id"), "outcome": enum("RESUMED", "RESUME_IMPOSSIBLE"), "reason": S()}, ["run_id", "outcome"], {"allOf": [iff({"outcome": const("RESUME_IMPOSSIBLE")}, {"required": ["reason"]})]}),
 rt("cancel-request", "Cancel request", {"run_id": C("id"), "idempotency_key": S(minLength=8), "reason": S(), "deadline": C("timestamp")}),
 rt("cancel-result", "Cancel result", {"run_id": C("id"), "terminated": const(True), "partial_result_ref": S()}, ["run_id", "terminated"], desc="Adapter confirmation. A forced termination after the deadline is recorded by the control plane as event run.cancel_forced, never by the adapter."),
]
CTX = rt("context-bundle", "Context bundle manifest", {"bundle_id": C("id"), "digest": C("digest"), "role": enum("planner", "builder", "verifier", "research"), "task_kind": C("taskKind"), "model": C("model"), "data_classes": arr(C("dataClass")), "items": arr(obj({"kind": enum("PROJECT_RULES", "CONSTRAINTS", "OBJECTIVE", "ACCEPTANCE_CRITERIA", "REQUIREMENT", "INTERFACE_CONTRACT", "FILE_CONTRACT", "CODE_EXCERPT", "DEFECT_REPORT", "REPAIR_TICKET", "EVIDENCE_SUMMARY", "HANDOFF_SUMMARY", "RESEARCH_NOTE", "RUBRIC", "EPISODIC_SUMMARY", "WORKING_MEMORY", "REMINDER"), "ref": S(), "digest": C("digest"), "bytes": S("integer"), "pinned": S("boolean"), "data_class": C("dataClass")}), minItems=1)})

# ---------------------------------------------------------------- proposals: envelope + one body schema per kind
def P(n): return {"$ref": f"../artifacts/{n}.schema.json"}
RUNTIME_ONLY = lambda props, req: obj(props, req=req)
PB = {
 "task_graph.update": obj({"objectives": arr(S(), maxItems=3), "add_tasks": arr(obj({"client_ref": S(), "objective": S(), "completion_check": S(), "kind": C("taskKind"), "role": enum("planner", "builder", "verifier", "research"), "requirement_refs": arr(C("versionRef")), "acceptance_criteria_refs": arr(C("criterionId")), "depends_on": arr(S()), "interface_refs": arr(S()), "required_policies": arr(enum(*POLICIES)), "risk_class": C("riskClass"), "budget": C("budget"), "repairs_incident": dict(C("id"), description="Round 8 (K10): the open production incident this REPAIR task repairs; accepted only when the proposing task is that incident's own OPERATIONS task")}, req=["client_ref", "objective", "completion_check", "kind", "role", "requirement_refs", "depends_on", "required_policies", "risk_class", "budget"])), "remove_task_ids": arr(C("id"))}, req=["objectives", "add_tasks", "remove_task_ids"], minProperties=1),
 "requirement.draft": obj({"title": S(minLength=3), "statement": S(minLength=10), "kind": enum("BUSINESS", "FUNCTIONAL", "NON_FUNCTIONAL"), "priority": enum("MANDATORY", "PREFERRED", "OPTIONAL"), "acceptance_criteria": arr(obj({"given": S(minLength=1), "when": S(minLength=1), "then": S(minLength=1)}), minItems=1), "prohibitions": arr(S(minLength=3), maxItems=50), "source_refs": arr(C("sourceLocator")), "assumption_ids": arr(S()), "quality_characteristic": S(), "target": S(), "parent": C("versionRef"), "depends_on": arr(C("versionRef"))},
        req=["title", "statement", "kind", "priority", "acceptance_criteria", "source_refs", "assumption_ids"], anyOf=[{"properties": {"source_refs": {"minItems": 1}}}, {"properties": {"assumption_ids": {"minItems": 1}}}]),
 "requirement.clarify": obj({"requirement_ref": C("versionRef"), "criterion_ref": C("criterionId"), "consultation_id": C("id"), "clarification": S(minLength=1)}, req=["requirement_ref", "consultation_id", "clarification"]),
 "elicitation_report.submit": obj({"report": P("elicitation-report")}),
 "discovery_report.submit": obj({"report": P("discovery-report")}),
 "constraint.add": obj({"statement": S(minLength=1), "priority": enum("MANDATORY", "PREFERRED"), "rank": S("integer", minimum=0), "check_kind": enum("RULE", "TEST", "LLM_JUDGE", "MANUAL"), "checker": obj({"name": S(), "params": S("object")}), "relation": obj({"type": enum("AND", "THEN", "PRIORITY"), "members": arr(C("versionRef"), minItems=2), "direction": enum("FIRST_BEFORE_SECOND", "ANY_ORDER")}, req=["type", "members"]), "evidence_type": dict(enum("DIFF", "TRAJECTORY", "RUNTIME", "FINAL_RESPONSE", "COMMIT_MESSAGE", "SOURCE"), description="Draft.6 (P13 §5): TRAJECTORY is the controller event log; FINAL_RESPONSE is evidence only for reporting constraints (what the report states), never that an action happened"), "source_refs": arr(C("sourceLocator"))}, req=["statement", "priority", "check_kind", "evidence_type"]),
 "research_plan.update": obj({"plan": P("research-plan")}),
 "research_evidence.add": obj({"question": S(), "level": S("integer", minimum=0, maximum=3), "sources": arr(S("object"), minItems=1), "claim_ledger": P("claim-ledger"), "stopping_reason": S(minLength=1)}),
 "spike_report.submit": obj({"report": P("spike-report")}),
 "paper_contract.submit": obj({"contract": P("paper-contract")}),
 "adr.draft": obj({"title": S(), "context": S(), "options": arr(obj({"name": S(), "pros": arr(S()), "cons": arr(S()), "evidence_claims": arr(S())}, req=["name", "pros", "cons"]), minItems=2), "choice": S(), "evidence_refs": arr(C("versionRef")), "unresolved_limitations": arr(S())}, req=["title", "context", "options", "choice", "evidence_refs", "unresolved_limitations"]),
 "design_compilation.submit": obj({"compilation": P("design-compilation")}),
 "interface_contract.update": obj({"contract": P("interface-contract"), "component_id": C("id")}, req=["contract"]),
 "artifact.register": obj({"kind": enum(*ARTIFACT_KINDS), "path": S(), "digest": C("digest"), "media_type": S(), "bytes": S("integer", minimum=0), "artifact_schema": S()}, req=["kind", "path", "digest", "media_type", "bytes"]),
 "trace_link.propose": obj({"link": {"allOf": [P("trace-link"), {"properties": {"validation": {"properties": {"status": const("PROPOSED")}}}}]}}),
 "implementation_provenance.submit": obj({"provenance": P("implementation-provenance")}),
 "memory.propose": obj({"entry_kind": enum("DECISION", "CONVENTION", "LESSON"), "text": S(minLength=1, maxLength=1000), "origin_run": C("id"), "data_class": C("dataClass")}),
 "consultation.request": obj({"requirement_ref": C("versionRef"), "criterion_ref": C("criterionId"), "question": S(minLength=1), "options": arr(S(), minItems=2), "blocking": S("boolean")}, req=["question", "options", "blocking"]),
 "dependency.add": obj({"ecosystem": enum("npm", "pypi", "maven", "go", "cargo", "nuget", "rubygems", "conan", "other"), "name": S(minLength=1), "version": S(minLength=1), "integrity_hash": S(pattern="^(sha256|sha384|sha512)[-:].+"), "registry": S(), "direct": S("boolean"), "reason": S(minLength=1)}),
 "merge.request": obj({"source_branch": S(), "target_branch": S(), "commit": C("commit")}),
 "rubric_score.submit": obj({"score": P("rubric-score")}),
 "requirement.derive": obj({"parent": C("versionRef"), "title": S(minLength=3), "statement": S(minLength=10), "kind": enum("BUSINESS", "FUNCTIONAL", "NON_FUNCTIONAL"), "priority": enum("MANDATORY", "PREFERRED", "OPTIONAL"),
     "acceptance_criteria": arr(obj({"given": S(minLength=1), "when": S(minLength=1), "then": S(minLength=1), "parent_criteria": arr(C("criterionId"))}, req=["given", "when", "then", "parent_criteria"]), minItems=1), "rationale": S(minLength=1)},
     req=["parent", "title", "statement", "kind", "priority", "acceptance_criteria", "rationale"]),
 "protected_test.submit": obj({"test": P("protected-test")}),
 "claim_verdict.submit": obj({"relevance": arr(obj({"claim_id": S(pattern="^CLM-[0-9]+$"), "subtask_id": S(), "verdict": enum("ANSWERS", "DOES_NOT_ANSWER", "ABSTAIN"), "unknown_ids": arr(S())}, req=["claim_id", "subtask_id", "verdict"]), description="draft.5 (J05): per (claim, subtask) relevance judged by the independent claim check; only ANSWERS lets a SUPPORTED claim accept the subtask"), "ledger": C("artifactRef"), "verdicts": arr(obj({"claim_id": S(pattern="^CLM-[0-9]+$"), "source_id": S(), "side": enum("SUPPORTING", "CONTRADICTING"), "valid_quote": S("boolean"), "entailment": enum("SUPPORTS", "CONTRADICTS", "NEUTRAL", "ABSTAIN"), "applicability": enum("MATCH", "PARTIAL", "MISMATCH", "UNKNOWN")}, req=["claim_id", "source_id", "side", "valid_quote", "entailment"]), minItems=1),
     "report_digest": C("digest"), "report_statements": arr(obj({"text": S(), "material": S("boolean"), "matched_claim": S(), "verdict": enum("SUPPORTED", "LABELLED_CONTESTED", "OVERSTATED", "UNSUPPORTED"), "kind": enum("FACT", "HYPOTHESIS", "UNCERTAINTY", "RECOMMENDATION"), "labelled": S("boolean", description="draft.4 (H06): the report itself labels this hypothesis or uncertainty as such")}, req=["text", "material", "verdict"]))}, req=["ledger", "verdicts"]),
 "trace_link.discover": obj({"link": {"allOf": [P("trace-link"), {"properties": {"origin": const("INDEPENDENT_DISCOVERY"), "validation": {"properties": {"status": const("PROPOSED")}}}}]}}),
 "experiment_dependency.add": obj({"ecosystem": enum("npm", "pypi", "maven", "go", "cargo", "nuget", "rubygems", "conan", "other"), "name": S(minLength=1), "version": S(minLength=1), "integrity_hash": S(pattern="^(sha256|sha384|sha512)[-:].+"), "registry": S(), "scope": const("SCRATCH"), "reason": S(minLength=1)}),
 "research_report.submit": obj({"report": P("research-report")}),
}
assert set(PB) == set(PK), (set(PB) ^ set(PK))
PROPS = []
for k, b in PB.items():
    name = k.replace(".", "-").replace("_", "-")
    PROPS.append((name, {"$schema": D12, "$id": BASE + f"proposals/{name}.schema.json", "title": f"Proposal body: {k}", "description": PK[k]["commits"], **b}))
proposal = {"$schema": D12, "$id": BASE + "events/proposal.schema.json", "title": "Proposal", "description": "The only way an agent asks for a state change (A-PRN-1). The body is validated against the schema of its kind.", "type": "object", "additionalProperties": False,
 "properties": {"proposal_id": C("id"), **SHIM, "task_id": C("id"), "kind": enum(*PB.keys()), "target": obj({"entity": S(), "id": C("id"), "expected_version": S("integer", minimum=0)}, req=["entity"]), "body": {"type": "object"}, "rationale": S(maxLength=4000)},
 "required": ["proposal_id"] + SHIM_REQ + ["task_id", "kind", "target", "body"],
 "allOf": [iff({"kind": const(k)}, {"properties": {"body": {"$ref": f"../proposals/{k.replace('.', '-').replace('_', '-')}.schema.json"}}}) for k in PB]}

ev_types = ["task.transitioned", "run.transitioned", "run.cancel_forced", "project.transitioned", "release.transitioned", "proposal.submitted", "proposal.committed", "proposal.rejected", "policy.decided", "approval.requested", "approval.decided", "waiver.decided", "gate.state_changed", "evidence.recorded", "evidence.revoked", "intent.transitioned", "entity.versioned", "artifact.registered", "budget.reserved", "budget.settled", "usage.recorded", "lease.granted", "lease.renewed", "lease.revoked", "checkpoint.created", "access.tier2", "access.tier3", "request.rejected", "deletion.completed", "trace.validated", "claim.checked"]
event = {"$schema": D12, "$id": BASE + "events/event.schema.json", "title": "Event envelope", "type": "object", "additionalProperties": False,
 "properties": {"seq": S("integer", minimum=1), "id": C("id"), "project_id": C("id"), "type": enum(*ev_types), "subject": obj({"type": S(), "id": C("id"), "version": C("version")}, req=["type", "id"]), "actor": C("principal"), "causation_id": C("id"), "correlation_id": S(), "idempotency_key": S(), "fencing_token": S("integer"), "transition_id": S(pattern="^[PTRGAWQIL][0-9]{2}$"), "payload": S("object"), "payload_digest": C("digest"), "prev_hash": C("digest"), "hash": C("digest"), "ts": C("timestamp")},
 "required": ["seq", "id", "project_id", "type", "subject", "actor", "payload", "payload_digest", "prev_hash", "hash", "ts"],
 "allOf": [iff({"type": {"enum": ["task.transitioned", "run.transitioned", "project.transitioned", "release.transitioned", "intent.transitioned", "approval.decided", "waiver.decided"]}}, {"required": ["transition_id"]})]}

intent = {"$schema": D12, "$id": BASE + "events/side-effect-intent.schema.json", "title": "Side-effect intent", "description": "Intent record (K2 side_effect_intent machine). Kept in the control plane's intent table and carried as the payload of intent.transitioned events; it is not a separate database entity.",
 "type": "object", "additionalProperties": False,
 "properties": {"intent_id": C("id"), "project_id": C("id"), "kind": enum("MERGE", "DEPLOY_STAGING", "DEPLOY_CANARY", "DEPLOY_FULL", "ROLLBACK", "TICKET", "PUBLISH", "MESSAGE"), "state": enum(*INTENT_STATES),
   "target": S(minLength=1), "params": S("object"), "params_digest": C("digest"), "idempotency_key": S(minLength=1), "created_by_transition": S(pattern="^[PTRGAWQIL][0-9]{2}$"), "release_id": C("id"), "task_id": C("id"),
   "policy_decision_id": S(), "observed": S("object"), "attempts": S("integer", minimum=0), "updated_at": C("timestamp")},
 "required": ["intent_id", "project_id", "kind", "state", "target", "params", "params_digest", "idempotency_key", "created_by_transition", "policy_decision_id", "attempts", "updated_at"],
 "allOf": [iff({"kind": {"enum": ["DEPLOY_STAGING", "DEPLOY_CANARY", "DEPLOY_FULL", "ROLLBACK"]}}, {"required": ["release_id"]}),
           iff({"state": {"enum": ["CONFIRMED", "MISMATCH", "RECONCILED"]}}, {"required": ["observed"]})]}

POL = [
 ("decision-input", {"$schema": D12, "$id": BASE + "policy/decision-input.schema.json", "title": "Policy decision input (K6)", "type": "object", "additionalProperties": False,
   "properties": {"action": obj({"type": enum("tool.call", "net.egress", "dep.add", "git.merge", "deploy", "spend.reserve", "memory.write", "cred.issue", "model.call", "approval.grant", "waiver.grant", "policy.change", "proposal.commit", "api.call"), "target": S(), "params_digest": C("digest"), "params": S("object")}),
     "subject": obj({"principal": S(), "kind": enum("agent_role", "service", "human"), "role": S(), "run_id": C("id"), "task_id": C("id"), "task_kind": C("taskKind"), "fencing_token": S("integer")}, req=["principal", "kind", "role"]),
     "project": obj({"id": C("id"), "profile": arr(S()), "risk_class": C("riskClass"), "lifecycle_state": C("projectState")}, req=["id", "profile", "risk_class", "lifecycle_state"]), "data_classes": arr(C("dataClass")), "budget": obj({"remaining_usd": S("number")}),
     "context": obj({"time": C("timestamp"), "environment": S(), "change_type": S()}, req=["time"]), "history": obj({"prior_denials_same_params": S("integer", minimum=0)})},
   "required": ["action", "subject", "project", "data_classes", "context", "history"],
   "allOf": [iff({"subject": {"properties": {"kind": const("agent_role")}, "required": ["kind"]}}, {"properties": {"subject": {"required": ["run_id", "task_id", "task_kind", "fencing_token"]}}})]}),
 ("decision", {"$schema": D12, "$id": BASE + "policy/decision.schema.json", "title": "Policy decision (K6)", "type": "object", "additionalProperties": False,
   "properties": {"decision_id": S(), "decision": enum("ALLOW", "DENY", "MODIFY", "ASK", "DEFER"), "reasons": arr(S(), minItems=1), "obligations": arr(S()), "params_digest": C("digest"),
     "modified_action": obj({"type": S(), "target": S(), "params": S("object"), "params_digest": C("digest")}),
     "ask": obj({"approval_kind": enum(*APPROVAL_KINDS), "required_role": S(), "expires_in_s": S("integer", minimum=1)}),
     "defer": obj({"until_condition": S(minLength=1), "recheck_after_s": S("integer", minimum=1)}), "bundle": C("policyBundle")},
   "required": ["decision_id", "decision", "reasons", "params_digest", "bundle"],
   "allOf": [iff({"decision": const("MODIFY")}, {"required": ["modified_action"], "not": {"anyOf": [{"required": ["ask"]}, {"required": ["defer"]}]}}),
             iff({"decision": const("ASK")}, {"required": ["ask"], "not": {"anyOf": [{"required": ["modified_action"]}, {"required": ["defer"]}]}}),
             iff({"decision": const("DEFER")}, {"required": ["defer"], "not": {"anyOf": [{"required": ["modified_action"]}, {"required": ["ask"]}]}}),
             iff({"decision": {"enum": ["ALLOW", "DENY"]}}, {"not": {"anyOf": [{"required": ["modified_action"]}, {"required": ["ask"]}, {"required": ["defer"]}]}})]}),
]
GATECAT = ("gate-catalogue", {"$schema": D12, "$id": BASE + "artifacts/gate-catalogue.schema.json", "title": "Gate catalogue", "description": "Schema of gates.yaml (C14).", "type": "object", "additionalProperties": False,
  "properties": {"version": S(), "gates": arr(obj({"id": enum(*GATES), "stage": enum("PRE_STAGING", "PRODUCTION"), "evidence_states": arr(enum(*RELEASE_STATES), minItems=1), "applicability": S(), "items": arr(obj({"id": S(), "text": S(), "mandatory": S("boolean"), "waivable": S("boolean"), "weight": S("number", exclusiveMinimum=0)}, req=["id", "text", "mandatory", "waivable"]), minItems=1), "threshold": S("number", minimum=0, maximum=1)}), minItems=10, maxItems=10)},
  "required": ["version", "gates"]})

def w(path, o):
    p = os.path.join(OUT, path); os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f: json.dump(o, f, indent=2); f.write("\n")
w("common.schema.json", common)
for n, s in E: w(f"entities/{n}.schema.json", s)
for n, s in A: w(f"artifacts/{n}.schema.json", s)
w(f"artifacts/{GATECAT[0]}.schema.json", GATECAT[1])
w("events/event.schema.json", event); w("events/proposal.schema.json", proposal); w("events/side-effect-intent.schema.json", intent)
for n, s in PROPS: w(f"proposals/{n}.schema.json", s)
for n, s in RT: w(f"runtime/{n}.schema.json", s)
w(f"runtime/{CTX[0]}.schema.json", CTX[1])
for n, s in POL: w(f"policy/{n}.schema.json", s)
print("written", 1 + len(E) + len(A) + 1 + 2 + len(PROPS) + len(RT) + 1 + len(POL))
