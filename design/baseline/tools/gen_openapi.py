"""Generate K4 openapi.yaml and the API request schemas (schemas/api/). Version 1.0.0-draft.3.
Usage: python gen_openapi.py <contracts_dir>"""
import yaml, json, sys, os
CD = sys.argv[1]; BASE = "https://schemas.asmh.local/v1/"; D12 = "https://json-schema.org/draft/2020-12/schema"
def S(t="string", **kw): d = {"type": t}; d.update(kw); return d
def arr(x, **kw): d = {"type": "array", "items": x}; d.update(kw); return d
def obj(props, req=None, **kw):
    d = {"type": "object", "properties": props, "additionalProperties": False, "required": req if req is not None else list(props)}; d.update(kw); return d
C = lambda n: {"$ref": f"../common.schema.json#/$defs/{n}"}
ROLES = ["org_admin", "owner", "product_owner", "contributor", "reviewer", "release_manager", "security_approver", "waiver_authority", "operator", "auditor"]
REQ = {  # request bodies: no server-assigned fields (id, version, created_at, created_by, digest, state)
 "project-create": obj({"name": S(minLength=1), "scope": S(minLength=1), "kind": S(enum=["GREENFIELD", "BROWNFIELD"]), "risk_class": C("riskClass"), "profile_ids": arr(S(), minItems=1, maxItems=2), "domain_profile": S(), "owners": arr(S(), minItems=1), "repository": S(format="uri")}, req=["name", "scope", "kind", "risk_class", "profile_ids", "owners"]),
 "request-submit": obj({"text": S(minLength=1), "attachments": arr(S()), "change_of": S(description="existing requirement or release the change applies to")}, req=["text"]),
 "request-accept": obj({"comment": S()}, req=[]),
 "hold": obj({"reason": S(minLength=1)}),
 "spec-submit": obj({"requirement_versions": arr(C("versionRef"), minItems=1), "elicitation_report": C("artifactRef")}),
 "task-cancel": obj({"reason": S(minLength=1)}),
 "task-resume": obj({"note": S(minLength=1), "budget_increase": C("budget")}, req=["note"]),
 "task-reopen": obj({"max_attempts": S("integer", minimum=1), "budget": C("budget"), "reason": S(minLength=1)}),
 "approval-grant": obj({"expected_binds_digest": C("digest"), "comment": S(), "acknowledged_assumptions": arr(S())}, req=["expected_binds_digest"]),
 "approval-deny": obj({"reason": S(minLength=1)}),
 "human-review-decision": obj({"verdict": S(enum=["PASS", "FAIL"]), "rationale": S(minLength=1)}),
 "intent-resolve": obj({"observed": S(enum=["PRESENT", "ABSENT"]), "observation_ref": S(minLength=1), "rationale": S(minLength=1)}),
 "waiver-create": obj({"release_id": C("id"), "gate": S(enum=["REQUIREMENTS", "ARCHITECTURE", "FUNCTIONALITY", "REGRESSION", "QUALITY", "SECURITY", "SUPPLY_CHAIN", "DATA", "COMPLIANCE", "OPERATIONS"]), "items": arr(S(), minItems=1), "authority": S(minLength=1), "reason": S(minLength=1), "risk_accepted": S(minLength=1), "compensating_controls": arr(S(), minItems=1), "expires_at": C("timestamp")}),
 "waiver-decision": obj({"expected_binds_digest": C("digest"), "comment": S()}, req=["expected_binds_digest"]),
 "release-create": obj({"source_commit": C("commit"), "name": S(minLength=1), "scope_requirements": arr(C("versionRef"), minItems=1)}),
 "release-deploy": obj({"environment": S(enum=["STAGING", "PRODUCTION"]), "expected_state": S(enum=["STAGING_AUTHORIZED", "PRODUCTION_APPROVED"])}),
 "release-abandon": obj({"reason": S(minLength=1)}),
 "proposal-submit": {"$ref": "../events/proposal.schema.json"},
}
def write_req(name, s):
    if "$ref" in s: return {"$ref": f"schemas/{s['$ref'].replace('../', '')}"}
    full = {"$schema": D12, "$id": BASE + f"api/{name}.schema.json", "title": f"API request: {name}", **s}
    p = os.path.join(CD, "schemas", "api", f"{name}.schema.json"); os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f: json.dump(full, f, indent=2); f.write("\n")
    return {"$ref": f"schemas/api/{name}.schema.json"}
RQ = {k: write_req(k, v) for k, v in REQ.items()}
Sch = lambda p: {"$ref": f"schemas/{p}.schema.json"}
def op(summary, tag, perm, req=None, resp=None, params=(), codes=(200,)):
    mut = perm.get("mutating", False); sec = "runAuth" if perm["principal"] == "run" else "humanAuth"
    o = {"summary": summary, "tags": [tag], "security": [{sec: []}], "x-asmh-permission": perm, "responses": {}}
    ps = list(params) + (["IdempotencyKey"] if mut else [])
    if ps: o["parameters"] = [{"$ref": f"#/components/parameters/{p}"} for p in ps]
    if req: o["requestBody"] = {"required": True, "content": {"application/json": {"schema": req}}}
    for c in codes: o["responses"][str(c)] = {"description": "OK", **({"content": {"application/json": {"schema": resp}}} if resp else {})}
    for c in (400, 401, 403, 404, 409, 412, 503): o["responses"].setdefault(str(c), {"$ref": f"#/components/responses/P{c}"})
    return o
def H(roles, mutating=False, sod=False, scope="project", from_record=None):
    d = {"principal": "human", "roles": roles, "scope": scope, "mutating": mutating}
    if sod: d["separation_of_duties"] = True
    if from_record: d["role_from_record"] = from_record
    return d
RUN = {"principal": "run", "roles": ["run_self"], "scope": "run_self", "mutating": True, "fencing": True}
ACK = lambda n: Sch(f"runtime/{n}")
paths = {
 "/v1/projects": {"post": op("Create project (lifecycle INTAKE)", "projects", H(["org_admin"], True), RQ["project-create"], Sch("entities/project"), codes=(201,)), "get": op("List projects visible to the caller", "projects", H(ROLES, scope="org"), resp=arr(Sch("entities/project")))},
 "/v1/projects/{projectId}": {"get": op("Get project with lifecycle state and hold flag", "projects", H(ROLES), resp=Sch("entities/project"), params=["projectId"])},
 "/v1/projects/{projectId}:hold": {"post": op("Put the project on hold (scheduler leases nothing)", "projects", H(["owner"], True), RQ["hold"], Sch("entities/project"), ["projectId"])},
 "/v1/projects/{projectId}:release-hold": {"post": op("Release the hold", "projects", H(["owner"], True), RQ["hold"], Sch("entities/project"), ["projectId"])},
 "/v1/projects/{projectId}/requests": {"post": op("Submit a product or change request (stored as PROJECT_REQUEST artifact)", "requirements", H(["owner", "product_owner", "contributor"], True), RQ["request-submit"], Sch("entities/artifact"), ["projectId"], (202,))},
 "/v1/projects/{projectId}/requests/{id}:accept": {"post": op("Accept a request; authorises pre-specification tasks (K2 P01 or P15)", "requirements", H(["owner", "product_owner"], True), RQ["request-accept"], Sch("entities/project"), ["projectId", "id"])},
 "/v1/projects/{projectId}/requirements": {"get": op("List requirements (current versions)", "requirements", H(ROLES), resp=arr(Sch("entities/requirement")), params=["projectId"])},
 "/v1/projects/{projectId}/requirements/{id}/versions/{version}": {"get": op("Get a requirement version", "requirements", H(ROLES), resp=Sch("entities/requirement"), params=["projectId", "id", "version"])},
 "/v1/projects/{projectId}/spec/submit": {"post": op("Submit spec versions for SPEC sign-off", "requirements", H(["owner", "product_owner"], True), RQ["spec-submit"], Sch("entities/approval"), ["projectId"])},
 "/v1/projects/{projectId}/tasks": {"get": op("List tasks", "tasks", H(ROLES), resp=arr(Sch("entities/task")), params=["projectId"])},
 "/v1/projects/{projectId}/tasks/{id}": {"get": op("Get task", "tasks", H(ROLES), resp=Sch("entities/task"), params=["projectId", "id"])},
 "/v1/projects/{projectId}/tasks/{id}:cancel": {"post": op("Cancel task (K2 T18 or T19)", "tasks", H(["owner", "operator"], True), RQ["task-cancel"], Sch("entities/task"), ["projectId", "id"], (202,))},
 "/v1/projects/{projectId}/tasks/{id}:resume": {"post": op("Resume a SUSPENDED task (K2 T11 or T22)", "tasks", H(["owner", "operator"], True), RQ["task-resume"], Sch("entities/task"), ["projectId", "id"], (202,))},
 "/v1/projects/{projectId}/tasks/{id}:reopen": {"post": op("Reopen a FAILED_TERMINAL task (K2 T17)", "tasks", H(["owner"], True), RQ["task-reopen"], Sch("entities/task"), ["projectId", "id"], (202,))},
 "/v1/projects/{projectId}/runs/{runId}": {"get": op("Get execution run", "runs", H(ROLES), resp=Sch("entities/execution-run"), params=["projectId", "runId"])},
 "/v1/projects/{projectId}/approvals": {"get": op("List approval and waiver records", "approvals", H(ROLES), resp=arr(Sch("entities/approval")), params=["projectId"])},
 "/v1/projects/{projectId}/approvals/{id}:grant": {"post": op("Grant approval (human only; role from the record; separation of duties)", "approvals", H([], True, sod=True, from_record="required_role"), RQ["approval-grant"], Sch("entities/approval"), ["projectId", "id"])},
 "/v1/projects/{projectId}/approvals/{id}:deny": {"post": op("Deny approval", "approvals", H([], True, from_record="required_role"), RQ["approval-deny"], Sch("entities/approval"), ["projectId", "id"])},
 "/v1/projects/{projectId}/verification-jobs/{id}:human-decision": {"post": op("Decide a HUMAN_REVIEW verification result (draft.3, G19/G21: uncalibrated judge or phase fallback; QA reviewer or owner only, never the task's own agent)", "approvals", H(["reviewer", "owner"], True, sod=True), RQ["human-review-decision"], Sch("artifacts/rubric-score"), ["projectId", "id"])},
 "/v1/projects/{projectId}/intents/{id}:resolve": {"post": op("Resolve a MISMATCH side-effect intent (draft.3, G20, K2 I07): record the observed external state and request the ESCALATION approval; owner only", "approvals", H(["owner"], True), RQ["intent-resolve"], Sch("entities/approval"), ["projectId", "id"])},
 "/v1/projects/{projectId}/waivers": {"post": op("Request a waiver (refused for non-waivable items)", "approvals", H(["owner", "release_manager", "security_approver"], True), RQ["waiver-create"], Sch("entities/approval"), ["projectId"], (201,))},
 "/v1/projects/{projectId}/waivers/{id}:grant": {"post": op("Activate a waiver (K2 W01)", "approvals", H(["waiver_authority", "security_approver"], True, sod=True), RQ["waiver-decision"], Sch("entities/approval"), ["projectId", "id"])},
 "/v1/projects/{projectId}/waivers/{id}:deny": {"post": op("Deny a waiver (K2 W02)", "approvals", H(["waiver_authority", "security_approver"], True), RQ["approval-deny"], Sch("entities/approval"), ["projectId", "id"])},
 "/v1/projects/{projectId}/waivers/{id}:revoke": {"post": op("Revoke a waiver (K2 W04)", "approvals", H(["waiver_authority", "security_approver"], True), RQ["approval-deny"], Sch("entities/approval"), ["projectId", "id"])},
 "/v1/projects/{projectId}/releases": {"post": op("Create release candidate (K2 L01 after build)", "releases", H(["release_manager", "owner"], True), RQ["release-create"], Sch("entities/release"), ["projectId"], (201,))},
 "/v1/projects/{projectId}/releases/{id}": {"get": op("Get release with gate states", "releases", H(ROLES), resp=Sch("entities/release"), params=["projectId", "id"])},
 "/v1/projects/{projectId}/releases/{id}:deploy": {"post": op("Deploy: STAGING requires STAGING_AUTHORIZED (L05), PRODUCTION requires PRODUCTION_APPROVED (L10); runs K3 section 5 and fails closed", "releases", H(["release_manager"], True, sod=True), RQ["release-deploy"], Sch("entities/deployment"), ["projectId", "id"], (202,))},
 "/v1/projects/{projectId}/releases/{id}:abandon": {"post": op("Abandon a release candidate (L16)", "releases", H(["owner", "release_manager"], True), RQ["release-abandon"], Sch("entities/release"), ["projectId", "id"])},
 "/v1/projects/{projectId}/evidence/{id}": {"get": op("Get evidence record and envelope", "evidence", H(ROLES), resp=Sch("entities/verification-evidence"), params=["projectId", "id"])},
 "/v1/projects/{projectId}/artifacts/{id}": {"get": op("Get an artifact record (typed records include their schema $id)", "evidence", H(ROLES), resp=Sch("entities/artifact"), params=["projectId", "id"])},
 "/v1/projects/{projectId}/trace": {"get": op("Impact and audit query over the digital thread", "thread", H(ROLES), resp={"type": "object"}, params=["projectId", "from", "direction"])},
 "/v1/projects/{projectId}/trace/validation": {"get": op("Latest independent trace validation report", "thread", H(ROLES), resp=Sch("artifacts/trace-validation-report"), params=["projectId"])},
 "/v1/projects/{projectId}/events": {"get": op("Read the event log (audit)", "audit", H(["auditor", "owner", "security_approver"]), resp=arr(Sch("events/event")), params=["projectId", "afterSeq"])},
 "/v1/runs/{runId}/heartbeat": {"post": op("Run heartbeat (B2)", "runtime", RUN, Sch("runtime/heartbeat"), ACK("heartbeat-ack"), ["runId"])},
 "/v1/runs/{runId}/events": {"post": op("Run telemetry batch (B2)", "runtime", RUN, Sch("runtime/telemetry-batch"), None, ["runId"], (204,))},
 "/v1/runs/{runId}/permission": {"post": op("Tool permission request, answered with a K6 decision (B2)", "runtime", RUN, Sch("runtime/permission-request"), Sch("policy/decision"), ["runId"])},
 "/v1/runs/{runId}/proposals": {"post": op("Submit a proposal (B2); body validated per kind", "runtime", RUN, RQ["proposal-submit"], ACK("proposal-ack"), ["runId"], (202,))},
 "/v1/runs/{runId}/result": {"post": op("Submit the run result (B2)", "runtime", RUN, Sch("runtime/run-result"), ACK("result-ack"), ["runId"], (202,))},
}
P = lambda n, w="path", t="string": {"name": n, "in": w, "required": w == "path", "schema": {"type": t}}
spec = {"openapi": "3.1.0",
 "info": {"title": "ASMH control-plane API (K4)", "version": "1.0.0-draft.3", "description": "Human and integration endpoints, plus run-scoped endpoints for runtime shims (boundary B2). Every mutating call requires Idempotency-Key. Errors are RFC 9457 problem details. x-asmh-permission states the principal type, roles, scope and separation-of-duties rule of each operation; run endpoints accept only the run's own token bound to its current fencing token and never a human token, and human endpoints never accept a run token."},
 "x-asmh-roles": ROLES, "servers": [{"url": "https://asmh.local"}], "paths": paths,
 "components": {
  "securitySchemes": {"humanAuth": {"type": "openIdConnect", "openIdConnectUrl": "https://idp.local/.well-known/openid-configuration"}, "runAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT (run-scoped, 15 min, bound to run_id and fencing_token)"}},
  "parameters": {"projectId": P("projectId"), "id": P("id"), "runId": P("runId"), "version": P("version", t="integer"), "from": P("from", "query"), "direction": {"name": "direction", "in": "query", "required": False, "schema": {"type": "string", "enum": ["upstream", "downstream"]}}, "afterSeq": P("afterSeq", "query", "integer"), "IdempotencyKey": {"name": "Idempotency-Key", "in": "header", "required": True, "schema": {"type": "string", "minLength": 8}}},
  "responses": {f"P{c}": {"description": d, "content": {"application/problem+json": {"schema": {"type": "object", "properties": {"type": {"type": "string"}, "title": {"type": "string"}, "status": {"type": "integer"}, "detail": {"type": "string"}}}}}} for c, d in [(400, "Validation error"), (401, "Unauthenticated"), (403, "Policy denied or role not permitted"), (404, "Not found"), (409, "Conflict: stale version, stale binds digest or stale fencing token"), (412, "Guard failed: illegal state transition"), (503, "Unavailable: fail closed")]}}}
yaml.safe_dump(spec, open(os.path.join(CD, "openapi.yaml"), "w"), sort_keys=False, width=140)
print(len(paths), "paths;", sum(len(v) for v in paths.values()), "operations;", len([k for k, v in REQ.items() if "$ref" not in v]), "request schemas")
