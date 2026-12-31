# ASMH base policy bundle: decision entry point (LLD C04.1, C04.2; K6). Every sub-package contributes verdicts
# {decision, reason, ...payload} for the action types it governs; the worst verdict wins (DENY > ASK > DEFER > MODIFY >
# ALLOW). No verdict at all is DENY "no_rule". The engine adds decision_id, params_digest and the bundle identity, and
# applies the deny floor before and the autonomy matrix and the no-retry-after-deny rule after this query.
package asmh.main

import rego.v1

rank := {"DENY": 0, "ASK": 1, "DEFER": 2, "MODIFY": 3, "ALLOW": 4}

local contains v if {
	input.action.type == "model.call"
	"SECRET" in input.data_classes
	v := {"decision": "DENY", "reason": "model_call_secret_data_class"}
}

local contains v if {
	input.action.type == "model.call"
	not "SECRET" in input.data_classes
	v := {"decision": "ALLOW", "reason": "model_call_permitted_data_classes", "obligations": ["gateway_route_by_data_class", "budget_reservation"]}
}

local contains v if {
	input.action.type == "approval.grant"
	input.subject.kind == "human"
	v := {"decision": "ALLOW", "reason": "approval_by_human_subject_to_separation_of_duties", "obligations": ["separation_of_duties_check"]}
}

local contains v if {
	input.action.type == "approval.grant"
	input.subject.kind != "human"
	v := {"decision": "DENY", "reason": "approval_by_non_human"}
}

# Owner decision 2026-12-11 13:51 UTC: waivers and legal exceptions stay unauthorised until C14.
local contains v if {
	input.action.type == "waiver.grant"
	v := {"decision": "DENY", "reason": "waivers_unauthorised_until_c14"}
}

local contains v if {
	input.action.type == "policy.change"
	input.subject.kind == "human"
	v := {"decision": "ASK", "reason": "policy_change_needs_security_approval", "ask": {"approval_kind": "POLICY_CHANGE", "required_role": "security_approver", "expires_in_s": 604800}}
}

local contains v if {
	input.action.type == "policy.change"
	input.subject.kind != "human"
	v := {"decision": "DENY", "reason": "policy_change_by_non_human"}
}

# Per-operation authorization runs in the API layer before any handler (C04.5, S1.4.5); this entry records that the
# call was decided and logged. It is for operations of the harness's own API and nothing else: a write to the repository
# host has the rules of asmh.host (CR-0120).
local contains v if {
	input.action.type == "api.call"
	input.action.params.operation_id == input.action.target
	object.get(input.action.params, "operation", null) == null
	v := {"decision": "ALLOW", "reason": "api_call_operation_authorized_by_api_layer", "obligations": ["x_asmh_permission_enforced"]}
}

base contains v if some v in local

base contains v if some v in data.asmh.tools.verdicts

base contains v if some v in data.asmh.network.verdicts

base contains v if some v in data.asmh.deps.verdicts

base contains v if some v in data.asmh.merge.verdicts

base contains v if some v in data.asmh.deploy.verdicts

base contains v if some v in data.asmh.host.verdicts

base contains v if some v in data.asmh.spend.verdicts

base contains v if some v in data.asmh.memory.verdicts

base contains v if some v in data.asmh.creds.verdicts

base contains v if some v in data.asmh.proposals.verdicts

verdicts contains v if some v in base

# The autonomy matrix only adds restrictions, and only to an action some base rule decides.
verdicts contains v if {
	count(base) > 0
	some v in data.asmh.autonomy.verdicts
}

worst := min({rank[v.decision] | some v in verdicts})

winners := [v | some v in verdicts; rank[v.decision] == worst]

reasons := sort({v.reason | some v in winners})

# The payload comes from the winner with the first reason in sort order, so the result is deterministic.
pick := [v | some v in winners; v.reason == reasons[0]][0]

obligations := sort({o | some v in winners; some o in object.get(v, "obligations", [])})

decision := object.union(
	{"decision": pick.decision, "reasons": reasons, "obligations": obligations},
	object.filter(pick, ["modified_action", "ask", "defer"]),
) if count(base) > 0

decision := {"decision": "DENY", "reasons": ["no_rule"], "obligations": []} if count(base) == 0
