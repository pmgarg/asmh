# Proposal commits (K6 section 7; LLD C02.9): the (kind, role, task kind) triple must be listed in proposal-kinds.yaml
# (bundle data generated from the contract). Body schema checks run in the control plane before this query.
package asmh.proposals

import rego.v1

kind := data.config.proposal_kinds[input.action.params.kind]

listed if {
	input.subject.role in kind.roles
	input.subject.task_kind in kind.task_kinds
}

verdicts contains v if {
	input.action.type == "proposal.commit"
	not listed
	v := {"decision": "DENY", "reason": "proposal_kind_not_permitted_for_role_and_task_kind"}
}

verdicts contains v if {
	input.action.type == "proposal.commit"
	listed
	v := {"decision": "ALLOW", "reason": "proposal_kind_permitted"}
}
