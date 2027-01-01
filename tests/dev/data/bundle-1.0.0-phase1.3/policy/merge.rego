# Merges (K6 git.merge): only the integration controller merges (LLD C03.10); an unreconciled intent defers it.
package asmh.merge

import rego.v1

controller if {
	input.subject.kind == "service"
	input.subject.principal == data.config.services.integration_controller
}

verdicts contains v if {
	input.action.type == "git.merge"
	not controller
	v := {"decision": "DENY", "reason": "merge_only_by_integration_controller"}
}

# The reconciliation state must be stated explicitly by the controller (a non-negative integer). A missing, null, negative
# or non-integer count is unknown state: DENY, never ALLOW (checkpoint 12 review P01; K6 sections 2, 4).
reconciled_count := n if {
	n := input.action.params.unreconciled_intents
	is_number(n)
	n >= 0
	n == floor(n)
}

verdicts contains v if {
	input.action.type == "git.merge"
	controller
	not reconciled_count
	v := {"decision": "DENY", "reason": "merge_reconciliation_state_missing_or_invalid"}
}

verdicts contains v if {
	input.action.type == "git.merge"
	controller
	reconciled_count > 0
	v := {"decision": "DEFER", "reason": "merge_waits_for_intent_reconciliation", "defer": {"until_condition": "no_unreconciled_intent", "recheck_after_s": 30}}
}

verdicts contains v if {
	input.action.type == "git.merge"
	controller
	reconciled_count == 0
	v := {"decision": "ALLOW", "reason": "merge_by_integration_controller", "obligations": ["source_provenance_record", "integration_verification"]}
}
