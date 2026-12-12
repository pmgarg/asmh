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

verdicts contains v if {
	input.action.type == "git.merge"
	controller
	object.get(input.action.params, "unreconciled_intents", 0) > 0
	v := {"decision": "DEFER", "reason": "merge_waits_for_intent_reconciliation", "defer": {"until_condition": "no_unreconciled_intent", "recheck_after_s": 30}}
}

verdicts contains v if {
	input.action.type == "git.merge"
	controller
	object.get(input.action.params, "unreconciled_intents", 0) == 0
	v := {"decision": "ALLOW", "reason": "merge_by_integration_controller", "obligations": ["source_provenance_record", "integration_verification"]}
}
