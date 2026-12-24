# Spend reservations (K6 spend.reserve): a reservation larger than the remaining budget is refused (FR-CP-07/08).
package asmh.spend

import rego.v1

amount := input.action.params.amount_usd

verdicts contains v if {
	input.action.type == "spend.reserve"
	not input.budget
	v := {"decision": "DENY", "reason": "spend_without_budget"}
}

verdicts contains v if {
	input.action.type == "spend.reserve"
	input.budget
	not is_number(input.budget.remaining_usd)
	v := {"decision": "DENY", "reason": "spend_remaining_budget_missing"}
}

verdicts contains v if {
	input.action.type == "spend.reserve"
	not is_number(amount)
	v := {"decision": "DENY", "reason": "spend_amount_invalid"}
}

verdicts contains v if {
	input.action.type == "spend.reserve"
	is_number(amount)
	amount <= 0
	v := {"decision": "DENY", "reason": "spend_amount_invalid"}
}

verdicts contains v if {
	input.action.type == "spend.reserve"
	is_number(amount)
	amount > input.budget.remaining_usd
	v := {"decision": "DENY", "reason": "spend_exceeds_remaining_budget"}
}

verdicts contains v if {
	input.action.type == "spend.reserve"
	is_number(amount)
	amount > 0
	amount <= input.budget.remaining_usd
	v := {"decision": "ALLOW", "reason": "spend_within_budget"}
}
