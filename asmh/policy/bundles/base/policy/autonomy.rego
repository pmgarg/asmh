# Autonomy policy matrix (LLD C04.4; FR-POL-11): rows (task_kind, action_type, risk_class) -> ALLOW | ASK | DENY from
# the profile, "*" matching any value. It is one more verdict source in asmh.main, so it can only tighten. The base
# An ALLOW row adds no verdict (ALLOW is the absence of a restriction, so it can never turn "no_rule" into an allow).
# The base bundle carries no rows; profile matrices and their tighten-only load check are story S1.4.6.
package asmh.autonomy

import rego.v1

matches(row) if {
	row.task_kind in {"*", object.get(input.subject, "task_kind", "")}
	row.action_type in {"*", input.action.type}
	row.risk_class in {"*", input.project.risk_class}
}

verdicts contains v if {
	some row in data.config.autonomy.rows
	matches(row)
	row.decision == "ASK"
	v := {"decision": "ASK", "reason": sprintf("autonomy_matrix:%s", [row.id]), "ask": {"approval_kind": "ASK", "required_role": row.required_role, "expires_in_s": 86400}}
}

verdicts contains v if {
	some row in data.config.autonomy.rows
	matches(row)
	row.decision == "DENY"
	v := {"decision": "DENY", "reason": sprintf("autonomy_matrix:%s", [row.id])}
}
