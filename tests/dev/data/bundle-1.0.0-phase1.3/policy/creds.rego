# Credential issue (K6 cred.issue): only the secret broker issues, and only registered scopes (DD-06).
package asmh.creds

import rego.v1

broker if {
	input.subject.kind == "service"
	input.subject.principal == data.config.services.secret_broker
}

scope_ok if input.action.params.scope in {s | some s in data.config.creds.scopes}

verdicts contains v if {
	input.action.type == "cred.issue"
	not broker
	v := {"decision": "DENY", "reason": "credential_issue_only_by_broker"}
}

verdicts contains v if {
	input.action.type == "cred.issue"
	broker
	not scope_ok
	v := {"decision": "DENY", "reason": "credential_scope_unregistered"}
}

verdicts contains v if {
	input.action.type == "cred.issue"
	broker
	scope_ok
	v := {"decision": "ALLOW", "reason": "credential_scope_registered", "obligations": ["inject_at_egress_proxy_only"]}
}
