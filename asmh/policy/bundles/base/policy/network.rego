# Network egress (K6 net.egress): default deny; only host:port pairs on the bundle allow-list. Metadata endpoints are on
# the engine's deny floor before this package is queried.
package asmh.network

import rego.v1

allow := {e | some e in data.config.network.allowlist}

dest := sprintf("%s:%d", [lower(input.action.params.host), input.action.params.port])

verdicts contains v if {
	input.action.type == "net.egress"
	dest in allow
	v := {"decision": "ALLOW", "reason": "egress_allowlisted"}
}

verdicts contains v if {
	input.action.type == "net.egress"
	not dest in allow
	v := {"decision": "DENY", "reason": "egress_not_allowlisted"}
}
