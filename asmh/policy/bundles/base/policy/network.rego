# Network egress (K6 net.egress): default deny; only host:port pairs on the bundle allow-list. Metadata endpoints are on
# the engine's deny floor before this package is queried.
package asmh.network

import rego.v1

allow := {e | some e in data.config.network.allowlist}

# The destination is bound exactly: params.host must be a string, params.port an integer in 1..65535, and the action
# target must name the same host (or host:port). Anything missing, malformed or disagreeing is DENY (review P09):
# the destination authorised is the destination the egress proxy connects to (it resolves, checks and pins the
# resolved address itself, S1.5.2).
host := lower(input.action.params.host) if is_string(input.action.params.host)

port := p if {
	p := input.action.params.port
	is_number(p)
	p == floor(p)
	p >= 1
	p <= 65535
}

dest := sprintf("%s:%d", [host, port])

target_bound if lower(input.action.target) == host

target_bound if lower(input.action.target) == dest

verdicts contains v if {
	input.action.type == "net.egress"
	not dest
	v := {"decision": "DENY", "reason": "egress_destination_missing_or_invalid"}
}

verdicts contains v if {
	input.action.type == "net.egress"
	dest
	not target_bound
	v := {"decision": "DENY", "reason": "egress_target_params_mismatch"}
}

verdicts contains v if {
	input.action.type == "net.egress"
	target_bound
	dest in allow
	v := {"decision": "ALLOW", "reason": "egress_allowlisted"}
}

verdicts contains v if {
	input.action.type == "net.egress"
	dest
	not dest in allow
	v := {"decision": "DENY", "reason": "egress_not_allowlisted"}
}
