# Dependency additions (K6 dep.add). Pinned exact version, sha256 hash and an approved registry are required; the full
# admission check (licence, vulnerabilities, existence; C19.5, S1.13.5) is an obligation on every allow.
package asmh.deps

import rego.v1

pinned if regex.match(`^[0-9A-Za-z][0-9A-Za-z.+_-]*$`, input.action.params.version)

hashed if regex.match(`^sha256:[0-9a-f]{64}$`, input.action.params.hash)

registry_ok if input.action.params.registry in {r | some r in data.config.deps.registries}

ok if {
	pinned
	hashed
	registry_ok
}

high if input.project.risk_class in {"HIGH", "CRITICAL"}

verdicts contains v if {
	input.action.type == "dep.add"
	not ok
	v := {"decision": "DENY", "reason": "dependency_not_pinned_hashed_or_registry_unapproved"}
}

verdicts contains v if {
	input.action.type == "dep.add"
	ok
	high
	v := {"decision": "ASK", "reason": "dependency_on_high_risk_project", "ask": {"approval_kind": "ESCALATION", "required_role": "security_approver", "expires_in_s": 86400}, "obligations": ["dependency_admission"]}
}

verdicts contains v if {
	input.action.type == "dep.add"
	ok
	not high
	v := {"decision": "ALLOW", "reason": "dependency_pinned_hashed_registry_approved", "obligations": ["dependency_admission"]}
}
