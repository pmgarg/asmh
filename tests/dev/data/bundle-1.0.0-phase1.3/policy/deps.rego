# Dependency additions (K6 dep.add). Exact version for the registry's ecosystem, the artifact's sha256 and an approved
# registry are required, and the install must use that recorded hash (obligation); the full
# admission check (licence, vulnerabilities, existence; C19.5, S1.13.5) is an obligation on every allow.
package asmh.deps

import rego.v1

# Exact, immutable versions per ecosystem (review P07): no ranges, wildcards, tags, local or build suffixes. Any other
# registry has no exact-version rule here and is refused.
exact_version := {
	"pypi": `^(?:[0-9]+!)?(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))*(?:(?:a|b|rc)(?:0|[1-9][0-9]*))?(?:\.post(?:0|[1-9][0-9]*))?(?:\.dev(?:0|[1-9][0-9]*))?$`,
	"npm": `^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`,
}

named if regex.match(`^[@A-Za-z0-9][@A-Za-z0-9._/-]{0,213}$`, input.action.params.name)

pinned if {
	is_string(input.action.params.version)
	regex.match(exact_version[input.action.params.registry], input.action.params.version)
}

hashed if regex.match(`^sha256:[0-9a-f]{64}$`, input.action.params.hash)

registry_ok if input.action.params.registry in {r | some r in data.config.deps.registries}

ok if {
	named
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
	v := {"decision": "ASK", "reason": "dependency_on_high_risk_project", "ask": {"approval_kind": "ASK", "required_role": "security_approver", "expires_in_s": 86400}, "obligations": ["dependency_admission", "install_by_recorded_sha256"]}
}

verdicts contains v if {
	input.action.type == "dep.add"
	ok
	not high
	v := {"decision": "ALLOW", "reason": "dependency_pinned_hashed_registry_approved", "obligations": ["dependency_admission", "install_by_recorded_sha256"]}
}
