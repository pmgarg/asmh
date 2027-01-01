# Dependency additions (K6 dep.add). Exact version for the registry's ecosystem, the artifact's sha256 and an approved
# registry are required, and the install must use that recorded hash (obligation); the full
# admission check (licence, vulnerabilities, existence; C19.5, S1.13.5) is an obligation on every allow.
# A research run (owner decision 10 of 2026-12-24; AUTH-1, C09.14 G03) may add a dependency only to the scratch workspace of its
# research_experiment sandbox. The dependency controller writes scope and profile; the deny floor compares them with the run's
# committed sandbox record before this query.
package asmh.deps

import rego.v1

# Exact, immutable versions per ecosystem (review P07): no ranges, wildcards, tags, local or build suffixes. Any other
# registry has no exact-version rule here and is refused.
# "other" (owner decision 6 of 2026-12-24, CR-0057): a source archive of a named GitHub repository, "<commit>.<tree>".
exact_version := {
	"other": `^[0-9a-f]{40}\.[0-9a-f]{40}$`,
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

research if {
	input.subject.kind == "agent_role"
	input.subject.task_kind == "RESEARCH"
}

scratch_experiment if {
	input.action.params.scope == "SCRATCH"
	input.action.params.profile == "research_experiment"
}

scope_ok if not research

scope_ok if scratch_experiment

obligations := ["dependency_admission", "install_by_recorded_sha256", "scratch_workspace_only"] if research

obligations := ["dependency_admission", "install_by_recorded_sha256"] if not research

high if input.project.risk_class in {"HIGH", "CRITICAL"}

verdicts contains v if {
	input.action.type == "dep.add"
	not ok
	v := {"decision": "DENY", "reason": "dependency_not_pinned_hashed_or_registry_unapproved"}
}

verdicts contains v if {
	input.action.type == "dep.add"
	ok
	scope_ok
	high
	v := {"decision": "ASK", "reason": "dependency_on_high_risk_project", "ask": {"approval_kind": "ASK", "required_role": "security_approver", "expires_in_s": 86400}, "obligations": obligations}
}

verdicts contains v if {
	input.action.type == "dep.add"
	ok
	scope_ok
	not high
	v := {"decision": "ALLOW", "reason": "dependency_pinned_hashed_registry_approved", "obligations": obligations}
}

verdicts contains v if {
	input.action.type == "dep.add"
	not scope_ok
	v := {"decision": "DENY", "reason": "research_dependency_only_in_experiment_scratch"}
}
