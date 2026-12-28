# Deployments (K6 deploy), phase 4 (C15). PROPOSED with CR-0112: not signed, not in force. The bundle in force denies every deploy (risk R31).
#
# Only the release controller deploys, and never on its own word: every deploy asks, staging for a STAGING_DEPLOY approval and production for a
# RELEASE approval. The approval that answers is the one bound to exactly this release's files and evidence (K2 L03, L05, L10, L11 and again at I01).
package asmh.deploy

import rego.v1

controller if {
	input.subject.kind == "service"
	input.subject.principal == data.config.services.release_controller
}

environments := {"staging": "STAGING_DEPLOY", "production": "RELEASE"}

# "<environment>/<project>", of the subject's own project
wanted := kind if {
	[environment, project] := split(input.action.target, "/")
	project == input.project.id
	kind := environments[environment]
}

verdicts contains v if {
	input.action.type == "deploy"
	not controller
	v := {"decision": "DENY", "reason": "deploy_only_by_release_controller"}
}

verdicts contains v if {
	input.action.type == "deploy"
	controller
	not wanted
	v := {"decision": "DENY", "reason": "deploy_target_is_no_environment_of_the_project"}
}

verdicts contains v if {
	input.action.type == "deploy"
	controller
	wanted
	v := {
		"decision": "ASK",
		"reason": "deploy_needs_the_approval_of_this_release",
		"ask": {"approval_kind": wanted, "required_role": "owner", "expires_in_s": 604800},
	}
}
