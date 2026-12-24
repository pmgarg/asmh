# Deployments (K6 deploy). Risk R31: release, deploy and operations paths stay disabled until phase 4 (C15) and phase 6
# (C16) work, so every deploy is denied by this bundle version.
package asmh.deploy

import rego.v1

verdicts contains v if {
	input.action.type == "deploy"
	v := {"decision": "DENY", "reason": "deploy_disabled_r31_until_phase_4"}
}
