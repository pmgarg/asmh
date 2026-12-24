# Tool calls (K6 tool.call). Only registered tools run; the MCP/tool registry pinned by digest is S1.5.5.
package asmh.tools

import rego.v1

registered := {t | some t in data.config.tools.registered}

verdicts contains v if {
	input.action.type == "tool.call"
	not input.action.target in registered
	v := {"decision": "DENY", "reason": "tool_unregistered"}
}

# A shell command runs with the sandbox network policy only; a request for any other network mode is constrained.
verdicts contains v if {
	input.action.type == "tool.call"
	input.action.target in registered
	input.action.target == "shell"
	object.get(input.action.params, "network", "none") != "none"
	v := {
		"decision": "MODIFY", "reason": "shell_network_constrained_to_sandbox_policy",
		"modified_action": {"type": "tool.call", "target": "shell", "params": object.union(input.action.params, {"network": "none"})},
	}
}

verdicts contains v if {
	input.action.type == "tool.call"
	input.action.target in registered
	not modify_shell
	v := {"decision": "ALLOW", "reason": "tool_registered"}
}

modify_shell if {
	input.action.target == "shell"
	object.get(input.action.params, "network", "none") != "none"
}
