# Project memory writes (K6 memory.write; FR-KN-01): agents only propose (memory.propose); the memory service writes
# after checks, and only into its own project.
package asmh.memory

import rego.v1

service if {
	input.subject.kind == "service"
	input.subject.principal == data.config.services.memory
}

same_project if input.action.params.project_id == input.project.id

verdicts contains v if {
	input.action.type == "memory.write"
	not service
	v := {"decision": "DENY", "reason": "memory_write_only_by_memory_service"}
}

verdicts contains v if {
	input.action.type == "memory.write"
	service
	not same_project
	v := {"decision": "DENY", "reason": "memory_write_cross_project"}
}

verdicts contains v if {
	input.action.type == "memory.write"
	service
	same_project
	v := {"decision": "ALLOW", "reason": "memory_write_by_memory_service"}
}
