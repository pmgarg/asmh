# Writes on the repository host and its issue tracker (K6 api.call), from phase 3 on (C01; CR-0120). Every bundle before this one has no rule for
# them: it knows api.call only as a request to the harness's own API.
#
# Four kinds of write, each with its own rule: who may do it, on which target, and which parameters have to be there. A kind that is not listed, a
# parameter that is missing or a target that does not fit its parameters is denied. A merge is no kind of these: it is git.merge.
package asmh.host

import rego.v1

is_write if {
	input.action.type == "api.call"
	object.get(input.action.params, "operation", null) != null
}

params := input.action.params

controller if {
	input.subject.kind == "service"
	input.subject.principal == data.config.services.integration_controller
}

tracker if {
	input.subject.kind == "service"
	input.subject.principal == data.config.services.issue_tracker
}

same_project if params.project_id == input.project.id

repository := params.repository if regex.match(`^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$`, params.repository)

task := params.task if regex.match(`^tsk_[0-9A-HJKMNP-TV-Z]{26}$`, params.task)

# the harness writes to a branch of its own for this one task, and to no other
task_branch if params.branch == concat("", ["asmh/", task])

whole_commit if regex.match(`^[0-9a-f]{40}$`, params.commit)

number(n) if {
	is_number(n)
	n > 0
	n == floor(n)
}

events := {"REQUEST_RECORDED", "REQUEST_ACCEPTED", "PULL_REQUEST_OPENED", "MERGED"}

allowed contains "host_push_of_a_task_branch" if {
	params.operation == "push"
	controller
	task_branch
	whole_commit
	input.action.target == concat(":", [repository, params.branch])
}

allowed contains "host_pull_request_opened" if {
	params.operation == "pull_request.open"
	controller
	task_branch
	whole_commit
	input.action.target == concat(":", [repository, params.base])
	params.base != params.branch
}

allowed contains "host_pull_request_text_updated" if {
	params.operation == "pull_request.update"
	controller
	task
	number(params.number)
	input.action.target == concat(":", [repository, params.base])
}

allowed contains "host_issue_comment" if {
	params.operation == "issue.comment"
	tracker
	params.event in events
	number(params.issue)
	startswith(input.action.target, sprintf("%s#%d/%s/%s", [repository, params.issue, params.request, params.event]))
}

verdicts contains v if {
	is_write
	same_project
	some reason in allowed
	v := {"decision": "ALLOW", "reason": reason}
}

verdicts contains v if {
	is_write
	not same_project
	v := {"decision": "DENY", "reason": "host_write_cross_project"}
}

verdicts contains v if {
	is_write
	same_project
	count(allowed) == 0
	v := {"decision": "DENY", "reason": "host_write_not_of_a_listed_kind"}
}
