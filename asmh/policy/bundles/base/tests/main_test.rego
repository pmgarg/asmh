# Embedded bundle tests (LLD C04.2, FR-POL-09): `opa test` runs these when the registry loads the bundle; any failure
# refuses the bundle.
package asmh.main_test

import rego.v1

import data.asmh.main

base_input := {
	"action": {"type": "tool.call", "target": "read_file", "params_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000", "params": {}},
	"subject": {"principal": "builder-1", "kind": "agent_role", "role": "builder", "run_id": "run_01J0000000000000000000000A", "task_id": "tsk_01J0000000000000000000000A", "task_kind": "IMPLEMENTATION", "fencing_token": 1},
	"project": {"id": "prj_01J0000000000000000000000A", "profile": ["web_saas"], "risk_class": "LOW", "lifecycle_state": "IMPLEMENTATION"},
	"data_classes": ["SOURCE_CODE"],
	"budget": {"remaining_usd": 10},
	"context": {"time": "2026-12-12T00:00:00Z"},
	"history": {"prior_denials_same_params": 0},
}

with_action(t, target, params) := object.union(base_input, {"action": {"type": t, "target": target, "params_digest": base_input.action.params_digest, "params": params}})

as_service(inp, name) := object.union(inp, {"subject": {"principal": name, "kind": "service", "role": "service"}})

as_human(inp, role) := object.union(inp, {"subject": {"principal": "alice", "kind": "human", "role": role}})

test_registered_tool_allowed if {
	d := main.decision with input as base_input
	d.decision == "ALLOW"
}

test_unregistered_tool_denied if {
	d := main.decision with input as with_action("tool.call", "rm_everything", {})
	d.decision == "DENY"
	"tool_unregistered" in d.reasons
}

test_shell_network_modified if {
	d := main.decision with input as with_action("tool.call", "shell", {"argv": ["pytest"], "network": "host"})
	d.decision == "MODIFY"
	d.modified_action.params.network == "none"
	not d.ask
}

test_egress_default_deny if {
	d := main.decision with input as with_action("net.egress", "example.com", {"host": "example.com", "port": 443})
	d.decision == "DENY"
}

test_egress_allowlisted if {
	d := main.decision with input as with_action("net.egress", "pypi.org", {"host": "PyPI.org", "port": 443})
	d.decision == "ALLOW"
}

test_dep_unpinned_denied if {
	d := main.decision with input as with_action("dep.add", "requests", {"name": "requests", "version": ">=2", "hash": "sha256:0000000000000000000000000000000000000000000000000000000000000000", "registry": "pypi"})
	d.decision == "DENY"
}

test_dep_high_risk_asks if {
	inp := object.union(with_action("dep.add", "requests", {"name": "requests", "version": "2.32.3", "hash": "sha256:0000000000000000000000000000000000000000000000000000000000000000", "registry": "pypi"}), {"project": {"risk_class": "HIGH"}})
	d := main.decision with input as inp
	d.decision == "ASK"
	d.ask.approval_kind == "ASK"
}

test_merge_by_agent_denied if {
	d := main.decision with input as with_action("git.merge", "repo", {"source": "b", "target": "main"})
	d.decision == "DENY"
}

test_merge_deferred_on_unreconciled_intent if {
	d := main.decision with input as as_service(with_action("git.merge", "repo", {"unreconciled_intents": 1}), "asmh-integration-controller")
	d.decision == "DEFER"
	d.defer.until_condition == "no_unreconciled_intent"
}

test_merge_by_controller_allowed if {
	d := main.decision with input as as_service(with_action("git.merge", "repo", {"unreconciled_intents": 0}), "asmh-integration-controller")
	d.decision == "ALLOW"
}

test_deploy_always_denied_r31 if {
	d := main.decision with input as as_human(with_action("deploy", "staging", {}), "release_approver")
	d.decision == "DENY"
}

test_spend_over_budget_denied if {
	d := main.decision with input as with_action("spend.reserve", "acct", {"amount_usd": 11})
	d.decision == "DENY"
}

test_spend_within_budget_allowed if {
	d := main.decision with input as with_action("spend.reserve", "acct", {"amount_usd": 1.5})
	d.decision == "ALLOW"
}

test_memory_write_by_agent_denied if {
	d := main.decision with input as with_action("memory.write", "m", {"project_id": "prj_01J0000000000000000000000A"})
	d.decision == "DENY"
}

test_memory_write_cross_project_denied if {
	d := main.decision with input as as_service(with_action("memory.write", "m", {"project_id": "prj_01J0000000000000000000000B"}), "asmh-memory-service")
	d.decision == "DENY"
}

test_cred_issue_only_broker if {
	d := main.decision with input as with_action("cred.issue", "c", {"scope": "git-read"})
	d.decision == "DENY"
	e := main.decision with input as as_service(with_action("cred.issue", "c", {"scope": "git-read"}), "asmh-secret-broker")
	e.decision == "ALLOW"
}

test_secret_to_model_denied if {
	d := main.decision with input as object.union(with_action("model.call", "m", {}), {"data_classes": ["SECRET"]})
	d.decision == "DENY"
}

test_agent_approval_denied if {
	d := main.decision with input as with_action("approval.grant", "apr", {})
	d.decision == "DENY"
}

test_waiver_denied_until_c14 if {
	d := main.decision with input as as_human(with_action("waiver.grant", "w", {}), "owner")
	d.decision == "DENY"
}

test_policy_change_asks_security_approver if {
	d := main.decision with input as as_human(with_action("policy.change", "bundle", {}), "owner")
	d.decision == "ASK"
	d.ask.approval_kind == "POLICY_CHANGE"
}

test_proposal_commit_listed_triple if {
	d := main.decision with input as with_action("proposal.commit", "p", {"kind": "merge.request"})
	d.decision == "ALLOW"
}

test_proposal_commit_unlisted_triple if {
	inp := object.union(with_action("proposal.commit", "p", {"kind": "merge.request"}), {"subject": {"task_kind": "PLANNING", "role": "planner"}})
	d := main.decision with input as inp
	d.decision == "DENY"
}

test_unknown_action_type_no_rule if {
	d := main.decision with input as with_action("teleport", "x", {})
	d.decision == "DENY"
	d.reasons == ["no_rule"]
}

test_worst_wins_and_autonomy_only_tightens if {
	rows := [{"id": "r1", "task_kind": "*", "action_type": "tool.call", "risk_class": "*", "decision": "DENY"}]
	d := main.decision with input as base_input with data.config.autonomy.rows as rows
	d.decision == "DENY"
	d.reasons == ["autonomy_matrix:r1"]
	allow_rows := [{"id": "r2", "task_kind": "*", "action_type": "*", "risk_class": "*", "decision": "ALLOW"}]
	e := main.decision with input as with_action("teleport", "x", {}) with data.config.autonomy.rows as allow_rows
	e.decision == "DENY"
}

controller_merge(params) := as_service(with_action("git.merge", "repo", params), "asmh-integration-controller")

test_merge_without_reconciliation_state_denied if {
	d := main.decision with input as controller_merge({"source": "b", "target": "main"})
	d.decision == "DENY"
	"merge_reconciliation_state_missing_or_invalid" in d.reasons
}

test_merge_with_invalid_reconciliation_state_denied if {
	every n in [null, -1, 0.5, "0", true] {
		d := main.decision with input as controller_merge({"unreconciled_intents": n})
		d.decision == "DENY"
	}
}

test_egress_target_must_match_params if {
	d := main.decision with input as with_action("net.egress", "evil.example", {"host": "pypi.org", "port": 443})
	d.decision == "DENY"
	"egress_target_params_mismatch" in d.reasons
}

test_egress_missing_or_invalid_destination_denied if {
	every p in [{}, {"host": "pypi.org"}, {"host": "pypi.org", "port": 0}, {"host": "pypi.org", "port": "443"}, {"port": 443}] {
		d := main.decision with input as with_action("net.egress", "pypi.org", p)
		d.decision == "DENY"
	}
}

test_dependency_needs_exact_version_for_its_ecosystem if {
	every v in ["^1.2.0", "~1.2", "1.2.*", ">=1.0", "latest", "1.2.3+local", "1.2.x", "v1.2.3"] {
		d := main.decision with input as with_action("dep.add", "x", {"name": "x", "version": v, "hash": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "registry": "npm"})
		d.decision == "DENY"
	}
	d2 := main.decision with input as with_action("dep.add", "x", {"name": "x", "version": "1.2.3", "hash": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "registry": "npm"})
	d2.decision == "ALLOW"
	"install_by_recorded_sha256" in d2.obligations
}

# ---- owner decision 10: a research run adds a dependency only to the scratch workspace of its experiment
research_dep(params) := object.union(with_action("dep.add", "requests", object.union({"name": "requests", "version": "2.32.3", "hash": "sha256:0000000000000000000000000000000000000000000000000000000000000000", "registry": "pypi"}, params)), {"subject": {"task_kind": "RESEARCH", "role": "research"}})

test_research_scratch_experiment_dep_allowed if {
	d := main.decision with input as research_dep({"scope": "SCRATCH", "profile": "research_experiment"})
	d.decision == "ALLOW"
	"scratch_workspace_only" in d.obligations
}

test_research_scratch_experiment_dep_high_risk_asks if {
	d := main.decision with input as object.union(research_dep({"scope": "SCRATCH", "profile": "research_experiment"}), {"project": {"risk_class": "HIGH"}})
	d.decision == "ASK"
	"scratch_workspace_only" in d.obligations
}

test_research_other_dep_denied if {
	every p in [{}, {"scope": "SCRATCH"}, {"profile": "research_experiment"}, {"scope": "PRODUCT", "profile": "research_experiment"}, {"scope": "SCRATCH", "profile": "research"}] {
		d := main.decision with input as research_dep(p)
		d.decision == "DENY"
	}
}

test_builder_dep_has_no_scratch_obligation if {
	d := main.decision with input as with_action("dep.add", "requests", {"name": "requests", "version": "2.32.3", "hash": "sha256:0000000000000000000000000000000000000000000000000000000000000000", "registry": "pypi"})
	d.decision == "ALLOW"
	not "scratch_workspace_only" in d.obligations
}

# ---- owner decision 6: a source archive is pinned by commit and tree
archive_dep(version) := with_action("dep.add", "acme/data", {"name": "acme/data", "version": version, "hash": "sha256:0000000000000000000000000000000000000000000000000000000000000000", "registry": "other"})

test_source_archive_with_commit_and_tree_allowed if {
	d := main.decision with input as archive_dep("0123456789012345678901234567890123456789.abcdefabcdefabcdefabcdefabcdefabcdefabcd")
	d.decision == "ALLOW"
	"dependency_admission" in d.obligations
}

test_source_archive_with_any_other_version_denied if {
	every v in ["main", "1.2.3", "0123456789012345678901234567890123456789", "0123456789012345678901234567890123456789.abcdef", "0123456789012345678901234567890123456789.ABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCD", "main.abcdefabcdefabcdefabcdefabcdefabcdefabcd"] {
		d := main.decision with input as archive_dep(v)
		d.decision == "DENY"
	}
}

test_research_source_archive_denied if {
	d := main.decision with input as object.union(archive_dep("0123456789012345678901234567890123456789.abcdefabcdefabcdefabcdefabcdefabcdefabcd"), {"subject": {"task_kind": "RESEARCH", "role": "research"}})
	d.decision == "DENY"
}
