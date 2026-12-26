#!/usr/bin/env python3
"""Generate the base policy bundle's data document and decision examples (asmh/policy/bundles/base/).

`proposal_kinds` is derived from the normative contract asmh/core/contracts/proposal-kinds.yaml (verbatim baseline copy);
the rest is the phase 1 base configuration below. A developer test fails when the stored file differs from this output.
Usage: gen_policy_data.py [--check]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "asmh/policy/bundles/base/data.json"
EXAMPLES_OUT = ROOT / "asmh/policy/bundles/base/examples/decisions.json"
PRJ, RUN, TSK = "prj_01J00000000000000000000000", "run_01J00000000000000000000000", "tsk_01J00000000000000000000000"
AGENT = {"principal": "builder-1", "kind": "agent_role", "role": "builder", "run_id": RUN, "task_id": TSK,
         "task_kind": "IMPLEMENTATION", "fencing_token": 1}
CONTROLLER = {"principal": "asmh-integration-controller", "kind": "service", "role": "integration_controller"}
HUMAN = {"principal": "owner-1", "kind": "human", "role": "owner"}
# One example per decision outcome and per action type of K6 section 1 (AT-FR-POL-02); evaluated at every load.
EXAMPLES = [
    ("tool_registered_allow", "tool.call", "read_file", {"path": "src/app.py"}, AGENT, [], "ALLOW", "tool_registered"),
    ("tool_unregistered_deny", "tool.call", "launch_rocket", {}, AGENT, [], "DENY", "tool_unregistered"),
    ("shell_network_modify", "tool.call", "shell", {"argv": ["pytest", "-q"], "network": "host"}, AGENT, [], "MODIFY",
     "shell_network_constrained_to_sandbox_policy"),
    ("egress_default_deny", "net.egress", "example.com", {"host": "example.com", "port": 443}, AGENT, [], "DENY",
     "egress_not_allowlisted"),
    ("dep_high_risk_ask", "dep.add", "requests", {"name": "requests", "version": "2.32.3", "hash": "sha256:" + "a" * 64,
     "registry": "pypi"}, AGENT, [], "ASK", "dependency_on_high_risk_project"),
    ("merge_unreconciled_defer", "git.merge", "repo", {"unreconciled_intents": 1}, CONTROLLER, [], "DEFER",
     "merge_waits_for_intent_reconciliation"),
    ("deploy_deny_r31", "deploy", "staging", {}, HUMAN, [], "DENY", "deploy_disabled_r31_until_phase_4"),
    ("spend_within_budget_allow", "spend.reserve", "acct", {"amount_usd": 0.5}, AGENT, [], "ALLOW", "spend_within_budget"),
    ("memory_agent_deny", "memory.write", "m", {"project_id": PRJ}, AGENT, [], "DENY", "memory_write_only_by_memory_service"),
    ("cred_agent_deny", "cred.issue", "c", {"scope": "git-read"}, AGENT, [], "DENY", "credential_issue_only_by_broker"),
    ("model_secret_deny", "model.call", "m", {"model": "x"}, AGENT, ["SECRET"], "DENY", "model_call_secret_data_class"),
    ("approval_human_allow", "approval.grant", "apr", {"kind": "SPEC"}, HUMAN, [], "ALLOW",
     "approval_by_human_subject_to_separation_of_duties"),
    ("waiver_deny_until_c14", "waiver.grant", "w", {}, HUMAN, [], "DENY", "waivers_unauthorised_until_c14"),
    ("policy_change_ask", "policy.change", "bundle", {}, HUMAN, [], "ASK", "policy_change_needs_security_approval"),
    ("proposal_listed_allow", "proposal.commit", "p", {"kind": "merge.request"}, AGENT, [], "ALLOW",
     "proposal_kind_permitted"),
    ("api_call_allow", "api.call", "getProject", {"operation_id": "getProject"}, HUMAN, [], "ALLOW",
     "api_call_operation_authorized_by_api_layer"),
]

BASE = {
    "network": {"allowlist": ["pypi.org:443", "files.pythonhosted.org:443", "registry.npmjs.org:443"]},
    "deps": {"registries": ["pypi", "npm", "other"]},
    "services": {"integration_controller": "asmh-integration-controller", "memory": "asmh-memory-service",
                 "secret_broker": "asmh-secret-broker"},
    "creds": {"scopes": ["model-gateway", "git-read", "git-push-task-branch", "package-registry-read"]},
    "autonomy": {"rows": []},
}


def build() -> dict:
    pk = yaml.safe_load((ROOT / "asmh/core/contracts/proposal-kinds.yaml").read_text("utf-8"))["kinds"]
    kinds = {k: {"roles": sorted(v["roles"]), "task_kinds": sorted(v["task_kinds"])} for k, v in sorted(pk.items())}
    from asmh.security.tools import ToolRegistry           # S1.5.5: policy and registry name the same tools
    tools = {"registered": ToolRegistry.packaged().policy_tool_names()}
    return {"config": {**BASE, "proposal_kinds": kinds, "tools": tools}}


def render() -> str:
    return json.dumps(build(), indent=1, sort_keys=True) + "\n"


def render_examples() -> str:
    sys.path.insert(0, str(ROOT))
    from asmh.core.interfaces.digests import record_digest
    out = []
    for name, atype, target, params, subject, classes, decision, reason in EXAMPLES:
        risk = "HIGH" if name == "dep_high_risk_ask" else "LOW"
        out.append({"name": name, "expect": {"decision": decision, "reason": reason}, "input": {
            "action": {"type": atype, "target": target, "params_digest": record_digest(params), "params": params},
            "subject": subject,
            "project": {"id": PRJ, "profile": ["web_saas"], "risk_class": risk, "lifecycle_state": "IMPLEMENTATION"},
            "data_classes": classes, "budget": {"remaining_usd": 5}, "context": {"time": "2026-12-12T00:00:00Z"},
            "history": {"prior_denials_same_params": 0}}})
    return json.dumps(out, indent=1, sort_keys=True) + "\n"


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description='Write (or --check) the policy data and examples')
    ap.add_argument("--check", action="store_true", help="change nothing; fail if the stored output differs")
    check = ap.parse_args().check                          # P0EV-10: an unknown argument is refused, never a rewrite
    outputs = {OUT: render(), EXAMPLES_OUT: render_examples()}
    if check:
        bad = [p for p, t in outputs.items() if not p.exists() or p.read_text("utf-8") != t]
        print("policy data and examples", "OUT OF SYNC: " + ", ".join(map(str, bad)) if bad else "in sync")
        sys.exit(1 if bad else 0)
    for p, t in outputs.items():
        p.write_text(t, "utf-8")
        print("wrote", p.relative_to(ROOT))
