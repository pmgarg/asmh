"""CR-0120 (proposed): each kind of write on the repository host has its own rule in the policy (K6 api.call; S3.1.1, S3.1.2, AT-FR-IN-01,
AT-FR-IN-02, FR-POL-01). The rules are a candidate under synthetic keys; the bundle in force knows none of these writes, and the last tests say so."""
from __future__ import annotations

from contextlib import nullcontext
from types import SimpleNamespace as NS

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, record_digest
from asmh.policy.api import PolicyEngine
from asmh.sched.code_host import authorisation

PROJECT, OTHER = "prj_01J00000000000000000000001", "prj_01J00000000000000000000002"
TASK, OTHER_TASK = "tsk_01J00000000000000000000001", "tsk_01J00000000000000000000002"
REPO, REQ, SHA = "acme/shop", "art_01J00000000000000000000001", "a" * 40
CONTROLLER = {"principal": "asmh-integration-controller", "kind": "service", "role": "integration_controller"}
TRACKER = {"principal": "asmh-issue-tracker", "kind": "service", "role": "issue_tracker"}
PERSON = {"principal": "olivia", "kind": "human", "role": "owner"}
AGENT = {"principal": "builder-1", "kind": "agent_role", "role": "builder", "run_id": "run_01J00000000000000000000001", "task_id": TASK,
         "task_kind": "IMPLEMENTATION", "fencing_token": 1}
ON = {"project_id": PROJECT, "repository": REPO}
WRITES = {
    "push": (CONTROLLER, f"{REPO}:asmh/{TASK}", {**ON, "operation": "push", "branch": f"asmh/{TASK}", "commit": SHA, "task": TASK}),
    "open": (CONTROLLER, f"{REPO}:main", {**ON, "operation": "pull_request.open", "base": "main", "branch": f"asmh/{TASK}", "commit": SHA, "task": TASK}),
    "update": (CONTROLLER, f"{REPO}:main", {**ON, "operation": "pull_request.update", "base": "main", "number": 7, "task": TASK}),
    "comment": (TRACKER, f"{REPO}#4/{REQ}/MERGED/{TASK}", {**ON, "operation": "issue.comment", "issue": 4, "request": REQ, "event": "MERGED",
                                                           "task": TASK, "url": "u", "commit": SHA})}


def decide(registry, subject, target, params, project=PROJECT):
    return PolicyEngine(registry, InMemoryStateStore()).recheck({
        "subject": subject, "project": {"id": project, "profile": ["web_saas"], "risk_class": "MEDIUM", "lifecycle_state": "IMPLEMENTATION"},
        "budget": {"remaining_usd": 5}, "context": {"time": "2026-12-28T00:00:00Z"}, "data_classes": [], "history": {"prior_denials_same_params": 0},
        "action": {"type": "api.call", "target": target, "params": params, "params_digest": record_digest(params)}})


def test_each_kind_is_allowed_by_a_rule_of_its_own(phase4_registry):
    got = {k: decide(phase4_registry, *w) for k, w in WRITES.items()}
    assert {k: (d["decision"], d["reasons"]) for k, d in got.items()} == {
        "push": ("ALLOW", ["host_push_of_a_task_branch"]), "open": ("ALLOW", ["host_pull_request_opened"]),
        "update": ("ALLOW", ["host_pull_request_text_updated"]), "comment": ("ALLOW", ["host_issue_comment"])}


@pytest.mark.parametrize("kind", WRITES)
@pytest.mark.parametrize("who", ["person", "agent", "the other service", "another project"])
def test_nobody_else_and_no_other_project_writes(phase4_registry, kind, who):
    subject, target, params = WRITES[kind]
    subject = {"person": PERSON, "agent": AGENT, "the other service": TRACKER if subject is CONTROLLER else CONTROLLER}.get(who, subject)
    d = decide(phase4_registry, subject, target, params, project=OTHER if who == "another project" else PROJECT)
    assert d["decision"] == "DENY" and not {"fail_closed"} & set(d["reasons"]), d


@pytest.mark.parametrize("kind,change,target", [
    ("push", {"branch": "main"}, f"{REPO}:main"), ("push", {"branch": f"asmh/{OTHER_TASK}"}, f"{REPO}:asmh/{OTHER_TASK}"),
    ("push", {"branch": f"asmh/{TASK}/more"}, f"{REPO}:asmh/{TASK}/more"), ("push", {}, f"acme/other:asmh/{TASK}"),
    ("push", {"commit": "a" * 39}, None), ("push", {"commit": None}, None), ("push", {"operation": "delete"}, None),
    ("push", {"operation": "pull_request.open"}, None), ("push", {"operation": ["push"]}, None),
    ("open", {"branch": "feature"}, None), ("open", {"base": "release"}, None), ("open", {"base": f"asmh/{TASK}"}, f"{REPO}:asmh/{TASK}"),
    ("update", {"number": 0}, None), ("update", {"number": "7"}, None), ("update", {"task": "x"}, None),
    ("comment", {"issue": 5}, None), ("comment", {"event": "CLOSED"}, f"{REPO}#4/{REQ}/CLOSED"), ("comment", {"repository": "acme/other"}, None)])
def test_a_parameter_that_does_not_fit_is_refused(phase4_registry, kind, change, target):
    subject, at, params = WRITES[kind]
    params = {k: v for k, v in {**params, **change}.items() if v is not None}
    d = decide(phase4_registry, subject, target or at, params)
    assert (d["decision"], d["reasons"]) == ("DENY", ["host_write_not_of_a_listed_kind"])


def test_a_write_cannot_pass_as_a_request_to_the_harness_own_api(phase4_registry):
    subject, target, params = WRITES["push"]
    asked = decide(phase4_registry, PERSON, "getProject", {"operation_id": "getProject"})
    assert asked["decision"] == "ALLOW"
    for dressed in ({**params, "operation_id": target, "branch": "main"}, {"operation_id": target, "project_id": PROJECT, "operation": "merge"}):
        assert decide(phase4_registry, subject, target, dressed)["decision"] == "DENY"
    nothing = decide(phase4_registry, subject, target, {k: v for k, v in params.items() if k != "operation"})
    assert (nothing["decision"], nothing["reasons"]) == ("DENY", ["no_rule"])


def plane(registry, store):
    return NS(policy_engine=PolicyEngine(registry, store), store=NS(read=lambda: nullcontext(NS())),
              _project_decision_part=lambda _view, pid: {
                  "project": {"id": pid, "profile": ["web_saas"], "risk_class": "MEDIUM", "lifecycle_state": "IMPLEMENTATION"},
                  "budget": {"remaining_usd": 5}, "context": {"time": "2026-12-28T00:00:00Z"}})


def test_one_write_is_allowed_and_the_next_refused_and_both_stand_in_the_log(phase4_registry):
    store = InMemoryStateStore()
    may = authorisation(plane(phase4_registry, store), PROJECT)
    _s, target, params = WRITES["push"]
    may("api.call", target, params)
    with pytest.raises(PolicyDenied, match="host_write_not_of_a_listed_kind"):
        may("api.call", f"{REPO}:main", {**params, "branch": "main"})
    logged = [e for e in store.iter_events() if "policy" in str(e)]
    assert len(logged) >= 2 and "host_push_of_a_task_branch" in str(logged) and "host_write_not_of_a_listed_kind" in str(logged)


def test_the_bundle_in_force_gives_no_permission_for_any_of_them(base_registry):
    """Its one rule for api.call leaves the check to the API layer, and no API layer stands before these writes."""
    may = authorisation(plane(base_registry, InMemoryStateStore()), PROJECT)
    for kind in ("push", "open", "update"):
        _s, target, params = WRITES[kind]
        with pytest.raises(PolicyDenied, match="x_asmh_permission_enforced"):
            may("api.call", target, params)
