"""K1 permission requests decided by the real policy engine (S1.4.1, S1.4.3; K1 s2; K6 s1, s3, s5): the runtime
endpoints' PermissionDecider maps a permission request to a K6 tool.call input, the active signed bundle decides it
(real OPA), the decision is logged before it is answered, and ASK follows the PEP (request once, grant -> ALLOW,
denied/expired -> DENY). The decision passes C's own K1 checks (schema, params digest)."""
from __future__ import annotations

import json
from types import SimpleNamespace as NS

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, ValidationError, record_digest
from asmh.policy.api import PolicyBundleRegistry, PolicyEngine, run_permission_decider
from asmh.schemas import k5
from tests.dev.policy_fixtures import PRJ, RUN, TSK, copy_base, set_meta, sign
from tests.dev.test_approvals import H, World
from tests.dev.timely import needs_timely_decisions

LEASE = "lse_01J00000000000000000000000"
CTX = {"role": "builder", "task_kind": "IMPLEMENTATION",
       "project": {"id": PRJ, "profile": ["web_saas"], "risk_class": "LOW", "lifecycle_state": "IMPLEMENTATION"},
       "data_classes": ["SOURCE_CODE"], "context": {"time": "2026-12-13T00:00:00Z"}, "budget": {"remaining_usd": 4.0}}


def run_view(**over):
    return NS(**{"run_id": RUN, "task_id": TSK, "project_id": PRJ, "lease_id": LEASE, "fencing_token": 3,
                 "policy_bundle": {"version": "x", "digest": "sha256:" + "0" * 64}, **over})


def request(tool="read_file", params=None, **over):
    params = {"path": "src/app.py"} if params is None else params
    return {"run_id": RUN, "lease_id": LEASE, "fencing_token": 3, "idempotency_key": "k1", "tool": tool,
            "params": params, "params_digest": record_digest(params), **over}


def logged(store):
    return [e.payload for e in store.iter_events() if e.type == "policy.decided"]


def valid(d):
    assert not list(k5().validator("policy/decision.schema.json").iter_errors(d)), d
    return d


def fresh(registry):
    store = InMemoryStateStore()
    eng = PolicyEngine(registry, store)
    return store, eng, run_permission_decider(eng, context_of=lambda run: CTX)


@pytest.fixture
def world(base_registry):
    return fresh(base_registry)


@needs_timely_decisions
def test_registered_tool_is_allowed_and_logged_before_the_answer(base_registry):
    store, _eng, dec = fresh(base_registry)
    d = valid(dec.decide(run_view(), request()))
    assert d["decision"] == "ALLOW" and d["params_digest"] == request()["params_digest"]
    (log,) = logged(store)
    assert log["decision_id"] == d["decision_id"] and log["action_type"] == "tool.call" and log["run_id"] == RUN
    subj = dict(log["input_redacted"]["subject"])
    assert subj.pop("fencing_token") == "[REDACTED]"                       # the log redacts the lease token
    assert subj == {"principal": RUN, "kind": "agent_role", "role": "builder", "run_id": RUN, "task_id": TSK,
                    "task_kind": "IMPLEMENTATION"}


@needs_timely_decisions
def test_unregistered_tool_is_denied_and_shell_networking_is_constrained(base_registry):
    _s, _e, dec = fresh(base_registry)
    assert valid(dec.decide(run_view(), request("launch_rocket", {})))["decision"] == "DENY"
    m = valid(dec.decide(run_view(), request("shell", {"command": "python -m pytest -q", "network": "host"})))
    assert m["decision"] == "MODIFY" and m["modified_action"]["params"]["network"] == "none"


@needs_timely_decisions
def test_rejection_limit_is_reported(base_registry):
    _s, _e, dec = fresh(base_registry)
    reasons = [dec.decide(run_view(), request("launch_rocket", {"n": i}))["reasons"] for i in range(3)]
    assert "rejection_limit_reached" not in reasons[1] and "rejection_limit_reached" in reasons[2]


@pytest.mark.parametrize("over, err", [({"run_id": "run_01J00000000000000000000009"}, PolicyDenied),
                                       ({"lease_id": "lse_01J00000000000000000000009"}, PolicyDenied),
                                       ({"fencing_token": 2}, PolicyDenied),
                                       ({"params_digest": "sha256:" + "1" * 64}, ValidationError),
                                       ({"tool": ""}, ValidationError)])
def test_requests_for_another_run_lease_or_params_are_refused_before_deciding(world, over, err):
    store, _e, dec = world
    with pytest.raises(err):
        dec.decide(run_view(), request(**over))
    assert logged(store) == []


def test_context_of_another_project_is_refused(world):
    store, eng, _ = world
    other = {**CTX, "project": {**CTX["project"], "id": "prj_01J00000000000000000000009"}}
    with pytest.raises(PolicyDenied):
        run_permission_decider(eng, context_of=lambda r: other).decide(run_view(), request())
    assert logged(store) == []


def test_no_verified_bundle_denies_every_call(policy_trust):
    store = InMemoryStateStore()
    reg = PolicyBundleRegistry(policy_trust)                                 # nothing loaded
    d = run_permission_decider(PolicyEngine(reg, store), context_of=lambda r: CTX).decide(run_view(), request())
    assert valid(d)["decision"] == "DENY" and "no_verified_bundle" in d["reasons"]
    reg.close()


# ------------------------------------------------------------------ ASK through the PEP (a bundle that asks for shell)
@pytest.fixture(scope="module")
def ask_bundle(policy_keys, tmp_path_factory):
    dest = copy_base(tmp_path_factory.mktemp("ask") / "b")
    # the base bundle plus one stricter rule: every shell call asks a security approver (an ASK can only tighten,
    # so the bundle still keeps every mandatory control, review P06)
    with open(dest / "policy" / "tools.rego", "a") as f:
        f.write('\nverdicts contains v if {\n\tinput.action.type == "tool.call"\n\tinput.action.target == "shell"\n'
                '\tv := {"decision": "ASK", "reason": "test_ask", "ask": {"approval_kind": "ASK", '
                '"required_role": "security_approver", "expires_in_s": 3600}}\n}\n')
    for f in (dest / "tests").iterdir():
        f.unlink()
    (dest / "tests" / "main_test.rego").write_text(
        "package asmh.main_test\n\nimport rego.v1\n\nimport data.asmh.main\n\n"
        'test_ask if {\n\td := main.decision with input as {"action": {"type": "tool.call", "target": "shell", '
        '"params": {}}, "subject": {"kind": "agent_role"}, "project": {}, "data_classes": []}\n\td.decision == "ASK"\n}\n')
    ex = json.loads((dest / "examples" / "decisions.json").read_text())
    for e in ex:
        a = e["input"]["action"]
        if a["type"] == "tool.call" and a["target"] == "shell":
            e["expect"] = {"decision": "ASK", "reason": "test_ask"}
    (dest / "examples" / "decisions.json").write_text(json.dumps(ex))
    set_meta(dest, version="9.9.1-ask", serial=1)
    sign(dest, policy_keys)
    return dest


@pytest.fixture
def ask_rules(policy_trust, ask_bundle):
    reg = PolicyBundleRegistry(policy_trust)
    reg.load(ask_bundle)
    yield reg
    reg.close()


def fresh_ask(reg):
    store = InMemoryStateStore()
    w = World(store, registry=reg)
    eng = PolicyEngine(reg, store, clock=w.clock)
    return w, run_permission_decider(eng, context_of=lambda r: CTX, approvals=w.svc)


@needs_timely_decisions
def test_ask_requests_once_then_a_grant_allows(ask_rules):
    w, dec = fresh_ask(ask_rules)
    d1 = valid(dec.decide(run_view(), request("shell", {"command": "make"})))
    d2 = valid(dec.decide(run_view(), request("shell", {"command": "make"})))
    assert d1["decision"] == d2["decision"] == "ASK"
    with w.store.read() as u:
        (apr,) = u.projections.list("approval")
    rec = w.svc.record(apr.entity_id)
    assert rec["kind"] == "ASK" and rec["required_role"] == "security_approver"
    w.svc.grant(apr.entity_id, H("sec"), rec["binds_digest"])
    d3 = valid(dec.decide(run_view(), request("shell", {"command": "make"})))
    assert d3["decision"] == "ALLOW" and "ask_approval_granted" in d3["reasons"] and "ask" not in d3


@needs_timely_decisions
def test_ask_denied_or_expired_answers_deny(ask_rules):
    w, dec = fresh_ask(ask_rules)
    dec.decide(run_view(), request("shell", {"command": "rm"}))
    with w.store.read() as u:
        (apr,) = u.projections.list("approval")
    w.svc.deny(apr.entity_id, H("sec"))
    d = valid(dec.decide(run_view(), request("shell", {"command": "rm"})))
    assert d["decision"] == "DENY" and "ask_approval_denied_or_expired" in d["reasons"]


@needs_timely_decisions
def test_without_an_approval_service_ask_is_returned_as_is(ask_rules):
    _s, _e, dec = fresh(ask_rules)
    assert valid(dec.decide(run_view(), request("shell", {"command": "make"})))["decision"] == "ASK"
