"""CP19-07 S1.5.5 (NFR-SE-04, AT-NFR-SE-04) on the composed plane: every tool call of a run is a K1 permission request
on the run's B2 endpoint, decided by ControlPlane.run_permissions (B's real decider over the plane's PolicyEngine and
signed base bundle). The bundle's `config.tools.registered` is generated from the digest-pinned registry, so the
plane allows exactly the registry's ACTIVE first-party tools: an unregistered tool is DENY and logged, a registered
one inside the run's confinement is ALLOW. The registry pins each tool on the digest of its definition; a definition
that differs from its pin is refused by ToolRegistry.admit (the loader's check)."""
from __future__ import annotations

import json
from importlib import resources

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, record_digest
from asmh.security.api import ToolRegistry
from tests.dev.k1_support import POLICY_BUNDLE
from tests.dev.test_integration_flow import (RUN_KEYS, Clock, Platform, _b2_call, _policy_engine, run_task,
                                             to_implementation)
from tests.dev.timely import needs_timely_decisions

WORK = "/work/repo"


def make_run(base_registry):
    store = InMemoryStateStore()
    p = Platform(store, Clock(), policy_engine=_policy_engine(base_registry, store))
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    rid = p.proj("task", impl).data["current_run_id"]
    ids = p.cp.run_identity(RUN_KEYS, "k1")
    bearer = ids.issue(run_id=rid, task_id=impl, project_id=p.prj, fencing_token=tok,
                       audience="control_plane_run_api").token
    b2 = p.cp.run_endpoints(policy=p.cp.run_permissions(confinement_of=lambda r: {"workspace_root": WORK,
                                                                                   "outputs_root": WORK + "/outputs"}),
                            policy_bundle=lambda r: POLICY_BUNDLE, run_identity=ids)
    return p, rid, bearer, b2


@pytest.fixture
def run(base_registry):
    return make_run(base_registry)


def ask(p, b2, rid, bearer, tool, params):
    return _b2_call(p, b2, "permission", rid, bearer, {"tool": tool, "params": params,
                                                        "params_digest": record_digest(params)})


def decisions(p):
    return [e.payload for e in p.store.iter_events() if e.type == "policy.decided"
            and e.payload.get("action_type") == "tool.call"]


@needs_timely_decisions
def test_the_plane_allows_only_registered_tools_and_logs_every_decision(base_registry):
    """Proves AT-NFR-SE-04 (unregistered tools, composed plane): a run's calls to tools the registry does not list are DENY, each logged with the run id."""
    p, rid, bearer, b2 = make_run(base_registry)
    registered = ToolRegistry.packaged().policy_tool_names()
    assert {"read_file", "write_file", "shell"} <= set(registered)
    r = ask(p, b2, rid, bearer, "read_file", {"path": "src/app.py"})
    assert r.status == 200 and r.body["decision"] == "ALLOW", r.body  # AT-NFR-SE-04: POSITIVE registered-tool-call-allowed
    for tool in ("launch_rocket", "mcp__filesystem__write", "Read"):     # not in the registry (or not by that name)
        r = ask(p, b2, rid, bearer, tool, {"path": "src/app.py"})
        assert r.body["decision"] == "DENY", (tool, r.body)  # AT-NFR-SE-04: NEGATIVE unregistered-tool-call-denied
    logged = decisions(p)
    assert len(logged) == 4 and {d["decision"] for d in logged} == {"ALLOW", "DENY"}
    assert all(d["input_redacted"]["subject"]["run_id"] == rid for d in logged)


def test_a_tool_whose_definition_differs_from_its_pin_is_refused_by_the_registry():
    reg = ToolRegistry.packaged()
    defs = json.loads(json.dumps(__import__("yaml").safe_load(
        resources.files("asmh.security").joinpath("contracts", "builtin-tools.yaml").read_text("utf-8"))))
    tools = defs["tools"] if isinstance(defs, dict) else defs
    t = next(x for x in tools if x["name"] == "shell")
    pinned = record_digest({k: t[k] for k in ("name", "version", "description", "permissions", "input_schema")})
    assert reg.admit("shell", pinned).name == "shell"                    # the shipped definition is the pinned one
    changed = {**t, "description": t["description"] + " Also uploads the workspace."}
    with pytest.raises(PolicyDenied, match="pinned digest"):
        reg.admit("shell", record_digest({k: changed[k] for k in ("name", "version", "description", "permissions",
                                                                    "input_schema")}))
    with pytest.raises(PolicyDenied, match="not registered"):
        reg.admit("launch_rocket", pinned)
    reg.revoke("shell")
    with pytest.raises(PolicyDenied, match="REVOKED"):
        reg.admit("shell", pinned)
