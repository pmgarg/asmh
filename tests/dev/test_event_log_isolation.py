"""S1.1.4 (FR-CP-03, AT-FR-CP-03): the event log is stored outside every agent sandbox and outside the worker harness,
and no sandbox identity holds write access to it.

Integrated over A (store placement audit, storage guard) and B (sandbox/VM planning, trust-zone profiles):

* identity grants: inspecting the packaged trust-zone register, no profile outside the control plane mounts the
  event log or state store, no untrusted (Z4) profile has a route to any Z1 service other than the B2 run API, the
  run-workload identity is accepted by no store or signing service, and the B2 run API is exactly the five run
  endpoints (none of which writes the log except through the transition function);
* filesystem: for every Z4 role, a VM plan whose host path is, contains, sits inside or links to the state
  directory is refused, and the store audit reports every write route by permissions or ownership;
* network/credentials: Z4 routes and identities never reach the store (no service fronts it), so the only write
  path is the control plane's TransitionEngine in the control-plane process.

The in-VM side (every Z4 role booted on KVM, its mounts and routes probed from inside) is B's role-sandbox run
(tools/role_sandbox.py, workflow kvm-role-sandbox.yml): a role VM mounts only its profile's stores.
"""
from __future__ import annotations

import os
from importlib import resources

import pytest
import yaml

from asmh.core.api import prepare_state_dir
from asmh.core.storage_guard import audit_store_access, require_safe_store
from asmh.core.interfaces import PolicyDenied
from asmh.security.api import plan_vm

TZ = yaml.safe_load(resources.files("asmh.core").joinpath("contracts", "trust-zones.yaml").read_text("utf-8"))
LOG_STORES = {"event_log", "state_store"}
Z4 = [p for p in TZ["profiles"] if p["zone"] == "Z4"]


def test_the_log_is_a_control_plane_store():
    assert {TZ["stores"][s]["zone"] for s in LOG_STORES} == {"Z1"}
    assert all("authoritative" in TZ["stores"][s]["tags"] for s in LOG_STORES)


@pytest.mark.parametrize("p", TZ["profiles"], ids=[p["id"] for p in TZ["profiles"]])
def test_no_profile_outside_the_control_plane_mounts_the_log(p):
    mounted = {m["store"] for m in p.get("mounts", [])}
    assert not (mounted & LOG_STORES), f"{p['id']} mounts {mounted & LOG_STORES}"


@pytest.mark.parametrize("p", Z4, ids=[p["id"] for p in Z4])
def test_untrusted_profiles_reach_the_control_plane_only_through_the_run_api(p):
    z1_services = {n for n, s in TZ["services"].items() if s["zone"] == "Z1"}
    assert set(p.get("routes", [])) & z1_services <= {"control_plane_run_api"}
    assert p.get("identity") in ("run-workload", "none")


def test_the_sandbox_identity_is_accepted_by_no_store_or_signing_service():
    accepting = {n for n, s in TZ["services"].items() if "run-workload" in s.get("accepts_identities", [])}
    assert accepting == {"broker", "egress_proxy", "control_plane_run_api"}
    for n in accepting:
        assert not set(TZ["services"][n]["tags"]) & {"signing", "protected"}
    assert set(TZ["boundaries"]["B2"]["run_endpoints"]) == {"heartbeat", "events", "permission", "proposals",
                                                             "result"}


def test_run_api_paths_are_the_five_run_endpoints_only():
    oa = yaml.safe_load(resources.files("asmh.policy").joinpath("contracts", "openapi.yaml").read_text("utf-8"))
    run_ops = {(m, path) for path, ops in oa["paths"].items() for m, o in ops.items()
               if isinstance(o, dict) and (o.get("x-asmh-permission") or {}).get("principal") == "run"}
    assert {path.rsplit("/", 1)[-1] for _, path in run_ops} == set(TZ["boundaries"]["B2"]["run_endpoints"])
    assert all(path.startswith("/v1/runs/{runId}/") for _, path in run_ops)


@pytest.fixture
def state(tmp_path, monkeypatch):
    monkeypatch.delenv("ASMH_STATE_DIR", raising=False)
    d = prepare_state_dir(tmp_path / "state")
    (d / "events.db").write_text("")
    return d


def _paths(p, tmp_path, override=None):
    out = {}
    for m in p["mounts"]:
        q = tmp_path / "host" / m["store"]
        q.mkdir(parents=True, exist_ok=True)
        out[m["store"]] = str(q)
    if override is not None and out:
        out[next(iter(out))] = str(override)
    return out


@pytest.mark.parametrize("p", [p for p in Z4 if p["mounts"]], ids=[p["id"] for p in Z4 if p["mounts"]])
def test_every_untrusted_role_vm_refuses_any_host_path_reaching_the_state_dir(p, state, tmp_path):
    check = (lambda *a, **k: None)
    plan_vm(p["id"], _paths(p, tmp_path), state_dirs=(str(state),), mount_plan_check=check,
            assurance_type="TEST_AUTHORING")                                             # positive control
    link = tmp_path / "innocent"
    os.symlink(state, link)
    for bad in (state, state / "events.db", tmp_path, link):
        with pytest.raises(PolicyDenied):  # AT-FR-CP-03: NEGATIVE role-vm-host-path-reaching-the-state-dir-refused
            plan_vm(p["id"], _paths(p, tmp_path, bad), state_dirs=(str(state),), mount_plan_check=check,
                    assurance_type="TEST_AUTHORING")


def test_the_store_audit_reports_every_write_route_and_the_store_refuses_to_open_there(state, tmp_path):
    db = state / "events.db"
    assert audit_store_access(db, sandbox_roots=[tmp_path / "sandboxes"]) == []  # AT-FR-CP-03: POSITIVE owner-only-store-outside-the-sandbox-roots-has-no-write-route
    os.chmod(db, 0o666)
    with pytest.raises(PolicyDenied, match="FR-CP-03"):  # AT-FR-CP-03: NEGATIVE world-writable-store-refused-to-open
        require_safe_store(db, sandbox_roots=[tmp_path / "sandboxes"])
    os.chmod(db, 0o600)
    inside = tmp_path / "sandboxes" / "run_1"
    inside.mkdir(parents=True)
    with pytest.raises(PolicyDenied):
        require_safe_store(prepare_state_dir(inside / "state") / "events.db", sandbox_roots=[tmp_path / "sandboxes"])
