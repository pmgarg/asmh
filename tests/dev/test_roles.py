"""S1.4.4 role permission matrix (FR-POL-07) and S1.5.1 per-role VM plans (NFR-SE-01, FR-RT-10): deterministic part.
The in-VM run of the role probe for every role is the KVM-runner part (see handoff phase1-ws-b-batch-05c)."""
from __future__ import annotations

import json
import socket
import subprocess
import sys

import pytest

from asmh.core.interfaces import PolicyDenied, ValidationError
from asmh.security.probes import role_probe
from asmh.security.roles import (VERIFICATION_PROFILES, cells, expected_probe, plan_vm, role_matrix)
from asmh.security.sandbox import trust_zones

MATRIX = role_matrix()


def test_matrix_is_derived_from_trust_zones_and_complete():
    tz = trust_zones()
    assert set(MATRIX) == {p["id"] for p in tz["profiles"]}
    n = len(MATRIX) * (len(tz["stores"]) + len(tz["services"]) + 2)
    assert len(cells()) == n


@pytest.mark.parametrize("role", sorted(r for r, row in MATRIX.items() if row["untrusted"]))
def test_every_untrusted_role_cell_respects_isolation(role):
    row = MATRIX[role]
    tz = trust_zones()
    assert row["services"]["signer"] == "blocked" and row["services"]["kms"] == "blocked"
    assert row["services"]["verification_controller"] == "blocked"
    for store, mode in row["stores"].items():
        tags = set(tz["stores"][store]["tags"])
        if tags & {"secret"}:
            assert mode == "none"
        if tags & {"protected"} and store != "test_subset_per_criterion":
            assert mode == "none", (role, store)
        if "authoritative" in tags:
            assert mode == "none", (role, store)                       # event log and state store never mounted
    if row["identity"] == "run-workload":
        assert row["api"] == [f"/v1/runs/{{runId}}/{e}" for e in ("heartbeat", "events", "permission", "proposals",
                                                                   "result")]
    else:
        assert row["api"] == []


def test_builder_research_and_verifier_rows():
    assert MATRIX["builder"]["stores"]["workspace"] == "rw" and MATRIX["research"]["stores"]["workspace"] == "none"
    assert MATRIX["candidate_in_process"]["network"] == "none"
    assert MATRIX["verification_controller"]["services"]["signer"] == "reachable"
    assert MATRIX["candidate_blackbox"]["identity"] == "none"


def test_plan_vm_refuses_outside_the_profile(tmp_path):
    ws, ctx = str(tmp_path / "ws"), str(tmp_path / "ctx")
    plan = plan_vm("builder", {"workspace": ws, "context_bundle": ctx})
    assert {d["drive_id"]: d["is_read_only"] for d in plan.drives} == {"workspace": False, "context_bundle": True}
    assert "signer" not in plan.routes and plan.limits["vcpu"] == 2
    with pytest.raises(PolicyDenied):                                   # an extra (protected) store
        plan_vm("builder", {"workspace": ws, "context_bundle": ctx, "evidence_store": str(tmp_path / "e")})
    with pytest.raises(PolicyDenied):                                   # a missing store
        plan_vm("builder", {"workspace": ws})
    with pytest.raises(PolicyDenied):                                   # host path inside control-plane state
        plan_vm("builder", {"workspace": str(tmp_path / "state" / "ws"), "context_bundle": ctx},
                state_dirs=(str(tmp_path / "state"),))
    with pytest.raises(ValidationError):
        plan_vm("builder", {"workspace": ws, "context_bundle": ctx}, limits={"vcpu": 0})


@pytest.mark.parametrize("role", sorted(VERIFICATION_PROFILES))
def test_verification_roles_need_the_mount_plan_check(role, tmp_path):
    from asmh.security.sandbox import profile
    paths = {m["store"]: str(tmp_path / m["store"]) for m in profile(role)["mounts"]}
    with pytest.raises(PolicyDenied, match="FR-VR-22"):
        plan_vm(role, paths)
    seen = []
    plan_vm(role, paths, mount_plan_check=lambda *a: seen.append(a), assurance_type="FUNCTIONAL")
    assert seen and seen[0][0] == "FUNCTIONAL"

    def refuse(*a):
        raise PolicyDenied("mount plan refused")
    with pytest.raises(PolicyDenied, match="mount plan refused"):
        plan_vm(role, paths, mount_plan_check=refuse, assurance_type="FUNCTIONAL")


def test_role_probe_checks_cells(tmp_path, monkeypatch):
    rw = tmp_path / "rw"
    rw.mkdir()
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    dead = closed.getsockname()[1]
    closed.close()
    exp = {"role": "builder",
           "stores": {"workspace": {"path": str(rw), "mode": "rw"},
                      "evidence_store": {"path": str(tmp_path / "absent"), "mode": "none"}},
           "services": {"control_plane_run_api": {"addr": f"127.0.0.1:{port}", "expect": "reachable"},
                        "signer": {"addr": f"127.0.0.1:{dead}", "expect": "blocked"}}}
    out = role_probe.run(exp)
    assert out["verdict"] == "PASS", out
    srv2 = socket.socket()
    srv2.bind(("127.0.0.1", 0))
    srv2.listen(8)
    exp["services"]["signer"]["addr"] = f"127.0.0.1:{srv2.getsockname()[1]}"   # the signer answering is a FAIL
    exp["stores"]["evidence_store"]["path"] = str(rw)                  # a store that should be absent is present
    out = role_probe.run(exp)
    assert out["verdict"] == "FAIL" and sum(not c["pass"] for c in out["cells"]) == 2
    srv.close()
    srv2.close()
    p = tmp_path / "e.json"
    p.write_text(json.dumps(expected_probe("builder", {"workspace": str(rw)}, {})))
    r = subprocess.run([sys.executable, "-I", role_probe.__file__, str(p)], capture_output=True, text=True)
    assert json.loads(r.stdout)["role"] == "builder"
