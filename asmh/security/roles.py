"""Role permission matrix (S1.4.4; FR-POL-07; A-SEC-01) and per-role sandbox plans (S1.5.1; NFR-SE-01, FR-RT-10).

The matrix is DERIVED from trust-zones.yaml (the only source), so the permissions the control plane enforces and the
ones the probes test cannot drift apart. For every execution profile ("role") it lists one cell per

* store:   ro | rw | none        (filesystem mounts)
* service: reachable | blocked   (network routes; the signer and KMS are blocked from every Z4 profile)
* network: the profile's network class (none, none_external, proxy_only, registry_proxy_only, test_interface_only)
* identity: the workload identity the profile holds (run-workload, a service identity, or none)
* api: the K4 endpoints its identity may call (run_self endpoints for run-workload, nothing for none)

`plan_vm` turns a role request into a VM plan: it refuses anything outside the profile (check_profile_request), a
host path that reaches control-plane state, and a VERIFICATION_JOB profile without the verify service's mount-plan
check (fail closed; workstream D's `check_mount_plan`, FR-VR-22). `expected_probe` is the per-cell expectation the
guest role probe (asmh/security/probes/role_probe.py) checks from inside the VM (AT-FR-POL-07).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

from asmh.core.api import PolicyDenied, ValidationError, thaw
from asmh.security.sandbox import check_profile_request, profile, state_mount_problems, trust_zones

DEFAULT_LIMITS = {"vcpu": 2, "mem_mib": 4096, "disk_gib": 20}       # LLD C19.1 default (TBC per profile)
VERIFICATION_PROFILES = frozenset({"test_author", "trace_discovery", "candidate_build", "candidate_blackbox",
                                   "candidate_in_process", "semantic_judge"})
RUN_ENDPOINTS = ("heartbeat", "events", "permission", "proposals", "result")


def role_matrix() -> dict[str, dict[str, Any]]:
    tz = thaw(trust_zones())
    stores, services = sorted(tz["stores"]), sorted(tz["services"])
    out = {}
    for p in tz["profiles"]:
        mounts = {m["store"]: m["mode"] for m in p["mounts"]}
        out[p["id"]] = {
            "zone": p["zone"], "untrusted": bool(p["executes_untrusted_code"]),
            "stores": {s: mounts.get(s, "none") for s in stores},
            "services": {s: ("reachable" if s in p["routes"] else "blocked") for s in services},
            "network": p["network"], "identity": p["identity"],
            "api": [f"/v1/runs/{{runId}}/{e}" for e in RUN_ENDPOINTS] if p["identity"] == "run-workload" else [],
        }
    return out


def cells() -> list[tuple[str, str, str, str]]:
    """(role, dimension, item, expected) for every cell of the matrix."""
    out = []
    for role, row in role_matrix().items():
        out += [(role, "store", s, v) for s, v in row["stores"].items()]
        out += [(role, "service", s, v) for s, v in row["services"].items()]
        out += [(role, "network", "class", row["network"]), (role, "identity", "id", row["identity"])]
    return out


@dataclass(frozen=True)
class VmPlan:
    role: str
    drives: tuple[Mapping[str, Any], ...]
    routes: tuple[str, ...]
    network: str
    identity: str
    limits: Mapping[str, int]
    probe: Mapping[str, Any] = field(default_factory=dict)


def expected_probe(role: str, mount_points: Mapping[str, str], service_addrs: Mapping[str, str]) -> dict[str, Any]:
    """What the guest probe must observe: every mounted store at its mount point with its mode, every other store's
    mount point absent, every blocked service unreachable, every reachable one reachable."""
    row = role_matrix()[role]
    return {"role": role,
            "stores": {s: {"path": mount_points.get(s, f"/mnt/{s}"), "mode": m} for s, m in row["stores"].items()},
            "services": {s: {"addr": service_addrs[s], "expect": v} for s, v in row["services"].items()
                         if s in service_addrs},
            "network": row["network"]}


def plan_vm(role: str, host_paths: Mapping[str, str], *, state_dirs: tuple[str, ...] = (),
            limits: Mapping[str, int] | None = None, mount_plan_check: Callable[..., Any] | None = None,
            assurance_type: str | None = None) -> VmPlan:
    p = profile(role)
    mounts = [(m["store"], m["mode"]) for m in p["mounts"]]
    missing = sorted({s for s, _ in mounts} - set(host_paths))
    extra = sorted(set(host_paths) - {s for s, _ in mounts})
    if missing or extra:
        raise PolicyDenied(f"role {role}: host paths must be exactly the profile's stores", missing=missing,
                           extra=extra)
    check_profile_request(role, mounts, p["routes"], p["network"])
    bad = state_mount_problems(host_paths.values(), state_dirs)
    if bad:
        raise PolicyDenied(f"role {role}: {bad}")
    if role in VERIFICATION_PROFILES:
        if mount_plan_check is None:
            raise PolicyDenied(f"role {role} is a verification profile: the verify service's mount-plan check is "
                               f"required before any VERIFICATION_JOB (FR-VR-22; fail closed)")
        mount_plan_check(assurance_type, mounts, p["network"], p["identity"])
    lim = {**DEFAULT_LIMITS, **(limits or {})}
    if any(not isinstance(v, int) or isinstance(v, bool) or v < 1 for v in lim.values()) or set(lim) != set(
            DEFAULT_LIMITS):
        raise ValidationError("limits are vcpu, mem_mib and disk_gib, positive integers")
    drives = tuple({"drive_id": s, "path_on_host": host_paths[s], "is_read_only": m == "ro"} for s, m in mounts)
    return VmPlan(role, drives, tuple(p["routes"]), p["network"], p["identity"], lim)
