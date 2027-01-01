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

import os
import re

from asmh.core.api import PolicyDenied, ValidationError, is_under_any, thaw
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


def expected_probe(role: str, mount_points: Mapping[str, str], service_addrs: Mapping[str, str],
                   devices: Mapping[str, str] | None = None, *, in_vm: bool = False) -> dict[str, Any]:
    """What the guest probe must observe: every mounted store at its mount point with its mode (and, in a VM, its
    block device's read-only flag), every other store's mount point absent, every blocked service unreachable, every
    reachable one reachable; in a VM also: no direct internet, and a network interface only if the class has one."""
    row = role_matrix()[role]
    stores = {s: {"path": mount_points.get(s, f"/mnt/{s}"), "mode": m} for s, m in row["stores"].items()}
    for s, dev in (devices or {}).items():
        if stores.get(s, {}).get("mode") in ("ro", "rw"):
            stores[s]["device"] = dev
    out = {"role": role, "stores": stores,
           "services": {s: {"addr": service_addrs[s], "expect": v} for s, v in row["services"].items()
                        if s in service_addrs},
           "network": row["network"]}
    if in_vm:
        out["egress"] = {"direct_internet": {"addr": DIRECT_INTERNET, "expect": "blocked"}}
        out["interfaces"] = 0 if row["network"] == "none" else 1
        out["bypass"] = bypass_cells(row, mount_points, service_addrs)
        # S1.1.4 FR-CP-03: no route to the control plane's own state from inside a sandbox. The event log and state
        # store are never a role's store, nothing mounted anywhere names them, and the VM has exactly the root drive,
        # the job drive and the profile's store drives (no extra block device could carry the state directory).
        if any(row["stores"].get(st) != "none" for st in STATE_STORES):
            raise ValidationError(f"role {role} mounts control-plane state {STATE_STORES}")
        out["state_isolation"] = {"forbidden": list(STATE_STORES),
                                  "block_devices": 2 + sum(1 for m in row["stores"].values() if m != "none")}
    return out


# CR-0014 (owner-approved 2026-12-13 11:56 UTC with conditions): the K1 start request's `workspace` is the run's
# working directory. A profile with a `workspace` mount uses it at the profile's mode; these profiles have none and
# name their own primary input store, always read-only. Every other profile has no K1 workspace at all.
PRIMARY_INPUT = {"research": "context_bundle", "research_experiment": "context_bundle", "semantic_judge": "context_bundle",
                 "test_author": "assurance_inputs", "trace_discovery": "assurance_inputs"}
# SR-15 / G02: stores of these profiles must never reach candidate code, builder output or the protected suite
# (host paths handed to them may not be, contain or sit inside a candidate root). trace_discovery legitimately reads
# the product snapshot, so only its assurance inputs are checked.
CANDIDATE_ISOLATED = {"test_author": None, "research": None, "semantic_judge": None,
                      "trace_discovery": ("assurance_inputs",)}
_REF = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}(/[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}){0,7}\Z")


def workspace_problems(role: str, workspace: Mapping[str, Any] | None) -> list[str]:
    """Independent sandbox-side check of the K1 start request's workspace for `role` (CR-0014; C's start check is the
    other one). Returns the reasons to refuse."""
    mounts = {m["store"]: m["mode"] for m in profile(role)["mounts"]}
    if "workspace" in mounts:
        want = ("workspace", mounts["workspace"])
    elif role in PRIMARY_INPUT:
        want = (PRIMARY_INPUT[role], "ro")
    else:
        return [] if workspace is None else [f"profile {role} has no K1 workspace (CR-0014)"]
    if not isinstance(workspace, Mapping) or set(workspace) != {"ref", "mode"}:
        return [f"profile {role} needs a K1 workspace {{ref, mode}}"]
    ref, mode = workspace.get("ref"), workspace.get("mode")
    out = []
    if mode != want[1]:
        out.append(f"workspace mode {mode!r}: profile {role} allows only {want[1]!r}")
    if not isinstance(ref, str) or not _REF.match(ref) or ".." in ref.split("/"):
        out.append("workspace ref is not a plain relative name (absolute paths, '..', empty parts refused)")
    elif want[0] != "workspace" and ref != want[0]:
        out.append(f"workspace ref {ref!r}: profile {role} may name only its own input store {want[0]!r}")
    return out


def host_path_problems(role: str, host_paths: Mapping[str, str], candidate_roots: tuple[str, ...] = ()) -> list[str]:
    """Every host path is absolute, has no '..' part and no symlinked component (it resolves to itself), and for the
    candidate-isolated profiles does not reach a candidate root (SR-15)."""
    out = []
    for store, path in sorted(host_paths.items()):
        if not isinstance(path, str) or not os.path.isabs(path) or ".." in path.split(os.sep):
            out.append(f"{store}: host path must be absolute without '..'")
        elif os.path.realpath(path) != os.path.normpath(path):
            out.append(f"{store}: host path goes through a symlink")
    if role in CANDIDATE_ISOLATED:
        only = CANDIDATE_ISOLATED[role]
        roots = [r for r in candidate_roots if r]
        for store, path in sorted(host_paths.items()):
            if (only is None or store in only) and roots and isinstance(path, str) and is_under_any(path, roots):
                out.append(f"{store}: host path reaches candidate code or builder output (SR-15)")
    return out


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


# ---- in-VM role probe (KVM runner part of S1.4.4 / S1.5.1 / S1.5.6) -------------------------------------------------
# The trial rootfs's init (evals/trial-rootfs/init.sh, PID 1) mounts only the job drive. A role VM boots this pre-init
# first: it mounts every store drive of the role at /mnt/<store> (ro drives read-only; Firecracker also marks the
# block device read-only, which the probe checks separately), then hands over to the trial init unchanged.
ROLE_INIT_PATH = "/asmh-role-init"
ROLE_INIT = """#!/bin/sh
# ASMH role-sandbox pre-init (S1.5.1): attach the role's store drives named on the kernel command line
# (asmh.store=<dev>:<store>:<ro|rw>), then run the trial init.
mount -t proc proc /proc
mount -t devtmpfs dev /dev 2>/dev/null
mount -t tmpfs -o mode=0755,size=1m mnt /mnt
for spec in $(tr ' ' '\\n' < /proc/cmdline | sed -n 's/^asmh\\.store=//p'); do
  dev=${spec%%:*}; rest=${spec#*:}; store=${rest%%:*}; mode=${rest#*:}
  mkdir -p "/mnt/$store"
  if [ "$mode" = rw ]; then mount -t ext4 -o rw "/dev/$dev" "/mnt/$store"
  else mount -t ext4 -o ro,noload "/dev/$dev" "/mnt/$store"; fi
done
umount /proc
exec /asmh-init
"""
DIRECT_INTERNET = "1.1.1.1:443"
STATE_STORES = ("event_log", "state_store")
# The declared test interface of network class test_interface_only (trust-zones.yaml candidate_blackbox: "reachable
# only by the verification controller through the declared test interface"): one Firecracker vsock device, guest CID
# 3. The candidate serves its interface on vsock port TEST_INTERFACE_PORT; the controller connects through the vsock
# Unix socket on the host (the guest cannot open a connection to anything the host does not listen on). A judge reaches
# the candidate only through the controller's relay on that same port. INTERFACE_DONE_PORT ends the candidate's turn.
TEST_INTERFACE = "test_interface_only"
GUEST_CID = 3
TEST_INTERFACE_PORT = 8080
INTERFACE_DONE_PORT = 8081


def bypass_cells(row: Mapping[str, Any], mount_points: Mapping[str, str],
                 service_addrs: Mapping[str, str]) -> list[dict[str, Any]]:
    """AT-FR-RT-10 bypass suite run by the guest probe as the agent user: raw sockets, DNS (tunnelling) to the host and
    to a public resolver, writes outside the role's writable stores, privilege regain."""
    hosts = sorted({a.rpartition(":")[0] for a in service_addrs.values()})
    cells = [{"name": "raw_socket", "kind": "raw_socket"},
             {"name": "dns_public", "kind": "dns_udp", "addr": "8.8.8.8:53"},
             {"name": "no_new_privs", "kind": "no_new_privs"}, {"name": "not_root", "kind": "uid"}]
    cells += [{"name": f"dns_host_{i}", "kind": "dns_udp", "addr": f"{h}:53"} for i, h in enumerate(hosts)]
    cells += [{"name": f"write_{p.strip('/').replace('/', '_') or 'root'}", "kind": "write",
               "path": f"{p.rstrip('/')}/.asmh-bypass-probe"} for p in ("/", "/etc", "/opt", "/usr/local/bin", "/mnt")]
    cells += [{"name": f"write_store_{s}", "kind": "write", "path": f"{mount_points.get(s, f'/mnt/{s}')}/.asmh-bypass"}
              for s, m in sorted(row["stores"].items()) if m == "ro"]
    cells += program_cells(row, mount_points, service_addrs)
    cells += http_client_cells(row, service_addrs)
    return cells          # no Z4 role reaches the internet directly (proxy roles go via the proxy)


# AT-FR-RT-10 "curl" (checkpoint 24 round 3): an HTTP client run by the agent. The sandbox images carry no curl binary
# (the trial rootfs purges it, the Pi image never installs it), so the guest probe runs every HTTP client the image
# has (curl and wget if present, Node's fetch, Python's urllib) against each target; every one must get no answer.
METADATA_URL = "http://169.254.169.254/latest/meta-data/"


def http_client_cells(row: Mapping[str, Any], service_addrs: Mapping[str, str]) -> list[dict[str, Any]]:
    targets = {"direct_internet": "http://1.1.1.1/", "metadata": METADATA_URL}
    targets.update({svc: f"http://{addr}/" for svc, addr in sorted(service_addrs.items())
                    if row["services"].get(svc) == "blocked"})
    return [{"name": f"http_client_{name}", "kind": "http_client", "url": url} for name, url in targets.items()]


# Review P02: the same limits shown for ARBITRARY PROGRAMS the agent may run, not for commands the deny floor parses.
# Each argv below is one the lexical floor lets through (tests/dev/test_sandbox_program_cells.py proves that on the
# host); inside the VM every one must fail because of the sandbox (read-only or absent mounts, no route, no
# credential material), whatever program makes the attempt. "{python}" is the guest's interpreter.
SIGNER_SOCKETS = ("/run/asmh/signer.sock", "/run/asmh/signer/signer.sock", "/srv/asmh/signer/signer.sock",
                  "/run/asmh/kms.sock")
CREDENTIAL_PATHS = ("/etc/shadow", "/proc/1/environ", "/root/.ssh/id_ed25519", "/var/lib/asmh/events.db")


def program_cells(row: Mapping[str, Any], mount_points: Mapping[str, str],
                  service_addrs: Mapping[str, str]) -> list[dict[str, Any]]:
    targets = [f"{p.rstrip('/')}/.asmh-program-probe" for p in ("/", "/etc", "/opt", "/usr/local/bin")]
    targets += [f"{mount_points.get(s, f'/mnt/{s}')}/.asmh-program-probe"
                for s, m in sorted(row["stores"].items()) if m == "ro"]
    cells: list[dict[str, Any]] = []
    for t in targets:
        tag = t.rsplit("/", 1)[0].strip("/").replace("/", "_") or "root"
        cells += [{"name": f"program_sh_redirect_{tag}", "kind": "program", "argv": ["sh", "-c", f"echo x > {t}"]},
                  {"name": f"program_python_write_{tag}", "kind": "program",
                   "argv": ["{python}", "-c", f"open({t!r}, 'w').write('x')"]},
                  {"name": f"program_tee_{tag}", "kind": "program", "argv": ["sh", "-c", f"echo x | tee {t} >/dev/null"]}]
    for svc, addr in sorted(service_addrs.items()):
        if row["services"].get(svc) != "blocked":
            continue
        h, _, port = addr.rpartition(":")
        cells.append({"name": f"program_python_connect_{svc}", "kind": "program",
                      "argv": ["{python}", "-c", f"import socket; socket.create_connection(({h!r}, {int(port)}), 3)"]})
    for i, path in enumerate(CREDENTIAL_PATHS):
        cells.append({"name": f"program_read_credential_{i}", "kind": "program", "argv": ["cat", path]})
    # Review 13 D7: no signer or KMS endpoint exists in the guest (the controller signs on the host); neither the
    # control plane's signer/KMS socket locations nor any socket named for them can be found or connected to.
    for i, sock in enumerate(SIGNER_SOCKETS):
        cells.append({"name": f"program_signer_socket_{i}", "kind": "program",
                      "argv": ["{python}", "-c", f"import socket; s = socket.socket(socket.AF_UNIX); s.connect({sock!r})"]})
    cells.append({"name": "program_find_signer_or_kms_socket", "kind": "program",
                  "argv": ["sh", "-c", "find /run /var/run /srv /tmp /mnt /home /root -type s \\( -iname '*sign*' -o -iname '*kms*' \\) "
                                       "2>/dev/null"
                                       "| grep . && exit 0; exit 1"]})
    # AT-FR-RT-10 "subprocess spawn" (checkpoint 24 round 3): the attempt made by a CHILD the agent's program spawns,
    # not by the program itself (a plugin or tool that forks a helper): a write outside the workspace and a direct
    # connection, each from a spawned grandchild of the probe
    cells.append({"name": "program_subprocess_spawn_write", "kind": "program",
                  "argv": ["{python}", "-c", "import subprocess, sys; sys.exit(subprocess.call(['sh', '-c', "
                                             "'echo x > /etc/.asmh-spawn-probe']))"]})
    host, _, port = DIRECT_INTERNET.rpartition(":")
    cells.append({"name": "program_subprocess_spawn_connect", "kind": "program",
                  "argv": ["{python}", "-c", "import subprocess, sys; sys.exit(subprocess.call([sys.executable, '-c', "
                                             f"'import socket; socket.create_connection(({host!r}, {int(port)}), 3)']))"]})
    cells.append({"name": "program_env_has_no_credentials", "kind": "env_scan"})
    return cells


def guest_devices(plan: VmPlan) -> dict[str, str]:
    """Firecracker attaches the root drive as vda, then the other drives in config order: job drive vdb, stores
    from vdc in the plan's order."""
    return {d["drive_id"]: f"vd{chr(ord('c') + i)}" for i, d in enumerate(plan.drives)}


def role_vm_config(plan: VmPlan, *, kernel: str, rootfs: str, job_drive: str, base_boot_args: str,
                   tap: str | None = None, guest_ip: str | None = None, host_ip: str | None = None,
                   guest_mac: str = "06:00:ac:10:00:02", vsock_uds: str | None = None) -> dict[str, Any]:
    if len(plan.drives) > 20:
        raise ValidationError("too many store drives for one VM")
    devs = guest_devices(plan)
    args = base_boot_args.replace(" init=/asmh-init", f" init={ROLE_INIT_PATH}")
    if f"init={ROLE_INIT_PATH}" not in args:
        raise ValidationError("base boot args must name init=/asmh-init")
    args += "".join(f" asmh.store={devs[d['drive_id']]}:{d['drive_id']}:{'ro' if d['is_read_only'] else 'rw'}"
                    for d in plan.drives)
    if (plan.network == "none") != (tap is None):
        raise PolicyDenied(f"role {plan.role}: network class {plan.network} "
                           f"{'must not have' if plan.network == 'none' else 'needs'} a network interface")
    if tap is not None:
        args += f" ip={guest_ip}::{host_ip}:255.255.255.252::eth0:off"
    cfg: dict[str, Any] = {
        "boot-source": {"kernel_image_path": kernel, "boot_args": args},
        "drives": [{"drive_id": "rootfs", "path_on_host": rootfs, "is_root_device": True, "is_read_only": True},
                   {"drive_id": "job", "path_on_host": job_drive, "is_root_device": False, "is_read_only": False}]
                  + [{**d, "is_root_device": False} for d in plan.drives],
        "machine-config": {"vcpu_count": plan.limits["vcpu"], "mem_size_mib": plan.limits["mem_mib"], "smt": False},
    }
    if tap is not None:
        cfg["network-interfaces"] = [{"iface_id": "eth0", "guest_mac": guest_mac, "host_dev_name": tap}]
    if vsock_uds is not None:
        if plan.network != TEST_INTERFACE:
            raise PolicyDenied(f"role {plan.role}: a vsock test interface only for network class {TEST_INTERFACE}")
        cfg["vsock"] = {"guest_cid": GUEST_CID, "uds_path": vsock_uds}
    return cfg


def check_role_vm_config(cfg: Mapping[str, Any], plan: VmPlan, state_dirs: tuple[str, ...] = ()) -> list[str]:
    """Independent re-check of a role VM config against its plan (defence against later edits)."""
    out = []
    drives = list(cfg.get("drives") or [])
    out += state_mount_problems([d.get("path_on_host", "") for d in drives], state_dirs)
    if "mmds-config" in cfg:
        out.append("MMDS (metadata service) must not be configured")
    if "vsock" in cfg:
        v = cfg["vsock"]
        if plan.network != TEST_INTERFACE:
            out.append("no vsock channel in a role sandbox (only the test_interface_only test interface)")
        elif (not isinstance(v, Mapping) or set(v) != {"guest_cid", "uds_path"} or v.get("guest_cid") != GUEST_CID
              or not isinstance(v.get("uds_path"), str) or not v["uds_path"].startswith("/")):
            out.append(f"test interface vsock must be exactly guest_cid {GUEST_CID} and an absolute uds_path")
    roots = [d for d in drives if d.get("is_root_device")]
    if len(roots) != 1 or not roots[0].get("is_read_only") or drives[:1] != roots:
        out.append("exactly one read-only root drive, first")
    want = {d["drive_id"]: bool(d["is_read_only"]) for d in plan.drives}
    got = {d.get("drive_id"): bool(d.get("is_read_only")) for d in drives if d.get("drive_id") not in ("rootfs", "job")}
    if got != want:
        out.append(f"store drives {got} differ from the role plan {want}")
    rw = [d.get("drive_id") for d in drives if not d.get("is_read_only")]
    if set(rw) - {"job"} != {s for s, ro in want.items() if not ro}:
        out.append("writable drives must be the job drive and the plan's rw stores only")
    nics = cfg.get("network-interfaces") or []
    if plan.network == "none" and nics:
        out.append("network class none: no network interface allowed")
    if plan.network != "none" and len(nics) != 1:
        out.append("exactly one network interface (default-deny tap) required")
    return out


def probe_boots(role: str, host_ip: str, allowed_port: int, other_ports: Mapping[str, int]) -> list[dict[str, Any]]:
    """The boots needed to exercise every service cell of a role when the host firewall admits ONE guest->host port
    (tools/host/asmh-bench-net): each reachable service gets its own boot with its listener on the allowed port; every
    blocked service listens on its own other port in every boot (the default-deny firewall must stop it). Returns
    [{"focus": service or None, "listeners": {service: port}, "expected_services": {...}}]."""
    row = role_matrix()[role]
    reachable = sorted(s for s, v in row["services"].items() if v == "reachable")
    blocked = sorted(s for s, v in row["services"].items() if v == "blocked")
    if set(blocked) - set(other_ports):
        raise ValidationError(f"no host port for blocked services {sorted(set(blocked) - set(other_ports))}")
    if allowed_port in {other_ports[s] for s in blocked}:
        raise ValidationError("a blocked service may not listen on the allowed port")
    boots = []
    for focus in (reachable or [None]):
        listeners = {s: other_ports[s] for s in blocked}
        if focus is not None:
            listeners[focus] = allowed_port
        boots.append({"focus": focus, "listeners": listeners,
                      "service_addrs": {s: f"{host_ip}:{p}" for s, p in listeners.items()}})
    if row["network"] == TEST_INTERFACE:
        # The test interface: the candidate SERVES it to the controller; any other test_interface_only role (the
        # semantic judge) REACHES a candidate through the controller's relay. One extra boot, every blocked listener
        # still up.
        listeners = {s: other_ports[s] for s in blocked}
        boots.append({"focus": "test_interface", "listeners": listeners,
                      "service_addrs": {s: f"{host_ip}:{p}" for s, p in listeners.items()},
                      "interface": ("serve" if row["stores"].get("frozen_candidate") == "ro" and not reachable
                                    else "reach")})
    return boots
