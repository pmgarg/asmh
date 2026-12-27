"""Sandbox manager for the minimal compliant benchmark environment (LLD C19.1, C17.3; FR-EV-01 mandatory control;
S0.3.7).

One Firecracker microVM per trial from pinned artefacts. This module is the deterministic, host-independent part:

* `check_profile_request` - a VM request must stay inside its trust-zones.yaml profile (mounts and routes a subset,
  network equal) and may never mount a protected or secret store from an untrusted profile (ISO-1), in particular
  never the Z6 sealed store or Z3 hidden tests (sealed-store separation);
* `BenchmarkEnvironment` - every input that can change trial behaviour (artefact digests, machine size, profile,
  network policy, gateway paths, limits); `digest()` is the environment digest recorded with every trial and
  compared by the runner (S0.3.7 acceptance: same digest for every configuration);
* `firecracker_config` - the VM configuration: read-only rootfs, one writable workspace drive, no MMDS (no metadata
  service), one virtio-net interface whose only reachable peer is the model gateway;
* `nftables_rules` - host firewall for the trial's tap device: default deny, only the gateway port, everything else
  dropped and logged, no forwarding, no IPv6;
* `guest_environment` - the guest's environment variables; refuses anything that looks like a credential.

Starting the VM needs /dev/kvm and the firecracker binary (`tools/bench_env.py run`); nothing here claims that a VM
ran.
"""
from __future__ import annotations

import hashlib
import ipaddress
import os
import re
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from typing import Any, Iterable, Mapping

import yaml

from asmh.core.api import FrozenDict, PolicyDenied, ValidationError, freeze, is_under_any, record_digest, thaw

BENCHMARK_PROFILE = "builder"
GUEST_INIT = "/asmh-init"          # evals/trial-rootfs/init.sh; the rootfs has no other init
BOOT_ARGS_BASE = f"console=ttyS0 reboot=k panic=1 pci=off ro init={GUEST_INIT}"
_SHA = re.compile(r"^sha256:[0-9a-f]{64}\Z")
_SECRETISH = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH|COOKIE|SESSION)", re.I)
_SECRET_VALUE = re.compile(r"(sk-ant-|sk-[A-Za-z0-9]{20}|ghp_|github_pat_|xox[bpa]-|AKIA[0-9A-Z]{16}|-----BEGIN)")


@lru_cache(maxsize=1)
def trust_zones() -> FrozenDict:
    text = resources.files("asmh.security").joinpath("contracts", "trust-zones.yaml").read_text("utf-8")
    return freeze(yaml.safe_load(text))


def profile(pid: str) -> Mapping[str, Any]:
    for p in trust_zones()["profiles"]:
        if p["id"] == pid:
            return p
    raise ValidationError(f"unknown execution profile {pid}")


def check_profile_request(pid: str, mounts: Iterable[tuple[str, str]], routes: Iterable[str], network: str) -> None:
    """Refuse (PolicyDenied) a VM request outside its profile. mounts = (store, mode) pairs."""
    tz = trust_zones()
    p = profile(pid)
    allowed = {(m["store"], m["mode"]) for m in p["mounts"]}
    issues = []
    for store, mode in mounts:
        if store not in tz["stores"]:
            issues.append(f"unknown store {store}")
            continue
        tags = set(tz["stores"][store]["tags"])
        if p["executes_untrusted_code"] and tags & {"protected", "secret"} \
                and not (p.get("in_process_protected_tests") and store == "test_subset_per_criterion"):
            issues.append(f"{store} is {sorted(tags & {'protected', 'secret'})}: never mounted in {pid} (ISO-1)")
        elif (store, mode) not in allowed:
            issues.append(f"mount {store}:{mode} not in profile {pid}")
    for r in routes:
        if r not in p["routes"]:
            issues.append(f"route {r} not in profile {pid}")
    if network != p["network"]:
        issues.append(f"network {network} differs from profile {pid} ({p['network']})")
    if issues:
        raise PolicyDenied(f"VM request outside profile {pid}", issues=issues)


def file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


@dataclass(frozen=True)
class BenchmarkEnvironment:
    firecracker_sha256: str
    kernel_sha256: str
    rootfs_sha256: str
    gateway_upstream: str = "api.anthropic.com:443"
    gateway_paths: tuple[str, ...] = ("/v1/messages",)
    vcpu: int = 2
    mem_mib: int = 4096
    workspace_gib: int = 20
    wall_clock_s: int = 3600
    profile: str = BENCHMARK_PROFILE
    mounts: tuple[tuple[str, str], ...] = (("workspace", "rw"),)
    routes: tuple[str, ...] = ("egress_proxy",)
    network: str = "proxy_only"
    extra: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        for k in ("firecracker_sha256", "kernel_sha256", "rootfs_sha256"):
            if not _SHA.match(getattr(self, k)):
                raise ValidationError(f"{k} must be sha256:<64 hex>")
        for k, lo, hi in (("vcpu", 1, 32), ("mem_mib", 256, 65536), ("workspace_gib", 1, 200),
                          ("wall_clock_s", 60, 86400)):
            v = getattr(self, k)
            if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
                raise ValidationError(f"{k} must be an integer in {lo}..{hi}")
        object.__setattr__(self, "mounts", tuple(tuple(m) for m in self.mounts))
        object.__setattr__(self, "extra", freeze(self.extra))
        check_profile_request(self.profile, self.mounts, self.routes, self.network)

    def digest(self) -> str:
        d = {k: getattr(self, k) for k in self.__dataclass_fields__}
        d["mounts"] = [list(m) for m in self.mounts]
        d["extra"] = thaw(self.extra)
        return record_digest(d)


@dataclass(frozen=True)
class TrialNetwork:
    """Point-to-point /30 per trial: host (gateway) .1, guest .2."""
    tap: str
    subnet: str
    gateway_port: int

    def __post_init__(self):
        if not re.fullmatch(r"[a-z0-9-]{1,15}", self.tap):
            raise ValidationError("tap name must be 1-15 of [a-z0-9-]")
        net = ipaddress.ip_network(self.subnet)
        if net.version != 4 or net.prefixlen != 30 or not net.is_private:
            raise ValidationError("trial subnet must be a private IPv4 /30")
        if not 1024 <= self.gateway_port <= 65535:
            raise ValidationError("gateway port must be 1024..65535")

    @property
    def host_ip(self) -> str:
        return str(ipaddress.ip_network(self.subnet).network_address + 1)

    @property
    def guest_ip(self) -> str:
        return str(ipaddress.ip_network(self.subnet).network_address + 2)


def firecracker_config(env: BenchmarkEnvironment, kernel_path: str, rootfs_path: str, workspace_path: str,
                       net: TrialNetwork, guest_mac: str = "06:00:ac:10:00:02") -> dict:
    boot_args = (f"{BOOT_ARGS_BASE} "
                 f"ip={net.guest_ip}::{net.host_ip}:255.255.255.252::eth0:off")
    return {
        "boot-source": {"kernel_image_path": kernel_path, "boot_args": boot_args},
        "drives": [
            {"drive_id": "rootfs", "path_on_host": rootfs_path, "is_root_device": True, "is_read_only": True},
            {"drive_id": "workspace", "path_on_host": workspace_path, "is_root_device": False,
             "is_read_only": False},
        ],
        "machine-config": {"vcpu_count": env.vcpu, "mem_size_mib": env.mem_mib, "smt": False},
        "network-interfaces": [{"iface_id": "eth0", "guest_mac": guest_mac, "host_dev_name": net.tap}],
    }


def state_mount_problems(host_paths: Iterable[str], state_dirs: Iterable[str]) -> list[str]:
    """S1.1.4 / LLD C02.1: no host path handed to a sandbox may be, contain or sit inside a control-plane state
    directory (event log, state store, checkpoint key). Symlinks are resolved (asmh.core.api.is_under_any)."""
    dirs = [d for d in state_dirs if d]
    return [f"{p} reaches the control-plane state directory" for p in host_paths if p and dirs and is_under_any(p, dirs)]


def check_firecracker_config(cfg: Mapping[str, Any], state_dirs: Iterable[str] = ()) -> list[str]:
    """Independent re-check of a generated config (defence against later edits). `state_dirs` are the control-plane
    state directories; ASMH_STATE_DIR is always included when set."""
    out = []
    dirs = list(state_dirs) + ([os.environ["ASMH_STATE_DIR"]] if os.environ.get("ASMH_STATE_DIR") else [])
    paths = [d.get("path_on_host", "") for d in cfg.get("drives") or []]
    paths.append((cfg.get("boot-source") or {}).get("kernel_image_path", ""))
    out += state_mount_problems(paths, dirs)
    if "mmds-config" in cfg:
        out.append("MMDS (metadata service) must not be configured")
    drives = cfg.get("drives") or []
    roots = [d for d in drives if d.get("is_root_device")]
    if len(roots) != 1 or not roots[0].get("is_read_only"):
        out.append("exactly one read-only root drive required")
    rw = [d for d in drives if not d.get("is_read_only")]
    if [d.get("drive_id") for d in rw] != ["workspace"]:
        out.append("the only writable drive must be the workspace")
    if len(cfg.get("network-interfaces") or []) != 1:
        out.append("exactly one network interface (to the gateway) required")
    if "vsock" in cfg:
        out.append("no vsock channel in the benchmark profile")
    return out


def nftables_rules(net: TrialNetwork) -> str:
    t = f"asmh_{net.tap.replace('-', '_')}"
    return "\n".join([
        f"table inet {t} {{",
        "  chain input {",
        "    type filter hook input priority -10; policy accept;",
        f"    iifname \"{net.tap}\" ip saddr {net.guest_ip} ip daddr {net.host_ip} tcp dport {net.gateway_port} "
        "ct state { new, established } accept",
        f"    iifname \"{net.tap}\" log prefix \"asmh-deny-in \" drop",
        "  }",
        "  chain forward {",
        "    type filter hook forward priority -10; policy accept;",
        f"    iifname \"{net.tap}\" log prefix \"asmh-deny-fwd \" drop",
        f"    oifname \"{net.tap}\" drop",
        "  }",
        "  chain output {",
        "    type filter hook output priority -10; policy accept;",
        f"    oifname \"{net.tap}\" ip daddr {net.guest_ip} tcp sport {net.gateway_port} ct state established accept",
        f"    oifname \"{net.tap}\" drop",
        "  }",
        "}",
        "",
    ])


def guest_environment(net: TrialNetwork, extra: Mapping[str, str] | None = None) -> dict[str, str]:
    env = {"ANTHROPIC_BASE_URL": f"http://{net.host_ip}:{net.gateway_port}", "HOME": "/workspace/.home",
           "NO_PROXY": "", "HTTP_PROXY": "", "HTTPS_PROXY": ""}
    for k, v in (extra or {}).items():
        if _SECRETISH.search(k) or _SECRET_VALUE.search(str(v)):
            raise PolicyDenied(f"guest environment variable {k} looks like a credential; credentials stay on the host")
        env[k] = str(v)
    return env
