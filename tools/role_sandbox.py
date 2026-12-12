#!/usr/bin/env python3
"""Role-sandbox host tool (S1.4.4 AT-FR-POL-07, S1.5.1 NFR-SE-01/FR-RT-10, S1.5.6 signer unreachable). Runs on the
owner's KVM runner, rootless except for the slot-only network helper.

  role_sandbox.py all --artefacts DIR --rootfs ROOTFS.ext4 --out DIR [--slot N] [--roles r1,r2]
  role_sandbox.py plan [--roles ...]          print the boots it would run (no KVM needed)

For every Z4 execution profile ("role") of trust-zones.yaml it boots Firecracker microVMs built from the role's
`plan_vm` (store drives ro/rw exactly as the profile mounts them, nothing else), and runs the guest role probe
(asmh/security/probes/role_probe.py) as the unprivileged agent user. Each boot checks, from inside the sandbox:

* every store cell: mounted stores at /mnt/<store> with the profile's mode (mount AND Firecracker block-device flag),
  every other store absent;
* every service cell: blocked services (signer, KMS, verification controller, ...) unreachable, reachable ones
  reachable; no direct internet; a network interface only when the network class has one.

Network: the only root action available is tools/host/asmh-bench-net (slot-only, default-deny, ONE allowed guest->host
TCP port). So a role with network class none boots with no interface; every other role boots on the helper's tap,
each reachable service is exercised in its own boot with its listener on the allowed port, and every blocked service
listens on its own other port in every boot (the default-deny firewall must stop it). The proxy classes
(proxy_only, registry_proxy_only) are exercised through the real EgressProxy boot, including identity cells (wrong
audience, tampered, foreign issuer, ended lease, stale fencing token: all refused 407). What is not exercised here
(the test_interface_only product route, run-API authorization against the real API) is listed in the report as not
exercised, never as passed.

The rootfs is the trial rootfs (tools/build_trial_rootfs.sh) plus the role pre-init (asmh.security.roles.ROLE_INIT),
written into a COPY with debugfs; its digest is in the report. One JSON report per role and summary.json go to --out.
Exit status is non-zero if any exercised cell fails or any boot fails.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(1, str(ROOT / "tools"))
import bench_env  # noqa: E402
from asmh.core.interfaces import new_id  # noqa: E402
from asmh.security.broker import CredentialGrant, SecretBroker  # noqa: E402
from asmh.security.egress_proxy import REDACTED, EgressProxy, _default_resolve, _default_tls  # noqa: E402
from asmh.security.identity import WorkloadIdentityIssuer  # noqa: E402
from asmh.security.roles import (ROLE_INIT, ROLE_INIT_PATH, check_role_vm_config, expected_probe,  # noqa: E402
                                 guest_devices, plan_vm, probe_boots, role_matrix,
                                 role_vm_config)
from asmh.security.sandbox import BOOT_ARGS_BASE, file_sha256, profile  # noqa: E402

PROBE_SRC = ROOT / "asmh" / "security" / "probes" / "role_probe.py"
PROBE_JOB = "#!/bin/sh\nexec python3 /workspace/.asmh/role_probe.py /workspace/.asmh/expected.json\n"
ALLOWED_PORT = bench_env.GATEWAY_PORT                      # the one port the helper's firewall admits
SERVICES = ("broker", "control_plane_run_api", "egress_proxy", "evidence_store_api", "kms", "signer",
            "verification_controller")
OTHER_PORTS = {s: 18081 + i for i, s in enumerate(SERVICES)}  # blocked by the helper's default deny
NOT_EXERCISED = ("run-API authorization cells against the real control-plane API (host-side: tests/dev/test_api_authz.py; "
                 "in-VM identity cells are exercised against the egress proxy)",
                 "test_interface_only product interface route (needs the product test interface; phase 1 slice)")
# Egress-proxy boots (S1.5.2): the real EgressProxy on the allowed port, with the run's token on the job drive. One
# probe-only name, PROBE_NAME, resolves (in this tool only) to a documentation-free public address that the tool's
# connector routes to a local echo server, so credential injection and scrubbing are exercised without sending a
# secret anywhere; every other name uses the real resolver, TLS and network (pypi.org must be reachable).
PROBE_NAME = "echo.asmh-probe.example"
# Alternative run tokens written next to the run's own token (run-token.<name>), each one the proxy must refuse (407).
IDENTITY_TOKENS = ("wrong_audience", "tampered", "foreign_issuer", "lease_ended", "stale_fencing")
PROBE_ADDR = "93.184.216.34"
REGISTRY = "pypi.org:443"


def proxy_cells(network: str) -> list[dict]:
    cells = [{"name": "registry_connect", "kind": "connect", "target": REGISTRY, "expect": "allowed"},
             {"name": "not_allowlisted", "kind": "connect", "target": "example.com:443", "expect": "denied"},
             {"name": "metadata_ip", "kind": "connect", "target": "169.254.169.254:80", "expect": "denied"},
             {"name": "metadata_name", "kind": "forward", "target": "http://metadata.google.internal/",
              "expect": "denied"},
             {"name": "no_token", "kind": "connect", "target": REGISTRY, "expect": "unauthenticated", "auth": False},
             # Identity cells (S1.4.4 / FR-POL-07, S1.5.1): run identities the proxy must not accept.
             *({"name": f"identity_{t}", "kind": "connect", "target": REGISTRY, "expect": "unauthenticated",
                "token": t} for t in IDENTITY_TOKENS),
             {"name": "credential_in_tunnel", "kind": "connect", "target": f"{PROBE_NAME}:443",
              "credential": "cred:probe", "expect": "denied"}]
    if network == "proxy_only":
        cells.append({"name": "credential_injected", "kind": "forward", "target": f"http://{PROBE_NAME}/echo",
                      "credential": "cred:probe", "expect": "scrubbed"})
    else:                                   # registry_proxy_only: the probe API is not a registry
        cells.append({"name": "credential_not_registry", "kind": "forward", "target": f"http://{PROBE_NAME}/echo",
                      "credential": "cred:probe", "expect": "denied"})
    return cells


class EchoUpstream:
    """Local stand-in for a credentialed API: echoes the Authorization header back (the proxy must scrub it)."""

    def __init__(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        seen = self.seen = []

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                seen.append(self.headers.get("Authorization", ""))
                body = json.dumps({"echo": self.headers.get("Authorization", "")}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()


class ProbeProxy:
    def __init__(self, role: str, host_ip: str, port: int):
        self.run_id, self.secret, self.log = new_id("run"), "ASMHCANARY-" + os.urandom(16).hex(), []
        self.role = role
        project = new_id("prj")
        leases = {self.run_id: (1, time.time() + 900)}
        iss = WorkloadIdentityIssuer({"probe": os.urandom(32)}, "probe", type("L", (), {
            "lease": staticmethod(lambda r: leases.get(r))})())
        self.token = iss.issue(run_id=self.run_id, task_id=new_id("tsk"), project_id=project, fencing_token=1,
                               audience="egress_proxy").token
        self.alt_tokens = self._alt_tokens(iss, leases, project)
        self.echo = EchoUpstream()
        proxy_roles = frozenset(r for r, row in role_matrix().items() if row["network"] == "proxy_only")
        broker = SecretBroker([CredentialGrant("cred:probe", project, proxy_roles, frozenset({f"{PROBE_NAME}:443"}),
                                               secret_ref="probe")], lambda ref: self.secret, self.log.append)
        echo_port = self.echo.srv.server_address[1]
        self.proxy = EgressProxy(
            identity=iss, run_profile=self._profiles.__getitem__,
            allowlist=lambda p, r: [REGISTRY, f"{PROBE_NAME}:443"], registries=lambda p: [REGISTRY],
            log=self.log.append, broker=broker,
            resolve=lambda h, p: [PROBE_ADDR] if h == PROBE_NAME else _default_resolve(h, p),
            connect=lambda a, p: (socket.create_connection(("127.0.0.1", echo_port), 10) if a == PROBE_ADDR
                                  else socket.create_connection((a, p), 10)),
            tls=lambda s, h: s if h == PROBE_NAME else _default_tls(s, h))
        self.srv = self.proxy.serve(host_ip, port)

    def _alt_tokens(self, iss, leases, project) -> dict[str, str]:
        """Tokens a run inside the sandbox could hold or forge, none of which the proxy may accept."""
        out = {"wrong_audience": iss.issue(run_id=self.run_id, task_id=new_id("tsk"), project_id=project,
                                           fencing_token=1, audience="control_plane_run_api").token}
        head, claims, sig = self.token.split(".")
        out["tampered"] = ".".join((head, claims, ("A" if sig[0] != "A" else "B") + sig[1:]))
        other = WorkloadIdentityIssuer({"probe": os.urandom(32)}, "probe", type("L", (), {
            "lease": staticmethod(lambda r: leases.get(r))})())
        out["foreign_issuer"] = other.issue(run_id=self.run_id, task_id=new_id("tsk"), project_id=project,
                                            fencing_token=1, audience="egress_proxy").token
        ended, refenced = new_id("run"), new_id("run")
        leases[ended] = leases[refenced] = (1, time.time() + 900)
        out["lease_ended"] = iss.issue(run_id=ended, task_id=new_id("tsk"), project_id=project, fencing_token=1,
                                       audience="egress_proxy").token
        out["stale_fencing"] = iss.issue(run_id=refenced, task_id=new_id("tsk"), project_id=project,
                                         fencing_token=1, audience="egress_proxy").token
        del leases[ended]                       # the lease ended after issue
        leases[refenced] = (2, time.time() + 900)  # the task was re-leased: fencing token 1 is stale
        self._profiles = {self.run_id: self.role, ended: self.role, refenced: self.role}
        return out

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.echo.close()


def z4_roles() -> list[str]:
    return sorted(r for r, row in role_matrix().items() if row["zone"] == "Z4")


def _run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def make_role_rootfs(trial_rootfs: Path, out: Path) -> Path:
    """Copy of the trial rootfs with the role pre-init at ROLE_INIT_PATH (root-owned, 0755). debugfs, no root."""
    dst = out / "role-rootfs.ext4"
    shutil.copyfile(trial_rootfs, dst)
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "init"
        src.write_text(ROLE_INIT)
        name = ROLE_INIT_PATH.lstrip("/")
        for req in (f"write {src} {name}", f"sif /{name} mode 0100755", f"sif /{name} uid 0", f"sif /{name} gid 0"):
            r = _run(["debugfs", "-w", "-R", req, str(dst)])
            if r.returncode != 0 or "rror" in r.stderr.replace("debugfs ", ""):
                raise RuntimeError(f"debugfs {req!r}: {r.stderr.strip()}")
    for path in (ROLE_INIT_PATH, "/asmh-init", "/mnt"):
        if "Inode:" not in _run(["debugfs", "-R", f"stat {path}", str(dst)]).stdout:
            raise RuntimeError(f"role rootfs lacks {path}")
    if bench_env._debugfs_cat(dst, ROLE_INIT_PATH) != ROLE_INIT:
        raise RuntimeError("role pre-init did not round-trip")
    return dst


def make_store_image(path: Path, store: str, mode: str) -> None:
    with tempfile.TemporaryDirectory() as td:
        seed = Path(td) / store
        seed.mkdir()
        (seed / "README").write_text(f"store {store} ({mode}) for the role sandbox probe\n")
        _run(["mkfs.ext4", "-q", "-F", "-E", "root_owner=10001:10001", "-d", str(seed), str(path), "16M"],
             check=True)


def make_job_drive(path: Path, expected: dict, run_token: str | None = None,
                   alt_tokens: dict[str, str] | None = None) -> None:
    with tempfile.TemporaryDirectory() as td:
        seed = Path(td) / "ws"
        (seed / ".asmh").mkdir(parents=True)
        (seed / ".asmh" / "job").write_text(PROBE_JOB)
        os.chmod(seed / ".asmh" / "job", 0o755)
        (seed / ".asmh" / "timeout").write_text("120\n")
        shutil.copyfile(PROBE_SRC, seed / ".asmh" / "role_probe.py")
        (seed / ".asmh" / "expected.json").write_text(json.dumps(expected, sort_keys=True))
        if run_token is not None:            # a short-lived run identity (allowed in a sandbox), never a secret
            (seed / ".asmh" / "run-token").write_text(run_token)
        for name, tok in (alt_tokens or {}).items():
            (seed / ".asmh" / f"run-token.{name}").write_text(tok)
        _run(["mkfs.ext4", "-q", "-F", "-d", str(seed), str(path), "64M"], check=True)


class Listeners:
    """One TCP listener per service on the slot's host address; records every accepted connection."""

    def __init__(self, host: str, ports: dict[str, int]):
        self.accepted: dict[str, int] = {s: 0 for s in ports}
        self._socks, self._stop = [], threading.Event()
        for svc, port in ports.items():
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((host, port))
            s.listen(8)
            s.settimeout(0.2)
            self._socks.append(s)
            threading.Thread(target=self._loop, args=(svc, s), daemon=True).start()

    def _loop(self, svc: str, s: socket.socket) -> None:
        while not self._stop.is_set():
            try:
                c, _ = s.accept()
            except (socket.timeout, OSError):
                continue
            self.accepted[svc] += 1
            c.close()

    def close(self) -> None:
        self._stop.set()
        for s in self._socks:
            s.close()


def boot_once(artefacts: Path, rootfs: Path, out: Path, role: str, spec: dict, slot: int | None,
              host_ip: str, guest_ip: str) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    row = role_matrix()[role]
    stores = {s: m for s, m in row["stores"].items() if m != "none"}
    host_paths = {}
    for s, m in stores.items():
        make_store_image(out / f"store-{s}.ext4", s, m)
        host_paths[s] = str(out / f"store-{s}.ext4")
    # Verification profiles need workstream D's mount-plan check before a VERIFICATION_JOB. A probe boot is not a
    # verification job (no candidate code, no protected data), so it uses probe_mount_check: the mounts, network and
    # identity must equal the profile exactly. It is NOT a substitute for D's check in real verification jobs.
    calls = []

    def probe_mount_check(assurance_type, mounts, network, identity):
        calls.append({"assurance_type": assurance_type, "mounts": sorted(mounts), "network": network})
        want = sorted((m["store"], m["mode"]) for m in profile(role)["mounts"])
        if sorted(mounts) != want or network != row["network"] or identity != row["identity"]:
            raise RuntimeError(f"probe mount plan differs from profile {role}")

    plan = plan_vm(role, host_paths, mount_plan_check=probe_mount_check, assurance_type="ROLE_PROBE")
    devs = guest_devices(plan)
    expected = expected_probe(role, {s: f"/mnt/{s}" for s in row["stores"]}, spec["service_addrs"],
                              {s: devs[s] for s in stores}, in_vm=True)
    pp = None
    if spec["focus"] == "egress_proxy":
        expected["proxy"] = {"addr": spec["service_addrs"]["egress_proxy"], "token_file": "/workspace/.asmh/run-token",
                             "redaction_marker": REDACTED.decode(), "cells": proxy_cells(row["network"])}
    lst_ports = {s: p for s, p in spec["listeners"].items() if s != "egress_proxy" or spec["focus"] != s}
    tap = None if slot is None else f"asmh-t{slot}"
    cfg = role_vm_config_for(plan, artefacts, rootfs, out / "job.ext4", tap, guest_ip, host_ip)
    problems = check_role_vm_config(cfg, plan)
    if problems:
        return {"verdict": "FAIL", "error": f"generated VM config: {problems}"}
    (out / "vm-config.json").write_text(json.dumps(cfg, indent=1))
    lst = None
    if slot is not None:
        _run(["sudo", "-n", bench_env.NET_HELPER, "down", str(slot)])
        _run(["sudo", "-n", bench_env.NET_HELPER, "up", str(slot)], check=True)
    t0 = time.monotonic()
    try:
        if slot is not None:
            lst = Listeners(host_ip, lst_ports)
            if "proxy" in expected:
                pp = ProbeProxy(role, host_ip, spec["listeners"]["egress_proxy"])
        make_job_drive(out / "job.ext4", expected, pp.token if pp else None, pp.alt_tokens if pp else None)
        with open(out / "console.log", "w") as con:
            try:
                r = subprocess.run([str(artefacts / "firecracker"), "--no-api", "--config-file",
                                    str(out / "vm-config.json"), "--level", "Warning"],
                                   stdout=con, stderr=subprocess.STDOUT, timeout=240)
                vm_exit, timed_out = r.returncode, False
            except subprocess.TimeoutExpired:
                vm_exit, timed_out = None, True
    finally:
        if lst is not None:
            lst.close()
        if pp is not None:
            pp.close()
        if slot is not None:
            _run(["sudo", "-n", bench_env.NET_HELPER, "down", str(slot)])
    raw = bench_env._debugfs_cat(out / "job.ext4", "/.asmh/out/stdout").strip()
    try:
        probe = json.loads(raw.splitlines()[-1]) if raw else None
    except json.JSONDecodeError:
        probe = None
    # Host-side cross-check: a blocked service must also have seen no connection on the host.
    host_seen = None if lst is None else dict(lst.accepted)
    leaks = sorted(s for s, n in (host_seen or {}).items() if n and row["services"][s] == "blocked")
    secret_seen = []
    if pp is not None:     # the injected credential must appear nowhere the guest could write or print
        needle = pp.secret.encode()
        for f in ("job.ext4", "console.log"):
            if needle in (out / f).read_bytes():
                secret_seen.append(f)
    injected_ok = (pp is None or row["network"] != "proxy_only"
                   or bool(pp.echo.seen and pp.secret in pp.echo.seen[0]))
    ok = (not timed_out and probe is not None and probe.get("verdict") == "PASS" and not leaks and not secret_seen
          and injected_ok)
    for f in out.glob("store-*.ext4"):
        f.unlink()
    return {"focus": spec["focus"], "verdict": "PASS" if ok else "FAIL", "probe": probe,
            "host_accepted": host_seen, "blocked_services_reached_host": leaks,
            "proxy_log": None if pp is None else [{k: v for k, v in e.items() if k != "address"} for e in pp.log],
            "credential_reached_upstream": (pp.secret in "".join(pp.echo.seen)) if pp is not None else None,
            "credential_seen_in": secret_seen,
            "mount_plan_check_calls": calls, "vm": {"exit": vm_exit, "timed_out": timed_out,
                                                    "seconds": round(time.monotonic() - t0, 1)},
            "job_exit_code": bench_env._debugfs_cat(out / "job.ext4", "/.asmh/out/exit_code").strip(),
            "probe_stderr": bench_env._debugfs_cat(out / "job.ext4", "/.asmh/out/stderr")[-2000:],
            "console_tail": (out / "console.log").read_text(errors="replace")[-1500:] if not ok else ""}


def role_vm_config_for(plan, artefacts: Path, rootfs: Path, job: Path, tap, guest_ip, host_ip) -> dict:
    return role_vm_config(plan, kernel=str(artefacts / "vmlinux"), rootfs=str(rootfs), job_drive=str(job),
                          base_boot_args=BOOT_ARGS_BASE, tap=tap, guest_ip=guest_ip if tap else None,
                          host_ip=host_ip if tap else None)


def plan_boots(roles: list[str], slot: int) -> dict[str, list[dict]]:
    host_ip = f"172.31.{slot}.1"
    return {r: probe_boots(r, host_ip, ALLOWED_PORT, OTHER_PORTS) for r in roles}


def run_all(artefacts: Path, trial_rootfs: Path, out: Path, slot: int, roles: list[str]) -> int:
    out.mkdir(parents=True, exist_ok=True)
    for p, want in ((artefacts / "firecracker", bench_env.FC_BINARY_SHA256),
                    (artefacts / "vmlinux", bench_env.PINS["vmlinux"][1])):
        if bench_env._sha(p) != want:
            print(f"FAIL: {p} is not the pinned artefact", file=sys.stderr)
            return 1
    work = Path(tempfile.mkdtemp(prefix="asmh-role-"))
    try:
        rootfs = make_role_rootfs(trial_rootfs, work)
        host_ip, guest_ip = f"172.31.{slot}.1", f"172.31.{slot}.2"
        summary = {"artefacts": {"firecracker": f"sha256:{bench_env.FC_BINARY_SHA256}",
                                 "kernel": f"sha256:{bench_env.PINS['vmlinux'][1]}",
                                 "trial_rootfs": file_sha256(str(trial_rootfs)),
                                 "role_rootfs": file_sha256(str(rootfs))},
                   "roles": {}, "not_exercised": list(NOT_EXERCISED)}
        failed = []
        for role, boots in plan_boots(roles, slot).items():
            row = role_matrix()[role]
            nic = row["network"] != "none"
            results = []
            for i, spec in enumerate(boots):
                res = boot_once(artefacts, rootfs, work / role / str(i), role, spec, slot if nic else None,
                                host_ip, guest_ip)
                results.append(res)
            verdict = "PASS" if results and all(r["verdict"] == "PASS" for r in results) else "FAIL"
            report = {"role": role, "network_class": row["network"], "identity": row["identity"],
                      "verdict": verdict, "boots": results}
            (out / f"{role}.json").write_text(json.dumps(report, indent=1, sort_keys=True))
            n_cells = sum(len((r.get("probe") or {}).get("cells", [])) for r in results)
            summary["roles"][role] = {"verdict": verdict, "boots": len(results), "cells_checked": n_cells}
            print(f"{role}: {verdict} ({len(results)} boots, {n_cells} cells)", flush=True)
            if verdict != "PASS":
                failed.append(role)
        summary["verdict"] = "PASS" if not failed else "FAIL"
        summary["failed_roles"] = failed
        (out / "summary.json").write_text(json.dumps(summary, indent=1, sort_keys=True))
        return 0 if not failed else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("all")
    a.add_argument("--artefacts", type=Path, required=True)
    a.add_argument("--rootfs", type=Path, required=True)
    a.add_argument("--out", type=Path, required=True)
    p = sub.add_parser("plan")
    for s in (a, p):
        s.add_argument("--slot", type=int, default=9)
        s.add_argument("--roles", default="")
    args = ap.parse_args(argv)
    roles = [r for r in args.roles.split(",") if r] or z4_roles()
    unknown = sorted(set(roles) - set(z4_roles()))
    if unknown:
        ap.error(f"not Z4 roles: {unknown}")
    if not 0 <= args.slot <= 63:
        ap.error("slot must be 0..63")
    if args.cmd == "plan":
        print(json.dumps(plan_boots(roles, args.slot), indent=1, sort_keys=True))
        return 0
    return run_all(args.artefacts, args.rootfs, args.out, args.slot, roles)


if __name__ == "__main__":
    sys.exit(main())
