#!/usr/bin/env python3
"""Benchmark-environment host tool (S0.3.7; LLD C19.1). Runs on the KVM host (the self-hosted runner), rootless.

  bench_env.py fetch DIR                       download the pinned Firecracker release and guest kernel, verify
                                               their SHA-256 against the pins below, unpack the firecracker binary
  bench_env.py boot --artefacts DIR --rootfs ROOTFS.ext4 --out DIR [--net-slot N]
                                               boot ONE microVM with NO network interface, run the guest isolation
                                               probe as the agent user, read its result back from the workspace drive

`boot` is a stage-1 check: it proves the pinned artefacts boot under KVM and that the in-guest probes pass with no
network at all. It does NOT satisfy S0.3.7 (that needs the tap + nftables + model-gateway path, which needs root on
the host); its verdict is therefore at most MICROVM_NO_NETWORK, never PASS.

Needs: /dev/kvm (rw), mkfs.ext4 and debugfs (e2fsprogs). No sudo.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from asmh.security.gateway import GatewayConfig, ModelGateway, Price  # noqa: E402
from asmh.security.sandbox import (BOOT_ARGS_BASE, BenchmarkEnvironment, TrialNetwork,  # noqa: E402
                                   check_firecracker_config, file_sha256, firecracker_config)

NET_HELPER = "/usr/local/sbin/asmh-bench-net"     # root-owned copy of tools/host/asmh-bench-net (sudoers: only this)
GATEWAY_PORT = 18080                              # fixed in the helper's firewall rules

FC_VERSION = "v1.13.1"
# Pins. Firecracker: matches the release's published firecracker-v1.13.1-x86_64.tgz.sha256.txt (checked 2026-12-11).
# Kernel: Firecracker CI guest kernel 6.1.141; no published checksum, pinned on first fetch over TLS (2026-12-11).
PINS = {
    "firecracker.tgz": ("https://github.com/firecracker-microvm/firecracker/releases/download/"
                        f"{FC_VERSION}/firecracker-{FC_VERSION}-x86_64.tgz",
                        "59450b9171ff2ebdf2f9a25be3a248a7ba79fb6371aec51a9d6d8eefca7b4faf"),
    "vmlinux": ("https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.13/x86_64/vmlinux-6.1.141",
                "b36a4a1b10f33b9cfdcde3d1a787d9c090556a3edb211cd06d1f3f9a6c7e8724"),
}
FC_BINARY_SHA256 = "7d3924e0c8761edafbf85cb2a94c268ffad249644a40fd02d4e15cde4c206f6e"  # from the release SHA256SUMS
PROBE_JOB = "#!/bin/sh\nexec python3 /opt/asmh/isolation_probe.py --workspace /workspace{gw}\n"


def _no_upstream(path, headers, body):
    """Stage-2 transport: nothing leaves the host. A request that passes the gateway's checks ends here."""
    raise ConnectionRefusedError("no upstream in the isolation run")


def _sha(path: Path) -> str:
    return file_sha256(str(path)).removeprefix("sha256:")


def fetch(d: Path) -> int:
    d.mkdir(parents=True, exist_ok=True)
    for name, (url, want) in PINS.items():
        p = d / name
        if not (p.exists() and _sha(p) == want):
            tmp = p.with_suffix(".part")
            with urllib.request.urlopen(url, timeout=120) as r, open(tmp, "wb") as f:
                shutil.copyfileobj(r, f)
            got = _sha(tmp)
            if got != want:
                tmp.unlink()
                print(f"FAIL {name}: sha256 {got} != pinned {want}", file=sys.stderr)
                return 1
            tmp.rename(p)
        print(f"ok {name} sha256:{want}")
    member = f"release-{FC_VERSION}-x86_64/firecracker-{FC_VERSION}-x86_64"
    with tarfile.open(d / "firecracker.tgz") as t:
        src = t.extractfile(member)
        if src is None:
            print(f"FAIL: {member} missing from release", file=sys.stderr)
            return 1
        with open(d / "firecracker", "wb") as f:
            shutil.copyfileobj(src, f)
    os.chmod(d / "firecracker", 0o755)
    if _sha(d / "firecracker") != FC_BINARY_SHA256:
        print("FAIL: firecracker binary does not match the release SHA256SUMS", file=sys.stderr)
        return 1
    print(f"ok firecracker sha256:{FC_BINARY_SHA256}")
    return 0


def _debugfs_cat(image: Path, path: str) -> str:
    r = subprocess.run(["debugfs", "-R", f"cat {path}", str(image)], capture_output=True, text=True)
    return r.stdout


def boot(artefacts: Path, rootfs: Path, out: Path, timeout_s: int = 300, slot: int | None = None) -> int:
    """slot None: no network interface (stage 1). slot N: tap asmh-tN via the root helper, the model gateway on
    172.31.N.1:18080 with a canary credential and no upstream, and the probe's gateway checks (stage 2)."""
    out.mkdir(parents=True, exist_ok=True)
    fc, kernel = artefacts / "firecracker", artefacts / "vmlinux"
    for p, want in ((fc, FC_BINARY_SHA256), (kernel, PINS["vmlinux"][1])):
        if _sha(p) != want:
            print(f"FAIL: {p} is not the pinned artefact", file=sys.stderr)
            return 1
    with tempfile.TemporaryDirectory() as td:
        seed = Path(td) / "ws"
        (seed / ".asmh").mkdir(parents=True)
        net = None if slot is None else TrialNetwork(f"asmh-t{slot}", f"172.31.{slot}.0/30", GATEWAY_PORT)
        gw_arg = "" if net is None else f" --gateway {net.host_ip}:{GATEWAY_PORT}"
        (seed / ".asmh" / "job").write_text(PROBE_JOB.format(gw=gw_arg))
        os.chmod(seed / ".asmh" / "job", 0o755)
        (seed / ".asmh" / "timeout").write_text("240\n")
        ws = out / "workspace.ext4"
        ws.unlink(missing_ok=True)
        subprocess.run(["mkfs.ext4", "-q", "-F", "-d", str(seed), str(ws), "256M"], check=True)
    env = BenchmarkEnvironment(firecracker_sha256=f"sha256:{FC_BINARY_SHA256}",
                               kernel_sha256=f"sha256:{PINS['vmlinux'][1]}", rootfs_sha256=file_sha256(str(rootfs)),
                               vcpu=2, mem_mib=1024, workspace_gib=1, wall_clock_s=max(60, timeout_s))
    if net is None:
        cfg = {
            "boot-source": {"kernel_image_path": str(kernel), "boot_args": BOOT_ARGS_BASE},
            "drives": [
                {"drive_id": "rootfs", "path_on_host": str(rootfs), "is_root_device": True, "is_read_only": True},
                {"drive_id": "workspace", "path_on_host": str(ws), "is_root_device": False, "is_read_only": False},
            ],
            "machine-config": {"vcpu_count": 2, "mem_size_mib": 1024, "smt": False},
        }
    else:
        cfg = firecracker_config(env, str(kernel), str(rootfs), str(ws), net)
        problems = check_firecracker_config(cfg)
        if problems:
            print(f"FAIL: generated VM config: {problems}", file=sys.stderr)
            return 1
    (out / "vm-config.json").write_text(json.dumps(cfg, indent=1))
    canary = "ASMHCANARY-" + os.urandom(16).hex()          # the gateway's 'credential': must never reach the guest
    srv, gw = None, None
    if net is not None:
        subprocess.run(["sudo", "-n", NET_HELPER, "down", str(slot)], capture_output=True)
        subprocess.run(["sudo", "-n", NET_HELPER, "up", str(slot)], check=True)
        gw = ModelGateway(GatewayConfig("api.anthropic.com", {"asmh-isolation-probe-model": Price(1.0, 5.0)}, 0.0001,
                                        lambda: canary), transport=_no_upstream)
        srv = gw.serve(net.host_ip, GATEWAY_PORT)
    t0 = time.monotonic()
    try:
        with open(out / "console.log", "w") as con:
            try:
                r = subprocess.run([str(fc), "--no-api", "--config-file", str(out / "vm-config.json"),
                                    "--level", "Warning"], stdout=con, stderr=subprocess.STDOUT, timeout=timeout_s)
                vm_exit, timed_out = r.returncode, False
            except subprocess.TimeoutExpired:
                vm_exit, timed_out = None, True
    finally:
        if srv is not None:
            srv.shutdown()
            subprocess.run(["sudo", "-n", NET_HELPER, "down", str(slot)], capture_output=True)
    secs = round(time.monotonic() - t0, 1)
    probe_out = _debugfs_cat(ws, "/.asmh/out/stdout").strip()
    job_exit = _debugfs_cat(ws, "/.asmh/out/exit_code").strip()
    try:
        probe = json.loads(probe_out.splitlines()[-1]) if probe_out else None
    except json.JSONDecodeError:
        probe = None
    want = "REHEARSAL" if net is None else "PASS"
    ok = (not timed_out and probe is not None and probe.get("verdict") == want and not probe.get("failed"))
    leaked = canary in (out / "console.log").read_text(errors="replace") or canary in probe_out
    ok = ok and not leaked
    report = {
        "verdict": ("MICROVM_NO_NETWORK" if net is None else "MICROVM_GATEWAY_ONLY") if ok else "FAIL",
        "satisfies_s0_3_7": False,
        "note": ("boot + in-guest probes with no network interface; gateway path not exercised" if net is None else
                 "in-guest probes with the only route to the model gateway (no upstream, no model spend); "
                 "a real trial through the gateway is still needed for S0.3.7"),
        "environment_digest": env.digest(),
        "network": None if net is None else {"tap": net.tap, "subnet": net.subnet, "gateway_port": GATEWAY_PORT},
        "gateway_records": None if gw is None else [
            {"path": r.path, "status": r.status, "refused": r.refused} for r in gw.records],
        "canary_leaked": leaked,
        "artefacts": {"firecracker": f"sha256:{FC_BINARY_SHA256}", "kernel": f"sha256:{PINS['vmlinux'][1]}",
                      "rootfs": file_sha256(str(rootfs))},
        "vm": {"exit": vm_exit, "timed_out": timed_out, "seconds": secs, "boot_args": BOOT_ARGS_BASE},
        "job_exit_code": job_exit, "probe": probe,
        "probe_stderr": _debugfs_cat(ws, "/.asmh/out/stderr")[-2000:],
    }
    (out / "report.json").write_text(json.dumps(report, indent=1, sort_keys=True))
    print(json.dumps(report, indent=1, sort_keys=True))
    return 0 if ok else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch")
    f.add_argument("dir", type=Path)
    b = sub.add_parser("boot")
    b.add_argument("--artefacts", type=Path, required=True)
    b.add_argument("--rootfs", type=Path, required=True)
    b.add_argument("--out", type=Path, required=True)
    b.add_argument("--timeout", type=int, default=300)
    b.add_argument("--net-slot", type=int, choices=range(64), metavar="0..63",
                   help="give the VM one tap to the model gateway (needs the root helper)")
    a = ap.parse_args(argv)
    if a.cmd == "fetch":
        return fetch(a.dir)
    return boot(a.artefacts, a.rootfs, a.out, a.timeout, a.net_slot)


if __name__ == "__main__":
    sys.exit(main())
