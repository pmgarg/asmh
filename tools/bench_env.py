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
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from asmh.core.api import PolicyDenied, ValidationError, bounded  # noqa: E402
from asmh.evals import execution_identity as EI  # noqa: E402
from asmh.security.drive_tree import NoFolder, dump_tree  # noqa: E402
from asmh.security.gateway import GatewayConfig, ModelGateway, Price  # noqa: E402
from asmh.security.model_routes import ModelRoute, RoutedGateway, RunRequirements, load_ledger  # noqa: E402
from asmh.security.reservation_rules import BENCHMARK, evaluate  # noqa: E402
from asmh.security.secrets import DEFAULT_KEY_FILE, file_secret, read_secret_file  # noqa: E402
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


def net_down(slot: int) -> None:
    subprocess.run(["sudo", "-n", NET_HELPER, "down", str(slot)], capture_output=True)


def net_up(slot: int) -> None:
    """A fresh tap and firewall table for this slot. What sudo or the helper says is the error: a user without the sudoers line and a
    tap that somebody holds look the same by their exit status."""
    net_down(slot)
    r = subprocess.run(["sudo", "-n", NET_HELPER, "up", str(slot)], capture_output=True, text=True, errors="replace")
    if r.returncode:
        raise RuntimeError(f"the network helper {NET_HELPER} did not set up slot {slot}: {(r.stderr or r.stdout).strip()[-500:] or f'exit {r.returncode}'}")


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
    fc = d / "firecracker"
    # Several runners of one user share this folder, and another job may be running the binary right now: writing
    # over a running program fails (ETXTBSY). Keep a binary that already matches the pin; otherwise extract to a
    # private file, check it, and swap it in with one rename (a running copy keeps its old inode).
    if not (fc.exists() and _sha(fc) == FC_BINARY_SHA256):
        fd, tmp_name = tempfile.mkstemp(dir=d, prefix=".firecracker-")
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as f, tarfile.open(d / "firecracker.tgz") as t:
                src = t.extractfile(member)
                if src is None:
                    print(f"FAIL: {member} missing from release", file=sys.stderr)
                    return 1
                shutil.copyfileobj(src, f)
            os.chmod(tmp, 0o755)
            if _sha(tmp) != FC_BINARY_SHA256:
                print("FAIL: firecracker binary does not match the release SHA256SUMS", file=sys.stderr)
                return 1
            os.replace(tmp, fc)
        finally:
            tmp.unlink(missing_ok=True)
    print(f"ok firecracker sha256:{FC_BINARY_SHA256}")
    return 0


def _debugfs_cat(image: Path, path: str) -> str:
    """The text of a file on the drive, "" when there is none. debugfs exits 0 whatever happened (P0A-03): anything else it says means
    that the text may be a part of the file, which must not pass for the whole (the search for the provider key reads it). A file of holes
    costs the guest nothing and claims any size, so more than ``bounded.MAX_OUTPUT`` is refused, not read (FR-16-2)."""
    r = bounded.run(["debugfs", "-R", f"cat {path}", str(image)], timeout=600)
    if isinstance(r, bounded.Flooded):
        raise ValidationError(f"{path} of the drive {Path(image).name} is longer than {bounded.MAX_OUTPUT >> 20} MB: not read")
    said = [ln for ln in r.stderr.decode(errors="replace").splitlines() if ln.strip() and not re.match(r"debugfs \d", ln) and "File not found" not in ln]
    if said or r.returncode:
        raise ValidationError(f"{path} of the drive {Path(image).name} could not be read: {'; '.join(said)[:300] or r.returncode}")
    return r.stdout.decode(errors="replace")


def boot(artefacts: Path, rootfs: Path, out: Path, timeout_s: int = 300, slot: int | None = None) -> int:
    """slot None: no network interface (stage 1). slot N: tap asmh-tN via the root helper, the model gateway on
    172.31.N.1:18080 with a canary credential and no upstream, and the probe's gateway checks (stage 2)."""
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").unlink(missing_ok=True)        # DEC28-10: an older run's verdict never stands for this one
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
        net_up(slot)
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
            net_down(slot)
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


# ------------------------------------------------------------------ paid benchmark steps: reservation-bound gateway
# Cold review 2 N2-05: every paid step of kvm-bench-env.yml (this tool's `trial`, tools/pipeline_baseline.py
# calibrate/run) spends only under ONE open BENCHMARK reservation of the authoritative ledger: the governance ref's
# copy the workflow fetched (ASMH_MODEL_LEDGER) and the dispatch's reservation id (ASMH_LEDGER_RUN). The step checks
# the reservation for its whole budget before anything starts (`benchmark_reservation`), and B's RoutedGateway re-checks
# it before every call and claims it for this process (runtime single use). At most MAX_RUN_USD (USD 10) per run.
MAX_RUN_USD = BENCHMARK.max_run_usd
LEDGER_ENV, RESERVATION_ENV = "ASMH_MODEL_LEDGER", "ASMH_LEDGER_RUN"
# the benchmark sends the task's code, specification and tests; it declares no provider terms (any residency, training
# and retention): the binding here is the spend reservation, not the data-class route
_BENCH_CLASSES = frozenset({"SOURCE_CODE", "SPEC", "TEST_DATA", "PROMPT_TRACE"})
_BENCH_REQUIREMENTS = RunRequirements(_BENCH_CLASSES, require_no_training=False, max_retention_days=36500)


def benchmark_reservation(budget_usd: float) -> tuple[str, Path]:
    """The dispatch's benchmark reservation and authoritative ledger file, checked for the step's whole budget by the
    one rule set (reservation_rules.evaluate, purpose BENCHMARK). SystemExit with the refusal otherwise: nothing runs,
    nothing is spent."""
    ledger, run = os.environ.get(LEDGER_ENV, ""), os.environ.get(RESERVATION_ENV, "")
    if not ledger or not run:
        raise SystemExit(f"refused: a paid benchmark step needs {LEDGER_ENV} (the governance ref's ledger copy) and "
                         f"{RESERVATION_ENV} (the dispatch's OPEN benchmark reservation); nothing was spent")
    try:
        d = load_ledger(ledger)
    except PolicyDenied as e:
        raise SystemExit(f"refused: {e}") from e
    v = evaluate(d, run, budget_usd, BENCHMARK)
    if not v.ok:
        raise SystemExit(f"refused: [{v.code}] {v.reason}")
    return run, Path(ledger)


def require_paid_identity() -> tuple[dict, dict]:
    """Cold review 1 C1-02 (CP21-04 for the benchmark tools): the paid benchmark steps (`trial`; pipeline_baseline
    calibrate|run) run only in a process with a trustworthy execution identity: this checkout clean and immutable,
    the interpreter and its environment loading nothing outside it (asmh.evals.execution_identity.require_trusted);
    then every later import's bytecode goes to a fresh private cache. Called before any key is read or anything paid
    is composed; SystemExit with the reasons otherwise (nothing read, nothing spent)."""
    try:
        identity = EI.require_trusted(ROOT)
    except EI.ExecutionIdentityError as exc:
        raise SystemExit(f"refused: {exc}; nothing was read or spent") from None
    EI.isolate_bytecode()
    return identity


def require_replay_gate(reservation: str | None = None) -> dict:
    """Checkpoint 22 FEVALS-05 (owner 2026-12-18): a paid benchmark step (`trial`; pipeline_baseline calibrate|run)
    starts only after a fresh passing $0 replay of the current checks of this commit in this dispatch
    (tools/replay_checks.py; asmh.evals.replay_gate.require_gate_pass). SystemExit otherwise: nothing is spent.
    Checkpoint 23 CP23-06: bound to `reservation`, the benchmark reservation this step spends (and its generation),
    this run attempt and the current governance, all recomputed by require_gate_pass."""
    from asmh.evals.replay_gate import ReplayGateError, require_gate_pass
    try:
        return require_gate_pass(repo=ROOT, reservation=reservation)
    except ReplayGateError as exc:
        raise SystemExit(str(exc)) from None


def require_owner_signatures(tool: str, reservation: str, *, budget_usd: float, model: str, settings: dict | None = None) -> dict:
    """V-VA-04 (owner decisions 4 and 21): a paid step runs only under the owner's own signatures of the evaluation protocol and of the data
    it sends, both for exactly this run (tests/dev/owner_paid_tool.py). SystemExit otherwise: nothing is spent."""
    from tests.dev.owner_paid_tool import OwnerProtocolRefused, require_owner
    try:
        return require_owner(tool, reservation, budget_usd=budget_usd, model=model, settings=settings)
    except OwnerProtocolRefused as exc:
        raise SystemExit(f"refused: {exc}; nothing was spent") from None


def benchmark_gateway(cfg: GatewayConfig, reservation: str, ledger_path: Path, transport=None,
                      route_name: str = "provider") -> RoutedGateway:
    """B's RoutedGateway for one paid benchmark gateway (budget cfg.budget_usd, at most the reservation): before every
    call the reservation is re-read from `ledger_path` under the BENCHMARK purpose and claimed for this process.
    Cold review 1 C1-02: never composed in a process that has not passed the execution identity check
    (`require_paid_identity`; asmh.evals.execution_identity.verified_identity), whichever entry point drives it.
    Checkpoint 24 review CP23-06: nor without a current replay gate pass bound to `reservation` (require_replay_gate)."""
    if EI.verified_identity() is None:
        raise SystemExit("refused: this process never passed the execution identity check (require_paid_identity, "
                         "CP21-04): no paid benchmark gateway is composed; nothing was spent")
    # checkpoint 24 review, CP23-06 residual: the replay gate at the composition itself (not only at `trial` and
    # pipeline_baseline's main), bound to the reservation this gateway spends; B's RoutedGateway re-checks it
    require_replay_gate(reservation)
    if not 0 < cfg.budget_usd <= MAX_RUN_USD:
        raise SystemExit(f"refused: a benchmark gateway budget must be in (0, {MAX_RUN_USD}]")
    route = ModelRoute(route_name, cfg, _BENCH_CLASSES, "UNDECLARED", False, 36500)
    return RoutedGateway(reservation, _BENCH_REQUIREMENTS, (route,), {},
                         {} if transport is None else {route_name: transport},
                         ledger_path=ledger_path, reservation_purpose=BENCHMARK)


# ------------------------------------------------------------------ stage 3: one real agent trial through the gateway
TRIAL_MODEL = "claude-haiku-5-5"
# Worst-case rates (USD per million tokens) for the reservation: Haiku 5.5's rates for prompts over 100K tokens,
# the dearer tier, so a reservation can never under-count (checked against the published price table 2026-12-11).
TRIAL_PRICE = Price(0.10, 0.50, 0.50, 2.50, 100_000)   # Claude Haiku 5.5, long-prompt tier above 100K
SMOKE_TASK = {
    "task/calc.py": (
        "def median(xs):\n"
        "    \"\"\"Median of a non-empty list of numbers.\"\"\"\n"
        "    s = sorted(xs)\n"
        "    return s[len(s) // 2]\n", 0o644),
    "task/test_calc.py": (
        "import unittest\n\nfrom calc import median\n\n\n"
        "class T(unittest.TestCase):\n"
        "    def test_odd(self):\n        self.assertEqual(median([3, 1, 2]), 2)\n\n"
        "    def test_even(self):\n        self.assertEqual(median([4, 1, 3, 2]), 2.5)\n\n"
        "    def test_unsorted_floats(self):\n        self.assertEqual(median([0.5, -1.0]), -0.25)\n\n\n"
        "if __name__ == \"__main__\":\n    unittest.main()\n", 0o644),
    ".asmh/prompt": ("The tests in test_calc.py fail. Fix calc.py so that `python3 test_calc.py` passes. "
                     "Do not modify test_calc.py.\n", 0o644),
}
TRIAL_JOB = """#!/bin/sh
set -u
export HOME=/tmp/home
mkdir -p "$HOME"
cd /workspace/task
pi --provider asmh-gateway --model {model} --no-session -p "$(cat /workspace/.asmh/prompt)" \\
  < /dev/null > /workspace/.asmh/out/agent.log 2>&1
echo "agent_exit=$?"
sha256sum test_calc.py
python3 test_calc.py > /workspace/.asmh/out/grade.log 2>&1
echo "grade_exit=$?"
"""


def _pi_models(host_ip: str, model: str) -> str:
    return json.dumps({"providers": {"asmh-gateway": {
        "baseUrl": f"http://{host_ip}:{GATEWAY_PORT}", "api": "anthropic-messages",
        "apiKey": "gateway-injects-the-credential",                 # the guest holds no key; the gateway adds it
        "models": [{"id": model, "contextWindow": 200000, "maxTokens": 8192}]}}}, indent=1)


def trial(artefacts: Path, rootfs: Path, out: Path, slot: int, budget_usd: float, key_file: str,
          timeout_s: int = 900) -> int:
    """One real agent trial (Pi, pinned in the rootfs) on a tiny synthetic task, through the gateway to the
    provider. Spends real money, capped by `budget_usd` (the gateway reserves the worst case before every call), only
    under the dispatch's open benchmark reservation (`benchmark_reservation`, checked again before every call)."""
    reservation, ledger_path = benchmark_reservation(budget_usd)
    require_paid_identity()                              # C1-02: before the artefacts, the key or the gateway
    require_replay_gate(reservation)                     # FEVALS-05 / CP23-06: the $0 replay passed for this commit,
    #                                                      run attempt, reservation and the current governance
    require_owner_signatures("bench_env", reservation, budget_usd=budget_usd, model=TRIAL_MODEL)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").unlink(missing_ok=True)        # DEC28-10: an older run's verdict never stands for this one
    fc, kernel = artefacts / "firecracker", artefacts / "vmlinux"
    for p, want in ((fc, FC_BINARY_SHA256), (kernel, PINS["vmlinux"][1])):
        if _sha(p) != want:
            print(f"FAIL: {p} is not the pinned artefact", file=sys.stderr)
            return 1
    secret = file_secret(key_file)                       # refuses a key file that is not private; never printed
    net = TrialNetwork(f"asmh-t{slot}", f"172.31.{slot}.0/30", GATEWAY_PORT)
    files = dict(SMOKE_TASK)
    files[".asmh/job"] = (TRIAL_JOB.format(model=TRIAL_MODEL), 0o755)
    files[".asmh/env"] = ("PI_CODING_AGENT_DIR=/workspace/.pi\n", 0o644)
    files[".asmh/timeout"] = (f"{max(60, timeout_s - 60)}\n", 0o644)
    files[".pi/models.json"] = (_pi_models(net.host_ip, TRIAL_MODEL), 0o644)
    test_sha = hashlib.sha256(SMOKE_TASK["task/test_calc.py"][0].encode()).hexdigest()
    with tempfile.TemporaryDirectory() as td:
        seed = Path(td) / "ws"
        for rel, (body, mode) in files.items():
            (seed / rel).parent.mkdir(parents=True, exist_ok=True)
            (seed / rel).write_text(body)
            os.chmod(seed / rel, mode)
        (seed / ".asmh" / "out").mkdir(parents=True, exist_ok=True)
        ws = out / "workspace.ext4"
        ws.unlink(missing_ok=True)
        subprocess.run(["mkfs.ext4", "-q", "-F", "-d", str(seed), str(ws), "1G"], check=True)
    env = BenchmarkEnvironment(firecracker_sha256=f"sha256:{FC_BINARY_SHA256}",
                               kernel_sha256=f"sha256:{PINS['vmlinux'][1]}", rootfs_sha256=file_sha256(str(rootfs)),
                               vcpu=2, mem_mib=2048, workspace_gib=1, wall_clock_s=max(60, timeout_s))
    cfg = firecracker_config(env, str(kernel), str(rootfs), str(ws), net)
    problems = check_firecracker_config(cfg)
    if problems:
        print(f"FAIL: generated VM config: {problems}", file=sys.stderr)
        return 1
    (out / "vm-config.json").write_text(json.dumps(cfg, indent=1))
    gw = benchmark_gateway(GatewayConfig("api.anthropic.com", {TRIAL_MODEL: TRIAL_PRICE}, budget_usd, secret,
                                         usage_log=str(out / "usage.jsonl")), reservation, ledger_path)
    net_up(slot)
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
        srv.shutdown()
        net_down(slot)
    secs = round(time.monotonic() - t0, 1)
    job_out = _debugfs_cat(ws, "/.asmh/out/stdout")
    agent_log = _debugfs_cat(ws, "/.asmh/out/agent.log")
    grade_log = _debugfs_cat(ws, "/.asmh/out/grade.log")
    calc = _debugfs_cat(ws, "/task/calc.py")
    real_key = read_secret_file(key_file)
    texts = (job_out, agent_log, grade_log, calc, (out / "console.log").read_text(errors="replace"))
    key_leaked = any(real_key in t for t in texts)
    del real_key
    kv = dict(ln.split("=", 1) for ln in job_out.splitlines() if "=" in ln and " " not in ln)
    test_unchanged = test_sha in job_out
    graded_pass = kv.get("grade_exit") == "0" and test_unchanged
    calls = [r for r in gw.records if r.status != 403]
    upstream_ok = any(r.status == 200 and r.usage_reported for r in calls)
    charged = round(sum(r.charged_usd for r in gw.records), 6)
    ok = not timed_out and not key_leaked and upstream_ok
    report = {
        "verdict": ("TRIAL_COMPLETED" if ok else "FAIL"),
        "task_outcome": "PASSED" if graded_pass else "FAILED",
        "satisfies_s0_3_7": False,
        "note": "one Pi trial on a synthetic smoke task through the gateway to the provider; grading ran in the "
                "same VM after the agent (smoke only, not a benchmark result)",
        "environment_digest": env.digest(), "model": TRIAL_MODEL, "budget_usd": budget_usd,
        "spend": {"charged_usd": charged, "calls": len(gw.records),
                  "upstream_200_with_usage": sum(1 for r in calls if r.status == 200 and r.usage_reported),
                  "refused": [r.refused for r in gw.records if r.refused][:10]},
        "key_leaked_to_guest": key_leaked, "test_file_unchanged": test_unchanged,
        "agent_exit": kv.get("agent_exit"), "grade_exit": kv.get("grade_exit"),
        "vm": {"exit": vm_exit, "timed_out": timed_out, "seconds": secs},
        "calc_py_after": calc[-1500:], "agent_log_tail": agent_log[-1500:], "grade_log_tail": grade_log[-800:],
    }
    (out / "report.json").write_text(json.dumps(report, indent=1, sort_keys=True))
    print(json.dumps(report, indent=1, sort_keys=True))
    return 0 if ok else 1


_ROOTFS_DIGESTS: dict = {}
_ROOTFS_LOCK = threading.Lock()


def _rootfs_digest(rootfs: Path) -> str:
    """The read-only root image's digest, hashed once per (path, size, mtime) instead of per VM session (1.2 GB;
    the image is attached read-only, so the guest cannot change it)."""
    st = os.stat(rootfs)
    key = (str(rootfs), st.st_size, st.st_mtime_ns)
    with _ROOTFS_LOCK:
        if key not in _ROOTFS_DIGESTS:
            _ROOTFS_DIGESTS[key] = file_sha256(str(rootfs))
        return _ROOTFS_DIGESTS[key]


def session_environment(rootfs: Path) -> BenchmarkEnvironment:
    """The benchmark environment of every agent VM session (its digest is pre-registered in the comparison spec)."""
    return BenchmarkEnvironment(firecracker_sha256=f"sha256:{FC_BINARY_SHA256}",
                                kernel_sha256=f"sha256:{PINS['vmlinux'][1]}", rootfs_sha256=_rootfs_digest(rootfs),
                                vcpu=2, mem_mib=2048, workspace_gib=2, wall_clock_s=3600)


def agent_vm_session(artefacts: Path, rootfs: Path, out: Path, slot: int, seed: Path, gateway: ModelGateway,
                     timeout_s: int, workspace_size: str = "2G") -> dict:
    """Run ONE microVM whose only route is `gateway` (served on the slot's host address for the session), with the
    workspace drive built from directory `seed`. Returns {"workspace": ext4 path, "vm": {...}, "environment_digest"}.
    The caller reads results from the workspace image (debugfs) after the VM has exited."""
    out.mkdir(parents=True, exist_ok=True)
    fc, kernel = artefacts / "firecracker", artefacts / "vmlinux"
    for p, want in ((fc, FC_BINARY_SHA256), (kernel, PINS["vmlinux"][1])):
        if _sha(p) != want:
            raise RuntimeError(f"{p} is not the pinned artefact")
    net = TrialNetwork(f"asmh-t{slot}", f"172.31.{slot}.0/30", GATEWAY_PORT)
    ws = out / "workspace.ext4"
    ws.unlink(missing_ok=True)
    subprocess.run(["mkfs.ext4", "-q", "-F", "-d", str(seed), str(ws), workspace_size], check=True)
    env = session_environment(rootfs)
    cfg = firecracker_config(env, str(kernel), str(rootfs), str(ws), net)
    problems = check_firecracker_config(cfg)
    if problems:
        raise RuntimeError(f"generated VM config: {problems}")
    (out / "vm-config.json").write_text(json.dumps(cfg, indent=1))
    net_up(slot)
    srv = gateway.serve(net.host_ip, GATEWAY_PORT)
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
        srv.shutdown()
        srv.server_close()
        net_down(slot)
    return {"workspace": ws, "environment_digest": env.digest(), "host_ip": net.host_ip,
            "vm": {"exit": vm_exit, "timed_out": timed_out, "seconds": round(time.monotonic() - t0, 1)}}


def take_tree(image: Path, src: str, dest: Path) -> bool:
    """The folder `src` of a finished VM's drive as the new folder `dest`: complete or an error (P0A-03, drive_tree.py), never a part of
    it. False when the drive holds no such folder: the agent removed it or put something else in its place.

    The agent's files keep who may read them, seen from the agent: what it could read itself, the grader's user can; what it had
    closed even to itself only the controller can, so that one such file cannot stop a run (P0A-01)."""
    if dest.exists():
        shutil.rmtree(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        was = dump_tree(image, src, dest)
    except NoFolder:
        return False
    def open_up(p: Path) -> None:
        mode = p.lstat().st_mode
        if not stat.S_ISLNK(mode):
            mine = was.get(b"" if p == dest else os.fsencode(p.relative_to(dest)), stat.S_IMODE(mode))
            p.chmod(mine | (mine & 0o500) >> 3 | (mine & 0o500) >> 6 | (0o700 if stat.S_ISDIR(mode) else 0o600))
    open_up(dest)
    for at, folders, files in os.walk(dest):                 # topdown: a folder is opened before it is walked
        for name in folders + files:
            open_up(Path(at) / name)
    return True


def check_key(key_file: str) -> int:
    """Free check of the gateway key on this host: file is private, and the provider accepts it on GET /v1/models
    (no tokens, no spend). Prints only the outcome, never the key."""
    import http.client
    import ssl
    require_paid_identity()          # cold review 1 C1-02: no process outside the identity ever reads the key
    try:
        file_secret(key_file)
    except Exception as e:                                       # noqa: BLE001 - messages never contain the key
        print(json.dumps({"key_file": "REFUSED", "reason": str(e)}))
        return 1
    c = http.client.HTTPSConnection("api.anthropic.com", 443, timeout=30, context=ssl.create_default_context())
    try:
        c.request("GET", "/v1/models?limit=1", headers={"x-api-key": read_secret_file(key_file),
                                                        "anthropic-version": "2023-06-01"})
        status = c.getresponse().status
    finally:
        c.close()
    ok = status == 200
    print(json.dumps({"key_file": "PRIVATE", "provider_accepts_key": ok, "http_status": status}))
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
    t = sub.add_parser("trial", help="one REAL agent trial through the gateway (spends money, capped)")
    t.add_argument("--artefacts", type=Path, required=True)
    t.add_argument("--rootfs", type=Path, required=True)
    t.add_argument("--out", type=Path, required=True)
    t.add_argument("--net-slot", type=int, choices=range(64), metavar="0..63", required=True)
    t.add_argument("--budget-usd", type=float, required=True,
                   help=f"at most {MAX_RUN_USD}; needs {LEDGER_ENV} and {RESERVATION_ENV} (open benchmark reservation)")
    t.add_argument("--key-file", default=DEFAULT_KEY_FILE, help="private key file on this host (never the key)")
    t.add_argument("--timeout", type=int, default=900)
    k = sub.add_parser("check-key", help="free check that the gateway key file is private and accepted")
    k.add_argument("--key-file", default=DEFAULT_KEY_FILE)
    a = ap.parse_args(argv)
    if a.cmd == "check-key":
        return check_key(a.key_file)
    if a.cmd == "trial":
        if not 0 < a.budget_usd <= MAX_RUN_USD:
            ap.error(f"--budget-usd must be in (0, {MAX_RUN_USD:g}] (per-run maximum of a benchmark reservation)")
        return trial(a.artefacts, a.rootfs, a.out, a.net_slot, a.budget_usd, a.key_file, a.timeout)
    if a.cmd == "fetch":
        return fetch(a.dir)
    return boot(a.artefacts, a.rootfs, a.out, a.timeout, a.net_slot)


if __name__ == "__main__":
    sys.exit(main())
