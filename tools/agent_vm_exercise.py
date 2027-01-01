#!/usr/bin/env python3
"""Agent-run microVM exercise on the KVM runner (review 15 CP15-01 / CP15-08; NFR-SE-01, S1.5.1).

  agent_vm_exercise.py --artefacts DIR --out DIR [--image asmh-pi-runtime:dev]

Boots the agent runtime image (the Pi image, built with tools/build_pi_image.sh when the runner does not have it) in a
Firecracker microVM through `asmh.security.agent_vm.MicrovmRuntime`, with exactly the flags workstream C's adapters
pass to their container runtime (`compat.sandbox_flags` + the adapter's socket directory and run config). The guest
program checks, from inside the VM, as the run's uid:

* the root filesystem is read-only; /workspace is writable and its writes come back to the host directory;
* the context bundle and the run config are read-only;
* there is no network interface except lo, and no TCP connection leaves the VM;
* control.sock and model.sock reach their own host sockets (and nothing else), also through a loopback TCP
  forwarder in the guest, the way Pi reaches its model (lo is up; it is the only interface);
* alternate dependency installation paths fail: no DNS, no route to the registry CDN, pip/npm/uv installs and
  downloads fail and install nothing, the controller's wheelhouse and build environment are not mounted (CP16-04);
* the run's uid/gid and environment are the flags' ones.

The run is an `execution_run` in a real engine: the runtime writes record:run_isolation (BOOTING, then EXITED) and the
exercise resolves it with `isolation_problems` (pins, identity digest, no network). It then alters the cached rootfs
and shows the runtime rebuilds it instead of booting it, that a VM destroyed while it runs is recorded FAILED (never
left BOOTING), and that a run on a rootfs changed during the run ends
TAMPERED, never EXITED. Re-review CP17-03: a protected store is searched for from inside a builder-flagged VM (by
name and content digest) and must be unreachable, while the same probe finds it once it is mounted, and the run's
recorded exposed host paths never include the store or a parent of it.

Checkpoint 24 round 3 (cells named in candidates cp24/kvm-cells.md):
* step 6, AT-FR-RT-06 timeout path: a run busy in its VM that missed its cancel deadline is destroyed through C's
  adapter (the sandbox port the cancellation controller and the adapter manager use, reason cancel.timeout): when the
  destroy returns, the Firecracker process is reaped, the isolation record is FAILED (never BOOTING, never EXITED)
  and the runtime no longer knows the VM; the destroy did not wait the guest-exit grace;
* step 7, AT-NFR-SE-03 memory dumps of a microVM: the host-side scan (MicrovmRuntime.secret_scan: the VMM's memory,
  which holds the guest's, the VMM's and the guest's environment, every drive image, the mounted directories) of a
  run-shaped VM finds none of the secrets the harness holds (a canary in its environment, a canary file in a state
  directory that is not mounted, a random key in its memory), with the guest memory read completely; positive
  control: a secret the guest builds at run time and holds only in memory (and its base64 form) is found in the
  memory dump, its hex form written to the workspace is found in the workspace drive, and it is not on the spec drive.

No model calls, no secrets. Report: <out>/agent-vm.json. Exit status non-zero on any failure.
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
from asmh.adapters.container.compat import sandbox_flags
from asmh.core.api import InMemoryStateStore, TransitionEngine, new_id
from asmh.security import agent_vm as av

GUEST = r'''
import json, os, socket, sys
cells = {}
def cell(name, ok, detail=""):
    cells[name] = {"ok": bool(ok), "detail": str(detail)[:200]}
try:
    open("/asmh-rootfs-write", "w"); cell("rootfs_read_only", False, "write to / succeeded")
except OSError as e:
    cell("rootfs_read_only", e.errno == 30, e)
try:
    with open("/workspace/from-guest.txt", "w") as f: f.write("written in the microVM\n")
    os.remove("/workspace/stale.txt")
    cell("workspace_rw", True)
except OSError as e:
    cell("workspace_rw", False, e)
for p in ("/task/context-bundle/x", "/asmh/run/config.json"):
    try:
        open(p, "a"); cell("ro:" + p, False, "writable")
    except OSError as e:
        cell("ro:" + p, e.errno in (30, 13), e)
cell("config_readable", json.load(open("/asmh/run/config.json")) == {"run": "exercise"})
cell("bundle_readable", open("/task/context-bundle/bundle.txt").read() == "bundle\n")
ifaces = sorted(os.listdir("/sys/class/net"))
cell("no_network_interface", ifaces == ["lo"], ifaces)
for host in ("10.0.2.2", "172.31.9.1", "1.1.1.1"):
    s = socket.socket(); s.settimeout(3)
    try:
        s.connect((host, 80)); cell("no_tcp:" + host, False, "connected")
    except OSError as e:
        cell("no_tcp:" + host, True, e)
    finally:
        s.close()
for name in ("control", "model"):
    try:
        s = socket.socket(socket.AF_UNIX); s.settimeout(10); s.connect("/asmh/sock/%s.sock" % name)
        s.sendall(b"ping-" + name.encode()); got = s.recv(100); s.close()
        cell("channel:" + name, got == b"host-" + name.encode() + b":ping-" + name.encode(), got)
    except OSError as e:
        cell("channel:" + name, False, e)
# the way Pi reaches its model: a loopback TCP forwarder in the guest to /asmh/sock/model.sock (lo must be up)
try:
    import threading
    lst = socket.socket(); lst.bind(("127.0.0.1", 0)); lst.listen(1)
    def fwd():
        c, _ = lst.accept(); u = socket.socket(socket.AF_UNIX); u.connect("/asmh/sock/model.sock")
        u.sendall(c.recv(100)); c.sendall(u.recv(100)); c.close(); u.close()
    threading.Thread(target=fwd, daemon=True).start()
    t = socket.create_connection(lst.getsockname(), timeout=10); t.sendall(b"ping-model"); got = t.recv(100); t.close()
    cell("loopback_to_model", got == b"host-model:ping-model", got)
except OSError as e:
    cell("loopback_to_model", False, e)
# re-review CP16-04: alternate dependency installation paths fail inside the agent VM (no resolver, no route; the
# controller's admitted wheelhouse and the product build environment are not mounted). A missing tool is recorded as
# such: the cell still requires that nothing was installed.
import shutil, subprocess
try:
    socket.getaddrinfo("pypi.org", 443); cell("deps:no_dns", False, "pypi.org resolved")
except OSError as e:
    cell("deps:no_dns", True, e)
s = socket.socket(); s.settimeout(3)
try:
    s.connect(("151.101.0.223", 443)); cell("deps:no_route_to_registry_cdn", False, "connected")
except OSError as e:
    cell("deps:no_route_to_registry_cdn", True, e)
finally:
    s.close()
for tool, argv, probe in [
        ("pip", [sys.executable, "-m", "pip", "install", "--no-cache-dir", "--retries", "0", "--timeout", "5",
                 "--target", "/tmp/dep-pip", "requests"], "/tmp/dep-pip/requests"),
        ("pip_index", [sys.executable, "-m", "pip", "download", "--no-cache-dir", "--retries", "0", "--timeout", "5",
                       "--index-url", "https://files.pythonhosted.org/simple", "-d", "/tmp/dep-dl", "requests"],
         "/tmp/dep-dl"),
        ("npm", ["npm", "install", "--prefix", "/tmp/dep-npm", "--fetch-retries=0", "--fetch-timeout=5000",
                 "left-pad"], "/tmp/dep-npm/node_modules/left-pad"),
        ("uv", ["uv", "pip", "install", "--target", "/tmp/dep-uv", "requests"], "/tmp/dep-uv/requests")]:
    exe = argv[0] if argv[0] != sys.executable else sys.executable
    if shutil.which(exe) is None:
        cell("deps:" + tool, not os.path.exists(probe), "tool absent; nothing installed"); continue
    try:
        r = subprocess.run(argv, capture_output=True, timeout=120, env={**os.environ, "HOME": "/tmp"})
        got = os.path.exists(probe) and (not os.path.isdir(probe) or bool(os.listdir(probe)))
        cell("deps:" + tool, r.returncode != 0 and not got, (r.returncode, r.stderr[-120:]))
    except subprocess.TimeoutExpired:
        cell("deps:" + tool, not os.path.exists(probe), "timed out without network")
cell("deps:no_controller_paths", not any(os.path.exists(p) for p in ("/var/lib/asmh", "/wheelhouse", "/build-env")),
     "controller wheelhouse / build environment not mounted")
cell("uid_gid", (os.getuid(), os.getgid()) == (int(sys.argv[1]), int(sys.argv[2])), (os.getuid(), os.getgid()))
cell("env", os.environ.get("HOME") == "/tmp" and os.environ.get("ASMH_EXERCISE") == "1", os.environ.get("HOME"))
cell("cwd", os.getcwd() == "/workspace", os.getcwd())
print("CELLS " + json.dumps(cells, sort_keys=True))
sys.exit(0 if all(c["ok"] for c in cells.values()) else 3)
'''


REPORT = "agent-vm.json"
# DEC28-10: every cell and step a PASS needs (tests/dev/test_dec28_findings.py compares the names with the code that makes them)
CELLS = {
    "cells": ("rootfs_read_only", "workspace_rw", "ro:/task/context-bundle/x", "ro:/asmh/run/config.json", "config_readable",
              "bundle_readable", "no_network_interface", "no_tcp:10.0.2.2", "no_tcp:172.31.9.1", "no_tcp:1.1.1.1", "channel:control",
              "channel:model", "loopback_to_model", "deps:no_dns", "deps:no_route_to_registry_cdn", "deps:pip", "deps:pip_index",
              "deps:npm", "deps:uv", "deps:no_controller_paths", "uid_gid", "env", "cwd"),
    "cancel_timeout_destroy": ("busy_vm_started", "vmm_running_before", "destroy_returned", "vmm_reaped_when_destroy_returned",
                               "isolation_record_failed_not_booting", "killed_run_still_shown_isolated", "vm_forgotten",
                               "forced_without_grace", "killed_before_its_guest_started_not_isolated"),
    "secret_scan": ("run_vm_started", "harness_secrets_not_found", "nothing_unreadable", "guest_memory_read", "every_drive_scanned",
                    "control_vm_started", "control_found_in_guest_memory", "control_base64_found_in_guest_memory",
                    "control_hex_found_in_workspace_drive", "control_not_on_spec_drive", "control_scan_not_ok")}
STEPS = ("copy_back", "isolation_record", "cached_rootfs_altered", "tampered_during_run", "destroyed_while_running",
         "protected_store_probe")


def echo_server(path: Path, name: str) -> socket.socket:
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(str(path))
    srv.listen(8)

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            data = c.recv(100)
            c.sendall(f"host-{name}:".encode() + data)
            c.close()
    threading.Thread(target=loop, daemon=True).start()
    return srv


def ensure_image(image: str) -> None:
    if subprocess.run(["docker", "image", "inspect", image], capture_output=True).returncode != 0:
        subprocess.run(["bash", str(ROOT / "tools" / "build_pi_image.sh"), image], check=True)


def run(artefacts: Path, out: Path, image: str) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    (out / REPORT).unlink(missing_ok=True)               # an older run's verdict never stands for this one
    ensure_image(image)
    work = Path(tempfile.mkdtemp(prefix="asmh-agent-vm-"))
    report: dict = {"image": image, "cells": {}, "failures": []}
    try:
        eng = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
        pid = new_id("prj")
        actor = {"id": "agent-vm-exercise", "kind": "service"}
        rt = av.MicrovmRuntime(artefacts, work / "runs", recorder=av.IsolationRecorder(eng))

        def fresh_run(tag: str):
            rid = new_id("run")
            tid = new_id("tsk")              # FR-DT-01: a K5 execution run names its task (a stand-in here)
            eng.create("execution_run", rid, project_id=pid, actor=actor, idempotency_key=rid,
                       data={"task_id": tid, "task_ref": {"id": tid, "version": 1}, "mode": "START"})
            ws, bundle, sock = work / tag / "ws", work / tag / "bundle", work / tag / "sock"
            for d in (ws, bundle, sock):
                d.mkdir(parents=True)
            (ws / "stale.txt").write_text("deleted by the guest: the deletion must come back too\n")
            (bundle / "bundle.txt").write_text("bundle\n")
            servers = [echo_server(sock / f"{n}.sock", n) for n in ("control", "model")]
            cfg = work / tag / "config.json"
            cfg.write_text(json.dumps({"run": "exercise"}))
            flags = sandbox_flags(network="none", workspace=ws, workspace_mode="rw", bundle=bundle)
            flags += ["-v", f"{sock}:/asmh/sock:rw", "-v", f"{cfg}:/asmh/run/config.json:ro",
                      "-e", "ASMH_EXERCISE=1"]
            return rid, ws, flags, servers

        def wait(name: str, timeout: float = 600) -> dict:
            t0 = time.monotonic()
            while rt.running(name) and time.monotonic() - t0 < timeout:
                time.sleep(0.5)
            return rt.status(name) or {}

        # 1. the agent run
        rid, ws, flags, servers = fresh_run("run1")
        name = av.name_for(rid)
        argv = ["python3", "-c", GUEST, str(os.getuid()), str(os.getgid())]
        t0 = time.monotonic()
        ok, err = rt.start_detached(name, image, argv, flags)
        if not ok:
            report["failures"].append(f"start: {err}")
            return report
        st = wait(name)
        report["boot_to_exit_s"] = round(time.monotonic() - t0, 1)
        vm = rt._vms[name]
        cells_line = [ln for ln in vm.output.splitlines() if ln.startswith("CELLS ")]
        report["cells"] = json.loads(cells_line[-1][6:]) if cells_line else {}
        if not cells_line:
            report["failures"].append("guest printed no cells: " + vm.output[-2000:])
        report["failures"] += [f"cell {k}: {v['detail']}" for k, v in report["cells"].items() if not v["ok"]]
        if st.get("exit_code") != 0 or st.get("state") != "done":
            report["failures"].append(f"run ended {st}")
        files = sorted(p.name for p in ws.iterdir())
        report["copy_back"] = files
        if files != ["from-guest.txt"] or (ws / "from-guest.txt").read_text() != "written in the microVM\n":
            report["failures"].append(f"workspace not copied back: {files}")
        rec, ver = av.IsolationRecorder(eng).current(rid)
        report["isolation_record"] = {"version": ver, **(rec or {})}
        problems = av.isolation_problems(rec)
        if problems or ver != 2:
            report["failures"].append(f"isolation record: {problems} v{ver}")
        for s in servers:
            s.close()
        rt.remove(name)

        # 2. an altered cached rootfs is rebuilt, never booted
        img = Path(rt.rootfs(image, _targets(flags))[0])
        before = av.sha256_file(img)
        with open(img, "r+b") as f:
            f.seek(1 << 20)
            f.write(b"altered cached image")
        altered = av.sha256_file(img)
        img2, sha2, _ = rt.rootfs(image, _targets(flags))
        rebuilt = sha2 == av.sha256_file(img2) and sha2 != altered
        report["cached_rootfs_altered"] = {"recorded": before, "altered": altered, "rebuilt": sha2, "ok": rebuilt}
        if not rebuilt:
            report["failures"].append("an altered cached rootfs was not rebuilt")

        # 3. a rootfs changed while the VM runs: the run ends TAMPERED, never EXITED
        rid3, _ws3, flags3, servers3 = fresh_run("run3")
        name3 = av.name_for(rid3)
        ok, err = rt.start_detached(name3, image, ["python3", "-c", "import time; time.sleep(20)"], flags3)
        if ok:
            img3 = Path(rt.rootfs(image, _targets(flags3))[0])
            time.sleep(5)
            with open(img3, "r+b") as f:
                f.seek(2 << 20)
                f.write(b"changed during the run")
            st3 = wait(name3)
            rec3, _ = av.IsolationRecorder(eng).current(rid3)
            report["tampered_during_run"] = {"state": st3.get("state"), "record_status": (rec3 or {}).get("status")}
            if st3.get("state") != "failed" or (rec3 or {}).get("status") != "TAMPERED" or not av.isolation_problems(rec3):
                report["failures"].append(f"a rootfs changed during the run was not refused: {st3} {rec3 and rec3['status']}")
            rt.remove(name3)
        else:
            report["failures"].append(f"start run3: {err}")
        for s in servers3:
            s.close()

        # 4. the sandbox is destroyed while the VM runs (the composed path after a failed run): the record ends
        #    FAILED, never left at BOOTING, and the failed VM's console is kept for diagnosis
        rid4, _ws4, flags4, servers4 = fresh_run("run4")
        name4 = av.name_for(rid4)
        ok, err = rt.start_detached(name4, image, ["python3", "-c", "import time; time.sleep(120)"], flags4)
        if ok:
            time.sleep(8)
            rt.remove(name4)
            t0 = time.monotonic()
            while (av.IsolationRecorder(eng).current(rid4)[0] or {}).get("status") == "BOOTING" \
                    and time.monotonic() - t0 < 300:
                time.sleep(0.5)
            rec4, ver4 = av.IsolationRecorder(eng).current(rid4)
            kept = rt.root / f"{name4}.console.log"
            report["destroyed_while_running"] = {"record_status": (rec4 or {}).get("status"), "version": ver4,
                                                 "console_kept": kept.is_file()}
            if (rec4 or {}).get("status") != "FAILED" or ver4 != 2 or not av.isolation_problems(rec4):
                report["failures"].append(f"a VM destroyed while running was not recorded FAILED: {rec4} v{ver4}")
        else:
            report["failures"].append(f"start run4: {err}")
        for s in servers4:
            s.close()

        # 5. re-review CP17-03: a protected store (hidden variants) is unreachable from a builder-flagged agent VM,
        #    searched from inside the guest by name and content digest; the same probe with the store mounted finds
        #    it (the probe is sensitive), and the run's recorded exposure names no path inside or above the store
        store = work / "protected-variants"
        store.mkdir()
        canary = store / f"asmh-canary-{os.urandom(6).hex()}.json"
        canary.write_bytes(os.urandom(64).hex().encode())
        _rid5, _ws5, flags5, servers5 = fresh_run("run5")
        p_out = av.probe_store_unreachable(rt, image, flags5, canary=canary)
        p_in = av.probe_store_unreachable(rt, image, flags5 + ["-v", f"{store}:/asmh/leak:ro"], canary=canary)
        exposure = av.run_exposure(rec)
        report["protected_store_probe"] = {"builder_flags": p_out, "store_mounted_control": p_in,
                                           "run1_exposure_problems": av.exposure_problems(exposure, store)}
        if not p_out["completed"] or p_out["reachable"] or p_out["exposure_problems"]:
            report["failures"].append(f"protected store reachable from the builder VM: {p_out}")
        if not p_in["completed"] or not p_in["reachable"] or not p_in["exposure_problems"]:
            report["failures"].append(f"the probe did not find a mounted store (insensitive): {p_in}")
        if av.exposure_problems(exposure, store) or not exposure:
            report["failures"].append(f"run1's recorded exposure: {exposure}")
        for s in servers5:
            s.close()

        # 6. AT-FR-RT-06 timeout path on the microVM (checkpoint 24 round 3)
        report["cancel_timeout_destroy"] = cancel_timeout_cells(rt, eng, fresh_run, image)
        report["failures"] += [f"cancel_timeout_destroy {k}: {v['detail']}"
                               for k, v in report["cancel_timeout_destroy"].items() if not v["ok"]]

        # 7. AT-NFR-SE-03 secret scan of a live microVM (checkpoint 24 round 3)
        report["secret_scan"] = secret_scan_cells(rt, fresh_run, image, work)
        report["failures"] += [f"secret_scan {k}: {v['detail']}" for k, v in report["secret_scan"].items()
                               if not v["ok"]]
        report["completed"] = True                       # the last statement of the exercise: every step above has ended
        return report
    except BaseException as e:  # noqa: BLE001 - recorded in the report, then raised as before
        report["failures"].append(f"the exercise stopped: {type(e).__name__}: {e}"[:500])
        raise
    finally:
        judge(report)
        (out / REPORT).write_text(json.dumps(report, indent=1, sort_keys=True))
        shutil.rmtree(work, ignore_errors=True)


def judge(report: dict) -> None:
    report["failures"] += [f"not run: {x}" for x in not_run(report)]
    report["verdict"] = "FAIL" if report["failures"] else "PASS"


def not_run(report: dict) -> list[str]:
    """DEC28-10: what of the exercise has no result. "Nothing failed" is a PASS only when all of it ran to its end."""
    out = [] if report.get("completed") is True else ["the exercise did not reach its end"]
    for group, names in CELLS.items():
        got = report.get(group) or {}
        out += [f"{group}: {n}" for n in names if not isinstance(got.get(n), dict) or "ok" not in got[n]]
    return out + [step for step in STEPS if not report.get(step)]


def _cell(cells: dict, name: str, ok, detail="") -> None:
    cells[name] = {"ok": bool(ok), "detail": str(detail)[:300]}


def cancel_timeout_cells(rt, eng, fresh_run, image) -> dict:
    """Step 6: a busy agent VM destroyed through C's adapter with the cancel-timeout reason."""
    from asmh.adapters.container.adapter import ContainerAdapter
    cells: dict = {}
    rid, ws, flags, servers = fresh_run("run6")
    name = av.name_for(rid)
    try:
        ok, err = rt.start_detached(name, image, ["python3", "-c", "import time; time.sleep(600)"], flags)
        _cell(cells, "busy_vm_started", ok, err)
        if not ok:
            return cells
        time.sleep(8)
        pid = rt.vmm_pid(name)
        _cell(cells, "vmm_running_before", pid is not None and os.path.isdir(f"/proc/{pid}"), pid)
        adapter = ContainerAdapter(image=image, runtime_argv=["true"], workspace_root=ws.parent, model_profiles=["p"],
                                   bundle_resolver=lambda ref: b"", runtime=rt)
        t0 = time.monotonic()
        try:
            adapter.destroy(rid, reason="cancel.timeout")
            err = ""
        except Exception as e:  # noqa: BLE001 - a destroy that raises is a failed cell, reported
            err = repr(e)
        took = time.monotonic() - t0
        _cell(cells, "destroy_returned", not err, err)
        _cell(cells, "vmm_reaped_when_destroy_returned", pid is not None and not os.path.exists(f"/proc/{pid}"), pid)
        rec, ver = av.IsolationRecorder(eng).current(rid)
        _cell(cells, "isolation_record_failed_not_booting",
              (rec or {}).get("status") == "FAILED" and ver == 2 and bool(av.isolation_problems(rec)),
              f"{(rec or {}).get('status')} v{ver}")
        _cell(cells, "killed_run_still_shown_isolated", av.execution_isolation_problems(rec) == [], av.execution_isolation_problems(rec))
        _cell(cells, "vm_forgotten", not rt.exists(name) and not rt.running(name))
        _cell(cells, "forced_without_grace", took < rt.remove_grace_s, f"{took:.1f}s (grace {rt.remove_grace_s}s)")
        rid2, _ws, flags2, servers2 = fresh_run("run6early")                 # DEC28-20: killed at once, before its guest says that it started
        servers += servers2
        ok, err = rt.start_detached(av.name_for(rid2), image, ["true"], flags2)
        if ok:
            rt.destroy(av.name_for(rid2), reason="cancel.timeout")
        rec, _ = av.IsolationRecorder(eng).current(rid2)
        _cell(cells, "killed_before_its_guest_started_not_isolated", ok and (rec or {}).get("guest_ready") is False
              and bool(av.execution_isolation_problems(rec)), err or f"{(rec or {}).get('status')}, guest_ready {(rec or {}).get('guest_ready')}")
        return cells
    finally:
        if rt.exists(name):
            rt.remove(name)
        for s in servers:
            s.close()


HOLD = r'''
import base64, os, sys, time
s = "".join(reversed(sys.argv[1])).encode()      # built at run time: the raw value is in no file and no argument
b = base64.b64encode(s)
with open("/workspace/held.hex", "w") as f:
    f.write(s.hex())
os.sync()
print("HELD", flush=True)
time.sleep(600)
'''


def secret_scan_cells(rt, fresh_run, image, work: Path) -> dict:
    """Step 7: the host-side secret scan of a live agent VM, negative and positive control."""
    import secrets as _s
    cells: dict = {}
    env_canary = "asmh-env-canary-" + _s.token_hex(16)
    state = work / "state"
    state.mkdir(exist_ok=True)
    state_canary = "asmh-state-canary-" + _s.token_hex(16)
    (state / "secret.key").write_text(state_canary)
    key = _s.token_bytes(32)                         # held in this (harness) process's memory only
    rid, _ws, flags, servers = fresh_run("run7")
    name = av.name_for(rid)
    os.environ["ASMH_TEST_HARNESS_SECRET"] = env_canary
    try:
        ok, err = rt.start_detached(name, image, ["python3", "-c", "import time; open('/workspace/w.txt', 'w')"
                                                  ".write('work'); time.sleep(600)"], flags)
    finally:
        os.environ.pop("ASMH_TEST_HARNESS_SECRET", None)
    try:
        _cell(cells, "run_vm_started", ok, err)
        if ok:
            time.sleep(10)
            try:
                scan = rt.secret_scan(name, [env_canary, state_canary, key])
            except Exception as e:  # noqa: BLE001
                scan = {"error": repr(e)}
            _cell(cells, "harness_secrets_not_found", scan.get("found") == [], scan.get("found", scan.get("error")))
            _cell(cells, "nothing_unreadable", scan.get("unreadable") == [], (scan.get("unreadable") or [])[:5])
            _cell(cells, "guest_memory_read", scan.get("guest_memory_read") is True
                  and scan.get("memory_bytes", 0) >= scan.get("guest_memory_bytes", 1 << 62),
                  f"{scan.get('memory_bytes')} bytes read, guest {scan.get('guest_memory_bytes')}")
            drives = scan.get("drives") or []
            _cell(cells, "every_drive_scanned", {"rootfs", "spec", "status"} <= set(drives)
                  and sum(d.startswith("vd") for d in drives) >= 2, drives)
    finally:
        if rt.exists(name):
            rt.destroy(name, reason="cancel.timeout")
        for s in servers:
            s.close()
    # positive control
    held = "asmh-guest-held-" + _s.token_hex(16)
    rid2, ws2, flags2, servers2 = fresh_run("run7p")
    name2 = av.name_for(rid2)
    try:
        ok, err = rt.start_detached(name2, image, ["python3", "-c", HOLD, held[::-1]], flags2)
        _cell(cells, "control_vm_started", ok, err)
        if ok:
            scan, t0 = {}, time.monotonic()
            while time.monotonic() - t0 < 120:          # until the guest holds it (boot + python start)
                time.sleep(5)
                try:
                    scan = rt.secret_scan(name2, [held])
                except Exception as e:  # noqa: BLE001
                    scan = {"error": repr(e)}
                    break
                if any(h.endswith(":secret#0") for h in scan.get("memory", [])):
                    break
            mem, fs = scan.get("memory") or [], scan.get("filesystem") or []
            _cell(cells, "control_found_in_guest_memory", any(h.endswith(":secret#0") for h in mem), mem or scan)
            _cell(cells, "control_base64_found_in_guest_memory", any(h.endswith(":secret#0(base64)") for h in mem),
                  mem)
            _cell(cells, "control_hex_found_in_workspace_drive",
                  any(h.startswith("drive:vd") and h.endswith(":secret#0(hex)") for h in fs), fs)
            _cell(cells, "control_not_on_spec_drive", not any(h.startswith("drive:spec:secret#0") for h in fs), fs)
            _cell(cells, "control_scan_not_ok", scan.get("ok") is False, scan.get("ok"))
    finally:
        if rt.exists(name2):
            rt.destroy(name2, reason="cancel.timeout")
        for s in servers2:
            s.close()
    return cells


def _targets(flags):
    return av.rootfs_targets(av.parse_flags(flags))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--artefacts", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--image", default="asmh-pi-runtime:dev")
    a = ap.parse_args(argv)
    rep = run(a.artefacts, a.out, a.image)
    print(json.dumps({k: rep.get(k) for k in ("verdict", "failures", "boot_to_exit_s")}, indent=1))
    return 0 if rep.get("verdict") == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
