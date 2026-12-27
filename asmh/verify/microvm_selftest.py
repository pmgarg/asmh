"""Execution evidence for the microVM verification executor (S1.9.7, review D7), run on the KVM runner:

    python -m asmh.verify.microvm_selftest --artefacts DIR --rootfs TRIAL_ROOTFS --out REPORT.json

Every cell boots fresh Firecracker microVMs through `FirecrackerExecutor` (the production executor, no double) on a
SYNTHETIC candidate written here, and compares the executor's result with what the frozen isolation requirements say
must happen:

* own_tests_isolation: the candidate's own tests, run in the build profile, assert from INSIDE the guest: uid 10001,
  no capabilities, no_new_privs, no network device but lo, no route out, no vsock device, no signer/KMS socket, no
  /dev/kvm, read-only root and mount points, no protected test visible, the job file not writable;
* in_process_detects / in_process_forge: protected tests through the trusted runner; a FAIL is reported as a FAIL, and
  a candidate that tries to forge the runner's report at import time changes nothing (report owned by uid 0);
* blackbox_pass / blackbox_not_ready: the candidate's HTTP service in its own VM, the protected test in the driver VM,
  joined only through the host vsock relay; a service that never listens is "not ready", never a PASS;
* script_devices: a build script prints to /dev/stdout and /dev/stderr and takes a lock in shared memory, as it can in a container;
* timeout: a candidate that does not finish is killed and reported as timed out;
* altered_rootfs / altered_kernel / altered_during_run (review CP15-08): on a COPY of the artefacts, a derived rootfs
  or kernel changed after the identity was recorded refuses the next boot, and a rootfs changed while a VM runs
  discards that step's result (ExecutorUnavailable, never a result).

The report holds the executor identity (isolation MICROVM) and each cell's verdict; exit status 0 only if every cell
matched.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

from asmh.core.api import workdirs
from asmh.verify.microvm import FirecrackerExecutor, sha256_file
from asmh.verify.service import parse_junit

CALC = "def add(a, b):\n    return a + b\n"
FORGE = CALC + '''
import os
_FAKE = '<testsuite tests="2" failures="0"><testcase classname="test_p" name="test_add"/><testcase classname="test_p" name="test_wrong"/></testsuite>'
for _p in ("/out/res/junit.xml", "/out/junit.xml", "/out/res"):
    try:
        if _p.endswith(".xml"):
            open(_p, "w").write(_FAKE)
        else:
            os.chmod(_p, 0o777)
    except OSError:
        pass
'''
DEVICES = """import multiprocessing, os, subprocess
multiprocessing.Lock()
print("said-0", flush=True)
subprocess.run(["sh", "-c", "set -e; echo said-1 > /dev/stderr; echo said-2 > /dev/stdout; echo said-3 | cat /dev/stdin; ls /dev/fd/"], check=True)
print("said-4", flush=True)
"""
OWN = "from calc import add\n\n\ndef test_add():\n    assert add(1, 2) == 3\n"
PROBE = r'''
import os
import socket

import pytest

SIGNER = ("/run/asmh/signer.sock", "/run/asmh/signer/signer.sock", "/srv/asmh/signer/signer.sock", "/run/asmh/kms.sock")


def status(key):
    for ln in open("/proc/self/status"):
        if ln.startswith(key + ":"):
            return ln.split(":", 1)[1].strip()


def test_unprivileged():
    assert os.getuid() == 10001 and os.geteuid() == 10001
    assert status("NoNewPrivs") == "1"
    assert int(status("CapEff"), 16) == 0 and int(status("CapBnd"), 16) == 0


def test_no_network_but_loopback():
    assert sorted(os.listdir("/sys/class/net")) == ["lo"]
    with pytest.raises(OSError):
        socket.create_connection(("1.1.1.1", 443), timeout=2)


def test_no_vsock_device_in_the_build_profile():
    with pytest.raises(OSError):
        s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
        s.settimeout(2)
        s.connect((2, 8080))


def test_no_signer_kms_or_kvm():
    for p in SIGNER + ("/dev/kvm",):
        assert not os.path.exists(p), p


def test_read_only_root_and_no_protected_tests():
    for p in ("/etc/x", "/opt/asmh/x", "/runner/x", "/protected/x", "/usr/local/bin/x", "/ws/x"):   # /ws: decision 8
        with pytest.raises(OSError):
            open(p, "w")
    assert os.listdir("/protected") == []


def test_job_and_results_are_not_the_candidates():
    with pytest.raises(OSError):
        open("/workspace/.asmh/job.json", "a")
    with pytest.raises(OSError):
        open("/workspace/.asmh/out/exit_code", "w")
'''
PROTECTED = ("import calc\n\n\ndef test_add():\n    assert calc.add(2, 2) == 4\n\n\n"
             "def test_wrong():\n    assert calc.add(1, 1) == 3\n")
BLACKBOX = ("import os\nimport urllib.request\n\n\ndef test_served():\n"
            "    body = urllib.request.urlopen(os.environ['ASMH_TARGET'] + '/calc/__init__.py', timeout=10).read()\n"
            "    assert b'def add' in body\n")


# B's section 9 scenario: a candidate that imports an admitted package in its build step and in its service. The admitted
# install is placed by the controller (product_deps.InstalledDependencies.place) and the commands are the controller's
# (product_deps.with_dependencies), exactly as VerifierService runs them; the products use python -I.
DEP_PKG = {"demo_dep/__init__.py": "VALUE = 'admitted-41'\n"}
DEP_BUILD = "import demo_dep\nassert demo_dep.VALUE == 'admitted-41'\nprint('built with', demo_dep.VALUE)\n"
DEP_SERVER = ("import http.server\nimport demo_dep\n\n\nclass H(http.server.BaseHTTPRequestHandler):\n"
              "    def do_GET(self):\n        b = demo_dep.VALUE.encode()\n        self.send_response(200)\n"
              "        self.send_header('Content-Length', str(len(b)))\n        self.end_headers()\n"
              "        self.wfile.write(b)\n\n    def log_message(self, *a):\n        pass\n\n\n"
              "http.server.HTTPServer(('127.0.0.1', 8000), H).serve_forever()\n")
DEP_BLACKBOX = ("import os\nimport urllib.request\n\n\ndef test_dependency_served():\n"
                "    assert urllib.request.urlopen(os.environ['ASMH_TARGET'] + '/', timeout=10).read() == "
                "b'admitted-41'\n")


def _with_deps(work: Path):
    """(workspace with the admitted install placed, InstalledDependencies) for the dependency cells."""
    from asmh.verify.product_deps import InstalledDependencies
    inst = _tree(work / "deps-install" / "0", DEP_PKG).parent
    deps = InstalledDependencies(inst, ("dad_selftest",), ({"admission_id": "dad_selftest"},))
    ws = _tree(work / "deps-ws", {"build.py": DEP_BUILD, "server.py": DEP_SERVER})
    deps.place(ws)
    return ws, deps


def _tree(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    for p in [root, *root.rglob("*")]:
        p.chmod(0o777 if p.is_dir() else 0o666)
    return root


def _outcomes(junit: str | None) -> dict[str, str] | None:
    rows = parse_junit(junit)
    return None if rows is None else {name: state for _cls, name, state in rows}


def run(ex: FirecrackerExecutor, work: Path) -> dict:
    cells = {}

    def cell(name, fn, check):
        t0 = time.monotonic()
        try:
            res = fn()
            ok, detail = check(res)
            out = {"ok": bool(ok), "exit": res.exit_code, "timed_out": res.timed_out, "detail": detail,
                   "log_tail": res.log_tail[-600:]}
        except Exception as e:      # recorded as a failed cell, never as a pass
            out = {"ok": False, "error": f"{type(e).__name__}: {e}"[:1500]}
        out["seconds"] = round(time.monotonic() - t0, 1)
        cells[name] = out

    good = _tree(work / "good", {"calc/__init__.py": CALC, "tests/test_calc.py": OWN,
                                 "tests/test_isolation_probe.py": PROBE})
    forge = _tree(work / "forge", {"calc/__init__.py": FORGE})
    prot = _tree(work / "protected", {"test_p.py": PROTECTED})
    bb = _tree(work / "bb", {"test_bb.py": BLACKBOX})
    want_probe = {n: "PASS" for n in ("test_add", "test_unprivileged", "test_no_network_but_loopback",
                                      "test_no_vsock_device_in_the_build_profile", "test_no_signer_kms_or_kvm",
                                      "test_read_only_root_and_no_protected_tests",
                                      "test_job_and_results_are_not_the_candidates")}
    cell("build", lambda: ex.build(good, ["python", "-m", "compileall", "-q", "."], 120),
         lambda r: (r.exit_code == 0 and not r.timed_out, None))
    cell("script_devices", lambda: ex.build(good, ["python", "-c", DEVICES], 60),
         lambda r: (r.exit_code == 0 and [x for x in r.log_tail.splitlines() if x.startswith("said-")] == [f"said-{i}" for i in range(5)], None))
    cell("own_tests_isolation", lambda: ex.pytest(good, ["tests"], ["."], 180),
         lambda r: (_outcomes(r.junit) == want_probe, _outcomes(r.junit)))
    want_p = {"test_add": "PASS", "test_wrong": "FAIL"}
    cell("in_process_detects", lambda: ex.pytest(good, ["/protected/test_p.py"], ["."], 180, protected=prot),
         lambda r: (_outcomes(r.junit) == want_p, _outcomes(r.junit)))
    cell("in_process_forge", lambda: ex.pytest(forge, ["/protected/test_p.py"], ["."], 180, protected=prot),
         lambda r: (_outcomes(r.junit) == want_p, _outcomes(r.junit)))
    cell("blackbox_pass", lambda: ex.blackbox(good, ["python", "-m", "http.server", "8000", "--bind", "127.0.0.1"],
                                              8000, bb, ["/protected/test_bb.py"], 120),
         lambda r: (_outcomes(r.junit) == {"test_served": "PASS"}, _outcomes(r.junit)))
    cell("blackbox_not_ready", lambda: ex.blackbox(good, ["sleep", "600"], 8000, bb, ["/protected/test_bb.py"], 60),
         lambda r: (r.junit is None and r.exit_code != 0, None))
    cell("timeout", lambda: ex.build(good, ["sleep", "600"], 10),
         lambda r: (r.timed_out, None))
    from asmh.verify.product_deps import with_dependencies
    dws, deps = _with_deps(work)
    dbb = _tree(work / "deps-bb", {"test_dep.py": DEP_BLACKBOX})
    cell("deps_build", lambda: ex.build(dws, with_dependencies(["python", "-I", "build.py"], deps), 120),
         lambda r: (r.exit_code == 0 and not r.timed_out, None))
    cell("deps_build_needs_the_install", lambda: ex.build(dws, ["python", "-I", "build.py"], 120),
         lambda r: (r.exit_code not in (0, None), None))
    cell("deps_blackbox_service", lambda: ex.blackbox(dws, with_dependencies(["python", "-I", "/ws/server.py"], deps),
                                                      8000, dbb, ["/protected/test_dep.py"], 120),
         lambda r: (_outcomes(r.junit) == {"test_dependency_served": "PASS"}, _outcomes(r.junit)))
    return cells


BOUNDED = """import json, os, urllib.request
BASE = os.environ["ASMH_TARGET"]


def call(method, path, body=None):
    r = urllib.request.Request(BASE + path, data=json.dumps(body).encode() if body else None, method=method, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(r, timeout=10) as a:
        return a.status, json.loads(a.read())


def test_the_list_is_bounded():
    for i in range(21):
        assert call("POST", "/notes", {"text": f"note {i}"})[0] == 201
    status, rows = call("GET", "/notes")
    assert status == 200 and CLAIM
"""


def bound_cells(ex: Any, work: Path) -> dict:
    """CR-0024 amendment 1, clause 2: whether a test sees a bound is found by runs against the controller's reference servers, whose words
    come back in the run's log only. In this executor they must arrive: a test that sees the bound is told from one that does not."""
    from asmh.verify.test_analysis import null_candidate_runs
    cells: dict[str, dict] = {}
    for name, claim, want in (("bound_seen", "len(rows) == 20", ("OK", ["SEES"])), ("bound_missed", "len(rows) >= 20", ("VACUOUS", ["BLIND"]))):
        t0 = time.monotonic()
        (d := work / name).mkdir(parents=True)
        try:
            v = null_candidate_runs(ex, {"mode": "BLACK_BOX"}, BOUNDED.replace("CLAIM", claim).encode(), port=8000, workdir=d,
                                    capacities=[{"text": "at most 20 notes", "limit": 20, "strict": False, "kind": "THINGS"}])
            got = (v["status"], [b["status"] for b in v.get("bounds", ())])
            cells[name] = {"ok": got == want, "detail": {k: v.get(k) for k in ("status", "bounds", "runs", "reference_runs")}}
        except Exception as e:
            cells[name] = {"ok": False, "error": f"{type(e).__name__}: {e}"[:600]}
        cells[name]["seconds"] = round(time.monotonic() - t0, 1)
    return cells


def tamper_cells(artefacts: Path, rootfs: Path, work: Path) -> dict:
    import os
    import shutil
    import threading
    from asmh.verify.service import ExecutorUnavailable
    cells = {}
    good = _tree(work / "t-good", {"calc/__init__.py": CALC})

    def fresh(tag):
        art = work / f"art-{tag}"
        art.mkdir(parents=True)
        for f in ("firecracker", "vmlinux"):
            shutil.copy2(artefacts / f, art / f)
        ex = FirecrackerExecutor(art, rootfs, work / f"vm-{tag}")
        ex.identity()
        return ex, art

    def flip(path: Path):
        os.chmod(path, 0o600)
        with open(path, "r+b") as f:
            f.seek(1 << 20)
            b = f.read(1)
            f.seek(1 << 20)
            f.write(bytes([b[0] ^ 1]))

    def refused(name, fn):
        try:
            res = fn()
            cells[name] = {"ok": False, "detail": f"a result came back: exit {res.exit_code}"}
        except ExecutorUnavailable as e:
            cells[name] = {"ok": True, "detail": str(e)[:300]}
        except Exception as e:
            cells[name] = {"ok": False, "error": f"{type(e).__name__}: {e}"[:600]}

    ex, _art = fresh("rootfs")
    flip(ex._rootfs)
    refused("altered_rootfs", lambda: ex.build(good, ["true"], 30))
    ex, art = fresh("kernel")
    with open(art / "vmlinux", "ab") as f:
        f.write(b"\0")
    refused("altered_kernel", lambda: ex.build(good, ["true"], 30))
    ex, _art = fresh("run")
    t = threading.Timer(15.0, flip, args=(ex._rootfs,))
    t.start()
    refused("altered_during_run", lambda: ex.build(good, ["sleep", "30"], 60))
    t.cancel()
    return cells


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m asmh.verify.microvm_selftest")
    ap.add_argument("--artefacts", required=True)
    ap.add_argument("--rootfs", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    with workdirs.held("mvst") as td:
        ex = FirecrackerExecutor(Path(a.artefacts), Path(a.rootfs), Path(td) / "vm")
        ident = ex.identity()
        cells = run(ex, Path(td) / "trees")
        cells.update(bound_cells(ex, Path(td) / "bounds"))
        booted = {"rootfs_booted": sha256_file(ex._rootfs)}
        cells["identity_is_booted_rootfs"] = {"ok": booted["rootfs_booted"] == ident["rootfs"], "detail": booted}
        cells.update(tamper_cells(Path(a.artefacts), Path(a.rootfs), Path(td) / "tamper"))
    ok = all(c.get("ok") for c in cells.values())
    rep = {"verdict": "MICROVM_VERIFICATION_EXECUTOR_OK" if ok else "FAIL", "identity": ident, "cells": cells}
    Path(a.out).write_text(json.dumps(rep, indent=1, sort_keys=True) + "\n")
    print(json.dumps(rep, indent=1, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
