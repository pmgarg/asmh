"""External review of 28 December 2026, DEC28-12 (FR-06-7, FR-10-5): a microVM whose preparation fails at any step leaves no drive with protected
tests, no folder, no process, no relay and no record that says BOOTING. FR-VR-16, NFR-PR-02. Firecracker is a stand-in here (no KVM)."""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest

from asmh.core.api import Conflict, ValidationError, workdirs
from asmh.security import agent_vm as A
from asmh.verify import microvm as MV
from asmh.verify import product_vm as PV
from asmh.verify import service as SVC

WORD = "PROTECTED-TEST-WORD-4711"
STEPS = ["identity", "job", "candidate", "protected", "config", "vm.json", "console", "firecracker"]


class Broke(RuntimeError):
    pass


def alive(root: Path) -> list[int]:
    """The processes whose working folder is under `root`."""
    out = []
    for p in Path("/proc").iterdir():
        try:
            if p.name.isdigit() and str(os.readlink(p / "cwd")).startswith(str(root)):
                out.append(int(p.name))
        except OSError:
            continue
    return out


def program(path: Path, text: str) -> Path:
    path.write_text("#!/bin/sh\n" + text)
    path.chmod(0o755)
    return path


# ------------------------------------------------------------------------------------------------ the verification VM (FR-06-7)
@pytest.fixture
def ex(tmp_path, monkeypatch):
    for n in ("ws", "protected", "work", "bin"):
        (tmp_path / n).mkdir()
    (tmp_path / "ws" / "app.py").write_text("x = 1\n")
    (tmp_path / "protected" / "test_x.py").write_text(f"# {WORD}\n")
    program(tmp_path / "bin" / "firecracker", "exec sleep 60\n")
    (tmp_path / "bin" / "vmlinux").write_text("k")
    e = MV.FirecrackerExecutor(tmp_path / "bin", tmp_path / "rootfs", tmp_path / "work")
    e._rootfs = tmp_path / "rootfs"
    e.fail, e.mode = "", ""

    def step(name: str) -> None:
        if name == e.fail:
            raise Broke(name)
    seen = {"identity": 0}

    def identity(self):
        seen["identity"] += 1
        if e.fail == "identity" and seen["identity"] == e.at:
            raise Broke("identity")
    e.at = 1

    def drive(path, seed, min_mib=64):
        step(path.stem)
        with open(path, "wb") as f:                                 # what is in the tree is in the drive
            for p in sorted(Path(seed).rglob("*")) if seed else ():
                f.write(p.read_bytes() if p.is_file() else b"")
    monkeypatch.setattr(MV.FirecrackerExecutor, "identity", identity)
    monkeypatch.setattr(MV, "make_drive", drive)
    monkeypatch.setattr(MV, "vm_config_problems", lambda cfg, mode: step("config") or [])
    dumps = json.dumps
    monkeypatch.setattr(MV.json, "dumps", lambda o, **k: step("vm.json") or dumps(o, **k) if isinstance(o, dict) and "boot-source" in o else dumps(o, **k))
    monkeypatch.setattr(MV, "open", lambda p, *a: step("console") if str(p).endswith("console.log") and e.fail == "console" else open(p, *a), raising=False)
    real = subprocess.Popen
    monkeypatch.setattr(MV.subprocess, "Popen", lambda argv, **k: step("firecracker") if e.fail == "firecracker" and str(argv[0]).endswith("firecracker") else real(argv, **k))
    e.root = tmp_path / "work"
    return e


@pytest.mark.parametrize("fail", STEPS)
def test_a_verification_vm_that_cannot_be_prepared_leaves_nothing(ex, tmp_path, fail):
    ex.fail = fail
    for _ in range(2):                                              # a second try finds nothing and adds nothing
        with pytest.raises(Broke):
            ex._one("in_process", {"argv": ["x"]}, tmp_path / "ws", 5, tmp_path / "protected", None)
        assert list(ex.root.iterdir()) == [] and alive(ex.root) == []
        ex.at = 2
    ex.fail = ""                                                    # and the same executor then boots
    vm = ex._boot("in_process", {"argv": ["x"]}, tmp_path / "ws", tmp_path / "protected", 5)
    assert vm.proc.poll() is None and WORD.encode() in (vm.dir / "protected.ext4").read_bytes()
    ex._end(vm)
    ex._cleanup(vm)
    assert list(ex.root.iterdir()) == []


@pytest.mark.parametrize("fail", ["identity", "protected", "firecracker", "relay", "relay's thread", "empty folder", "end of the driver"])
def test_a_black_box_run_that_cannot_prepare_its_driver_leaves_neither_vm(ex, tmp_path, monkeypatch, fail):
    """The candidate's VM runs already; the driver's folder is made before the driver's VM is, and with it the relay."""
    boots = []
    boot = MV.FirecrackerExecutor._boot

    def second(self, mode, *a, **k):
        boots.append(mode)
        if mode == "driver" and fail in STEPS:
            ex.fail, ex.at = fail, 2
        return boot(self, mode, *a, **k)
    monkeypatch.setattr(MV.FirecrackerExecutor, "_boot", second)
    monkeypatch.setattr(MV.FirecrackerExecutor, "_wait_ready", lambda self, cand, deadline: True)

    def broke(*a, **k):
        raise Broke(fail)
    if fail == "relay":
        monkeypatch.setattr(MV.os, "chmod", broke)
    elif fail == "relay's thread":
        monkeypatch.setattr(MV.VsockRelay, "_loop", lambda self: None)
        real = threading.Thread.start
        monkeypatch.setattr(threading.Thread, "start", lambda t: broke() if getattr(t._target, "__name__", "") == "<lambda>" else real(t))
    elif fail == "empty folder":
        make = Path.mkdir
        monkeypatch.setattr(Path, "mkdir", lambda p, *a, **k: broke() if p.name == "empty" else make(p, *a, **k))
    elif fail == "end of the driver":
        monkeypatch.setattr(MV.FirecrackerExecutor, "_wait", broke)
        end = MV.FirecrackerExecutor._end
        monkeypatch.setattr(MV.FirecrackerExecutor, "_end", staticmethod(lambda vm: (end(vm), "driver" in vm.dir.name and broke())))
    before = threading.active_count()
    with pytest.raises((Broke, OSError)):
        ex.blackbox(tmp_path / "ws", ["python", "app.py"], 8080, tmp_path / "protected", ["test_x.py"], 5)
    assert boots[0] == "service" and list(ex.root.iterdir()) == [] and alive(ex.root) == [] and threading.active_count() <= before + 1


def test_a_derived_rootfs_that_was_not_finished_is_not_kept(tmp_path, monkeypatch):
    (tmp_path / "trial").write_bytes(b"trial")
    for broken in ("copy", "debugfs"):
        def fail(*a, **k):
            if broken == "copy":
                Path(a[1]).write_bytes(b"half")
            raise Broke(broken)
        with monkeypatch.context() as m:
            m.setattr(*((MV.shutil, "copyfile") if broken == "copy" else (MV, "_debugfs")), fail)
            with pytest.raises(Broke):
                MV.make_verify_rootfs(tmp_path / "trial", tmp_path / "out.ext4")
        assert [p.name for p in tmp_path.iterdir()] == ["trial"]
    e = MV.FirecrackerExecutor(tmp_path, tmp_path / "trial", tmp_path / "work")
    monkeypatch.setattr(e, "_check_host", lambda: None)
    monkeypatch.setattr(e, "_check_pins", lambda: None)
    p = PV.MicrovmEngine(artefacts=tmp_path, rootfs=tmp_path / "trial", images=(), work=tmp_path / "pwork") if hasattr(PV, "MicrovmEngine") else None
    (tmp_path / "pwork").mkdir()
    for x in (e, p):
        if x is p:
            monkeypatch.setattr(x, "_check_host", lambda: None, raising=False)
            monkeypatch.setattr(x, "_check_pins", lambda: None, raising=False)
        monkeypatch.setattr(MV, "make_verify_rootfs", lambda src, dest, *a: (dest.write_bytes(b"half"), 1 / 0))
        for _ in range(2):
            with pytest.raises(ZeroDivisionError):
                x.identity()
            assert list(Path(x.work).iterdir()) == []


def test_every_step_of_a_clean_up_runs_and_the_first_failure_is_told():
    done = []
    with pytest.raises(ZeroDivisionError):
        workdirs.each_of(lambda: done.append(1), lambda: 1 / 0, lambda: done.append(2), lambda: [][1], lambda: done.append(3))
    assert done == [1, 2, 3]


# ------------------------------------------------------------------------------------------------ the container's black-box run
@pytest.mark.parametrize("fail", ["sweep", "network", "remove"])
def test_a_black_box_run_in_containers_leaves_no_folder_either(tmp_path, monkeypatch, fail):
    monkeypatch.setenv("TMPDIR", str(tmp_path / "t"))
    (tmp_path / "t").mkdir()
    monkeypatch.setattr(SVC.tempfile, "tempdir", str(tmp_path / "t"))
    e = SVC.DockerExecutor.__new__(SVC.DockerExecutor)
    e.image = "img"
    monkeypatch.setattr(SVC.DockerExecutor, "identity", lambda self: {})
    monkeypatch.setattr(SVC.ISO, "enforce", lambda *a, **k: None)

    def broke(*a, **k):
        raise Broke(fail)
    monkeypatch.setattr(SVC.OWNED, "sweep_once", broke if fail == "sweep" else lambda env: None)
    calls = []

    def run(argv, **k):
        calls.append(argv)
        if argv[:3] == ["docker", "network", "create"] or fail == "remove" and argv[:3] == ["docker", "network", "rm"]:
            broke()
        return subprocess.CompletedProcess(argv, 0, b"", b"")
    monkeypatch.setattr(SVC.subprocess, "run", run)
    monkeypatch.setattr(SVC, "remove_container", lambda name, env: calls.append(["rm", name]))
    with pytest.raises(Broke):
        e.blackbox(tmp_path, ["python", "x.py"], 8080, tmp_path, ["t.py"], 5)
    assert list((tmp_path / "t").iterdir()) == [] and (fail == "sweep" or ["docker", "network", "rm"] in [c[:3] for c in calls])


# ------------------------------------------------------------------------------------------------ the agent's VM (FR-10-5)
class Records:
    def __init__(self, fail=None):
        self.kept, self.fail = [], fail

    def write(self, run, rec):
        if self.fail and rec["status"] == "BOOTING":
            fail, self.fail = self.fail, None
            if not isinstance(fail, Conflict):
                self.kept.append(rec["status"])                      # it arrived, its answer did not
            raise fail
        self.kept.append(rec["status"])


@pytest.fixture
def rt(tmp_path, monkeypatch):
    root = Path("/tmp") / f"d28-{os.getpid()}-{time.monotonic_ns() % 10**6}"      # its sockets' paths are bounded
    root.mkdir()
    r = object.__new__(A.MicrovmRuntime)
    r._lock, r._vms, r.root, r.vm, r.host = threading.Lock(), {}, root, {"vcpu": 1, "mem_mib": 256}, "h"
    r.remove_grace_s, r.destroy_wait_s = 0.0, 10.0
    fc = program(tmp_path / "firecracker", "exec sleep 60\n")
    (tmp_path / "rootfs").write_bytes(b"x")
    monkeypatch.setattr(r, "_pinned", lambda: (fc, fc), raising=False)
    monkeypatch.setattr(r, "rootfs", lambda *a: (tmp_path / "rootfs", A.sha256_file(tmp_path / "rootfs"), "img"), raising=False)
    monkeypatch.setattr(r, "_image_config", lambda i: {"Env": []}, raising=False)
    for n in ("ws", "socks"):
        (tmp_path / n).mkdir()
    (tmp_path / "ws" / "work.py").write_text(WORD)
    s = socket.socket(socket.AF_UNIX)
    s.bind(str(root / "g.sock"))
    s.listen()
    monkeypatch.setattr(A, "parse_flags", lambda f: A.RunSpec(read_only=True, mounts=[
        {"host": str(tmp_path / "ws"), "guest": "/workspace", "mode": "rw", "kind": "dir"}, {"host": str(root), "guest": "/run/asmh", "mode": "rw", "kind": "sockets"}]))
    monkeypatch.setattr(A, "agent_vm_config_problems", lambda *a: [])
    r.recorder = Records()
    yield r
    s.close()
    shutil.rmtree(root)


NAME = A.name_for("run_01J00000000000000000000001")


@pytest.mark.parametrize("fail", ["drive", "third drive", "config", "relay", "record refused", "record lost", "console", "firecracker", "harvest", None])
def test_an_agent_vm_that_cannot_be_prepared_leaves_nothing_and_says_so(rt, monkeypatch, fail):
    made, make, broke = [], A.make_drive, OSError(28, "No space left on device")

    def drive(path, seed, **k):
        made.append(path.name)
        if fail == "drive" or fail == "third drive" and len(made) == 3:
            raise ValidationError("drive not built")
        make(path, seed, **k)
    monkeypatch.setattr(A, "make_drive", drive)
    if fail == "config":
        monkeypatch.setattr(A, "agent_vm_config_problems", lambda *a: ["no"])
    if fail in ("record refused", "record lost"):
        rt.recorder.fail = Conflict("a record exists with other content") if fail == "record refused" else broke
    real_popen, start, count = A.subprocess.Popen, threading.Thread.start, threading.active_count()
    if fail == "firecracker":
        monkeypatch.setattr(A.subprocess, "Popen", lambda *a, **k: (_ for _ in ()).throw(broke) if "--no-api" in a[0] else real_popen(*a, **k))
    if fail in ("relay", "harvest"):
        monkeypatch.setattr(threading.Thread, "start", lambda t: (_ for _ in ()).throw(RuntimeError("can't start new thread"))
                            if getattr(t._target, "__name__", "") == {"relay": "loop", "harvest": "_harvest"}[fail] else start(t))
    if fail == "console":
        monkeypatch.setattr(A, "open", lambda p, *a: (_ for _ in ()).throw(broke) if str(p).endswith("console.log") else open(p, *a), raising=False)
    ok, why = rt.start_detached(NAME, "img", ["true"], [])
    if fail is None:                                                 # the honest start is as it was
        assert ok and rt.recorder.kept == ["BOOTING"] and rt._vms[NAME].proc.poll() is None
        rt.remove(NAME)
        assert rt._vms == {}
    else:
        assert not ok and why.startswith("microVM not started: ") and rt._vms == {}
        written = {"record lost": ["BOOTING", "FAILED"], "console": ["BOOTING", "FAILED"], "firecracker": ["BOOTING", "FAILED"], "harvest": ["BOOTING", "FAILED"]}
        assert rt.recorder.kept == written.get(fail, [])             # another run's record is never ended for it
    until = time.monotonic() + 5
    while threading.active_count() > count and time.monotonic() < until:
        time.sleep(0.05)
    left = [p.name for p in rt.root.iterdir() if p.name != "g.sock" and not p.name.endswith(".console.log")]
    assert left == [] and alive(rt.root) == [] and threading.active_count() <= count


def test_an_image_that_cannot_be_unpacked_leaves_no_tree(tmp_path, monkeypatch):
    r = object.__new__(A.MicrovmRuntime)
    r.root, r._rootfs_lock, r.docker = tmp_path, threading.Lock(), ["docker"]
    monkeypatch.setattr(r, "_image_id", lambda i: "sha256:i", raising=False)
    calls = []

    def run(argv, **k):
        calls.append(argv)
        if argv[0] == "tar":
            (Path(argv[-1]) / "half").write_text(WORD)
            raise subprocess.TimeoutExpired(argv, 1)
        return subprocess.CompletedProcess(argv, 0, "cid", "")
    monkeypatch.setattr(A.subprocess, "run", run)
    real = subprocess.Popen
    export: list = []
    monkeypatch.setattr(A.subprocess, "Popen", lambda argv, **k: export.append(real(["sleep", "60"], **k)) or export[0])
    with pytest.raises(subprocess.TimeoutExpired):
        r.rootfs("img", [])
    assert list((tmp_path / "rootfs").iterdir()) == [] and export[0].poll() is not None and calls[-1][:3] == ["docker", "rm", "-f"]
