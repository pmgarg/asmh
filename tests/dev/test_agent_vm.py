"""Review 15 CP15-01 / CP15-08: agent runs in Firecracker microVMs (asmh/security/agent_vm.py), host-side parts.

The boot itself needs /dev/kvm and runs on the KVM runner (tools/role_sandbox.py `agent` exercise, workflow
kvm-role-sandbox). Here: the flags the adapters build are translated exactly or refused, the VM config check, the
isolation record and its resolver, the pins, the rootfs cache identity (an altered cached image is rebuilt, never
booted), the copy-back of rw drives, and that no host without KVM ever falls back to a container. The image source
in the rootfs tests is a scripted `docker` (image inspect/create/export of a tiny tree); mkfs.ext4 and debugfs are
the real tools."""
from __future__ import annotations

import io
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.adapters.container.compat import sandbox_flags
from asmh.core.api import InMemoryStateStore, PolicyDenied, TransitionEngine, ValidationError, new_id, thaw
from asmh.security import agent_vm as av
from asmh.security.api import (CONTAINER_ISOLATION_CLASS, FIRECRACKER_SHA256, KERNEL_SHA256, IsolationRecorder,
                               MicrovmRuntime, MicrovmSandboxBackend, SandboxManager, isolation_problems)
from tests.dev.k5_fixtures import k5_run, k5_task

PRJ = new_id("prj")


def short_root() -> Path:
    """VM run directories hold vsock Unix socket paths (108-byte limit): keep the runs root short."""
    import tempfile
    return Path(tempfile.mkdtemp(prefix="avt-", dir="/tmp"))
ACT = {"id": "t", "kind": "service"}
ROOT = Path(__file__).resolve().parents[2]


def world(role="builder"):
    eng = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
    tid, rid = new_id("tsk"), new_id("run")
    eng.create("task", tid, project_id=PRJ, actor=ACT, idempotency_key="k", data=k5_task(**{"role": role}))
    eng.create("execution_run", rid, project_id=PRJ, actor=ACT, idempotency_key="k", data=k5_run(tid, **{"task_id": tid}))
    return eng, rid


# ------------------------------------------------------------------------------------------------ pins and names
def test_pins_are_the_bench_env_pins():
    sys.path.insert(0, str(ROOT / "tools"))
    import bench_env
    assert FIRECRACKER_SHA256 == "sha256:" + bench_env.FC_BINARY_SHA256
    assert KERNEL_SHA256 == "sha256:" + bench_env.PINS["vmlinux"][1]
    assert av.FIRECRACKER_VERSION == bench_env.FC_VERSION
    from asmh.verify import microvm
    assert (microvm.FIRECRACKER_SHA256, microvm.KERNEL_SHA256) == (FIRECRACKER_SHA256, KERNEL_SHA256)


def test_run_names_round_trip_to_run_ids():
    rid = new_id("run")
    assert av.run_id_of(av.name_for(rid)) == rid
    assert av.run_id_of("asmh-once-abc") is None and av.run_id_of("asmh-run_x") is None


# ------------------------------------------------------------------------------------------------ flags
def test_compat_sandbox_flags_translate_exactly(tmp_path):
    ws, bundle, sock = tmp_path / "ws", tmp_path / "bundle", tmp_path / "sock"
    for d in (ws, bundle, sock):
        d.mkdir()
    s = socket.socket(socket.AF_UNIX)
    s.bind(str(sock / "control.sock"))
    cfg = tmp_path / "config.json"
    cfg.write_text("{}")
    flags = sandbox_flags(network="none", workspace=ws, workspace_mode="rw", bundle=bundle)
    flags += ["-v", f"{sock}:/asmh/sock:rw", "-v", f"{cfg}:/asmh/run/config.json:ro", "-e", "PYTHONPATH=/asmh/src"]
    spec = av.parse_flags(flags)
    s.close()
    assert spec.read_only and spec.network == "none" and spec.workdir == "/workspace"
    assert (spec.uid, spec.gid) == (os.getuid(), os.getgid()) and spec.mem_mib == 1024
    assert spec.env == {"HOME": "/tmp", "PYTHONPATH": "/asmh/src"}
    assert spec.tmpfs == [("/tmp", "rw,size=64m,mode=1777")]
    kinds = {m["guest"]: (m["kind"], m["mode"]) for m in spec.mounts}
    assert kinds == {"/workspace": ("dir", "rw"), "/task/context-bundle": ("dir", "ro"),
                     "/asmh/sock": ("sockets", "rw"), "/asmh/run/config.json": ("file", "ro")}


@pytest.mark.parametrize("flags, exc", [
    (["--network", "bridge"], PolicyDenied),
    (["--network", "host"], PolicyDenied),
    (["--privileged", "x"], ValidationError),
    (["--device", "/dev/kvm"], ValidationError),
    (["-p", "8080:80"], ValidationError),
    (["-v", "relative:/x"], ValidationError),
    (["-v", "/a:/b:z"], ValidationError),
    (["--network"], ValidationError),
])
def test_unsupported_or_network_flags_are_refused(flags, exc):
    with pytest.raises(exc):
        av.parse_flags(flags)


# ------------------------------------------------------------------------------------------------ VM config
def good_cfg():
    return {"boot-source": {"kernel_image_path": "k", "boot_args": av.BOOT_ARGS},
            "drives": [{"drive_id": "rootfs", "path_on_host": "r", "is_root_device": True, "is_read_only": True},
                       {"drive_id": "spec", "path_on_host": "s", "is_root_device": False, "is_read_only": True}],
            "machine-config": {"vcpu_count": 2, "mem_size_mib": 2048},
            "vsock": {"guest_cid": av.GUEST_CID, "uds_path": "/x/v.sock"}}


def test_agent_vm_config_check():
    assert av.agent_vm_config_problems(good_cfg(), [1024, 1025]) == []
    bad = []
    c = good_cfg(); c["network-interfaces"] = [{"iface_id": "eth0", "host_dev_name": "tap0"}]; bad.append(c)
    c = good_cfg(); c["mmds-config"] = {}; bad.append(c)
    c = good_cfg(); c["drives"][0]["is_read_only"] = False; bad.append(c)
    c = good_cfg(); c["drives"] = c["drives"][::-1]; bad.append(c)
    c = good_cfg(); c["vsock"]["guest_cid"] = 2; bad.append(c)
    c = good_cfg(); c["boot-source"]["boot_args"] = "console=ttyS0"; bad.append(c)
    for c in bad:
        assert av.agent_vm_config_problems(c, [1024]), c
    assert av.agent_vm_config_problems(good_cfg(), [1024, 2000])
    assert av.agent_vm_config_problems(good_cfg(), [1024, 1025, 1026, 1027, 1028])


# ------------------------------------------------------------------------------------------------ the record
def exited():
    r = {"status": "EXITED", "isolation_class": "MICROVM", "executor": "firecracker",
         "firecracker": {"version": av.FIRECRACKER_VERSION, "sha256": FIRECRACKER_SHA256},
         "kernel": {"sha256": KERNEL_SHA256}, "rootfs": {"sha256": "sha256:" + "a" * 64, "source_image": "sha256:b"},
         "guest_files": {av.INIT_PATH: "sha256:" + "c" * 64},
         "vm": {"vcpu": 2, "mem_mib": 2048, "network": "none", "boot_args": av.BOOT_ARGS, "drives": [],
                "vsock_ports": [1024, 1025]}, "config_digest": "sha256:" + "d" * 64}
    r["identity_digest"] = av.identity_digest(r)
    return r


def test_isolation_resolver_accepts_only_an_exited_pinned_microvm():
    assert isolation_problems(exited()) == []
    assert isolation_problems(None)
    for mutate in (lambda r: r.update(status="BOOTING"), lambda r: r.update(status="TAMPERED"),
                   lambda r: r.update(isolation_class=CONTAINER_ISOLATION_CLASS),
                   lambda r: r["kernel"].update(sha256="sha256:" + "0" * 64),
                   lambda r: r["firecracker"].update(sha256="sha256:" + "0" * 64),
                   lambda r: r["rootfs"].update(sha256="sha256:" + "9" * 64),      # digest no longer recomputes
                   lambda r: r["vm"].update(network="tap0")):
        r = json.loads(json.dumps(exited()))
        mutate(r)
        assert isolation_problems(r), r


def test_recorder_writes_versioned_records_as_the_sandbox_manager():
    eng, rid = world()
    rec = IsolationRecorder(eng)
    rec.write(rid, {**exited(), "status": "BOOTING"})
    rec.write(rid, exited())
    data, ver = rec.current(rid)
    assert ver == 2 and data["status"] == "EXITED" and data["run_id"] == rid and isolation_problems(data) == []
    with eng.store.read() as u:
        evs = [e for e in u.events.since(0) if e.envelope["subject"]["id"] == rid
               and e.envelope["subject"]["type"] == "record:run_isolation"]
    assert len(evs) == 2 and all(thaw(e.envelope.get("actor")) == av.ACTOR for e in evs)
    with pytest.raises(PolicyDenied):
        rec.write(new_id("run"), exited())                         # no run record: no microVM


def test_container_sandboxes_are_recorded_as_not_microvm():
    eng, rid = world()

    class ContainerBackend:
        def host_paths(self, run_id, profile):
            return {"workspace": f"/srv/{run_id}/ws", "context_bundle": f"/srv/{run_id}/cb"}

        def create(self, run_id, plan):
            return {"kind": "container", "isolation_class": CONTAINER_ISOLATION_CLASS}

        def destroy(self, run_id, *, reason):
            pass

    SandboxManager(eng, ContainerBackend()).create(rid)
    data, _ = IsolationRecorder(eng).current(rid)
    assert data["isolation_class"] == CONTAINER_ISOLATION_CLASS and data["status"] == "CONTAINER"
    assert isolation_problems(data)


class FakeAdapter:
    """Workstream C's adapter surface the backend uses (paths, network, declare, destroy); C's composed test uses the
    real PiAdapter."""
    isolation, network = "microvm", "none"

    def __init__(self, root, runtime):
        self.root, self.runtime, self.destroyed = root, runtime, []

    def workspace(self, ref):
        return self.root / "ws" / ref

    def bundle_path(self, run_id):
        return self.root / "bundles" / run_id

    def store_dir(self, store, run_id):
        return self.root / store / run_id

    def declare(self):
        return {"adapter": {"digest": "sha256:" + "e" * 64}}

    def destroy(self, run_id, *, reason):
        self.destroyed.append((run_id, reason))


def test_microvm_backend_description_and_host_paths(tmp_path):
    eng, rid = world()
    ad = FakeAdapter(tmp_path, MicrovmRuntime(tmp_path / "art", short_root()))
    be = MicrovmSandboxBackend(ad, workspace_ref_of=lambda r: "main")
    assert be.host_paths(rid, "builder") == {"workspace": str(tmp_path / "ws" / "main"),
                                             "context_bundle": str(tmp_path / "bundles" / rid)}
    SandboxManager(eng, be).create(rid)
    from asmh.security.api import sandbox_plan
    backend = sandbox_plan(eng, rid)["backend"]
    assert backend["kind"] == "microvm" and backend["isolation_class"] == "MICROVM"
    assert backend["network_enforced"] == "none" and set(backend["paths"]) == {"workspace", "context_bundle"}
    assert IsolationRecorder(eng).current(rid) == (None, 0)        # the runtime writes it at boot, not the plan
    be.destroy(rid, reason="R12")
    assert ad.destroyed == [(rid, "R12")]


def test_microvm_backend_refuses_container_adapters(tmp_path):
    ad = FakeAdapter(tmp_path, MicrovmRuntime(tmp_path / "art", short_root()))
    ad.isolation = "container"
    with pytest.raises(PolicyDenied):
        MicrovmSandboxBackend(ad, workspace_ref_of=lambda r: "main")
    ad.isolation, ad.runtime = "microvm", object()                   # claims microVM, runs on something else
    with pytest.raises(PolicyDenied):
        MicrovmSandboxBackend(ad, workspace_ref_of=lambda r: "main")


# ------------------------------------------------------------------------------------------------ fail closed
def test_no_kvm_or_unpinned_artefacts_never_fall_back(tmp_path):
    art = tmp_path / "art"
    art.mkdir()
    (art / "firecracker").write_bytes(b"not firecracker")
    (art / "vmlinux").write_bytes(b"not the kernel")
    rt = MicrovmRuntime(art, short_root(), docker=[str(fake_docker(tmp_path))])
    ok, err = rt.start_detached(av.name_for(new_id("run")), "img", ["true"], ["--network", "none", "--read-only"])
    assert not ok and "pinned" in err
    assert rt.run_once("img", ["true"], ["--network", "none", "--read-only"], 5)[0] == 125


def test_agent_runs_need_the_recorder(tmp_path, monkeypatch):
    rt = MicrovmRuntime(tmp_path / "art", short_root())
    monkeypatch.setattr(rt, "_pinned", lambda: (Path("/fc"), Path("/k")))
    ok, err = rt.start_detached(av.name_for(new_id("run")), "img", ["true"], ["--network", "none", "--read-only"])
    assert not ok and "recorder" in err


# ------------------------------------------------------------------------------------------------ rootfs identity
def fake_docker(tmp_path: Path) -> Path:
    """Scripted image source: one image whose export is a tiny tree with /usr/bin/python3."""
    src = tmp_path / "image-tree"
    (src / "usr" / "bin").mkdir(parents=True, exist_ok=True)
    (src / "usr" / "bin" / "python3").write_text("#!/bin/true\n")
    (src / "etc").mkdir(exist_ok=True)
    (src / "etc" / "os-release").write_text("ID=test\n")
    script = tmp_path / "docker"
    script.write_text(f"""#!{sys.executable}
import json, subprocess, sys
a = sys.argv[1:]
if a[:2] == ["image", "inspect"]:
    print("sha256:" + "1" * 64 if a[3] == "{{{{.Id}}}}" else json.dumps({{"Env": ["PATH=/usr/bin"]}}))
elif a[0] == "create":
    print("cid")
elif a[0] == "export":
    sys.stdout.flush()
    subprocess.run(["tar", "-c", "-C", {str(src)!r}, "."], stdout=sys.stdout.buffer)
elif a[0] == "rm":
    pass
else:
    sys.exit(2)
""")
    script.chmod(0o755)
    return script


def test_rootfs_is_built_with_the_init_and_mount_points_and_cached_by_identity(tmp_path):
    rt = MicrovmRuntime(tmp_path / "art", short_root(), docker=[str(fake_docker(tmp_path))])
    targets = [("dir", "/workspace"), ("file", "/asmh/run/config.json"), ("dir", "/asmh/sock")]
    img, sha, image_id = rt.rootfs("img", targets)
    assert image_id == "sha256:" + "1" * 64 and av.sha256_file(img) == sha
    init = av._debugfs_cat(img, av.INIT_PATH)
    assert init.startswith("#!/usr/bin/python3\n") and init.endswith(av.INIT_SRC.read_text())
    for p in ("/workspace", "/asmh/sock", "/spec", "/status", "/asmh-files/vdd"):
        st = subprocess.run(["debugfs", "-R", f"stat {p}", str(img)], capture_output=True, text=True)
        assert "Type: directory" in st.stdout, p
    assert av._debugfs_cat(img, "/asmh/run/config.json") == ""
    assert rt.rootfs("img", targets) == (img, sha, image_id)                     # cache hit
    img2, _sha2, _ = rt.rootfs("img", targets + [("dir", "/other")])
    assert img2 != img                                                           # mount points are in the key


def test_an_altered_cached_rootfs_is_rebuilt_never_booted(tmp_path):
    rt = MicrovmRuntime(tmp_path / "art", short_root(), docker=[str(fake_docker(tmp_path))])
    img, sha, _ = rt.rootfs("img", [("dir", "/workspace")])
    with open(img, "r+b") as f:
        f.seek(4096 * 3)
        f.write(b"tampered")
    tampered = av.sha256_file(img)
    assert tampered != sha
    img2, sha2, _ = rt.rootfs("img", [("dir", "/workspace")])
    assert sha2 == av.sha256_file(img2) != tampered
    assert json.loads((img2.parent / "rootfs.json").read_text())["sha256"] == sha2


# ------------------------------------------------------------------------------------------------ copy-back
def test_rw_drive_is_copied_back_and_replaces_the_host_tree(tmp_path):
    seed = tmp_path / "seed"
    (seed / "pkg").mkdir(parents=True)
    (seed / "pkg" / "a.py").write_text("print(1)\n")
    (seed / "new.txt").write_text("from the guest\n")
    img = tmp_path / "ws.ext4"
    av.make_drive(img, seed)
    host = tmp_path / "host"
    host.mkdir()
    (host / "stale.txt").write_text("deleted in the guest\n")
    av._copy_back(img, host, tmp_path / "scratch")
    assert sorted(p.relative_to(host).as_posix() for p in host.rglob("*")) == ["new.txt", "pkg", "pkg/a.py"]
    assert (host / "pkg" / "a.py").read_text() == "print(1)\n"
    assert not stat.S_ISLNK(os.lstat(host / "new.txt").st_mode)


@pytest.mark.parametrize("left,why", [("holes", "/ holds files larger than the 64 MB of its drive"), ("depth", "folders inside each other")])
def test_a_drive_whose_files_claim_more_than_it_holds_is_left_where_it_is(tmp_path, left, why):
    """V-YB-05, one step further: the copy wrote every hole out and filled the host's disk. The run ended in order and says why its work is missing."""
    seed, host, d = tmp_path / "seed", tmp_path / "host", tmp_path / "vm"
    for x in (seed, host, d):
        x.mkdir()
    (host / "old.txt").write_text("before the run")
    (seed / "exit_code").write_text("0")
    av.make_drive(d / "status.ext4", seed)
    (seed / "exit_code").unlink()
    if left == "depth":                                                     # V-YC-03: no host tool goes on that far
        (seed / "/".join("d" * 210)).mkdir(parents=True)
    av.make_drive(d / "ws.ext4", seed)
    (seed / "big").touch()
    for request in () if left == "depth" else (f"write {seed / 'big'} /big", f"sif /big size {200 << 30}"):
        subprocess.run(["debugfs", "-w", "-R", request, str(d / "ws.ext4")], check=True, capture_output=True)
    (d / "rootfs").write_bytes(b"r")
    vm = av._Vm("n", None, d, proc=SimpleNamespace(wait=lambda: 0, returncode=0))
    rt = av.MicrovmRuntime.__new__(av.MicrovmRuntime)
    rt.recorder, rt._lock, rt._vms = None, threading.Lock(), {"n": vm}
    rt._harvest(vm, {"rootfs": {"sha256": av.sha256_file(d / "rootfs")}}, d / "rootfs",
                [{"drive_id": "ws", "kind": "dir", "read_only": False, "image": str(d / "ws.ext4"), "host": str(host)}], io.BytesIO())
    got = rt.status("n")
    assert got["exit_code"] == 0 and why in got["not_kept"] and "not taken over" in got["error"], got
    assert [p.name for p in host.iterdir()] == ["old.txt"]                    # what waits for the work gets an error, never half a tree


def test_a_folder_the_agent_writes_has_room_for_a_large_environment_and_costs_the_host_only_what_is_written(tmp_path):
    """VM-08: 512 MiB of room was too little for a large virtual environment or a C++ build."""
    seed, img = tmp_path / "ws", tmp_path / "ws.ext4"
    seed.mkdir()
    (seed / "a.py").write_text("x = 1\n")
    av.make_drive(img, seed, spare_mib=av.WORK_SPARE_MIB)
    said = dict(line.split(":", 1) for line in subprocess.run(["dumpe2fs", "-h", str(img)], capture_output=True, text=True,
                                                              env={"PATH": "/usr/sbin:/sbin:/usr/bin:/bin"}).stdout.splitlines() if ":" in line)
    assert int(said["Free blocks"]) * int(said["Block size"]) > 3 << 30 and int(said["Free inodes"]) > 200_000
    assert img.stat().st_blocks * 512 < 200 << 20


def test_image_symlinks_are_never_followed_on_the_host(tmp_path):
    tree = tmp_path / "tree"
    (tree / "usr" / "bin").mkdir(parents=True)
    outside = tmp_path / "host-dir"
    outside.mkdir()
    (tree / "workspace").symlink_to(outside)                       # an image symlink to an absolute (host) path
    (tree / "etc").symlink_to("/etc")
    with pytest.raises(ValidationError):
        av.in_tree(tree, "/workspace", make=True)
    with pytest.raises(ValidationError):
        av.in_tree(tree, "/etc/passwd")
    with pytest.raises(ValidationError):
        av.in_tree(tree, "/usr/../etc")
    (tree / "file").write_text("x")
    with pytest.raises(ValidationError):
        av.in_tree(tree, "/file", make=True)
    assert av.in_tree(tree, "/a/b", make=True) == tree / "a" / "b" and (tree / "a" / "b").is_dir()
    assert list(outside.iterdir()) == []
    (tree / "opt" / "venv").mkdir(parents=True)
    (tree / "opt" / "venv" / "bin").symlink_to("/usr/bin")
    (tree / "usr" / "bin" / "python3").symlink_to("python3.12")
    assert av.MicrovmRuntime._guest_python(tree, {"Env": ["PATH=/opt/venv/bin:/usr/bin"]}) == "/usr/bin/python3"


def test_a_runs_root_too_long_for_unix_socket_paths_is_refused_up_front(tmp_path):
    with pytest.raises(ValidationError, match="Unix socket limit"):
        MicrovmRuntime(tmp_path / "art", tmp_path / ("x" * 80))
    MicrovmRuntime(tmp_path / "art", Path("/tmp") / "asmh-vms-t")


# ------------------------------------------------------------------------------------------------ run lifecycle
def fake_firecracker(tmp_path: Path, mode: str) -> Path:
    """Scripted VMM for the host-side lifecycle (the real boot runs on the KVM runner): `exit` writes the guest's
    exit code 0 into the status drive (real debugfs) and ends; `hang` says that its guest has started, as the guest init does, and runs
    until killed; `boots` hangs before its guest has started; `other` says it for another run's specification."""
    script = tmp_path / "firecracker"
    script.write_text(f"""#!{sys.executable}
import hashlib, json, subprocess, sys, time
cfg = json.load(open(sys.argv[sys.argv.index("--config-file") + 1]))
status = [d["path_on_host"] for d in cfg["drives"] if d["drive_id"] == "status"][0]
if {mode!r} in ("hang", "other"):
    spec = [d["path_on_host"] for d in cfg["drives"] if d["drive_id"] == "spec"][0]
    raw = subprocess.run([{shutil.which("debugfs")!r}, "-R", "cat /spec.json", spec], check=True, capture_output=True).stdout
    open("ready", "w").write(hashlib.sha256(raw + (b" " if {mode!r} == "other" else b"")).hexdigest())
    subprocess.run([{shutil.which("debugfs")!r}, "-w", "-R", "write ready ready", status], check=True, capture_output=True)
print("fake vmm booted", flush=True)
if {mode!r} in ("hang", "boots", "other"):
    time.sleep(600)
if {mode!r} == "slow_exit":     # the guest has delivered its result and is still writing /exit_code, then powers off
    time.sleep(2)
open("exit_code", "w").write("0")
subprocess.run([{shutil.which("debugfs")!r}, "-w", "-R", "write exit_code exit_code", status], check=True,
               capture_output=True)
""")
    script.chmod(0o755)
    return script


def lifecycle_runtime(tmp_path, monkeypatch, mode, grace=1.0):
    eng, rid = world()
    root = short_root()
    rt = MicrovmRuntime(tmp_path / "art", root, recorder=IsolationRecorder(eng), docker=[str(fake_docker(tmp_path))],
                        remove_grace_s=grace)
    kernel = tmp_path / "vmlinux"
    kernel.write_bytes(b"k")
    monkeypatch.setattr(rt, "_pinned", lambda: (fake_firecracker(tmp_path, mode), kernel))
    ws = tmp_path / "ws"
    ws.mkdir()
    flags = sandbox_flags(network="none", workspace=ws, workspace_mode="ro", bundle=None)
    return eng, rid, rt, root, flags


def wait_done(rt, name, timeout=60):
    import time
    t0 = time.monotonic()
    while rt.running(name) and time.monotonic() - t0 < timeout:
        time.sleep(0.1)


def wait_record(rec, rid, status, timeout=60):
    import time
    t0 = time.monotonic()
    while (rec.current(rid)[0] or {}).get("status") != status and time.monotonic() - t0 < timeout:
        time.sleep(0.1)
    return rec.current(rid)


def test_a_vm_that_exits_is_recorded_exited_and_its_directory_removed(tmp_path, monkeypatch):
    eng, rid, rt, root, flags = lifecycle_runtime(tmp_path, monkeypatch, "exit")
    name = av.name_for(rid)
    ok, err = rt.start_detached(name, "img", ["true"], flags)
    assert ok, err
    wait_done(rt, name)
    assert rt.status(name) == {"state": "done", "exit_code": 0, "error": None}
    data, ver = IsolationRecorder(eng).current(rid)
    assert ver == 2 and data["status"] == "EXITED" and data["firecracker_exit"] == 0
    rt.remove(name)
    assert not [p for p in root.iterdir() if p.name.startswith(name)]          # no run dir, no kept console


def test_a_vm_removed_while_it_runs_never_stays_booting(tmp_path, monkeypatch):
    """A's KVM trial 49232019742: the run failed, the sandbox was destroyed (remove() while the VM ran) and the
    isolation record stayed BOOTING. The record must end FAILED, the harvest must not lose its files to remove(),
    and the console of the failed VM is kept beside the runs root for diagnosis."""
    eng, rid, rt, root, flags = lifecycle_runtime(tmp_path, monkeypatch, "hang")
    name = av.name_for(rid)
    ok, err = rt.start_detached(name, "img", ["true"], flags)
    assert ok, err
    rec = IsolationRecorder(eng)
    assert rec.current(rid)[0]["status"] == "BOOTING"
    import time
    t0 = time.monotonic()
    while not any("booted" in c.read_text() for c in root.glob(f"{name}-*/console.log")) and time.monotonic() - t0 < 30:
        time.sleep(0.1)
    rt.remove(name)                                                            # the destroy path, VM still running
    data, ver = wait_record(rec, rid, "FAILED")
    assert ver == 2 and data["status"] == "FAILED" and data["exit_code"] is None and "exit code" in data["error"]
    assert isolation_problems(data)
    t0 = time.monotonic()
    while [p for p in root.iterdir() if p.is_dir() and p.name.startswith(name)] and time.monotonic() - t0 < 30:
        time.sleep(0.1)
    assert not [p for p in root.iterdir() if p.is_dir() and p.name.startswith(name)]   # deleted after the harvest
    assert "fake vmm booted" in (root / f"{name}.console.log").read_text()


def test_a_destroy_right_after_the_result_waits_for_the_guests_own_exit(tmp_path, monkeypatch):
    """A's checkpoint 17 trial 49341128544: the run delivered its result and the sandbox was destroyed before the
    guest wrote /exit_code and powered off; remove() killed it at once and two completed runs were recorded FAILED.
    remove() now waits a bounded grace for the guest's own exit. The window is deterministic here: the scripted VMM
    writes its exit code 2 s after booting and remove() comes as soon as it has booted. On 265f818 this records
    FAILED (killed at once)."""
    eng, rid, rt, root, flags = lifecycle_runtime(tmp_path, monkeypatch, "slow_exit", grace=20.0)
    name = av.name_for(rid)
    ok, err = rt.start_detached(name, "img", ["true"], flags)
    assert ok, err
    import time
    t0 = time.monotonic()
    while not any("booted" in c.read_text() for c in root.glob(f"{name}-*/console.log")) and time.monotonic() - t0 < 30:
        time.sleep(0.05)
    rt.remove(name)                                                            # destroy right after the result
    data, ver = wait_record(IsolationRecorder(eng), rid, "EXITED")
    assert data["status"] == "EXITED" and data["exit_code"] == 0 and not isolation_problems(data)


def test_a_failing_harvest_still_ends_the_record_failed(tmp_path, monkeypatch):
    eng, rid, rt, _root, flags = lifecycle_runtime(tmp_path, monkeypatch, "exit")
    name = av.name_for(rid)

    def broken(*a, **k):
        raise OSError("debugfs vanished")
    monkeypatch.setattr(av, "_debugfs_cat", broken)
    ok, err = rt.start_detached(name, "img", ["true"], flags)
    assert ok, err
    wait_done(rt, name)
    assert rt.status(name)["state"] == "failed" and "harvest failed" in rt.status(name)["error"]
    data, ver = IsolationRecorder(eng).current(rid)
    assert ver == 2 and data["status"] == "FAILED" and "debugfs vanished" in data["error"]
    rt.remove(name)


def test_exposure_of_the_real_run_flags_and_the_protected_store_check(tmp_path):
    """Re-review CP17-03: the host paths an agent VM can reach are exactly its mounts and forwarded sockets, as
    parse_flags reads the adapter's real flags; a store inside, equal to or under an exposed path is reported."""
    ws, bundle, sock, store = (tmp_path / n for n in ("ws", "bundle", "sock", "variants"))
    for d in (ws, bundle, sock, store):
        d.mkdir()
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(str(sock / "model.sock"))
    try:
        flags = sandbox_flags(network="none", workspace=ws, workspace_mode="rw", bundle=bundle)
        flags += ["-v", f"{sock}:/asmh/sock:rw"]
        exposed = av.exposed_host_paths(av.parse_flags(flags))
        assert set(exposed) == {os.path.realpath(p) for p in (ws, bundle, sock, sock / "model.sock")}
        assert av.exposure_problems(exposed, store) == []
        leak = av.exposed_host_paths(av.parse_flags(flags + ["-v", f"{tmp_path}:/up:ro"]))
        assert av.exposure_problems(leak, store)                                 # a parent of the store
        inside = av.exposed_host_paths(av.parse_flags(flags + ["-v", f"{store}:/in:ro"]))
        assert av.exposure_problems(inside, store)
        os.symlink(store, tmp_path / "alias")
        assert av.exposure_problems([str(tmp_path / "alias")], store)            # links resolved
    finally:
        srv.close()


def test_the_isolation_record_lists_the_runs_exposure(tmp_path, monkeypatch):
    eng, rid, rt, root, flags = lifecycle_runtime(tmp_path, monkeypatch, "exit")
    name = av.name_for(rid)
    ok, err = rt.start_detached(name, "img", ["true"], flags)
    assert ok, err
    wait_done(rt, name)
    data, _ = IsolationRecorder(eng).current(rid)
    assert av.run_exposure(data) == av.exposed_host_paths(av.parse_flags(flags)) and not isolation_problems(data)
    with pytest.raises(ValidationError):
        av.run_exposure({"vm": {}})
    rt.remove(name)
