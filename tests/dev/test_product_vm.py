"""Product sessions in a microVM (asmh/verify/product_vm.py; the independent reviewer's decision of 2026-12-26: whole-product
validation counts as evidence only when it ran in a Firecracker microVM).

Here without KVM: the choice of the engine, its pins, the tree and stream exchange with an untrusted guest, and one whole session
through the real root file system, guest agent and host code on a stand-in machine (product_vm_stand_in.py). The isolation itself
is proven by tests/dev/kvm_product_vm.py on the KVM runner."""
from __future__ import annotations

import hashlib
import io
import json
import os
import socket
import subprocess
import tarfile
import threading
import time
from pathlib import Path

import pytest

from asmh.verify import microvm as MV
from asmh.verify import product_vm as PV
from asmh.verify.guest import product_agent as GA
from asmh.verify.product_runtime import ProductSandbox
from asmh.verify.service import RUNNER_IMAGE, ExecutorUnavailable
from tests.dev.product_vm_stand_in import StandInEngine
from tests.dev.test_product_runtime import SERVICES, manifest, needs_grader, sample

ROOT = Path(__file__).resolve().parents[2]


# ------------------------------------------------------------------ the exchange of folders
def _carry(src: Path, dst: Path, before: dict) -> dict:
    """One exchange src -> dst of what changed since ``before``; the new state of src."""
    now = GA.scan(str(src))
    buf = io.BytesIO()
    GA.send_tree(buf, str(src), now, *GA.changes(before, now))
    buf.seek(0)
    GA.receive_tree(buf, str(dst), GA.read_line(buf))
    assert buf.read() == b""
    return now


def _seen(root: Path) -> dict:
    return {p: e[:5] for p, e in GA.scan(str(root)).items()}


def test_what_a_program_closed_can_be_read_by_the_process_that_collects_it(tmp_path):
    """As an ordinary user, whom `chmod 000` keeps from a file of its own; the other side of the exchange keeps every mode as it is."""
    a = tmp_path / "a"
    (a / "d").mkdir(parents=True)
    (a / "d" / "x").write_text("built")
    now = GA.scan(str(a))
    now["d"], now["d/x"] = ("d", 0, *now["d"][2:]), ("f", 0, *now["d/x"][2:])
    for name, also, mode in (("kept", {}, 0), ("mine", {"also": 0o600}, 0o600)):
        buf = io.BytesIO()
        GA.send_tree(buf, str(a), now, *GA.changes({}, now))
        buf.seek(0)
        GA.receive_tree(buf, str(tmp_path / name), GA.read_line(buf), **also)
        assert GA.scan(str(tmp_path / name))["d/x"][1] == mode
    assert (tmp_path / "mine" / "d" / "x").read_text() == "built"


def test_a_folder_is_the_same_on_both_sides_and_only_changes_travel(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    (a / "d" / "empty").mkdir(parents=True)
    (a / "d" / "x.sh").write_bytes(b"\0" * 3_000_000 + b"end")
    os.chmod(a / "d" / "x.sh", 0o755)
    os.utime(a / "d" / "x.sh", ns=(5, 1_700_000_000_123_456_789))
    (a / "link").symlink_to("/etc/passwd")
    (a / "gone").write_text("1")
    (a / "turns").write_text("a file first")
    first = _carry(a, b, {})
    assert _seen(a) == _seen(b) and os.readlink(b / "link") == "/etc/passwd"
    (a / "gone").unlink()
    (a / "turns").unlink()
    (a / "turns" / "deep").mkdir(parents=True)
    (a / "turns" / "deep" / "f").write_text("a folder now")
    now = GA.scan(str(a))
    assert GA.changes(first, now) == (["turns", "turns/deep", "turns/deep/f"], ["gone"])
    _carry(a, b, first)
    assert _seen(a) == _seen(b) and GA.changes(now, GA.scan(str(a))) == ([], [])
    (a / "d" / "x.sh").write_bytes(b"\1" * 3_000_000 + b"end")                 # same size and time: the change time tells
    os.utime(a / "d" / "x.sh", ns=(5, 1_700_000_000_123_456_789))
    assert GA.changes(now, GA.scan(str(a)))[0] == ["d/x.sh"]


F = ["f", 0o644, 1, 0, ""]


@pytest.mark.parametrize("entries,gone", [
    ([["../out", *F]], []), ([["/out", *F]], []), ([["a/../../out", *F]], []), ([["a//b", *F]], []), ([[".", *F]], []),
    ([["in", "l", 0o777, 0, 0, "OUT"], ["in/out", *F]], []),                      # through a link it sent itself
    ([["was/out", *F]], []),                                                      # through a link that was there before
    ([["x", "p", 0o644, 0, 0, ""]], []), ([["x", "f", 0o644, -1, 0, ""]], []), ([["x", "f", 0o644, 1 << 60, 0, ""]], []),
    ([["", "l", 0o777, 0, 0, "OUT"]], []), ([["", *F]], []), ([["", "l", 0o777, 0, 0, "OUT"], ["keep", *F]], []),       # VM-05: the root itself
    ([["x", "f", 0o644, True, 0, ""]], []), ([["x"]], []), ("x", []), ([], ["../keep"]), ([], ["was/keep"]), ([], [""])])
def test_what_the_guest_sends_never_leaves_the_folder(tmp_path, entries, gone):
    out, root = tmp_path / "outside", tmp_path / "root"
    out.mkdir()
    root.mkdir()
    (out / "keep").write_text("kept")
    (root / "was").symlink_to(out)
    entries = json.loads(json.dumps(entries).replace("OUT", str(out)))
    try:
        GA.receive_tree(io.BytesIO(b"X" * 8), str(root), {"entries": entries, "gone": gone})
        assert (entries, gone) == ([], ["was/keep"])                              # a path below a link: left alone, not followed
    except ValueError:
        pass
    assert sorted(p.name for p in out.iterdir()) == ["keep"] and sorted(p.name for p in tmp_path.iterdir()) == ["outside", "root"]
    assert root.is_dir() and not root.is_symlink()


def test_a_file_that_ends_early_is_an_error(tmp_path):
    (tmp_path / "r").mkdir()
    with pytest.raises(ConnectionError):
        GA.receive_tree(io.BytesIO(b"abc"), str(tmp_path / "r"), {"entries": [["x", "f", 0o644, 9, 0, ""]], "gone": []})


def test_each_direction_of_a_carried_connection_ends_on_its_own():
    """`docker exec -i` ends its input and still reads the answer; Firecracker's vsock cannot end one half alone."""
    client, near = socket.socketpair()
    host, guest = socket.socketpair()
    far, server = socket.socketpair()
    for pair in ((near, host), (far, guest)):
        threading.Thread(target=GA.join, args=pair, daemon=True).start()
    client.sendall(b"q" * 200_000)
    client.shutdown(socket.SHUT_WR)
    got = b""
    while b := server.recv(65536):
        got += b
    server.sendall(b"answer after the end of the question")
    server.close()
    assert got == b"q" * 200_000 and client.recv(100) == b"answer after the end of the question" and client.recv(1) == b""


# ------------------------------------------------------------------ the VM's configuration, and which engine
def _cfg(mode="session"):
    drives = {"session": [("store", "/s", True), ("scratch", "/w", False)],
              "prepare": [("images", "/i", True), ("store", "/s", False), ("temporary", "/t", False)]}[mode]
    return PV.product_vm_config(kernel="/k", rootfs="/r", mode=mode, drives=drives, uds="/v")


@pytest.mark.parametrize("mode", ["session", "prepare"])
def test_the_generated_config_is_the_planned_one(mode):
    assert PV.product_vm_problems(_cfg(mode), mode) == []


@pytest.mark.parametrize("edit", [
    lambda c: c.update({"network-interfaces": [{"iface_id": "eth0", "host_dev_name": "tap0"}]}),
    lambda c: c.update({"mmds-config": {}}), lambda c: c.pop("vsock"),
    lambda c: c["drives"][0].update(is_read_only=False), lambda c: c["drives"][1].update(is_read_only=False),
    lambda c: c["drives"].append({"drive_id": "protected", "path_on_host": "/p", "is_root_device": False, "is_read_only": True}),
    lambda c: c["boot-source"].update(boot_args="init=/bin/sh"), lambda c: c["vsock"].update(guest_cid=2)])
def test_any_other_config_is_refused(edit):
    c = _cfg()
    edit(c)
    assert PV.product_vm_problems(c, "session")


class _Executor:
    def __init__(self, isolation, artefacts=None):
        self.isolation, self.artefacts = isolation, artefacts

    def identity(self):
        return {"isolation": self.isolation}


def test_the_verifiers_executor_chooses_and_nothing_steps_back(tmp_path, monkeypatch):
    monkeypatch.delenv(PV.ROOTFS_ENV, raising=False)
    host = PV.engine_for(_Executor(PV.CONTAINER), ())
    assert isinstance(host, PV.HostEngine) and host.identity()["isolation"] == PV.CONTAINER
    for ex in (_Executor(PV.MICROVM, tmp_path), _Executor(PV.MICROVM)):
        with pytest.raises(ExecutorUnavailable, match="product sessions must too"):
            PV.engine_for(ex, ())
    monkeypatch.setenv(PV.ROOTFS_ENV, str(tmp_path / "no-such.ext4"))
    plane = PV.PlaneEngine(_Executor(PV.MICROVM, tmp_path), lambda: ())
    for use in (plane.identity, plane.open, plane.open):                          # refused each time, never the machine's engine
        with pytest.raises(ExecutorUnavailable):
            use()


def test_a_sandbox_of_a_microvm_plane_without_one_runs_nothing(tmp_path, monkeypatch):
    monkeypatch.delenv(PV.ROOTFS_ENV, raising=False)
    ran = []
    monkeypatch.setattr(PV, "_host_docker", lambda *a, **k: ran.append(a))
    plane = PV.PlaneEngine(_Executor(PV.MICROVM, tmp_path), lambda: ())
    with pytest.raises(ExecutorUnavailable):
        ProductSandbox(None, manifest(), {}, engine=plane).__enter__()
    assert ran == []


# ------------------------------------------------------------------ pins, and a guest that does not do its part
@pytest.fixture(scope="module")
def tiny_rootfs(tmp_path_factory):
    p = tmp_path_factory.mktemp("rootfs") / "tiny.ext4"
    for d in ("opt", "asmh"):
        (p.parent / "seed" / d).mkdir(parents=True)
    MV.make_drive(p, p.parent / "seed", 16)
    return p


@pytest.fixture
def engine(tmp_path, tiny_rootfs, monkeypatch):
    """The real engine with its pins pointed at stand-in files; the "VM" is a process that says nothing."""
    art = tmp_path / "art"
    art.mkdir()
    (art / "firecracker").write_text("#!/bin/sh\nexec sleep 60\n")
    os.chmod(art / "firecracker", 0o755)
    (art / "vmlinux").write_text("kernel")
    monkeypatch.setattr(MV, "FIRECRACKER_SHA256", MV.sha256_file(art / "firecracker"))
    monkeypatch.setattr(MV, "KERNEL_SHA256", MV.sha256_file(art / "vmlinux"))
    monkeypatch.setattr(PV.MicrovmEngine, "_check_host", lambda self: None)
    images = {"runner:dev": "sha256:" + "1" * 64}
    monkeypatch.setattr(PV, "host_image_id", lambda ref, what="": images[ref])
    e = PV.MicrovmEngine(art, tiny_rootfs, tuple(images))
    e.host_images = images
    return e


def test_the_identity_names_everything_and_stays_the_same(engine):
    a = engine.identity()
    assert a["isolation"] == "MICROVM" and a["firecracker"] == MV.FIRECRACKER_SHA256 and a["kernel"] == MV.KERNEL_SHA256
    assert a["images"] == engine.host_images and a["rootfs"].startswith("sha256:") and a == engine.identity()
    again = PV.MicrovmEngine(engine.artefacts, engine.rootfs, engine.images)
    assert again.identity() == a                                                  # another process derives the same one


def test_no_kvm_is_unavailable(engine, monkeypatch):
    monkeypatch.undo()
    monkeypatch.setattr(PV.os, "access", lambda *a: False)
    with pytest.raises(ExecutorUnavailable, match="/dev/kvm"):
        engine.identity()


@pytest.mark.parametrize("what", ["kernel", "firecracker", "rootfs", "store"])
def test_a_changed_artefact_is_never_booted(engine, tmp_path, monkeypatch, what):
    store = tmp_path / "store.ext4"
    store.write_text("store")
    monkeypatch.setattr(engine, "_make_store", lambda ids: (store, MV.sha256_file(store), {i: i for i in ids}))
    monkeypatch.setattr(PV, "READY_S", 0.5)
    engine.identity()
    with pytest.raises(ExecutorUnavailable, match="never answered"):
        engine.open()                                                             # the store is made; this guest says nothing
    booted = []
    monkeypatch.setattr(engine, "_boot", lambda *a: booted.append(a))
    p = {"kernel": engine.artefacts / "vmlinux", "firecracker": engine.artefacts / "firecracker", "rootfs": engine._own_rootfs,
         "store": store}[what]
    os.chmod(p, 0o600)
    with open(p, "ab") as f:
        f.write(b"x")
    with pytest.raises(ExecutorUnavailable, match="not the (pinned|recorded)"):
        engine.open()
    assert booted == []


def test_a_name_that_moves_to_another_image_changes_nothing(engine, tmp_path, monkeypatch):
    """VM-02: another job of the machine builds an image under the same name while the plane runs. The names are read once; every session
    has the recorded image, from the finished store or, before there is one, by its id."""
    recorded, asked, booted = dict(engine.host_images), [], []
    before = engine.identity()
    engine.host_images["runner:dev"] = "sha256:" + "2" * 64
    engine.host_images[recorded["runner:dev"]] = recorded["runner:dev"]                       # the machine still has it, without its name
    monkeypatch.setattr(PV, "_host_docker", lambda *a, **k: asked.append(a) or subprocess.CompletedProcess(a, 1, b"", b"stop here"))
    with pytest.raises(ExecutorUnavailable, match="could not be saved"):
        engine.open()
    assert asked[0][0] == "save" and asked[0][3:] == (recorded["runner:dev"],) and engine.identity() == before
    del engine.host_images[recorded["runner:dev"]]
    engine.host_images[recorded["runner:dev"]] = "sha256:" + "3" * 64
    with pytest.raises(ExecutorUnavailable, match="not the recorded one"):                    # gone before its store was made
        engine.open()
    store = tmp_path / "store.ext4"
    store.write_text("store")
    inside = {recorded["runner:dev"]: "sha256:" + "a" * 64}
    monkeypatch.setattr(engine, "_make_store", lambda ids: (store, MV.sha256_file(store), inside))
    monkeypatch.setattr(engine, "_start", lambda mode, drives, d, limit: booted.append(d) or (PV._Vm(d, subprocess.Popen(["true"])), [*inside.values()]))
    for _ in range(2):
        on = engine.open(["runner:dev"])
        assert on.image("runner:dev") == inside[recorded["runner:dev"]] and on.facts()["images"] == recorded
        with pytest.raises(ExecutorUnavailable, match="not one this product session was opened with"):
            on.image("sha256:" + "2" * 64)
        on.close()
    assert len(booted) == 2


def test_a_guest_that_never_answers_or_ends_is_unavailable_and_leaves_nothing(engine, tmp_path, monkeypatch):
    store = tmp_path / "store.ext4"
    store.write_text("store")
    monkeypatch.setattr(engine, "_make_store", lambda ids: (store, MV.sha256_file(store), {i: i for i in ids}))
    monkeypatch.setattr(PV, "READY_S", 1)
    procs, popen = [], subprocess.Popen

    def spy(cmd, *a, **k):
        p = popen(cmd, *a, **k)
        procs.append((cmd, p))
        return p
    monkeypatch.setattr(PV.subprocess, "Popen", spy)
    t0 = time.monotonic()
    with pytest.raises(ExecutorUnavailable, match="never answered"):
        engine.open()
    (vm,) = [p for cmd, p in procs if "--config-file" in cmd]
    assert vm.poll() is not None and time.monotonic() - t0 < 20 and list(engine.work.glob("vm-*")) == []
    (engine.artefacts / "firecracker").write_text("#!/bin/sh\nexit 1\n")
    monkeypatch.setattr(MV, "FIRECRACKER_SHA256", MV.sha256_file(engine.artefacts / "firecracker"))
    monkeypatch.setattr(PV, "READY_S", 60)
    t0 = time.monotonic()
    with pytest.raises(ExecutorUnavailable, match="ended"):
        engine.open()
    assert time.monotonic() - t0 < 10


def test_half_an_answer_ends_the_vm(tmp_path):
    a, b = socket.socketpair()
    vm = PV._Vm(tmp_path, subprocess.Popen(["sleep", "60"]), a.makefile("rwb"), a)
    b.sendall(b'{"ok": tr')
    with pytest.raises(ExecutorUnavailable):
        vm.ask({"op": "ready"}, timeout=0.5)
    assert vm.proc.poll() is not None
    with pytest.raises(ExecutorUnavailable, match="closed"):
        vm.ask({"op": "ready"})


# ------------------------------------------------------------------ whole sessions on the stand-in machine
@pytest.fixture(scope="module")
def stand_in(tmp_path_factory):
    out = tmp_path_factory.mktemp("pvm")
    r = subprocess.run(["bash", str(ROOT / "asmh/verify/images/product-vm/build.sh"), str(out)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-2000:]
    return StandInEngine(out, out / "product-vm-rootfs.ext4", (RUNNER_IMAGE,))


PROBE = ("import socket,sys\nfor fam,at in ((socket.AF_INET,('1.1.1.1',53)),(socket.AF_INET,('172.17.0.1',2375)),"
         "(socket.AF_VSOCK,(1,2375)),(socket.AF_VSOCK,(2,2375)),(socket.AF_VSOCK,(3,2375))):\n try:\n  s=socket.socket(fam); s.settimeout(3); "
         "s.connect(at); print('OPEN',at)\n except OSError as e: print('closed')")


@needs_grader
def test_the_whole_product_runs_through_the_vms_own_engine(stand_in, tmp_path):
    with ProductSandbox(sample(tmp_path), manifest(), SERVICES, engine=stand_in) as sb:
        for op in ({"op": "build"}, {"op": "install"}, {"op": "start"}, {"op": "probe", "what": "ready"}, {"op": "probe", "what": "dependency", "name": "ledger"}):
            o = sb.act(op)
            assert o["status"] == "PASS", (op, o)
        assert sb.artifact.startswith("sha256:")
        assert sb.act({"op": "api", "method": "POST", "path": "/api/expenses", "body": {"amount": 5, "payer": "ana"}})["code"] in (200, 201)
        assert sb.act({"op": "restart"})["status"] == "PASS"
        assert sb.act({"op": "api", "method": "GET", "path": "/api/expenses"})["body"]["items"][0]["payer"] == "ana"
        sep = sb.separation()
        assert sep["isolation"] == "MICROVM" and sep["runs_on"]["image_store"].startswith("sha256:") and sep["members_expected"]
        mine = f"label=asmh.product-session={sb.session}"
        assert subprocess.run(["docker", "ps", "-aq", "--filter", mine], capture_output=True).stdout == b""      # nothing of it here
        assert len(sb._docker("ps", "-aq", "--filter", mine).stdout.split()) == 3
        out = sb._docker("exec", "--user", "10001:10001", sb._product, "python", "-c", PROBE).stdout.decode()
        assert out.split() == ["closed"] * 5, out                                 # no network, and no way to the VM's own engine
        # the machine is gone in the middle: no observation, never a FAIL of the product
        sb._run_on._vm.end()
        with pytest.raises(ExecutorUnavailable):
            sb.act({"op": "api", "method": "GET", "path": "/api/expenses"})
        with pytest.raises(ExecutorUnavailable):
            sb.act({"op": "restart"})
    assert subprocess.run(["docker", "ps", "-aq", "--filter", mine], capture_output=True).stdout == b""


@needs_grader
def test_a_tree_changed_in_the_vm_is_seen(stand_in, tmp_path):
    (tmp_path / "t").mkdir()
    (tmp_path / "t" / "f").write_text("one")
    on = stand_in.open([RUNNER_IMAGE])
    try:
        image, args = on.image(RUNNER_IMAGE), ["run", "--rm", "--network", "none", "--user", "0:0"]
        on.mount(tmp_path / "t", "/t", ro=True)
        ro = on.docker(*args, *on.mount(tmp_path / "t", "/t", ro=True), image, "sh", "-c", "echo two > /t/f")
        assert ro.returncode != 0 and on.view_problems(tmp_path / "t") == []
        assert on.docker(*args, *on.mount(tmp_path / "t", "/t", ro=False), image, "sh", "-c",
                         "echo two > /t/f; touch -d @0 /t/f; mkfifo /t/p; echo new > /t/g").returncode == 0
        assert on.view_problems(tmp_path / "t") and (tmp_path / "t" / "f").read_text() == "one"
        on.collect(tmp_path / "t")
        assert (tmp_path / "t" / "f").read_text() == "two\n" and sorted(p.name for p in (tmp_path / "t").iterdir()) == ["f", "g"]
    finally:
        on.close()


def test_an_image_named_by_an_index_of_many_platforms_is_found_by_its_configuration(tmp_path):
    """A machine whose engine names images by their manifest (containerd store): an index lists every platform and an attestation, and
    the saved archive holds only this machine's."""
    blobs = {}

    def put(doc: dict) -> str:
        data = json.dumps(doc).encode()
        blobs[(d := hashlib.sha256(data).hexdigest())] = data
        return "sha256:" + d
    config = put({"architecture": "amd64", "os": "linux", "config": {"Cmd": ["sh"]}, "rootfs": {}})
    seen = put({"architecture": "unknown", "os": "unknown", "config": {}})
    index = put({"manifests": [{"digest": "sha256:" + "a" * 64, "platform": {"os": "linux", "architecture": "arm64"}},
                               {"digest": put({"config": {"digest": seen}}), "platform": {"os": "unknown"}},
                               {"digest": put({"config": {"digest": config}}), "platform": {"os": "linux", "architecture": "amd64"}}]})
    saved = tmp_path / "images.tar"
    with tarfile.open(saved, "w") as t:
        for name, data in [("manifest.json", json.dumps([{"Config": f"blobs/sha256/{config[7:]}"}]).encode()),
                           *((f"blobs/sha256/{d}", b) for d, b in blobs.items())]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    assert PV.saved_configs(saved, [index, config]) == {index: config, config: config}
    with pytest.raises(ExecutorUnavailable, match="not in what the machine's engine saved"):
        PV.saved_configs(saved, ["sha256:" + "b" * 64])
