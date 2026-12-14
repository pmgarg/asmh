"""S1.9.7 / review D7: the Firecracker microVM verification executor, host-side parts that need no KVM (the VMs
themselves run on the KVM runner: python -m asmh.verify.microvm_selftest). Real ext4 images and debugfs, real Unix
sockets; the only stand-in is the Firecracker end of a vsock Unix socket (its documented CONNECT handshake)."""
from __future__ import annotations

import os
import socket
import subprocess
import threading
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied
from asmh.verify import microvm as M
from asmh.verify.service import ExecutorUnavailable

REAL_ACCESS = os.access


def ext4(path: Path, seed: Path, mib: int = 32) -> Path:
    subprocess.run(["mkfs.ext4", "-q", "-F", "-E", "root_owner=0:0", "-d", str(seed), str(path), f"{mib}M"],
                   check=True, capture_output=True)
    return path


def sif(image: Path, path: str, field: str, value: str) -> None:
    r = subprocess.run(["debugfs", "-w", "-R", f"sif {path} {field} {value}", str(image)], capture_output=True,
                       text=True)
    assert r.returncode == 0, r.stderr


@pytest.fixture
def trial_rootfs(tmp_path):
    seed = tmp_path / "trial"
    for d in ("opt", "mnt", "workspace", "etc", "tmp"):
        (seed / d).mkdir(parents=True)
    (seed / "asmh-init").write_text("#!/bin/sh\n")
    return ext4(tmp_path / "trial.ext4", seed)


# ---------------------------------------------------------------- rootfs
def test_the_verification_rootfs_carries_every_guest_file_root_owned_and_the_mount_points(trial_rootfs, tmp_path):
    out = M.make_verify_rootfs(trial_rootfs, tmp_path / "verify.ext4")
    for path, (src, mode) in M.GUEST_FILES.items():
        st = M.debugfs_stat(out, path)
        assert st["uid"] == 0 and st["gid"] == 0 and st["type"] == "regular" and st["mode"] == int(mode[-4:], 8)
        assert M.debugfs_cat(out, path) == src.read_text()
    for d in M.MOUNT_POINTS:
        assert M.debugfs_stat(out, d)["type"] == "directory"
    assert M.debugfs_cat(trial_rootfs, M.VERIFY_INIT) is None            # the pinned trial rootfs is not modified
    assert M.debugfs_cat(out, "/asmh-init") == "#!/bin/sh\n"


def test_the_guest_files_are_the_shipped_runner_and_agent():
    assert M.GUEST_FILES["/opt/asmh/inproc_runner.py"][0] == Path(M.__file__).parent / "inproc_runner.py"
    assert set(M.guest_file_digests()) == set(M.GUEST_FILES)
    assert f"init={M.VERIFY_INIT}" in M.BOOT_ARGS and "pci=off" in M.BOOT_ARGS


def test_the_artefact_pins_are_the_benchmark_environment_pins():
    from tools import bench_env
    assert M.FIRECRACKER_SHA256 == "sha256:" + bench_env.FC_BINARY_SHA256
    assert M.KERNEL_SHA256 == "sha256:" + bench_env.PINS["vmlinux"][1]


# ---------------------------------------------------------------- availability
def test_without_kvm_or_pinned_artefacts_the_executor_is_unavailable_never_a_result(tmp_path, trial_rootfs,
                                                                                    monkeypatch):
    ex = M.FirecrackerExecutor(tmp_path / "art", trial_rootfs, tmp_path / "work")
    monkeypatch.setattr(M.os, "access", lambda p, m: False if p == "/dev/kvm" else REAL_ACCESS(p, m))
    with pytest.raises(ExecutorUnavailable, match="/dev/kvm"):
        ex.identity()
    with pytest.raises(ExecutorUnavailable):
        ex.build(tmp_path, ["true"], 10)
    monkeypatch.setattr(M.os, "access", lambda p, m: True if p == "/dev/kvm" else REAL_ACCESS(p, m))
    (tmp_path / "art").mkdir()
    (tmp_path / "art" / "firecracker").write_bytes(b"not firecracker")
    (tmp_path / "art" / "vmlinux").write_bytes(b"not the kernel")
    with pytest.raises(ExecutorUnavailable, match="not the pinned artefact"):
        ex.identity()


def test_identity_names_microvm_isolation_and_is_stable(tmp_path, trial_rootfs, monkeypatch):
    art = tmp_path / "art"
    art.mkdir()
    (art / "firecracker").write_bytes(b"fc")
    (art / "vmlinux").write_bytes(b"k")
    monkeypatch.setattr(M, "FIRECRACKER_SHA256", M.sha256_file(art / "firecracker"))
    monkeypatch.setattr(M, "KERNEL_SHA256", M.sha256_file(art / "vmlinux"))
    monkeypatch.setattr(M.os, "access", lambda p, m: True if p == "/dev/kvm" else REAL_ACCESS(p, m))
    a = M.FirecrackerExecutor(art, trial_rootfs, tmp_path / "w1").identity()
    b = M.FirecrackerExecutor(art, trial_rootfs, tmp_path / "w2").identity()
    assert a == b and a["isolation"] == "MICROVM" and a["executor"] == "firecracker"
    assert a["trial_rootfs"] == M.sha256_file(trial_rootfs) and a["guest_files"] == M.guest_file_digests()


# ---------------------------------------------------------------- VM configs and profiles
def cfg(mode, **kw):
    drives = [("job", "/w/job.ext4", False), ("frozen_candidate", "/w/c.ext4", True)]
    if mode in ("in_process", "driver"):
        drives.append(("protected", "/w/p.ext4", True))
    return M.vm_config(kernel="/a/vmlinux", rootfs="/a/rootfs.ext4", drives=drives,
                       vsock_uds="/w/v.sock" if mode in ("service", "driver") else None, **kw)


@pytest.mark.parametrize("mode", ["build", "own_tests", "in_process", "service", "driver"])
def test_generated_configs_pass_the_independent_check(mode):
    assert M.vm_config_problems(cfg(mode), mode) == []


@pytest.mark.parametrize("edit,why", [
    (lambda c: c.__setitem__("network-interfaces", [{"iface_id": "eth0", "host_dev_name": "tap0"}]), "unexpected"),
    (lambda c: c.__setitem__("mmds-config", {}), "unexpected"),
    (lambda c: c["drives"][2].__setitem__("is_read_only", False), "only writable drive"),
    (lambda c: c["drives"][0].__setitem__("is_read_only", False), "read-only root"),
    (lambda c: c.__setitem__("vsock", {"guest_cid": 3, "uds_path": "/w/v.sock"}), "no vsock"),
    (lambda c: c["boot-source"].__setitem__("boot_args", "console=ttyS0 init=/bin/sh"), "boot args"),
    (lambda c: c["drives"].append({"drive_id": "secrets", "path_on_host": "/s", "is_read_only": True}), "differ"),
])
def test_a_widened_config_is_refused(edit, why):
    c = cfg("in_process")
    edit(c)
    assert any(why in p for p in M.vm_config_problems(c, "in_process"))


def test_the_test_interface_is_exactly_one_vsock_device():
    c = cfg("service")
    c["vsock"]["guest_cid"] = 2
    assert M.vm_config_problems(c, "service")
    c = cfg("service")
    del c["vsock"]
    assert M.vm_config_problems(c, "service")


def test_candidate_vms_follow_their_trust_zone_profiles():
    for mode in ("build", "own_tests", "service"):
        M._profile_check(mode, Path("/tmp/c"), None)
    M._profile_check("in_process", Path("/tmp/c"), Path("/tmp/p"))
    with pytest.raises(PolicyDenied):
        M._profile_check("in_process", Path("/tmp/c"), None)
    check = M.candidate_mount_plan("candidate_build")
    with pytest.raises(PolicyDenied):
        check("X", [("frozen_candidate", "ro"), ("protected_test_store", "ro")], "none", None)
    with pytest.raises(PolicyDenied):
        check("X", [("frozen_candidate", "rw")], "none", None)
    with pytest.raises(PolicyDenied):
        check("X", [("frozen_candidate", "ro")], "none", "asmh-verification-controller")


# ---------------------------------------------------------------- trusted report (in-process)
def report_image(tmp_path, *, res_uid=0, file_uid=0, file_mode="0100644", symlink=False):
    seed = tmp_path / "seed"
    io = seed / ".asmh" / "out" / "io" / "res"
    io.mkdir(parents=True)
    if symlink:
        (io / "junit.xml").symlink_to("/etc/passwd")
    else:
        (io / "junit.xml").write_text("<testsuite/>")
    img = ext4(tmp_path / "job.ext4", seed)
    sif(img, "/.asmh/out/io/res", "uid", str(res_uid))
    sif(img, "/.asmh/out/io/res", "mode", "040755")
    if not symlink:
        sif(img, "/.asmh/out/io/res/junit.xml", "uid", str(file_uid))
        sif(img, "/.asmh/out/io/res/junit.xml", "mode", file_mode)
    return img


def test_the_runner_report_is_read_only_when_uid_0_wrote_it(tmp_path):
    assert M.trusted_report(report_image(tmp_path)) == "<testsuite/>"


@pytest.mark.parametrize("kw", [{"file_uid": 10001}, {"res_uid": 10001}, {"file_mode": "0100666"},
                                {"file_mode": "0100664"}, {"symlink": True}])
def test_a_report_the_candidate_side_could_have_written_is_not_a_result(tmp_path, kw):
    assert M.trusted_report(report_image(tmp_path, **kw)) is None


def test_a_missing_report_is_not_a_result(tmp_path):
    seed = tmp_path / "s"
    seed.mkdir()
    assert M.trusted_report(ext4(tmp_path / "j.ext4", seed)) is None


# ---------------------------------------------------------------- vsock relay
class FakeFirecrackerVsock:
    """The host end of a Firecracker vsock device (its documented protocol): a host connection to ``uds`` sends
    ``CONNECT <port>\\n`` and gets ``OK <n>\\n`` when the guest listens on that port, else the socket is closed."""

    def __init__(self, uds: str, listening: set[int]):
        self.listening = listening
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.bind(uds)
        self.s.listen(8)
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            line = b""
            while not line.endswith(b"\n"):
                line += c.recv(1)
            port = int(line.split()[1])
            if port not in self.listening:
                c.close()
                continue
            c.sendall(b"OK 1073741824\n")
            threading.Thread(target=lambda c=c: (c.sendall(b"echo:" + c.recv(100)), c.close()), daemon=True).start()


def test_the_relay_joins_a_driver_connection_to_the_candidate_test_interface_only(tmp_path):
    FakeFirecrackerVsock(str(tmp_path / "c.sock"), {M.TEST_INTERFACE_PORT})
    relay = M.VsockRelay(str(tmp_path / "c.sock"), str(tmp_path / "d.sock")).start()
    try:
        assert relay.path == str(tmp_path / "d.sock") + f"_{M.TEST_INTERFACE_PORT}"
        assert oct(os.stat(relay.path).st_mode & 0o777) == "0o600"
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect(relay.path)
        s.sendall(b"GET")
        assert s.recv(100) == b"echo:GET" and relay.connections == 1
        assert sorted(p.name for p in tmp_path.iterdir() if p.name.startswith("d.sock")) == [Path(relay.path).name]
    finally:
        relay.close()


def test_a_candidate_not_listening_is_not_ready(tmp_path):
    FakeFirecrackerVsock(str(tmp_path / "c.sock"), set())
    with pytest.raises(OSError):
        M.candidate_connect(str(tmp_path / "c.sock"), M.TEST_INTERFACE_PORT, 2)
    relay = M.VsockRelay(str(tmp_path / "c.sock"), str(tmp_path / "d.sock"))
    try:
        import time
        assert relay.wait_candidate(time.monotonic() + 1) is False
    finally:
        relay.close()


# ---------------------------------------------------------------- composition helper
def test_the_composition_helper_never_downgrades_a_configured_microvm(tmp_path, trial_rootfs, monkeypatch):
    from asmh.verify.api import DockerExecutor, verification_executor
    assert isinstance(verification_executor(), DockerExecutor)
    with pytest.raises(ExecutorUnavailable, match="required"):
        verification_executor(require_microvm=True)
    with pytest.raises(ExecutorUnavailable, match="together"):
        verification_executor(artefacts=tmp_path)
    monkeypatch.setattr(M.os, "access", lambda p, m: False if p == "/dev/kvm" else REAL_ACCESS(p, m))
    with pytest.raises(ExecutorUnavailable, match="/dev/kvm"):
        verification_executor(artefacts=tmp_path, rootfs=trial_rootfs)
    art = tmp_path / "art"
    art.mkdir()
    (art / "firecracker").write_bytes(b"fc")
    (art / "vmlinux").write_bytes(b"k")
    monkeypatch.setattr(M, "FIRECRACKER_SHA256", M.sha256_file(art / "firecracker"))
    monkeypatch.setattr(M, "KERNEL_SHA256", M.sha256_file(art / "vmlinux"))
    monkeypatch.setattr(M.os, "access", lambda p, m: True if p == "/dev/kvm" else REAL_ACCESS(p, m))
    monkeypatch.setattr(M.tempfile, "gettempdir", lambda: str(tmp_path))
    ex = verification_executor(artefacts=art, rootfs=trial_rootfs)
    assert isinstance(ex, M.FirecrackerExecutor) and ex.identity()["isolation"] == "MICROVM"


# ---------------------------------------------------------------- exit status of a killed step (KVM run 49204674249)
def test_a_step_killed_by_its_timeout_is_reported_as_timed_out(tmp_path):
    import importlib.util
    spec = importlib.util.spec_from_file_location("verify_agent", M.GUEST_DIR / "verify_agent.py")
    agent = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(agent)
    assert agent.exit_status(-9) == 137 and agent.exit_status(-15) == 143
    assert agent.exit_status(0) == 0 and agent.exit_status(124) == 124
    r = subprocess.run(["timeout", "-s", "KILL", "1", "sleep", "30"], start_new_session=True)
    assert agent.exit_status(r.returncode) in (124, 137)
    ex = M.FirecrackerExecutor(tmp_path, tmp_path)
    for code, timed_out in (("-9", True), ("137", True), ("124", True), ("1", False), ("0", False)):
        seed = tmp_path / f"s{code}" / ".asmh" / "out"
        seed.mkdir(parents=True)
        (seed / "exit_code").write_text(code + "\n")
        img = ext4(tmp_path / f"j{code}.ext4", tmp_path / f"s{code}")
        (tmp_path / "console.log").write_text("")
        vm = M._Vm(tmp_path, None, img, None)
        res = ex._result(vm, False, None, False)
        assert res.timed_out is timed_out and res.exit_code == (137 if code == "-9" else int(code))
