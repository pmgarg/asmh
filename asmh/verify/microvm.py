"""Firecracker microVM verification executor (S1.9.7; NFR-SE-01, LLD C13.5 "fresh microVM per mode and per candidate;
in-process VMs per criterion", C19.1 trust-zone profiles; checkpoint 12/13/14 review item D7).

`FirecrackerExecutor` implements the verifier's `Executor` port (asmh.verify.service) with one FRESH Firecracker microVM
per call, from pinned artefacts, on a host with /dev/kvm (the owner's self-hosted KVM runner):

* rootfs: the pinned trial rootfs (tools/build_trial_rootfs.sh; same Python test dependencies as the evaluation runner
  image) COPIED and extended with the verification guest files (`GUEST_FILES`: init, guest agent, the trusted in-process
  runner) and mount points, by debugfs without root. Read-only in every VM. Its identity is the trial rootfs digest plus
  the digest of every guest file, so the executor identity is stable across rebuilds;
* drives: rootfs (ro), job drive (rw, the one-way output channel read by the host with debugfs after the VM has exited),
  frozen candidate (ro, copied into a guest tmpfs that the guest agent remounts read-only before any candidate process
  runs, in every mode: owner decision 8, FR-VR-14), protected tests (ro, only in_process and the driver);
* NO network interface in any VM (pci=off, no virtio-net device, no MMDS). The black-box test interface
  (trust-zones.yaml candidate_blackbox: test_interface_only) is a vsock device: the candidate VM serves its interface
  on vsock port TEST_INTERFACE_PORT; the driver VM (the controller's protected black-box test, no candidate code)
  reaches it ONLY through the host relay below, which connects to the candidate's vsock and nothing else;
* signing: none in any guest. The verification controller signs on the host after it has collected the result; the
  isolation class and executor identity it binds come from `identity()` (this host-side plan), never from the guest
  (agreed with workstream B, D7 signer/KMS).

Profiles (trust-zones.yaml) are enforced through B's `plan_vm` with D's mount-plan check (FR-VR-22) for every
candidate VM; `vm_config_problems` re-checks each generated config before boot. Infrastructure trouble (no KVM, missing
artefact, a VM that never started its step or never wrote an exit code) raises ExecutorUnavailable: never a FAIL, never a PASS.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import weakref
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Mapping

from asmh.core.api import PolicyDenied, ValidationError, workdirs
from asmh.security.api import NoFolder, drive_listing, drive_size_problem, dump_tree, plan_vm
from asmh.core.api import bounded
from asmh.verify import disk as DISK
from asmh.verify.jobs import trust_zones
from asmh.verify.service import RUNNER_SCRIPT, ExecResult, ExecutorUnavailable

ISOLATION_CLASS = "MICROVM"
GUEST_DIR = Path(__file__).resolve().parent / "guest"
VERIFY_INIT = "/asmh-verify-init"
BOOT_ARGS = f"console=ttyS0 reboot=k panic=1 pci=off ro quiet init={VERIFY_INIT}"
GUEST_FILES = {VERIFY_INIT: (GUEST_DIR / "verify_init.sh", "0100755"),
               "/opt/asmh/verify_agent.py": (GUEST_DIR / "verify_agent.py", "0100644"),
               "/opt/asmh/inproc_runner.py": (RUNNER_SCRIPT, "0100644"),
               "/opt/asmh/disk_list.py": (GUEST_DIR / "disk_list.py", "0100644")}      # CR-0022
MOUNT_POINTS = ("/ws", "/out", "/protected", "/runner")
# pins shared with tools/bench_env.py (a test checks they are equal)
FIRECRACKER_SHA256 = "sha256:7d3924e0c8761edafbf85cb2a94c268ffad249644a40fd02d4e15cde4c206f6e"
KERNEL_SHA256 = "sha256:b36a4a1b10f33b9cfdcde3d1a787d9c090556a3edb211cd06d1f3f9a6c7e8724"
GUEST_CID = 3
HOST_CID = 2
TEST_INTERFACE_PORT = 8080           # same port as B's role sandbox test interface (asmh/security/roles.py)
VM = {"vcpu": 2, "mem_mib": 2048}
BOOT_MARGIN_S = 90


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return "sha256:" + h.hexdigest()


def guest_file_digests() -> dict[str, str]:
    return {p: sha256_file(src) for p, (src, _mode) in sorted(GUEST_FILES.items())}


def _run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace", **kw)


# fixed inode times for debugfs writes, so the derived rootfs is byte-for-byte reproducible from (trial rootfs, guest
# files): its digest, recorded in the executor identity, is the digest of exactly what every VM boots (review CP15-08)
FAKE_TIME = "1765411200"


def _debugfs(image: Path, req: str, write: bool = False, pre: tuple[str, ...] = ()) -> subprocess.CompletedProcess:
    """Its output holds what a guest wrote: any bytes, and a file with holes can claim any size, so it is read with a bound (VM-04)."""
    try:
        r = bounded.run([*pre, "debugfs", *(["-w"] if write else []), "-R", req, str(image)], timeout=120,
                        env={"PATH": os.environ.get("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"), "E2FSPROGS_FAKE_TIME": FAKE_TIME})
    except subprocess.TimeoutExpired:
        raise ExecutorUnavailable(f"debugfs {req.split()[0]} of {image.name} did not end within 120 s") from None
    r.stdout, r.stderr = r.stdout.decode(errors="replace"), r.stderr.decode(errors="replace")
    return r


def debugfs_cat(image: Path, path: str) -> str | None:
    """The file's text; None when it is absent or larger than ``bounded.MAX_OUTPUT``."""
    r = _debugfs(image, f"stat {path}")
    if "Inode:" not in r.stdout:
        return None
    r = _debugfs(image, f"cat {path}")
    return None if isinstance(r, bounded.Flooded) else r.stdout


def guest_log(image: Path) -> str:
    """What the guest's step printed; the first part of it, and that there is more, when it is too long to read whole."""
    path = "/.asmh/out/log"
    log = debugfs_cat(image, path)
    if log is None and "Inode:" in _debugfs(image, f"stat {path}").stdout:
        return bounded.FLOODED.removeprefix("ended: ") + "\n"
    return log or ""


def collect_build(job: Path, out: Path, scratch: Path, *, finished: bool = True) -> str:
    """The CONTENTS of the build's output folder on the ended VM's job drive, put into ``out`` as the container executor writes them.
    VM-06: what a FINISHED build wrote is collected completely or the execution is an infrastructure failure, never a build with a
    part missing; a build that failed or was stopped leaves what can be read. Returns why it cannot be kept ("": it was): files that
    claim more than the drive they are on are made of holes, the build's own doing, and would fill the host's disk."""
    folder = "/.asmh/out/io/build"
    out.mkdir(parents=True, exist_ok=True)
    if debugfs_stat(job, folder) is None:
        return ""                                       # the build wrote nothing
    try:
        if problem := drive_size_problem(job, drive_listing(job, folder)):
            return f"the build output holds {problem}"
        dump_tree(job, folder, scratch)
        for p in scratch.iterdir():
            shutil.move(p, out / p.name)
    except NoFolder as e:                                    # the build's own doing (V-YC-03)
        return str(e)
    except (ValidationError, OSError) as e:
        if finished:
            raise ExecutorUnavailable(f"the build output could not be collected from its microVM: {e}") from e
    return ""


def debugfs_stat(image: Path, path: str) -> dict | None:
    """uid, gid, mode and type of ``path`` in an ext4 image, read by the host (never trusted from the guest)."""
    out = _debugfs(image, f"stat {path}").stdout
    if "Inode:" not in out:
        return None
    head = out.split("\n")[0].split()
    fields = {}
    for i, tok in enumerate(head):
        if tok.endswith(":") and i + 1 < len(head):
            fields[tok[:-1]] = head[i + 1]
    user = next((ln.split() for ln in out.splitlines() if ln.strip().startswith("User:")), None)
    if not user:
        return None
    uid, gid = int(user[1]), int(user[3])
    return {"type": fields.get("Type"), "mode": int(fields.get("Mode", "0"), 8), "uid": uid, "gid": gid}


def make_verify_rootfs(trial_rootfs: Path, dest: Path, guest_files: Mapping[str, tuple[Path, str]] | None = None,
                       mount_points: tuple[str, ...] = MOUNT_POINTS) -> Path:
    """Copy of the trial rootfs with the verification guest files and mount points (root-owned), written by debugfs
    without root. Every guest file is read back and compared. ``guest_files``: another guest's files (path -> source, mode)."""
    guest_files = GUEST_FILES if guest_files is None else guest_files
    if dest.exists() or dest.with_suffix(".part").exists():
        raise ExecutorUnavailable(f"verification rootfs {dest} already exists: never reused, always derived anew")
    tmp = dest.with_suffix(".part")
    try:
        _fill_verify_rootfs(trial_rootfs, tmp, guest_files, mount_points)
        tmp.rename(dest)
    except BaseException:                                            # DEC28-12: half a rootfs stays on no path, also when the disk is full
        tmp.unlink(missing_ok=True)
        raise
    return dest


def _fill_verify_rootfs(trial_rootfs: Path, tmp: Path, guest_files: Mapping[str, tuple[Path, str]], mount_points: tuple[str, ...]) -> None:
    shutil.copyfile(trial_rootfs, tmp)
    reqs = []
    for d in ("/opt/asmh", *mount_points):
        if "Inode:" not in _debugfs(tmp, f"stat {d}").stdout:
            reqs += [f"mkdir {d}", f"sif {d} uid 0", f"sif {d} gid 0", f"sif {d} mode 040755"]
    for path, (src, mode) in sorted(guest_files.items()):
        if "Inode:" in _debugfs(tmp, f"stat {path}").stdout:
            reqs.append(f"rm {path}")
        reqs.append(f"write {src} {path.lstrip('/')}")
        reqs += [f"sif {path} mode {mode}", f"sif {path} uid 0", f"sif {path} gid 0"]
    for req in reqs:
        r = _debugfs(tmp, req, write=True)
        if r.returncode != 0 or "rror" in r.stderr.replace("debugfs ", ""):
            raise ExecutorUnavailable(f"verification rootfs: debugfs {req!r}: {r.stderr.strip()[-300:]}")
    for path, (src, _mode) in guest_files.items():
        st = debugfs_stat(tmp, path)
        if debugfs_cat(tmp, path) != src.read_text() or not st or st["uid"] != 0:
            raise ExecutorUnavailable(f"verification rootfs: {path} did not round-trip")
    for d in mount_points:
        st = debugfs_stat(tmp, d)
        if not st or st["type"] != "directory" or st["uid"] != 0:
            raise ExecutorUnavailable(f"verification rootfs lacks mount point {d}")


def _tree_mib(root: Path) -> int:
    n = 0
    for dp, _dn, fn in os.walk(root):
        for f in fn:
            try:
                n += os.lstat(os.path.join(dp, f)).st_size
            except OSError:
                pass
    return n // (1 << 20)


def make_drive(path: Path, seed: Path | None, min_mib: int = 64) -> None:
    """ext4 image of ``seed`` (or empty), sized for it, made without root."""
    size = max(min_mib, (_tree_mib(seed) * 2 + 64) if seed is not None else min_mib)
    cmd = ["mkfs.ext4", "-q", "-F", "-E", "root_owner=0:0", "-O", "^has_journal"]
    if seed is not None:
        cmd += ["-d", str(seed)]
    r = _run([*cmd, str(path), f"{size}M"], timeout=300)
    if r.returncode != 0:
        raise ExecutorUnavailable(f"could not make drive {path.name}: {r.stderr.strip()[-300:]}")


def shrink_drive(path: Path) -> None:
    """Cut an unmounted ext4 image to about what it holds."""
    for cmd, fine in ((["e2fsck", "-f", "-p", str(path)], (0, 1)), (["resize2fs", "-M", str(path)], (0,))):
        r = _run(cmd, timeout=600)
        if r.returncode not in fine:
            raise ExecutorUnavailable(f"could not shrink drive {path.name}: {cmd[0]}: {(r.stderr or r.stdout).strip()[-300:]}")


def vm_config(*, kernel: str, rootfs: str, drives: list[tuple[str, str, bool]], vsock_uds: str | None = None) -> dict:
    """drives: (drive_id, host path, read_only) after the rootfs, in guest device order vdb, vdc, ..."""
    cfg: dict[str, Any] = {
        "boot-source": {"kernel_image_path": kernel, "boot_args": BOOT_ARGS},
        "drives": [{"drive_id": "rootfs", "path_on_host": rootfs, "is_root_device": True, "is_read_only": True}]
                  + [{"drive_id": d, "path_on_host": p, "is_root_device": False, "is_read_only": ro}
                     for d, p, ro in drives],
        "machine-config": {"vcpu_count": VM["vcpu"], "mem_size_mib": VM["mem_mib"], "smt": False},
    }
    if vsock_uds is not None:
        cfg["vsock"] = {"guest_cid": GUEST_CID, "uds_path": vsock_uds}
    return cfg


def vm_config_problems(cfg: Mapping[str, Any], mode: str) -> list[str]:
    """Independent re-check of a generated verification VM config (defence against later edits)."""
    out = []
    if set(cfg) - {"boot-source", "drives", "machine-config", "vsock"}:
        out.append(f"unexpected config sections {sorted(set(cfg) - {'boot-source', 'drives', 'machine-config', 'vsock'})}"
                   " (no network interface, no MMDS, no logger/metrics endpoints)")
    if (cfg.get("boot-source") or {}).get("boot_args") != BOOT_ARGS:
        out.append("boot args differ from the verification boot args")
    drives = list(cfg.get("drives") or [])
    if not drives or drives[0].get("drive_id") != "rootfs" or not drives[0].get("is_root_device") \
            or not drives[0].get("is_read_only") or any(d.get("is_root_device") for d in drives[1:]):
        out.append("exactly one read-only root drive, first")
    rw = [d.get("drive_id") for d in drives if not d.get("is_read_only")]
    if rw != ["job"]:
        out.append(f"the only writable drive must be the job drive (got {rw})")
    ids = [d.get("drive_id") for d in drives]
    want = ["rootfs", "job", "frozen_candidate"] + (["protected"] if mode in ("in_process", "driver") else [])
    if ids != want:
        out.append(f"drives {ids} differ from the {mode} plan {want}")
    v = cfg.get("vsock")
    if mode in ("service", "driver"):
        if not isinstance(v, Mapping) or set(v) != {"guest_cid", "uds_path"} or v.get("guest_cid") != GUEST_CID \
                or not str(v.get("uds_path", "")).startswith("/"):
            out.append(f"the test interface is exactly one vsock device, guest_cid {GUEST_CID}, absolute uds_path")
    elif v is not None:
        out.append(f"no vsock device in mode {mode}")
    return out


# trust-zones.yaml profile of each mode's candidate VM; the driver VM runs no candidate code (controller side)
PROFILE = {"build": "candidate_build", "own_tests": "candidate_build", "in_process": "candidate_in_process",
           "service": "candidate_blackbox"}


def candidate_mount_plan(role: str):
    """The verify service's mount-plan check for a candidate VM (FR-VR-22, fail closed): exactly the profile's stores
    at the profile's modes, no identity."""
    def check(_assurance, mounts, _network, identity):
        want = {(m["store"], m["mode"]) for m in trust_zones_profile(role)["mounts"]}
        got = [(s, m) for s, m in mounts]
        if sorted(got) != sorted(want) or len(set(got)) != len(got):
            raise PolicyDenied(f"verification VM {role}: mounts {got} differ from the profile {sorted(want)}")
        if identity not in (None, "none"):
            raise PolicyDenied(f"verification VM {role}: candidate code runs with no identity")
    return check


def trust_zones_profile(role: str) -> dict:
    for p in trust_zones()["profiles"]:
        if p["id"] == role:
            return p
    raise PolicyDenied(f"unknown profile {role}")


def _profile_check(mode: str, candidate: Path, protected: Path | None) -> None:
    if mode == "driver":
        return
    role = PROFILE[mode]
    paths = {"frozen_candidate": str(candidate)}
    if role == "candidate_in_process":
        if protected is None:
            raise PolicyDenied("in-process verification needs its per-criterion protected test subset")
        paths["test_subset_per_criterion"] = str(protected)
    plan_vm(role, paths, mount_plan_check=candidate_mount_plan(role), assurance_type="VERIFICATION_EXECUTION")


def candidate_connect(uds: str, port: int, timeout: float = 5.0) -> socket.socket:
    """Host-initiated connection to guest vsock ``port`` through Firecracker's Unix socket."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(uds)
        s.sendall(f"CONNECT {int(port)}\n".encode())
        line = b""
        while not line.endswith(b"\n"):
            b = s.recv(1)
            if not b:
                raise ConnectionRefusedError("guest vsock port not listening")
            line += b
            if len(line) > 64:
                raise ConnectionRefusedError("bad vsock handshake")
        if not line.startswith(b"OK "):
            raise ConnectionRefusedError(f"vsock handshake {line!r}")
        s.settimeout(None)
        return s
    except OSError:
        s.close()
        raise


class VsockRelay:
    """Host side of the black-box test interface: a guest-initiated vsock connection of the DRIVER VM to host port
    ``port`` arrives on ``<driver_uds>_<port>``; each one is joined to a NEW host-initiated connection to the CANDIDATE
    VM's vsock port ``port`` (Firecracker: ``CONNECT <port>\\n`` -> ``OK <n>\\n``). Nothing else is listened on, and the
    candidate VM can open no connection at all (no host listener exists for its socket)."""

    def __init__(self, candidate_uds: str, driver_uds: str, port: int = TEST_INTERFACE_PORT):
        self.candidate_uds, self.port = candidate_uds, int(port)
        self.path = f"{driver_uds}_{self.port}"
        self.connections = 0
        self._stop = threading.Event()
        self._lst = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._t = threading.Thread(target=self._loop, daemon=True)
        try:
            self._lst.bind(self.path)
            os.chmod(self.path, 0o600)
            self._lst.listen(64)
            self._lst.settimeout(0.5)
        except BaseException:
            self.close()
            raise

    def candidate_connect(self, timeout: float = 5.0) -> socket.socket:
        return candidate_connect(self.candidate_uds, self.port, timeout)

    def wait_candidate(self, deadline: float) -> bool:
        while time.monotonic() < deadline:
            try:
                self.candidate_connect().close()
                return True
            except OSError:
                time.sleep(0.3)
        return False

    def start(self) -> "VsockRelay":
        try:
            self._t.start()
        except BaseException:
            self.close()
            raise
        return self

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                c, _ = self._lst.accept()
            except (socket.timeout, OSError):
                continue
            try:
                u = self.candidate_connect()
            except OSError:
                c.close()
                continue
            self.connections += 1
            threading.Thread(target=_pump, args=(c, u), daemon=True).start()
            threading.Thread(target=_pump, args=(u, c, True), daemon=True).start()

    def close(self) -> None:
        self._stop.set()
        self._lst.close()
        try:
            os.unlink(self.path)
        except OSError:
            pass


def _pump(a: socket.socket, b: socket.socket, answer: bool = False) -> None:
    """One direction of a relayed connection. The side that answers may refuse a request before it has read all of it and close: the rest
    is then read and dropped, so that the refusal still arrives, and its end is passed on after its last byte (`answer`: this is the
    direction to the side that asked). When the side that asked is gone, both ends are closed."""
    taken = True
    try:
        while data := a.recv(65536):
            if taken:
                try:
                    b.sendall(data)
                except OSError:
                    taken = False
                    if answer:
                        break
    except OSError:
        pass
    for s, how in ((a, socket.SHUT_RDWR), (b, socket.SHUT_WR if answer and taken else socket.SHUT_RDWR)):
        try:
            s.shutdown(how)
        except OSError:
            pass


def peak_memory_of(proc: subprocess.Popen) -> int | None:
    """S2.2.3: the peak resident bytes of a RUNNING candidate VM's process, from the host's /proc. It counts the whole guest (its
    kernel and page cache too), so it is never below the product's own peak. An ended process: None."""
    try:
        status = Path(f"/proc/{proc.pid}/status").read_text() if proc.poll() is None else ""
    except OSError:
        return None
    m = re.search(r"^VmHWM:\s+(\d+) kB$", status, re.M)
    return int(m[1]) * 1024 if m else None


@dataclass
class _Vm:
    dir: Path
    proc: subprocess.Popen
    job: Path
    console: Any


@dataclass
class FirecrackerExecutor:
    """artefacts: directory with the pinned ``firecracker`` and ``vmlinux`` (tools/bench_env.py fetch);
    trial_rootfs: the pinned trial rootfs (tools/build_trial_rootfs.sh); work: scratch directory (VM drives)."""
    artefacts: Path
    trial_rootfs: Path
    work: Path = field(default_factory=lambda: Path(tempfile.gettempdir()) / "asmh-microvm")
    _rootfs: Path | None = field(default=None, init=False, repr=False)
    _ident: dict | None = field(default=None, init=False, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    # ---------------------------------------------------------------- identity
    def _check_host(self) -> None:
        if not os.access("/dev/kvm", os.R_OK | os.W_OK):
            raise ExecutorUnavailable("microVM executor: /dev/kvm is not available to this user")
        for tool in ("debugfs", "mkfs.ext4"):
            if shutil.which(tool) is None and not Path("/usr/sbin", tool).exists() and not Path("/sbin", tool).exists():
                raise ExecutorUnavailable(f"microVM executor: {tool} (e2fsprogs) missing on the host")

    def identity(self) -> dict:
        """The executor identity, checked against what is on disk NOW: the pinned firecracker binary and kernel and the
        derived rootfs this executor generated (never one found by name) hash to the recorded digests, else
        ExecutorUnavailable (review CP15-08)."""
        with self._lock:
            if self._ident is None:
                self._check_host()
                if not Path(self.trial_rootfs).is_file():
                    raise ExecutorUnavailable(f"microVM executor: trial rootfs {self.trial_rootfs} missing")
                self._check_pins()
                trial = sha256_file(Path(self.trial_rootfs))
                guest = guest_file_digests()
                self.work.mkdir(parents=True, exist_ok=True)
                os.chmod(self.work, 0o700)
                own = Path(tempfile.mkdtemp(prefix="rootfs-", dir=self.work))      # private to this executor, and gone with it
                weakref.finalize(self, shutil.rmtree, own, True)
                try:
                    rootfs = make_verify_rootfs(Path(self.trial_rootfs), own / "verify-rootfs.ext4")
                    os.chmod(rootfs, 0o400)
                    digest = sha256_file(rootfs)
                except BaseException:                                # asked again, it makes another one: this one would stay until the end
                    workdirs.remove_tree(own)
                    raise
                self._rootfs = rootfs
                self._ident = {"executor": "firecracker", "firecracker": FIRECRACKER_SHA256, "kernel": KERNEL_SHA256,
                               "rootfs": digest, "trial_rootfs": trial, "guest_files": guest,
                               "boot": BOOT_ARGS, "machine": dict(VM),
                               "network": "none; black-box test interface over vsock only",
                               "isolation": ISOLATION_CLASS}
            else:
                self._check_booted()
            return dict(self._ident)

    def _check_pins(self) -> None:
        for p, want in ((Path(self.artefacts) / "firecracker", FIRECRACKER_SHA256),
                        (Path(self.artefacts) / "vmlinux", KERNEL_SHA256)):
            if not p.is_file() or sha256_file(p) != want:
                raise ExecutorUnavailable(f"microVM executor: {p} is not the pinned artefact")

    def _check_booted(self) -> None:
        """Everything a VM boots (firecracker, kernel, derived rootfs) hashes to the recorded identity; called before
        every boot and again after the VM exits (a changed artefact discards the result: never FAIL, never PASS)."""
        self._check_pins()
        if self._rootfs is None or not self._rootfs.is_file() or self._ident is None \
                or sha256_file(self._rootfs) != self._ident["rootfs"]:
            raise ExecutorUnavailable("microVM executor: the derived rootfs is not the one recorded in the identity "
                                      "(altered or replaced)")

    # ---------------------------------------------------------------- one VM
    def _boot(self, mode: str, job: dict, candidate: Path, protected: Path | None, timeout_s: int,
              vsock: bool = False, d: Path | None = None) -> _Vm:
        self.identity()                 # re-checks every booted artefact against the recorded digests
        _profile_check(mode, candidate, protected)
        d = d or Path(tempfile.mkdtemp(prefix=f"vm-{mode}-", dir=self.work))
        con, proc = None, None
        try:                                                         # DEC28-12: until the VM has an owner, whatever fails takes its drives with it
            self._drives_and_config(d, mode, job, candidate, protected, timeout_s, vsock)
            con = open(d / "console.log", "wb")
            proc = subprocess.Popen([str(Path(self.artefacts) / "firecracker"), "--no-api", "--config-file",
                                     str(d / "vm.json"), "--level", "Warning"], stdout=con, stderr=subprocess.STDOUT,
                                    stdin=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin"}, cwd=str(d))
            return _Vm(d, proc, d / "job.ext4", con)
        except BaseException:
            workdirs.each_of(lambda: proc and (proc.kill(), proc.wait()), lambda: con and con.close(), lambda: workdirs.remove_tree(d))
            raise

    def _drives_and_config(self, d: Path, mode: str, job: dict, candidate: Path, protected: Path | None, timeout_s: int, vsock: bool) -> None:
        seed = d / "jobseed"
        (seed / ".asmh").mkdir(parents=True)
        (seed / ".asmh" / "job.json").write_text(json.dumps(dict(job, mode=mode, timeout_s=int(timeout_s),
                                                                 protected=protected is not None), sort_keys=True))
        make_drive(d / "job.ext4", seed, 256)
        shutil.rmtree(seed)
        make_drive(d / "candidate.ext4", Path(candidate))
        drives = [("job", str(d / "job.ext4"), False), ("frozen_candidate", str(d / "candidate.ext4"), True)]
        if protected is not None:
            make_drive(d / "protected.ext4", Path(protected), 16)
            drives.append(("protected", str(d / "protected.ext4"), True))
        cfg = vm_config(kernel=str(Path(self.artefacts) / "vmlinux"), rootfs=str(self._rootfs), drives=drives,
                        vsock_uds=str(d / "v.sock") if vsock else None)
        problems = vm_config_problems(cfg, mode)
        if problems:
            raise PolicyDenied(f"verification VM config: {problems}")
        (d / "vm.json").write_text(json.dumps(cfg, indent=1))

    @staticmethod
    def _wait(vm: _Vm, limit_s: float) -> bool:
        try:
            vm.proc.wait(timeout=limit_s)
            return False
        except subprocess.TimeoutExpired:
            vm.proc.kill()
            vm.proc.wait()
            return True

    @staticmethod
    def _end(vm: _Vm) -> None:
        if vm.proc.poll() is None:
            vm.proc.kill()
            vm.proc.wait()
        vm.console.close()

    def _result(self, vm: _Vm, host_timeout: bool, junit_path: str | None, trusted: bool) -> ExecResult:
        code = debugfs_cat(vm.job, "/.asmh/out/exit_code")
        err = debugfs_cat(vm.job, "/.asmh/out/agent_error")
        log = guest_log(vm.job)[-1800:]
        console = (vm.dir / "console.log").read_text(errors="replace")[-400:]
        if host_timeout and not code:
            if not self._started(vm):
                raise ExecutorUnavailable(f"microVM {vm.dir.name} started nothing until its time limit: {err or ''} {console}")
            return ExecResult(None, True, None, "host timeout (microVM killed)\n" + log)
        if err or code is None or not code.strip().lstrip("-").isdigit():
            raise ExecutorUnavailable(f"microVM {vm.dir.name} wrote no exit code: {err or ''} {console}")
        rc = int(code.strip())
        if rc < 0:                  # a signal-killed step (-N) is 128+N, as the guest agent reports it
            rc = 128 - rc
        junit = None
        if junit_path is not None:
            junit = trusted_report(vm.job) if trusted else debugfs_cat(vm.job, junit_path)
        return ExecResult(rc, rc in (124, 137), junit, log)

    @staticmethod
    def _started(vm: _Vm) -> bool:
        """The guest's root agent wrote, before it started the step, that it does so. Without it nothing that happened, or did not, is
        the candidate's doing (VM-03). Read after the VM ended."""
        return bool(debugfs_cat(vm.job, "/.asmh/out/started"))

    def _cleanup(self, vm: _Vm) -> None:
        workdirs.remove_tree(vm.dir)

    def _one(self, mode: str, job: dict, workspace: Path, timeout_s: int, protected: Path | None,
             junit_path: str | None, trusted: bool = False, collect: Path | None = None,
             executed: str | None = None) -> ExecResult:
        vm = self._boot(mode, job, workspace, protected, timeout_s)
        try:
            to = self._wait(vm, timeout_s + BOOT_MARGIN_S)
            self._end(vm)
            res = self._result(vm, to, junit_path, trusted)
            if executed is not None:     # S2.5.1: what the own tests executed (untrusted: candidate code wrote it)
                res = replace(res, executed=debugfs_cat(vm.job, executed))
            if collect is not None:      # decision 8: the build's output folder, read from the job drive (VM ended)
                why = collect_build(vm.job, Path(collect), vm.dir / "collected", finished=res.exit_code == 0 and not res.timed_out)
                if why:
                    res = replace(res, exit_code=res.exit_code or bounded.OUTPUT_LIMIT, log_tail=res.log_tail + "\n" + why)
            with self._lock:
                self._check_booted()
            return res
        finally:
            workdirs.each_of(lambda: self._end(vm), lambda: self._cleanup(vm))

    # ---------------------------------------------------------------- Executor port
    def build(self, workspace: Path, command: list[str], timeout_s: int, out: Path | None = None) -> ExecResult:
        """Owner decision 8: the guest's /ws is read-only; the build writes into /out/build on the job drive (the
        guest's BUILD_ENV), copied into ``out`` after the VM ended."""
        return self._one("build", {"argv": list(command)}, workspace, timeout_s, None, None, collect=out)

    def release(self, root: Path) -> None:
        """Nothing to hand back: guests write only to their own drives, never to host directories."""

    def pytest(self, workspace: Path, targets: list[str], pythonpath: list[str], timeout_s: int,
               protected: Path | None = None, record: bool = False) -> ExecResult:
        from asmh.verify import own_coverage as COVERAGE
        from asmh.verify.service import BOOT
        args = ["-q", "-p", "no:cacheprovider", "-o", "junit_family=xunit1", "--import-mode=importlib", "--rootdir",
                "/ws"]
        if protected is None:
            argv = ["python", "-P", "-s", "-c", COVERAGE.collecting_boot(BOOT) if record else BOOT,
                    ":".join(f"/ws/{p}" for p in pythonpath), *args, "--junitxml=/out/junit.xml", *targets]
            return self._one("own_tests", {"argv": argv}, workspace, timeout_s, None, "/.asmh/out/io/junit.xml",
                             executed=f"/.asmh/out/io/{COVERAGE.RECORD_FILE}" if record else None)
        argv = ["python", "-P", "-s", "/runner/inproc_runner.py", ":".join(pythonpath), *args, "--noconftest",
                "-c", "/dev/null", *targets]
        return self._one("in_process", {"argv": argv}, workspace, timeout_s, protected, "/.asmh/out/io/res/junit.xml",
                         trusted=True)

    observes_exchanges = True          # blackbox(observe=True), S2.7.5
    records_execution = True           # pytest(record=True), S2.5.1
    ready_s = 60 + BOOT_MARGIN_S       # candidate readiness wait of the black-box run (facts of SERVICE_NOT_READY)

    def blackbox(self, workspace: Path, service_command: list[str], port: int, protected: Path, targets: list[str],
                 timeout_s: int, launch_env: Mapping[str, str] | None = None,
                 disk: Mapping | None = None, observe: bool = False) -> ExecResult:
        """Candidate VM (service on vsock TEST_INTERFACE_PORT) + driver VM (protected test, no candidate code), joined
        only by the host relay. The candidate holds no test file and can open no connection anywhere.
        `launch_env` (CR-0020, run 39): the startup settings the controller validated for this test, set in the
        environment of this (fresh, per-test) candidate VM's service only; `port` is already the port they select.
        `disk` (CR-0022): the service runs in a size-capped tmpfs working directory the guest agent lists before the
        start; after the driver VM ended the host asks the agent on DISK_CONTROL_PORT (never relayed) to stop the
        candidate and list it again; both listings are read from the job drive after the VM exited."""
        from asmh.verify import behaviour as BEHAVIOUR
        from asmh.verify.service import DRIVER_BOOT
        env = guest_launch_env(launch_env)
        dreq = guest_disk(disk)
        argv = DISK.service_command_for(service_command, disk, workspace) if dreq else list(service_command)
        cand = self._boot("service", {"argv": argv, "port": int(port),
                                      "vsock_port": TEST_INTERFACE_PORT, "ready_s": 60, **({"env": env} if env else {}),
                                      **({"disk": dreq} if dreq else {})},
                          workspace, None, timeout_s + 60, vsock=True)
        relay, drv, d = None, None, None
        try:
            if not self._wait_ready(cand, time.monotonic() + self.ready_s):        # the guest gives the service 60 s from its start
                crashed = cand.proc.poll() not in (None, 0)
                self._end(cand)
                if crashed or not self._started(cand):
                    raise ExecutorUnavailable(
                        f"microVM {cand.dir.name} ({cand.proc.returncode}) never started the candidate's service, or ended under it: "
                        f"{debugfs_cat(cand.job, '/.asmh/out/agent_error') or ''} "
                        + (cand.dir / "console.log").read_text(errors="replace")[-400:])
                log = guest_log(cand.job)
                return ExecResult(3, False, None, "candidate service never became ready on its test interface\n"
                                  + log[-1500:], True, log[-1000:])
            d = Path(tempfile.mkdtemp(prefix="vm-driver-", dir=self.work))
            (d / "empty").mkdir()
            relay = VsockRelay(str(cand.dir / "v.sock"), str(d / "v.sock"), TEST_INTERFACE_PORT).start()
            boot = BEHAVIOUR.observing_boot(DRIVER_BOOT) if observe else DRIVER_BOOT        # S2.7.5
            argv = ["python", "-I", "-c", boot, "-q", "-p", "no:cacheprovider", "-o", "junit_family=xunit1",
                    "--noconftest", "-c", "/dev/null", "--rootdir", "/protected", "--junitxml=/out/junit.xml",
                    *targets]
            # the driver gets NO candidate code: its frozen_candidate drive is empty
            drv = self._boot("driver", {"argv": argv, "port": int(port), "vsock_port": TEST_INTERFACE_PORT,
                                        "ready_s": 60}, d / "empty", protected, timeout_s, vsock=True, d=d)
            to = self._wait(drv, timeout_s + BOOT_MARGIN_S)
            self._end(drv)
            res = self._result(drv, to, "/.asmh/out/io/junit.xml", False)
            seen = debugfs_cat(drv.job, f"/.asmh/out/io/{BEHAVIOUR.RECORD_FILE}") if observe else None
            if cand.proc.poll() not in (None, 0):            # a guest that resets itself ends with 0: this was the host's doing
                raise ExecutorUnavailable(f"the candidate's microVM {cand.dir.name} ended with {cand.proc.returncode} during its test")
            peak = peak_memory_of(cand.proc) if observe else None
            listing = self._stop_and_list(cand) if dreq else None
            if not dreq:
                self._ask(cand, b"sync", SYNC_S)             # killed below: what the service printed is on the drive before that
            self._end(cand)
            with self._lock:
                self._check_booted()
            clog = guest_log(cand.job)[-1200:]               # a reference server's whole account (reference_run.say) fits
            tail = (res.log_tail + "\n" + clog)[-2000:]
            not_ready = res.exit_code == 3 and res.junit is None
            if not_ready:
                tail = "candidate service never became ready on its test interface\n" + tail
            return ExecResult(res.exit_code, res.timed_out, res.junit, tail, not_ready, clog if not_ready else "",
                              listing, seen, peak)
        finally:
            workdirs.each_of(lambda: relay and relay.close(), lambda: drv and self._end(drv),
                    lambda: self._cleanup(drv) if drv else d and workdirs.remove_tree(d),            # the driver's folder is made before its VM
                    lambda: self._end(cand), lambda: self._cleanup(cand))

    @staticmethod
    def _ask(cand: _Vm, what: bytes, limit_s: float) -> str:
        """The one request the candidate VM's agent takes before the VM is ended (verify_agent.last_request); "" once it is done, else why
        not."""
        try:
            c = candidate_connect(str(cand.dir / "v.sock"), DISK_CONTROL_PORT, 10.0)
            try:
                c.settimeout(limit_s)
                c.sendall(what + b"\n")
                return "" if c.recv(16).strip() == b"done" else "no acknowledgement"
            finally:
                c.close()
        except OSError as e:
            return f"{type(e).__name__}: {e}"

    def _stop_and_list(self, cand: _Vm) -> dict:
        """CR-0022: ask the candidate VM's agent to stop the service and list its working directory, wait for the VM to
        settle, then read both listings from its job drive (written by the root agent, never by the candidate)."""
        why = self._ask(cand, b"stop", DISK_STOP_S)
        self._end(cand)
        if why:
            return {"error": f"the candidate VM did not stop and list its working directory ({why})"[:300]}
        out: dict = {"source": "microvm_guest_agent"}
        for k, f in (("start", "disk_start.json"), ("end", "disk_end.json")):
            raw = debugfs_cat(cand.job, f"/.asmh/out/{f}")
            st = debugfs_stat(cand.job, f"/.asmh/out/{f}")
            if raw is None or not st or st["uid"] != 0 or st["mode"] & 0o022 or st.get("type") != "regular":
                return {"error": f"the {k} listing of the working directory is missing or not the agent's"}
            try:
                out[k] = json.loads(raw)
            except ValueError:
                return {"error": f"the {k} listing of the working directory is not readable"}
            if out[k].get("error"):
                return {"error": str(out[k]["error"])[:300]}
        return out

    def _wait_ready(self, cand: _Vm, deadline: float) -> bool:
        uds = str(cand.dir / "v.sock")
        while time.monotonic() < deadline:
            if cand.proc.poll() is not None:
                return False
            if os.path.exists(uds):
                try:
                    candidate_connect(uds, TEST_INTERFACE_PORT, 2.0).close()
                    return True
                except OSError:
                    pass
            time.sleep(0.3)
        return False


# the guest agent's own environment (asmh/verify/guest/verify_agent.py ENV): a launch setting never replaces one
GUEST_ENV_NAMES = frozenset({"PATH", "PYTHONHASHSEED", "PYTHONDONTWRITEBYTECODE", "PYTEST_DISABLE_PLUGIN_AUTOLOAD", "TZ",
                             "HOME", "LANG"})


DISK_CONTROL_PORT = 1022            # the guest agent's control port (verify_agent.DISK_CONTROL_PORT), never relayed
DISK_STOP_S = 120
SYNC_S = 30


def guest_disk(disk: Mapping | None) -> dict | None:
    """The guest job's CR-0022 disk request for a test's disk expectation (None: none). Refused when not admissible."""
    if disk is None:
        return None
    why = DISK.disk_expectation_problems({"disk": disk, "mode": "BLACK_BOX"})
    if why:
        raise PolicyDenied(f"disk expectation refused: {why[:3]}")
    return {"start": DISK.disk_expectation({"disk": disk})["start"], "mib": DISK.WORK_MIB,
            "max_entries": DISK.LIST_MAX_ENTRIES, "max_hash_bytes": DISK.LIST_MAX_HASH_BYTES}


def guest_launch_env(launch_env: Mapping[str, str] | None) -> dict[str, str]:
    """The launch settings for a candidate VM, re-checked on the host as the Docker path does through the isolation
    profile (CR-0020 condition 3): no reserved or sandbox-owned name, string values on one line; else PolicyDenied."""
    from asmh.verify import isolation as ISO
    from asmh.verify import launch as LAUNCH
    out = {}
    for k, v in sorted((launch_env or {}).items()):
        why = LAUNCH.reserved_launch_name(str(k), set(ISO.ENV_ALLOWED) | GUEST_ENV_NAMES)
        if why:
            raise PolicyDenied(f"microVM launch setting refused: {why}")
        if not isinstance(v, str) or any(c in v for c in "\0\r\n"):
            raise PolicyDenied(f"microVM launch setting {k}: value must be a single-line string")
        out[str(k)] = v
    return out


def verification_executor(*, artefacts: Path | str | None = None, rootfs: Path | str | None = None,
                          require_microvm: bool = False) -> Any:
    """The verifier's executor for this host. With ``artefacts`` and ``rootfs`` configured: the microVM executor,
    checked now (KVM, pinned artefacts, rootfs); if that check fails the configured choice is NOT silently downgraded,
    ExecutorUnavailable is raised. Without them: the Docker executor, whose identity says CONTAINER_NOT_MICROVM (so
    every reader, qualification and trial resolver sees the weaker class), unless ``require_microvm`` (then refused)."""
    if artefacts is None and rootfs is None:
        if require_microvm:
            raise ExecutorUnavailable("a microVM executor is required but no Firecracker artefacts/rootfs are configured")
        from asmh.verify.service import DockerExecutor
        return DockerExecutor()
    if artefacts is None or rootfs is None:
        raise ExecutorUnavailable("microVM executor: artefacts and rootfs must be configured together")
    ex = FirecrackerExecutor(Path(artefacts), Path(rootfs))
    ex.identity()                   # fail now, at composition, not inside a verification
    return ex


def trusted_report(job_image: Path) -> str | None:
    """The in-process runner's JUnit report, only if uid 0 wrote it (res/ and junit.xml owned by uid 0, not group/world
    writable, a regular file and a directory, never a symlink), read from the job drive by the host after the VM
    exited. Anything else is unreadable output (UNVERIFIABLE), never a result."""
    res = debugfs_stat(job_image, "/.asmh/out/io/res")
    f = debugfs_stat(job_image, "/.asmh/out/io/res/junit.xml")
    if not res or not f or res["type"] != "directory" or f["type"] != "regular":
        return None
    if res["uid"] != 0 or f["uid"] != 0 or res["mode"] & 0o022 or f["mode"] & 0o022:
        return None
    return debugfs_cat(job_image, "/.asmh/out/io/res/junit.xml")


__all__ = ["FIRECRACKER_SHA256", "FirecrackerExecutor", "GUEST_FILES", "ISOLATION_CLASS", "KERNEL_SHA256",
           "DISK_CONTROL_PORT", "guest_disk", "TEST_INTERFACE_PORT", "VsockRelay", "debugfs_stat", "make_verify_rootfs", "trusted_report", "vm_config",
           "verification_executor", "vm_config_problems"]
