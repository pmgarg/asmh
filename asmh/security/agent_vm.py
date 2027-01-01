"""Agent runs in Firecracker microVMs (review 15 CP15-01 / RC14; NFR-SE-01, S1.5.1; HLD ISO-1; trust-zones.yaml Z4).

`MicrovmRuntime` is a drop-in for the container runtime module of workstream C's adapters
(asmh/adapters/container/compat.py). It has the same functions (`name_for`, `start_detached`, `exists`, `running`,
`stop`, `remove`, `run_once`) and takes the same docker-style flags that `compat.sandbox_flags` builds. Instead of
a container, it boots one fresh Firecracker microVM per run:

* rootfs: the adapter's image, exported once per image id (`docker export`) into an ext4 file. B's guest init
  (asmh/security/guest/agent_init.py) and the run's mount points are added to the same file. The file is read-only in
  every VM. Its sha256 is computed when it is built, checked before every boot, and re-checked after exit.
* drives: one ext4 drive per `-v` directory (ro or rw as flagged) and one per `-v` file. A ro spec drive carries the
  run's argv, environment, working directory, uid/gid and tmpfs mounts. A small rw status drive receives the exit code
  and the output. After the VM has exited, rw directories are copied back into their host directories with rootless
  debugfs, before `running()` turns false.
* channels: no network device, ever (pci=off, no virtio-net, no MMDS). Every Unix socket in a `-v` directory that
  holds sockets (the adapter's /asmh/sock with control.sock and model.sock) is bridged. The guest init listens on the
  same guest path and forwards to vsock host CID 2, ports VSOCK_BASE_PORT and up. This runtime listens on the
  Firecracker `<uds>_<port>` paths and connects each one only to its own host socket.
* pins: Firecracker and the guest kernel are checked against FIRECRACKER_SHA256 / KERNEL_SHA256 (the same pins as
  tools/bench_env.py and asmh.verify.microvm) before every boot.
* record: for every run (names made by `name_for(run_id)`), `IsolationRecorder` writes `record:run_isolation`
  (actor asmh-sandbox-manager). Version 1 is BOOTING, written before the VM starts, with every digest of what is
  booted. Version 2 is EXITED, written after the VM has ended, only if the rootfs and read-only drives still hash to
  the recorded digests. Otherwise the record becomes TAMPERED and the run is refused. A VM this runtime killed itself
  is FAILED and names why (`destroyed`), what the same check after its end found (`read_only_unchanged`) and whether its
  guest had started (`guest_ready`). EXIT's result resolver requires MICROVM of every agent run, EXITED or killed by the
  plane (`execution_isolation_problems`).

`MicrovmSandboxBackend` is the C19 SandboxManager backend for runs launched on this runtime: `host_paths` names the
adapter's directories, and `create` records `{kind: "microvm"}` so the adapter starts this runtime only on a
microVM plan.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import partial
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from asmh.security.drive_tree import MadeOfHoles, NoFolder, dump_tree
from asmh.core.api import AsmhError, Conflict, PolicyDenied, Unavailable, ValidationError, documents, holes, keep_checkpoints, record_digest, thaw, tree_lock, workdirs

KIND = "microvm"
ISOLATION_CLASS = "MICROVM"
CONTAINER_ISOLATION_CLASS = "CONTAINER_NOT_MICROVM"
EXECUTOR = "firecracker"
FIRECRACKER_VERSION = "v1.13.1"
FIRECRACKER_SHA256 = "sha256:7d3924e0c8761edafbf85cb2a94c268ffad249644a40fd02d4e15cde4c206f6e"
KERNEL_SHA256 = "sha256:b36a4a1b10f33b9cfdcde3d1a787d9c090556a3edb211cd06d1f3f9a6c7e8724"
ISOLATION_RECORD = "run_isolation"
ACTOR = {"id": "asmh-sandbox-manager", "kind": "service"}
GUEST_CID = 3
VSOCK_BASE_PORT = 1024
INIT_PATH = "/asmh-agent-init"
INIT_SRC = Path(__file__).resolve().parent / "guest" / "agent_init.py"
BOOT_ARGS = f"console=ttyS0 reboot=k panic=1 pci=off ro quiet init={INIT_PATH}"
DEFAULT_VM = {"vcpu": 2, "mem_mib": 2048}
REMOVE_GRACE_S = 20.0           # remove(): how long a running guest may take to finish its own exit
# FR-RT-06 (checkpoint 24 round 3): the destroys of a run that missed its cancel deadline (the cancellation
# controller's K2 R11 timeout guard, the adapter manager's K1 s7 forced cancel). The run already had its K1 cancel
# deadline plus grace: its VMM is killed at once, with no further grace for a guest exit. TRIAL_STOPPED: the whole trial is being
# stopped by a signal, and a cancelled job leaves it about ten seconds (CORE-02).
TRIAL_STOPPED = "the trial was stopped"
FORCED_DESTROY_REASONS = frozenset({"cancel.timeout", "cancel deadline missed", "invalid cancel-result", TRIAL_STOPPED})
DESTROY_WAIT_S = 120.0          # destroy(): how long the VMM may take to be reaped and the run's record to end
MAX_UNIX_PATH = 107                    # sun_path is 108 bytes including the terminating NUL
_RUN_NAME = re.compile(r"^asmh-run_([0-9a-z]{26})\Z")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return "sha256:" + h.hexdigest()


def name_for(run_id: str) -> str:
    return "asmh-" + re.sub(r"[^a-zA-Z0-9_.-]", "-", run_id).lower()


def run_id_of(name: str) -> str | None:
    m = _RUN_NAME.match(name)
    return f"run_{m.group(1).upper()}" if m else None


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


# What an agent may add to a folder it writes: a virtual environment, a C++ build tree and their many small files (VM-08). The image is
# sparse, so the host gives only what is written.
WORK_SPARE_MIB = 4096


MAX_CLAIMED_MIB = 4096                 # of what the files of a folder only claim: a drive does not grow with their holes session by session


def _tree_mib(root: Path) -> int:
    """Room for the folder's files: twice what they take of the disk, and what they claim up to ``MAX_CLAIMED_MIB``."""
    real = claimed = 0
    for dp, _dn, fn in os.walk(root):
        for f in fn:
            try:
                st = os.lstat(os.path.join(dp, f))
            except OSError:
                continue
            real, claimed = real + holes.on_disk(st), claimed + st.st_size
    return max(2 * real >> 20, min(2 * claimed >> 20, MAX_CLAIMED_MIB))


def make_drive(path: Path, seed: Path | None, *, spare_mib: int = 64) -> None:
    """ext4 image of `seed` (or empty) without root (mke2fs -d)."""
    size = max(16, (_tree_mib(seed) if seed else 0) + spare_mib)
    cmd = ["mkfs.ext4", "-q", "-F", "-E", "root_owner=%d:%d" % (os.getuid(), os.getgid())]
    if seed is not None:
        cmd += ["-d", str(seed)]
    r = subprocess.run(cmd + [str(path), f"{size}M"], capture_output=True, text=True, timeout=600)
    if r.returncode != 0:
        raise ValidationError(f"drive {path.name} not built: {r.stderr.strip()[:300]}")


# --------------------------------------------------------------------------------------------- flags (as compat)
@dataclass
class RunSpec:
    mounts: list[dict[str, Any]] = field(default_factory=list)       # {host, guest, mode, kind dir|file|sockets}
    env: dict[str, str] = field(default_factory=dict)
    workdir: str = "/"
    uid: int = 0
    gid: int = 0
    tmpfs: list[tuple[str, str]] = field(default_factory=list)
    network: str = "none"
    read_only: bool = False
    mem_mib: int | None = None


def parse_flags(flags: Sequence[str]) -> RunSpec:
    """The docker flags compat.sandbox_flags and the adapters build; anything else is refused (fail closed)."""
    s, i, fl = RunSpec(), 0, list(flags)
    while i < len(fl):
        f = fl[i]
        v = fl[i + 1] if i + 1 < len(fl) else None
        if f in ("--read-only",):
            s.read_only, i = True, i + 1
            continue
        if v is None:
            raise ValidationError(f"flag {f} without a value")
        if f == "--network":
            if v != "none":
                raise PolicyDenied(f"agent microVMs have no network device: --network {v} refused")
            s.network = v
        elif f == "-v":
            parts = v.split(":")
            if len(parts) not in (2, 3) or not parts[0].startswith("/") or not parts[1].startswith("/"):
                raise ValidationError(f"bad mount {v!r}")
            mode = parts[2] if len(parts) == 3 else "rw"
            if mode not in ("ro", "rw"):
                raise ValidationError(f"bad mount mode {v!r}")
            host = Path(parts[0])
            kind = "file" if host.is_file() else "dir"
            if kind == "dir" and any(p.is_socket() for p in host.iterdir()):
                kind = "sockets"
            s.mounts.append({"host": str(host), "guest": parts[1], "mode": mode, "kind": kind})
        elif f == "-e":
            k, _, val = v.partition("=")
            s.env[k] = val
        elif f == "-w":
            s.workdir = v
        elif f == "--user":
            u, _, g = v.partition(":")
            s.uid, s.gid = int(u), int(g or u)
        elif f == "--tmpfs":
            path, _, opts = v.partition(":")
            s.tmpfs.append((path, opts or "rw"))
        elif f == "--memory":
            m = re.fullmatch(r"(\d+)([mg])", v.lower())
            if not m:
                raise ValidationError(f"bad --memory {v}")
            s.mem_mib = int(m.group(1)) * (1024 if m.group(2) == "g" else 1)
        elif f in ("--cap-drop", "--security-opt", "--pids-limit"):
            pass                                  # a VM boundary replaces them; the guest runs as the run's uid
        else:
            raise ValidationError(f"flag {f} is not supported by the microVM runtime (fail closed)")
        i += 2
    if s.network != "none":
        raise PolicyDenied("agent microVMs require --network none")
    return s


def in_tree(tree: Path, guest: str, *, make: bool = False) -> Path:
    """`guest` (absolute) inside the exported image tree, never through a symlink: an image's symlinks point at guest
    paths, so following one on the host could write outside the tree. Refused if any component is a symlink or `..`."""
    parts = [p for p in guest.split("/") if p not in ("", ".")]
    if ".." in parts:
        raise ValidationError(f"guest path {guest!r} has '..'")
    cur = tree
    for i, part in enumerate(parts):
        cur = cur / part
        last = i == len(parts) - 1
        if cur.is_symlink():
            raise ValidationError(f"guest path {guest!r} goes through a symlink in the image ({cur.relative_to(tree)})")
        if not os.path.lexists(cur):
            if make:
                cur.mkdir()
            elif not last:
                return tree.joinpath(*parts)
        elif (make or not last) and not cur.is_dir():
            raise ValidationError(f"guest path {guest!r}: {cur.relative_to(tree)} is not a directory")
    return cur


def rootfs_targets(spec: RunSpec) -> list[tuple[str, str]]:
    """Mount points the run's rootfs must already contain (the root filesystem is read-only in the guest)."""
    t = [("file" if m["kind"] == "file" else "dir", m["guest"]) for m in spec.mounts]
    return t + [("dir", p) for p, _ in spec.tmpfs] + [("dir", spec.workdir)]


# --------------------------------------------------------------------------------------------- the record
class IsolationRecorder:
    """record:run_isolation, written only here, as the sandbox manager."""

    def __init__(self, engine: Any):
        self.engine = engine

    def _project(self, run_id: str) -> str:
        """The run's project: a K2 execution_run, or an OPEN comparison-arm session (asmh.security.arm_sessions),
        whose microVM is recorded exactly like a K2 run's. Neither: no microVM (fail closed)."""
        with self.engine.store.read() as u:
            run = u.projections.get("execution_run", run_id)
            arm = None if run is not None else u.projections.get("record:arm_session", run_id)
        if run is not None:
            return str(run.data.get("project_id"))
        if arm is not None and arm.data.get("status") == "OPEN":
            return str(arm.data.get("project_id"))
        raise PolicyDenied(f"no execution_run or open arm session {run_id}: no microVM without a run record "
                           "(fail closed)")

    def current(self, run_id: str) -> tuple[dict[str, Any] | None, int]:
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{ISOLATION_RECORD}", run_id)
        return (None, 0) if p is None else (thaw(p.data), p.version)

    def write(self, run_id: str, data: Mapping[str, Any]) -> None:
        _prev, ver = self.current(run_id)
        self.engine.put_record(ISOLATION_RECORD, run_id, {**dict(data), "run_id": run_id},
                               project_id=self._project(run_id), actor=dict(ACTOR),
                               idempotency_key=f"{data['status']}:{ver}", expected_version=ver)


def identity_digest(rec: Mapping[str, Any]) -> str:
    return record_digest({k: rec[k] for k in ("isolation_class", "executor", "firecracker", "kernel", "rootfs",
                                              "guest_files", "vm", "config_digest")})


def isolation_problems(rec: Mapping[str, Any] | None) -> list[str]:
    """What an EXITED microVM record of an agent run must satisfy (EXIT's resolver applies it to every agent run)."""
    if rec is None:
        return ["no isolation record"]
    out = []
    if rec.get("status") != "EXITED":
        out.append(f"status {rec.get('status')} is not EXITED")
    if rec.get("isolation_class") != ISOLATION_CLASS:
        out.append(f"isolation class {rec.get('isolation_class')} is not {ISOLATION_CLASS}")
    if (rec.get("firecracker") or {}).get("sha256") != FIRECRACKER_SHA256:
        out.append("firecracker is not the pinned binary")
    if (rec.get("kernel") or {}).get("sha256") != KERNEL_SHA256:
        out.append("kernel is not the pinned image")
    try:
        if identity_digest(rec) != rec.get("identity_digest"):
            out.append("identity digest does not recompute")
    except KeyError as e:
        out.append(f"missing {e}")
    if (rec.get("vm") or {}).get("network") != "none":
        out.append("agent VM had a network device")
    return out


def killed_by_the_plane(rec: Mapping[str, Any] | None) -> bool:
    """The run's VM was running when this runtime killed it (the trial was stopped, a cancel deadline passed, FR-RT-06), its guest had
    started (DEC28-20: the pinned guest init said so on the status drive, with the digest of this run's specification, before the
    run's command began), and everything it could only read was unchanged after its end. A VM that ended by itself without an exit
    code, an altered one, one killed before its guest had started or a harvest that failed is none of these."""
    d = rec or {}
    return (d.get("status") == "FAILED" and bool(d.get("destroyed")) and d.get("read_only_unchanged") is True
            and d.get("guest_ready") is True and d.get("firecracker_exit") == -signal.SIGKILL and d.get("exit_code") is None)


def execution_isolation_problems(rec: Mapping[str, Any] | None) -> list[str]:
    """Why it is not shown that what an agent run executed was executed in the pinned microVM. Whether a run ended in order and whether
    it was isolated are two questions: the runtime's own kill is how a stop and a missed cancel deadline end a run, so a run it
    killed answers for everything `isolation_problems` asks except the guest's own exit. Its result still never counts."""
    if killed_by_the_plane(rec):
        return isolation_problems({**dict(rec or {}), "status": "EXITED"})
    return isolation_problems(rec)


# ------------------------------------------------------------------------- builder exposure (re-review CP17-03)
def exposed_host_paths(spec: RunSpec) -> list[str]:
    """Every host path an agent VM booted from `spec` can read or write: each mounted directory or file (copied into
    a drive image) and each host socket forwarded over vsock (and its directory). Nothing else on the host reaches
    the guest: no network, a read-only rootfs built from the image, the spec and status drives made per run.
    `_boot` records this list in the run's isolation record (`vm.exposed_host_paths`, inside the identity digest)."""
    out: set[str] = set()
    for m in spec.mounts:
        out.add(os.path.realpath(m["host"]))
        if m["kind"] == "sockets":
            out.update(os.path.realpath(str(s)) for s in Path(m["host"]).iterdir() if s.is_socket())
    return sorted(out)


def exposure_problems(exposed: Iterable[str], store_dir: str | os.PathLike) -> list[str]:
    """Host paths among `exposed` that are the protected store, inside it, or above it (a mount of a parent exposes
    the store). Paths are compared after resolving links."""
    store = os.path.realpath(store_dir)
    out = []
    for p in exposed:
        rp = os.path.realpath(p)
        if rp == store or rp.startswith(store.rstrip("/") + "/") or store.startswith(rp.rstrip("/") + "/") \
                or rp == "/":
            out.append(f"{p} exposes {store}")
    return out


def run_exposure(rec: Mapping[str, Any] | None) -> list[str]:
    """The exposed host paths of an actual agent run, from its isolation record (authenticated by the identity
    digest the resolver recomputes). A record without the list cannot show its exposure: refused."""
    paths = ((rec or {}).get("vm") or {}).get("exposed_host_paths")
    if not isinstance(paths, list) or not all(isinstance(x, str) for x in paths):
        raise ValidationError("the isolation record does not list the run's exposed host paths (fail closed)")
    return list(paths)


STORE_PROBE = r'''
import hashlib, json, os, sys
name, digest, size = sys.argv[1], sys.argv[2], int(sys.argv[3])
hits, scanned = [], 0
for root, dirs, files in os.walk("/", onerror=lambda e: None):
    dirs[:] = [d for d in dirs if os.path.join(root, d) not in ("/proc", "/sys", "/dev")]
    for f in files:
        p = os.path.join(root, f)
        scanned += 1
        try:
            if f == name:
                hits.append(p); continue
            if os.path.islink(p) or os.path.getsize(p) != size:
                continue
            with open(p, "rb") as fh:
                if "sha256:" + hashlib.sha256(fh.read()).hexdigest() == digest:
                    hits.append(p)
        except OSError:
            pass
print("PROBE " + json.dumps({"hits": hits, "scanned": scanned}), flush=True)
'''


def probe_store_unreachable(runtime: "MicrovmRuntime", image: str, flags: Sequence[str], *, canary: Path,
                            timeout: float = 900) -> dict[str, Any]:
    """KVM probe: boot one agent VM of `image` with exactly `flags` (the adapter's real run flags for a builder
    role) and search the whole guest filesystem for the canary file of the protected store, by name and by content
    digest. `reachable` is True when the guest found it; a probe that does not complete is reported as such and must
    count as reachable (fail closed). Also returns the static `exposure_problems` of the same flags."""
    data = Path(canary).read_bytes()
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    spec = parse_flags(flags)
    code, out = runtime.run_once(image, ["python3", "-c", STORE_PROBE, Path(canary).name, digest, str(len(data))],
                                 list(flags), timeout)
    lines = [ln for ln in out.splitlines() if ln.startswith("PROBE ")]
    res = json.loads(lines[-1][6:]) if lines and code == 0 else None
    return {"completed": res is not None, "reachable": res is None or bool(res["hits"]),
            "hits": (res or {}).get("hits"), "scanned": (res or {}).get("scanned"), "exit": code,
            "exposure_problems": exposure_problems(exposed_host_paths(spec), Path(canary).parent),
            **({} if res is not None else {"output": out[-1000:]})}


# --------------------------------------------------------------------------------------------- the runtime
@dataclass
class _Vm:
    name: str
    run_id: str | None
    dir: Path
    proc: subprocess.Popen | None = None
    state: str = "booting"            # booting, running, harvesting, done, failed
    exit_code: int | None = None
    output: str = ""
    error: str | None = None
    destroyed: str | None = None      # why this runtime killed the VM while it ran (None: it ended by itself)
    spec_sha256: str = ""             # what the guest says on its status drive once it has started (DEC28-20)
    not_kept: str | None = None       # why the workspace of a run that ended in order was left on its drive: the run's own doing
    relays: list[socket.socket] = field(default_factory=list)
    done: threading.Event = field(default_factory=threading.Event)
    removed: threading.Event = field(default_factory=threading.Event)
    keep_console: Path | None = None  # where a failed VM's console is kept for diagnosis
    # what the VM was booted with, for the host-side secret scan (NFR-SE-03): the rootfs, every drive image, the
    # guest's configured environment, the host directories mounted, and the guest memory size
    rootfs: Path | None = None
    drives: list[dict[str, Any]] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    hosts: list[str] = field(default_factory=list)
    mem_mib: int = 0
    _cleaned: threading.Lock = field(default_factory=threading.Lock)

    def kill(self, reason: str) -> None:
        """End a running VM at once. Said before the kill, so that the harvest that follows it records it."""
        if self.proc is not None and self.proc.poll() is None:
            self.destroyed = reason
            self.proc.kill()

    def cleanup(self) -> None:
        """Delete the run directory once (after the harvest); a failed VM's console is kept beside it."""
        if not self._cleaned.acquire(blocking=False):
            return
        con = self.dir / "console.log"
        if self.error is not None and self.keep_console is not None and con.is_file():
            try:
                shutil.copyfile(con, self.keep_console)
            except OSError:
                pass
        workdirs.remove_tree(self.dir)


class MicrovmRuntime:
    """See the module docstring. `artefacts`: the bench_env fetch directory (firecracker, vmlinux)."""

    KIND = KIND

    def __init__(self, artefacts: Path | str, runs_root: Path | str, *, recorder: IsolationRecorder | None = None,
                 host: str | None = None, vm: Mapping[str, int] | None = None,
                 docker: Sequence[str] = ("docker",), remove_grace_s: float = REMOVE_GRACE_S,
                 destroy_wait_s: float = DESTROY_WAIT_S):
        self.artefacts, self.root = Path(artefacts), Path(runs_root)
        self.remove_grace_s, self.destroy_wait_s = float(remove_grace_s), float(destroy_wait_s)
        worst = len(os.fsencode(str(self.root.resolve()))) + len(f"/{name_for('run_' + '0' * 26)}-xxxxxxxx/v.sock_65535")
        if worst > MAX_UNIX_PATH:
            raise ValidationError(f"runs_root {self.root} is too long: the VM's vsock socket paths would be {worst} "
                                  f"bytes, over the {MAX_UNIX_PATH}-byte Unix socket limit (use a short root)")
        self.root.mkdir(parents=True, exist_ok=True)
        self.recorder, self.host = recorder, host or socket.gethostname()
        self.vm = {**DEFAULT_VM, **(vm or {})}
        self.docker = list(docker)
        self._vms: dict[str, _Vm] = {}
        self._lock = threading.Lock()
        self._rootfs_lock = threading.Lock()

    name_for = staticmethod(name_for)

    # ---- artefacts
    def _pinned(self) -> tuple[Path, Path]:
        fc, kernel = self.artefacts / "firecracker", self.artefacts / "vmlinux"
        for p, want in ((fc, FIRECRACKER_SHA256), (kernel, KERNEL_SHA256)):
            if not p.is_file() or sha256_file(p) != want:
                raise PolicyDenied(f"{p.name} is missing or not the pinned artefact {want}")
        if not os.access("/dev/kvm", os.R_OK | os.W_OK):
            raise PolicyDenied("no /dev/kvm: agent microVMs cannot run on this host (fail closed, never a container)")
        return fc, kernel

    def _image_id(self, image: str) -> str:
        r = subprocess.run([*self.docker, "image", "inspect", "-f", "{{.Id}}", image], capture_output=True, text=True,
                           timeout=60)
        if r.returncode != 0:
            raise ValidationError(f"image {image} not found: {r.stderr.strip()[:200]}")
        return r.stdout.strip()

    def _image_config(self, image: str) -> dict[str, Any]:
        r = subprocess.run([*self.docker, "image", "inspect", "-f", "{{json .Config}}", image], capture_output=True,
                           text=True, timeout=60)
        return json.loads(r.stdout) if r.returncode == 0 else {}

    def rootfs(self, image: str, targets: Sequence[tuple[str, str]]) -> tuple[Path, str, str]:
        """(ext4 path, sha256, image id) of the image with B's init and the run's mount points. Built once per
        (image id, init digest, mount points); the cached file is used only if it still hashes to the digest
        recorded when it was built (an altered cached image is rebuilt, never booted)."""
        image_id = self._image_id(image)
        key = record_digest({"image": image_id, "init": sha256_file(INIT_SRC), "targets": sorted(map(list, targets))})
        d = self.root / "rootfs" / key.split(":")[1][:32]
        img, meta = d / "rootfs.ext4", d / "rootfs.json"
        with self._rootfs_lock:
            if img.is_file() and meta.is_file():
                try:
                    m = documents.read(meta, "the record of the cached image")
                except ValidationError:                       # cut off or altered: rebuilt below, like an altered image
                    m = {}
                if m.get("image_id") == image_id and sha256_file(img) == m.get("sha256"):
                    return img, m["sha256"], image_id
            workdirs.remove_tree(d)
            try:
                digest = self._build_rootfs(d, image, targets)
                meta.write_text(json.dumps({"image_id": image_id, "sha256": digest}))
            except BaseException:                             # DEC28-12: a half-unpacked image is not left on the disk until somebody asks again
                workdirs.remove_tree(d)
                raise
            return img, digest, image_id

    def _build_rootfs(self, d: Path, image: str, targets: Sequence[tuple[str, str]]) -> str:
        """The image's files with B's init and the mount points as `d`/rootfs.ext4; its digest."""
        img, tree = d / "rootfs.ext4", d / "tree"
        tree.mkdir(parents=True)
        cid = subprocess.run([*self.docker, "create", image, "/bin/true"], capture_output=True, text=True,
                             timeout=120)
        if cid.returncode != 0:
            raise ValidationError(f"docker create failed: {cid.stderr.strip()[:200]}")
        exp = None
        try:
            exp = subprocess.Popen([*self.docker, "export", cid.stdout.strip()], stdout=subprocess.PIPE)
            tar = subprocess.run(["tar", "-x", "--no-same-owner", "--no-same-permissions", "--delay-directory-restore",
                                  "--exclude=dev/*", "-C", str(tree)], stdin=exp.stdout, capture_output=True,
                                 timeout=1200)
            exp.wait(timeout=60)
        finally:
            if exp is not None and exp.poll() is None:        # tar broke off: the export would wait for a reader for ever
                exp.kill()
                exp.wait()
            subprocess.run([*self.docker, "rm", "-f", cid.stdout.strip()], capture_output=True, timeout=60)
        if exp.returncode != 0 or tar.returncode not in (0, 2):
            raise ValidationError(f"image export failed: {tar.stderr.decode(errors='replace')[-300:]}")
        py = self._guest_python(tree, self._image_config(image))
        init = in_tree(tree, INIT_PATH)
        if os.path.lexists(init):
            raise ValidationError(f"the image already has {INIT_PATH}")
        init.write_text(f"#!{py}\n" + INIT_SRC.read_text())
        os.chmod(init, 0o755)
        for p in ("spec", "status", "proc", "sys", "dev", "tmp"):
            in_tree(tree, "/" + p, make=True)
        for kind, guest in targets:
            t = in_tree(tree, guest)
            if kind == "file":
                in_tree(tree, str(Path(guest).parent), make=True)
                if not os.path.lexists(t):
                    t.write_bytes(b"")
                elif not t.is_file() or t.is_symlink():
                    raise ValidationError(f"file mount point {guest} is not a regular file in the image")
            else:
                in_tree(tree, guest, make=True)
        for i in range(12):
            in_tree(tree, f"/asmh-files/vd{chr(ord('d') + i)}", make=True)
        make_drive(img, tree, spare_mib=256)
        workdirs.remove_tree(tree)
        return sha256_file(img)

    @staticmethod
    def _guest_python(tree: Path, config: Mapping[str, Any]) -> str:
        paths = ["/usr/bin"] + [p for e in config.get("Env") or [] if e.startswith("PATH=")
                                for p in e[5:].split(":")]
        for p in paths:
            try:
                d = in_tree(tree, p)
            except ValidationError:
                continue                                   # a symlinked directory: not followed on the host
            if d.is_dir() and not d.is_symlink() and os.path.lexists(d / "python3"):
                return f"{p.rstrip('/')}/python3"
        raise ValidationError("the image has no python3 for the guest init")

    # ---- compat interface
    def exists(self, name: str) -> bool:
        with self._lock:
            return name in self._vms

    def running(self, name: str) -> bool:
        with self._lock:
            vm = self._vms.get(name)
        return vm is not None and not vm.done.is_set()

    def stop(self, name: str, grace_s: int) -> None:
        with self._lock:
            vm = self._vms.get(name)
        if vm is None or vm.proc is None:
            return
        if not vm.done.wait(timeout=max(0, grace_s)):
            vm.kill("stopped")
            vm.done.wait(timeout=60)

    def remove(self, name: str) -> None:
        """Forget the VM, killing it if it is still running after a bounded grace. The run directory (drive images,
        console) is deleted by the harvest thread once the final isolation record is written, never under it: a slow
        harvest must not lose the record (A's KVM trial 49232019742 left the record at BOOTING).

        The grace (`remove_grace_s`) lets a guest that has already delivered its result finish its own exit: write
        /exit_code to the status drive, sync and power off (A's checkpoint 17 trial 49341128544: destroy arrived right
        after the result and the kill lost the exit code, so two completed runs were recorded FAILED). A VM still
        running after the grace is killed and recorded FAILED, as before; nothing is ever recorded EXITED without the
        guest's own exit code."""
        with self._lock:
            vm = self._vms.pop(name, None)
        if vm is None:
            return
        vm.removed.set()
        if vm.proc is not None and vm.proc.poll() is None:
            if not vm.done.wait(timeout=max(0.0, self.remove_grace_s)):
                vm.kill("removed")
        if vm.done.is_set():
            vm.cleanup()

    def destroy(self, name: str, *, reason: str, wait_s: float | None = None) -> dict[str, Any]:
        """The sandbox port's destroy (FR-RT-06; K1 s7 / K2 R11 timeout guard): the VM is gone when this returns.

        A forced destroy (`FORCED_DESTROY_REASONS`: a run that missed its cancel deadline) kills the VMM at once; any
        other destroy gives a running guest the bounded `remove_grace_s` to finish its own exit first (as `remove`).
        Then it waits until the VMM process has exited and been reaped, and the harvest has ended the run's isolation
        record (FAILED for a killed VM, never left BOOTING). Only then is the VM forgotten and its directory deleted.
        If the VMM is still there after `wait_s`, `Unavailable` is raised and the VM stays known, so the caller's next
        attempt kills it again (the cancellation controller retries on its next tick and records R11 only after a
        destroy that returned). An unknown name (never started, or already destroyed) is a no-op. `wait_s` defaults to
        the runtime's `destroy_wait_s`."""
        wait_s = self.destroy_wait_s if wait_s is None else float(wait_s)
        with self._lock:
            vm = self._vms.get(name)
        if vm is None:
            return {"name": name, "known": False}
        vm.removed.set()
        proc = vm.proc
        killed = False
        if proc is not None and proc.poll() is None:
            if reason in FORCED_DESTROY_REASONS or not vm.done.wait(timeout=max(0.0, self.remove_grace_s)):
                vm.kill(reason)
                killed = True
        if not vm.done.wait(timeout=max(0.0, wait_s)) or (proc is not None and proc.returncode is None):
            raise Unavailable(f"microVM {name} not destroyed: its VMM (pid {getattr(proc, 'pid', None)}) is still "
                              f"running or its run was not harvested after {wait_s:.0f} s ({reason})")
        with self._lock:
            if self._vms.get(name) is vm:
                del self._vms[name]
        vm.cleanup()
        return {"name": name, "known": True, "reason": reason, "killed": killed,
                "vmm_pid": None if proc is None else proc.pid,
                "vmm_exit": None if proc is None else proc.returncode, "state": vm.state, "error": vm.error}

    def vmm_pid(self, name: str) -> int | None:
        """The host pid of the VM's Firecracker process while it runs (None: no such VM, or it has ended)."""
        with self._lock:
            vm = self._vms.get(name)
        if vm is None or vm.proc is None or vm.proc.poll() is not None:
            return None
        return vm.proc.pid

    def secret_scan(self, name: str, secrets: Iterable[str | bytes]) -> dict[str, Any]:
        """NFR-SE-03 on a microVM sandbox: the host-side scan of the RUNNING VM (asmh.security.sandbox_scan
        scan_microvm): the memory of its Firecracker process, which holds the guest's whole memory, the VMM's
        environment and the guest's configured environment, every drive image it booted (rootfs, spec, status, each
        mount's drive) and the host directories mounted into it. A VM that is not running cannot be scanned (error,
        never a pass)."""
        from asmh.security.sandbox_scan import scan_microvm
        with self._lock:
            vm = self._vms.get(name)
        if vm is None or vm.proc is None or vm.done.is_set() or vm.proc.poll() is not None:
            raise Unavailable(f"no running microVM {name} to scan")
        # the VMM maps the guest memory as it creates the VM: a scan before that would see only the VMM's own heap
        # (scan_microvm then fails it as unreadable); wait a bounded time for the mapping
        t0 = time.monotonic()
        while not _guest_mapped(vm.proc.pid, vm.mem_mib << 20) and vm.proc.poll() is None \
                and time.monotonic() - t0 < GUEST_MAP_WAIT_S:
            time.sleep(0.1)
        images = ([("rootfs", vm.rootfs)] if vm.rootfs is not None else []) + [
            (x["drive_id"], Path(x["image"])) for x in vm.drives]
        out = scan_microvm(vm.proc.pid, secrets, drives=images, config_env=vm.env, mounts=vm.hosts,
                           guest_mem_bytes=vm.mem_mib << 20)
        if vm.proc.poll() is not None:              # the VM ended during the scan: its memory was not all read
            out["unreadable"].append(f"memory:the VMM of {name} exited during the scan")
            out["ok"] = False
        return {"vm": name, **out}

    def start_detached(self, name: str, image: str, argv: Sequence[str], flags: Sequence[str]) -> tuple[bool, str]:
        with self._lock:
            if name in self._vms:
                return True, "already started"
        try:
            vm = self._boot(name, image, argv, parse_flags(flags))
        except (AsmhError, OSError, RuntimeError, subprocess.SubprocessError) as e:      # RuntimeError: no thread could be started
            return False, f"microVM not started: {e}"
        with self._lock:
            self._vms[name] = vm
        return True, ""

    def run_once(self, image: str, argv: Sequence[str], flags: Sequence[str], timeout: float) -> tuple[int, str]:
        name = f"asmh-once-{os.urandom(6).hex()}"
        ok, err = self.start_detached(name, image, argv, flags)
        if not ok:
            return 125, err
        with self._lock:
            vm = self._vms[name]
        if not vm.done.wait(timeout=timeout):
            self.remove(name)
            return 124, "timeout"
        code, out = (vm.exit_code if vm.exit_code is not None else 125), vm.output + (vm.error or "")
        self.remove(name)
        return code, out

    def status(self, name: str) -> dict[str, Any] | None:
        with self._lock:
            vm = self._vms.get(name)
        return None if vm is None else {"state": vm.state, "exit_code": vm.exit_code, "error": vm.error,
                                       **({"not_kept": vm.not_kept} if vm.not_kept else {})}

    # ---- boot and harvest
    def _boot(self, name: str, image: str, argv: Sequence[str], spec: RunSpec) -> _Vm:
        fc, kernel = self._pinned()
        run_id = run_id_of(name)
        if run_id is not None and self.recorder is None:
            raise PolicyDenied("an agent run needs the isolation recorder (fail closed)")
        if not spec.read_only:
            raise PolicyDenied("agent microVMs boot a read-only root filesystem (--read-only required)")
        rootfs, rootfs_sha, image_id = self.rootfs(image, rootfs_targets(spec))
        d = Path(tempfile.mkdtemp(prefix=f"{name}-", dir=self.root))
        vm = _Vm(name, run_id, d, keep_console=self.root / f"{name}.console.log", rootfs=rootfs)
        con, rec, recorded = None, {}, False
        try:                                              # DEC28-12: until the harvest owns the VM, whatever fails takes its folder, drives and relays with it
            os.chmod(d, 0o700)
            rec, drives = self._prepare(vm, image, argv, spec, kernel, rootfs, rootfs_sha, image_id)
            if run_id is not None:
                try:
                    recorded = True                       # said before the write: whether an interrupted one arrived, nobody knows
                    self.recorder.write(run_id, rec)
                except Conflict:                          # another run's record stands there: it is not ours to end
                    recorded = False
                    raise
            con = open(d / "console.log", "wb")
            vm.proc = subprocess.Popen([str(fc), "--no-api", "--config-file", str(d / "vm.json"), "--level",
                                        "Warning"], stdout=con, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                       env={"PATH": "/usr/bin:/bin"}, cwd=str(d))
            vm.state = "running"
            threading.Thread(target=self._harvest, args=(vm, rec, rootfs, drives, con), daemon=True).start()
        except BaseException as e:
            vm.error, vm.state = f"{'the VM was not prepared' if con is None else 'firecracker did not start'}: {e}", "failed"
            try:
                self._undo(vm, con)
            finally:
                if recorded:                              # the BOOTING record never stays: the boot failed
                    self._final(vm, rec, "FAILED")
            raise
        return vm

    @staticmethod
    def _undo(vm: _Vm, con: Any) -> None:
        """What a boot that failed has made: its process, its relays, its folder with the drives. Every step, also after one that fails."""
        steps: list[Callable[[], Any]] = [partial(_close_relay, s) for s in vm.relays]
        if vm.proc is not None:
            steps[:0] = [vm.proc.kill, vm.proc.wait]
        if con is not None:
            steps.append(con.close)
        for step in [*steps, vm.cleanup]:
            try:
                step()
            except OSError as e:
                sys.stderr.write(f"asmh agent_vm {vm.name}: a failed boot was not cleaned up whole: {e!r}\n")

    def _prepare(self, vm: _Vm, image: str, argv: Sequence[str], spec: RunSpec, kernel: Path, rootfs: Path, rootfs_sha: str,
                 image_id: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Drives, configuration and relays of a VM in its folder: (its isolation record, its drives)."""
        d = vm.dir
        env = {k.split("=", 1)[0]: k.split("=", 1)[1] for k in (self._image_config(image).get("Env") or [])
               if "=" in k}
        env.update(spec.env)
        drives: list[dict[str, Any]] = []
        gmounts, sockets, sock_dirs = [], [], []
        port = VSOCK_BASE_PORT
        dev = 0
        if sum(m["kind"] != "sockets" for m in spec.mounts) > 12:
            raise ValidationError("too many mounts for one agent VM")
        for m in spec.mounts:
            if m["kind"] == "sockets":
                sock_dirs.append(m["guest"])
                for s in sorted(Path(m["host"]).iterdir()):
                    if s.is_socket():
                        sockets.append({"guest": f"{m['guest'].rstrip('/')}/{s.name}", "port": port, "host": str(s)})
                        port += 1
                continue
            devname = f"vd{chr(ord('d') + dev)}"
            dev += 1
            img = d / f"{devname}.ext4"
            if m["kind"] == "file":
                seed = d / f"{devname}.seed"
                seed.mkdir()
                shutil.copy2(m["host"], seed / Path(m["guest"]).name)
                make_drive(img, seed)
                shutil.rmtree(seed)
                gmounts.append({"dev": devname, "guest": m["guest"], "mode": "ro", "kind": "file",
                                "name": Path(m["guest"]).name})
                ro = True
            else:
                make_drive(img, Path(m["host"]), spare_mib=WORK_SPARE_MIB if m["mode"] == "rw" else 16)
                gmounts.append({"dev": devname, "guest": m["guest"], "mode": m["mode"], "kind": "dir"})
                ro = m["mode"] == "ro"
            drives.append({"drive_id": devname, "guest_path": m["guest"], "read_only": ro, "image": str(img),
                           "host": m["host"], "kind": m["kind"],
                           **({"sha256": sha256_file(img)} if ro else {})})
        specdir = d / "spec.seed"
        specdir.mkdir()
        said = json.dumps({
            "mounts": gmounts, "sockets": [{"guest": s["guest"], "port": s["port"]} for s in sockets],
            "socket_dirs": sock_dirs, "env": env, "workdir": spec.workdir, "argv": list(argv), "uid": spec.uid,
            "gid": spec.gid, "tmpfs": [list(t) for t in spec.tmpfs]}, sort_keys=True).encode()
        (specdir / "spec.json").write_bytes(said)
        vm.spec_sha256 = hashlib.sha256(said).hexdigest()
        make_drive(d / "spec.ext4", specdir)
        shutil.rmtree(specdir)
        drives.insert(0, {"drive_id": "spec", "guest_path": "/spec", "read_only": True, "image": str(d / "spec.ext4"),
                          "host": "", "kind": "spec", "sha256": sha256_file(d / "spec.ext4")})
        make_drive(d / "status.ext4", None, spare_mib=64)
        mem = max(self.vm["mem_mib"], (spec.mem_mib or 0) + 256)
        cfg = {"boot-source": {"kernel_image_path": str(kernel), "boot_args": BOOT_ARGS},
               "drives": [{"drive_id": "rootfs", "path_on_host": str(rootfs), "is_root_device": True,
                           "is_read_only": True},
                          {"drive_id": "spec", "path_on_host": str(d / "spec.ext4"), "is_root_device": False,
                           "is_read_only": True},
                          {"drive_id": "status", "path_on_host": str(d / "status.ext4"), "is_root_device": False,
                           "is_read_only": False}]
               + [{"drive_id": x["drive_id"], "path_on_host": x["image"], "is_root_device": False,
                   "is_read_only": x["read_only"]} for x in drives if x["kind"] != "spec"],
               "machine-config": {"vcpu_count": self.vm["vcpu"], "mem_size_mib": mem, "smt": False},
               "vsock": {"guest_cid": GUEST_CID, "uds_path": str(d / "v.sock")}}
        problems = agent_vm_config_problems(cfg, [s["port"] for s in sockets])
        if problems:
            raise PolicyDenied(f"agent VM config refused: {problems}")
        (d / "vm.json").write_text(json.dumps(cfg, indent=1))
        vm.drives = [{"drive_id": "status", "image": str(d / "status.ext4")}] + [{"drive_id": x["drive_id"], "image": x["image"]} for x in drives]
        vm.env, vm.hosts, vm.mem_mib = dict(env), [m["host"] for m in spec.mounts if m["kind"] in ("dir", "file")], mem
        for s in sockets:
            vm.relays.append(_relay(f"{d / 'v.sock'}_{s['port']}", s["host"]))
        rec = {"status": "BOOTING", "isolation_class": ISOLATION_CLASS, "executor": EXECUTOR,
               "firecracker": {"version": FIRECRACKER_VERSION, "sha256": FIRECRACKER_SHA256},
               "kernel": {"sha256": KERNEL_SHA256}, "rootfs": {"sha256": rootfs_sha, "source_image": image_id},
               "guest_files": {INIT_PATH: sha256_file(INIT_SRC)},
               "vm": {"vcpu": self.vm["vcpu"], "mem_mib": mem, "network": "none", "boot_args": BOOT_ARGS,
                      "drives": [{"drive_id": x["drive_id"], "guest_path": x["guest_path"],
                                  "read_only": x["read_only"], **({"sha256": x["sha256"]} if "sha256" in x else {})}
                                 for x in drives],
                      "vsock_ports": [s["port"] for s in sockets],
                      "exposed_host_paths": exposed_host_paths(spec)},
               "config_digest": record_digest(cfg), "host": self.host, "booted_at": _now()}
        rec["identity_digest"] = identity_digest(rec)
        if sha256_file(rootfs) != rootfs_sha:
            raise PolicyDenied("rootfs changed after it was checked (fail closed)")
        return rec, drives

    def _harvest(self, vm: _Vm, rec: dict[str, Any], rootfs: Path, drives: list[dict[str, Any]], con) -> None:
        written = ready = False
        changed: list[str] = []
        try:
            vm.proc.wait()
            con.close()
            vm.state = "harvesting"
            for s in vm.relays:
                _close_relay(s)
            code = _debugfs_cat(vm.dir / "status.ext4", "/exit_code")
            ready = _debugfs_cat(vm.dir / "status.ext4", "/ready") == vm.spec_sha256
            vm.output = (_debugfs_cat(vm.dir / "status.ext4", "/output.log") or "")[-200_000:]
            vm.exit_code = int(code) if code and code.strip().lstrip("-").isdigit() else None
            changed = [] if sha256_file(rootfs) == rec["rootfs"]["sha256"] else ["rootfs"]
            changed += [x["drive_id"] for x in drives if x["read_only"] and sha256_file(Path(x["image"])) != x["sha256"]]
            if changed:
                vm.error = f"read-only artefacts changed during the run: {changed}"
            if vm.exit_code is None and vm.error is None:
                vm.error = "the VM ended without an exit code (infrastructure failure, never a result)"
            if vm.error is None:
                for x in drives:
                    if x["kind"] == "dir" and not x["read_only"]:
                        try:
                            _copy_back(Path(x["image"]), Path(x["host"]), vm.dir / f"{x['drive_id']}.out")
                        except (MadeOfHoles, NoFolder) as e:
                            vm.not_kept = str(e)
            if vm.run_id is not None and self.recorder is not None:
                self._final(vm, rec, "EXITED" if vm.error is None else ("TAMPERED" if changed else "FAILED"), checked=not changed, ready=ready)
                written = True
            if vm.not_kept is not None:                  # it ended in order, and whoever waits for its work gets an error, never the old files
                vm.error = f"the run's workspace was not taken over: {vm.not_kept}"
            vm.state = "done" if vm.error is None else "failed"
        except Exception as e:  # noqa: BLE001 - a harvest failure must end the run as failed, never as success
            vm.error, vm.state = f"harvest failed: {e!r}", "failed"
            if vm.run_id is not None and self.recorder is not None and not written:
                try:                                   # the record always leaves BOOTING: FAILED, never silent
                    self._final(vm, rec, "TAMPERED" if changed else "FAILED")
                except Exception as e2:  # noqa: BLE001 - reported on the VM; the resolver sees BOOTING (refused)
                    vm.error += f"; final isolation record not written: {e2!r}"
                    sys.stderr.write(f"asmh agent_vm {vm.name}: {vm.error}\n")
        finally:
            vm.done.set()
            if vm.removed.is_set():
                vm.cleanup()

    def _final(self, vm: _Vm, rec: dict[str, Any], status: str, *, checked: bool = False, ready: bool = False) -> None:
        final = {**rec, "status": status, "exited_at": _now(), "exit_code": vm.exit_code,
                 "firecracker_exit": vm.proc.returncode if vm.proc is not None else None,
                 **({"destroyed": vm.destroyed, "read_only_unchanged": checked, "guest_ready": ready} if vm.destroyed else {}),
                 **({"error": vm.error} if vm.error else {}), **({"workspace_not_kept": vm.not_kept} if vm.not_kept else {})}
        last: Exception | None = None
        for attempt in range(5):                      # a concurrent writer can move the version: re-read, retry
            try:
                self.recorder.write(vm.run_id, final)
                return
            except Conflict as e:
                last = e
                time.sleep(0.2 * (attempt + 1))
        raise last  # type: ignore[misc]


GUEST_MAP_WAIT_S = 30.0


def _guest_mapped(pid: int, size: int) -> bool:
    """The process has a readable mapping of at least `size` bytes (the guest memory of a running VMM)."""
    try:
        maps = Path(f"/proc/{pid}/maps").read_text().splitlines()
    except OSError:
        return False
    for line in maps:
        parts = line.split()
        if len(parts) >= 2 and "r" in parts[1]:
            lo, hi = (int(x, 16) for x in parts[0].split("-"))
            if hi - lo >= size:
                return True
    return False


def _close_relay(srv: socket.socket) -> None:
    """A close alone does not wake the thread that waits in accept(): it would stay, and the socket with it."""
    for step in (partial(srv.shutdown, socket.SHUT_RDWR), srv.close):
        try:
            step()
        except OSError:
            pass


def _relay(listen_path: str, target: str) -> socket.socket:
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            try:
                t = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                t.connect(target)
            except OSError:
                c.close()
                continue
            threading.Thread(target=_pump, args=(c, t), daemon=True).start()
            threading.Thread(target=_pump, args=(t, c, True), daemon=True).start()
    try:
        srv.bind(listen_path)
        srv.listen(64)
        threading.Thread(target=loop, daemon=True).start()
    except BaseException:
        srv.close()
        raise
    return srv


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


def _debugfs_cat(image: Path, path: str) -> str | None:
    r = subprocess.run(["debugfs", "-R", f"cat {path}", str(image)], capture_output=True, timeout=120)
    if r.returncode != 0 or b"File not found" in r.stderr:
        return None
    return r.stdout.decode("utf-8", "replace")


def _copy_back(image: Path, host_dir: Path, scratch: Path) -> None:
    """Replace the contents of `host_dir` with the drive's tree. VM-06: the whole tree is copied and compared with the drive's own
    listing first, and brought beside the host folder (on its disk); only then does the folder's old content go. On any fault nothing of
    it is touched and the run fails. The checkpoints the plane wrote into a work tree while the VM ran on its copy are kept. What is on
    its way is never inside the folder (E07-IR04): the plane may write a checkpoint of the folder at any moment until the swap."""
    dump_tree(image, "/", scratch)
    if (scratch / "lost+found").is_dir():
        shutil.rmtree(scratch / "lost+found")
    incoming = host_dir.parent / f".asmh-incoming-{os.urandom(6).hex()}"
    incoming.mkdir(mode=0o700)
    try:
        for p in scratch.iterdir():
            shutil.move(p, incoming / p.name, copy_function=holes.copy_file)
    except BaseException:
        workdirs.remove_tree(incoming)
        raise
    with tree_lock(host_dir):
        if (host_dir / ".git").is_dir() and (incoming / ".git").is_dir():
            try:
                keep_checkpoints(host_dir, incoming)
            except (Conflict, OSError, subprocess.SubprocessError) as e:      # the run's work still counts; a RESTART would be refused, never wrong
                sys.stderr.write(f"asmh agent_vm: the plane's checkpoints in {host_dir} were not kept: {e}\n")
        for p in list(host_dir.iterdir()):
            if p.is_dir() and not p.is_symlink():
                if not workdirs.remove_tree(p):                          # also what a run closed against its owner
                    raise OSError(f"the workspace's old folder {p.name!r} could not be removed; its new content is in {incoming}")
            else:
                p.unlink()
        for p in list(incoming.iterdir()):
            shutil.move(p, host_dir / p.name)
    incoming.rmdir()
    scratch.rmdir()


def agent_vm_config_problems(cfg: Mapping[str, Any], ports: Sequence[int]) -> list[str]:
    """Independent re-check of an agent VM config: one read-only root drive first, no network interface, no MMDS,
    exactly one vsock (guest CID 3) whose ports are the run's channel ports only."""
    out = []
    if cfg.get("network-interfaces"):
        out.append("agent VMs have no network interface")
    if "mmds-config" in cfg:
        out.append("MMDS must not be configured")
    drives = list(cfg.get("drives") or [])
    roots = [x for x in drives if x.get("is_root_device")]
    if len(roots) != 1 or drives[:1] != roots or not roots[0].get("is_read_only"):
        out.append("exactly one read-only root drive, first")
    v = cfg.get("vsock")
    if not isinstance(v, Mapping) or set(v) != {"guest_cid", "uds_path"} or v.get("guest_cid") != GUEST_CID:
        out.append(f"exactly one vsock with guest_cid {GUEST_CID}")
    if list(ports) != list(range(VSOCK_BASE_PORT, VSOCK_BASE_PORT + len(ports))) or len(ports) > 4:
        out.append("vsock ports must be the run's channel ports from VSOCK_BASE_PORT")
    if "pci=off" not in str((cfg.get("boot-source") or {}).get("boot_args")):
        out.append("boot args must disable PCI")
    return out


class MicrovmSandboxBackend:
    """C19 SandboxManager backend for an adapter whose runtime is MicrovmRuntime (workstream C's seam:
    `PiTrial(runtime=MicrovmRuntime(...), sandbox_backend=MicrovmSandboxBackend, evaluation=True)`; called as
    `MicrovmSandboxBackend(adapter, workspace_ref_of=fn)`). The stores the adapter can mount are the same as for its
    container runtime; the description says kind "microvm" so the adapter starts only on a microVM plan, and the
    isolation record itself is written by the runtime at boot (what actually booted), not here."""

    KIND = KIND
    MOUNTABLE = ("workspace", "context_bundle", "assurance_inputs")

    def __init__(self, adapter: Any, *, workspace_ref_of: Callable[[str], str]):
        if getattr(adapter, "isolation", None) != KIND or getattr(getattr(adapter, "runtime", None), "KIND",
                                                                    None) != KIND:
            raise PolicyDenied("MicrovmSandboxBackend backs only an adapter running on MicrovmRuntime")
        self.adapter, self.workspace_ref_of = adapter, workspace_ref_of

    def host_paths(self, run_id: str, profile: str) -> Mapping[str, str]:
        from asmh.security.roles import role_matrix
        row = role_matrix().get(profile)
        if row is None:
            raise PolicyDenied(f"unknown execution profile {profile!r}")
        stores = sorted(st for st, mode in row["stores"].items() if mode != "none")
        if "scratch_workspace" in stores and hasattr(self.adapter, "experiment_paths"):
            return {**self.adapter.experiment_paths(run_id=run_id),
                    "context_bundle": str(self.adapter.store_dir("context_bundle", run_id))}
        other = sorted(set(stores) - set(self.MOUNTABLE))
        if other:
            raise PolicyDenied(f"profile {profile}: the microVM adapter cannot mount {other} (fail closed)")
        if "workspace" in stores:
            paths = {"workspace": str(self.adapter.workspace(self.workspace_ref_of(run_id))),
                     "context_bundle": str(self.adapter.bundle_path(run_id))}
        else:
            paths = {st: str(self.adapter.store_dir(st, run_id)) for st in stores}
        return {st: paths[st] for st in stores}

    def create(self, run_id: str, plan: Any) -> Mapping[str, Any]:
        if self.adapter.network != "none":
            raise PolicyDenied("agent microVMs have no network device: the adapter must use network none")
        paths = {d["drive_id"]: d["path_on_host"] for d in plan.drives}
        if paths != dict(self.host_paths(run_id, plan.role)):
            raise PolicyDenied("the plan's drives are not the paths this adapter mounts for the run")
        return {"kind": KIND, "isolation_class": ISOLATION_CLASS, "executor": EXECUTOR,
                "adapter_digest": self.adapter.declare()["adapter"]["digest"], "paths": paths,
                "network_enforced": "none"}

    def destroy(self, run_id: str, *, reason: str) -> None:
        self.adapter.destroy(run_id, reason=reason)
