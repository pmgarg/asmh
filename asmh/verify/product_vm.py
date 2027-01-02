"""Where a product session's containers run (LLD C13.23, HLD Z4; independent reviewer's decision of 2026-12-26).

A product session (build, install, start, commands, pages, file reads) is a few hardened containers, driven by the verification
controller. An *engine* says which Docker engine runs them:

* :class:`HostEngine`: the machine's own engine. Its identity says ``CONTAINER_NOT_MICROVM``: for development, never evidence
  that needs a microVM;
* :class:`MicrovmEngine`: ONE fresh Firecracker microVM per product session with an engine of its own, which runs the SAME
  containers with the same flags. Nothing of the candidate runs outside this VM.

The VM has no network device. Its only link is a vsock device the HOST connects to (the VM has no listener to connect to on the
host): one port carries the engine's API, one carries the session's folders (asmh/verify/guest/product_agent.py). Protected
journeys, expected results and signing keys never enter it: the controller stays on the host, asks for one action at a time and
writes the observations itself. What the VM sends back is untrusted: paths are checked, no link is followed, sizes are bounded.

Drives: the root file system (read-only: the pinned one plus the guest files), the image store (read-only, made once by an engine
in a VM that runs no candidate code, its images compared with the ones asked for) and an empty scratch drive. The pinned
Firecracker, the kernel, the root file system and the image store are hashed before EVERY boot. Whatever the VM fails to do (no
KVM, a changed artefact, a guest that never answers or ends) raises :class:`ExecutorUnavailable`: never a FAIL, never a PASS, and
never a quiet step back to the machine's own engine.

:func:`engine_for` chooses by the plane's verification executor alone: a microVM executor means a microVM session."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import subprocess
import tarfile
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import workdirs
from asmh.core.api import bounded
from asmh.verify import leftovers
from asmh.verify import microvm as MV
from asmh.verify.guest import product_agent as GA
from asmh.verify.service import ExecutorUnavailable, remove_container

CONTAINER = "CONTAINER_NOT_MICROVM"
MICROVM = MV.ISOLATION_CLASS
ROOTFS_ENV = "ASMH_PRODUCT_VM_ROOTFS"         # asmh/verify/images/product-vm/build.sh writes product-vm-rootfs.ext4
INIT = "/asmh-product-init"
GUEST_FILES = {INIT: (MV.GUEST_DIR / "product_init.sh", "0100755"),
               "/opt/asmh/product_agent.py": (MV.GUEST_DIR / "product_agent.py", "0100644")}
MOUNT_POINTS = ("/asmh/base", "/asmh/scratch", "/proc", "/sys", "/dev", "/run", "/tmp")
MACHINE = {"vcpu": 2, "mem_mib": 4096}
SCRATCH_MIB = 24 << 10                        # sparse: only what a session writes takes space
READY_S, STORE_S, ANSWER_S = 90, 900, 600
_ENV = {"PATH": "/usr/bin:/bin:/usr/local/bin", "HOME": str(Path.home())}


def boot_args(mode: str) -> str:
    return f"console=ttyS0 reboot=k panic=1 pci=off ro quiet init={INIT} asmh.mode={mode}"


def _identified(facts: dict) -> dict:
    return {"identity": "sha256:" + hashlib.sha256(json.dumps(facts, sort_keys=True).encode()).hexdigest(), **facts}


def _host_docker(*args: str, timeout: int = 120, stdin: bytes | None = None, env: Mapping | None = None) -> subprocess.CompletedProcess:
    return bounded.run(["docker", *args], timeout=timeout, env=env or _ENV, stdin=stdin)


def host_image_id(ref: str, what: str = "product session image") -> str:
    r = _host_docker("image", "inspect", "-f", "{{.Id}}", ref, timeout=60)
    if r.returncode != 0 or not r.stdout.strip():
        raise ExecutorUnavailable(f"{what} {ref} unavailable")
    return r.stdout.decode().strip()


class CandidateOutputTooLarge(ValueError):
    """A container left more in its output folder than a session carries, or names no path can hold: the candidate's fault."""


class _Session:
    """What both kinds of session do with a command. What comes back is an observation of what the command ran: an engine (or a VM) that
    does not answer any more is :class:`ExecutorUnavailable`, never an exit code or a time limit of the candidate (VM-03)."""
    _env: Mapping[str, str] = _ENV

    def docker(self, *args: str, timeout: int = 120, stdin: bytes | None = None) -> subprocess.CompletedProcess:
        """``docker args``. Too much output ends it (:class:`asmh.core.bounded.Flooded`, a non-zero exit code); ``TimeoutExpired`` means
        that the engine still answers and the command did not end. A container that ``run`` waited for ends with it, and so does
        the one of a ``run -d`` that this process was stopped in."""
        name = args[args.index("--name") + 1] if args[:2] == ("run", "-d") and "--name" in args[2:4] else None
        if args[0] == "run" and args[1] != "-d":
            if "--name" not in args[1:4]:
                args = ("run", "--name", f"asmh-run-{uuid.uuid4().hex[:12]}", *args[1:])
            name = args[args.index("--name") + 1]
        try:
            r = _host_docker(*args, timeout=timeout, stdin=stdin, env=self._env)
        except subprocess.TimeoutExpired:
            self._remove(name)
            self.require_alive()
            raise
        except BaseException:
            self._remove(name)
            raise
        if isinstance(r, bounded.Flooded):
            self._remove(name)
        if r.returncode != 0:
            self.require_alive()
        return r

    def _remove(self, container: str | None) -> None:
        """The client that waited for this container was ended, the container was not."""
        if container is not None:
            remove_container(container, self._env)

    def popen(self, *args: str, **kw) -> subprocess.Popen:
        return subprocess.Popen(["docker", *args], env=dict(self._env), **kw)


# ------------------------------------------------------------------ the machine's own engine
class HostSession(_Session):
    """Folders are mounted where they are, so there is nothing to carry and nothing to compare."""
    ends_with_it = False             # containers and networks outlive the session: whoever made them removes them

    def __init__(self, resolve: Callable[[str, str], str] = lambda ref, what: host_image_id(ref, what)):
        self._resolve = resolve

    def image(self, ref: str, what: str = "product session image") -> str:
        """Its content id: every container of the engine's sessions has the same one, wherever the name points by now (VM-02)."""
        return self._resolve(ref, what)

    def mount(self, path: Path, dest: str, *, ro: bool) -> list[str]:
        return ["-v", f"{path}:{dest}{':ro' if ro else ''}"]

    def collect(self, path: Path) -> None:
        """``path`` was written by a container: it already holds everything."""

    def view_problems(self, path: Path) -> list[str]:
        return []

    def require_alive(self) -> None:
        try:
            r = _host_docker("version", "-f", "{{.Server.Version}}", timeout=60)
        except subprocess.TimeoutExpired:
            r = None
        if r is None or r.returncode != 0:
            raise ExecutorUnavailable("this machine's Docker engine does not answer")

    def facts(self) -> dict:
        return {"isolation": CONTAINER}

    def close(self) -> None:
        pass


class HostEngine:
    def identity(self) -> dict:
        return _identified({"executor": "docker", "isolation": CONTAINER})

    def _image(self, ref: str, what: str) -> str:
        """The id ``ref`` had when this engine first used it, while this machine has that image."""
        ids = self.__dict__.setdefault("_ids", {})
        return ids.setdefault(ref, host_image_id(ids.get(ref, ref), what))

    def open(self, images: Iterable[str] = ()) -> HostSession:
        leftovers.sweep_once(HostSession._env)
        return HostSession(self._image)


# ------------------------------------------------------------------ a microVM with an engine of its own
def product_vm_config(*, kernel: str, rootfs: str, mode: str, drives: list[tuple[str, str, bool]], uds: str,
                      machine: Mapping[str, int] = MACHINE) -> dict:
    return {"boot-source": {"kernel_image_path": kernel, "boot_args": boot_args(mode)},
            "drives": [{"drive_id": d, "path_on_host": p, "is_root_device": d == "rootfs", "is_read_only": ro}
                       for d, p, ro in [("rootfs", rootfs, True), *drives]],
            "machine-config": {"vcpu_count": machine["vcpu"], "mem_size_mib": machine["mem_mib"], "smt": False},
            "vsock": {"guest_cid": MV.GUEST_CID, "uds_path": uds}}


def product_vm_problems(cfg: Mapping[str, Any], mode: str) -> list[str]:
    """Independent re-check of a generated config before boot (defence against later edits): no network device and no other section,
    the read-only root, the drives of the mode, one vsock device."""
    out = []
    if set(cfg) != {"boot-source", "drives", "machine-config", "vsock"}:
        out.append(f"config sections {sorted(cfg)}: a product VM has no network device and no metadata service")
    if (cfg.get("boot-source") or {}).get("boot_args") != boot_args(mode):
        out.append("boot args differ from the product VM's")
    want = {"session": [("rootfs", True), ("store", True), ("scratch", False)],
            "prepare": [("rootfs", True), ("images", True), ("store", False), ("temporary", False)]}[mode]
    got = [(d.get("drive_id"), d.get("is_read_only")) for d in cfg.get("drives") or []]
    if got != want or [d.get("drive_id") for d in cfg.get("drives") or [] if d.get("is_root_device")] != ["rootfs"]:
        out.append(f"drives {got} differ from the {mode} plan {want}")
    v = cfg.get("vsock")
    if not isinstance(v, Mapping) or set(v) != {"guest_cid", "uds_path"} or v.get("guest_cid") != MV.GUEST_CID \
            or not str(v.get("uds_path", "")).startswith("/"):
        out.append("the only link is one vsock device")
    return out


@dataclass
class _Vm:
    """A started VM: its folder, its process and how the host reaches a port of its agent."""
    dir: Path
    proc: subprocess.Popen
    _files: Any = None
    _sock: socket.socket | None = None
    lock: threading.RLock = field(default_factory=threading.RLock)

    def connect(self, port: int) -> socket.socket:
        return MV.candidate_connect(str(self.dir / "v.sock"), port, 5.0)

    def lost(self, why: str) -> ExecutorUnavailable:
        try:
            with open(self.dir / "console.log", "rb") as f:
                f.seek(max(0, f.seek(0, os.SEEK_END) - 1500))
                tail = f.read().decode(errors="replace").strip()
        except OSError:
            tail = ""
        state = "running" if self.proc.poll() is None else f"ended with {self.proc.returncode}"
        return ExecutorUnavailable(f"product microVM: {why} (process {state}); its console: {tail or 'nothing'}")

    def hold(self, deadline: float) -> None:
        """Open the one agent connection; the VM ends when it does. Waiting ends at ``deadline``, and before it when the VM ended or its
        socket refuses this user, which no waiting changes."""
        t0, last = time.monotonic(), "not tried"
        while True:
            if self.proc.poll() is not None or time.monotonic() > deadline:
                raise self.lost(f"its agent never answered in {time.monotonic() - t0:.0f} s; the last attempt: {last}")
            try:
                self._sock = self.connect(GA.FILE_PORT)
                break
            except PermissionError as e:
                raise self.lost(f"its agent never answered: this user may not connect to it: {e}") from None
            except OSError as e:
                last = f"{type(e).__name__}: {e}"
                time.sleep(0.1)
        self._files = self._sock.makefile("rwb")

    def ask(self, request: Mapping, *, timeout: float = ANSWER_S, send=None, receive=None) -> dict:
        with self.lock:
            if self._sock is None:
                raise self.lost("it is closed")
            late = threading.Timer(timeout, GA._close, (self._sock,))       # the whole answer, not each read of it
            late.daemon = True
            late.start()
            try:
                self._sock.settimeout(timeout)
                if send is None:
                    GA.write_line(self._files, dict(request))
                else:
                    send(self._files)
                got = GA.read_line(self._files)
                if got.get("too_large"):
                    raise CandidateOutputTooLarge(str(got["too_large"])[:300])
                if got.get("error"):
                    raise self.lost(f"{request.get('op')} failed: {str(got['error'])[:1500]}")
                if receive is not None:
                    receive(self._files, got)
                return got
            except CandidateOutputTooLarge:
                raise                             # a whole answer: the VM is as it was
            except (OSError, ValueError) as e:
                self.end()                        # half an answer is never read as the next one
                raise self.lost(f"{request.get('op')}: {type(e).__name__}: {e}") from None
            finally:
                late.cancel()

    def end(self) -> None:
        with self.lock:
            if self.proc.poll() is None:
                self.proc.kill()
            self.proc.wait()
            for x in (self._files, self._sock):
                try:
                    if x is not None:
                        x.close()
                except OSError:
                    pass
            self._files = self._sock = None


class MicrovmSession(_Session):
    """The same calls as :class:`HostSession`, answered by the VM's engine. A folder of the session is carried to the VM before a
    container sees it and back (``collect``) after a container wrote it; only what changed is sent."""
    ends_with_it = True              # everything the session made ends with its VM

    def __init__(self, vm: _Vm, facts: Mapping, images: Mapping[str, tuple[str, str]]):
        """``images``: name -> (id on this machine, id in the VM)."""
        self._vm, self._facts, self._images = vm, dict(facts), dict(images)
        self._trees: dict[str, tuple[str, dict]] = {}
        self._sock_path = vm.dir / "d.sock"
        self._lst = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._lst.bind(str(self._sock_path))
        os.chmod(self._sock_path, 0o600)
        self._env = {**_ENV, "DOCKER_HOST": f"unix://{self._sock_path}"}
        self._lst.listen(64)
        self._door = threading.Thread(target=self._relay, daemon=True)
        self._door.start()

    def _relay(self) -> None:
        while True:
            try:
                c, _ = self._lst.accept()
            except OSError:
                return
            try:
                v = self._vm.connect(GA.DOCKER_PORT)
            except OSError:
                c.close()
                continue
            threading.Thread(target=GA.join, args=(c, v), daemon=True).start()

    def image(self, ref: str, what: str = "product session image") -> str:
        """The image as this VM's engine names it: by content, the one the engine recorded for ``ref``."""
        got = self._images.get(ref)
        if got is None:
            raise ExecutorUnavailable(f"{what} {ref} is not one this product session was opened with")
        return got[1]

    def _name(self, path: Path) -> str:
        return self._trees.setdefault(os.fspath(path), (f"t{len(self._trees)}", {}))[0]

    def mount(self, path: Path, dest: str, *, ro: bool) -> list[str]:
        with self._vm.lock:
            name, now = self._name(path), GA.scan(os.fspath(path))
            if "" not in now or now[""][0] == "l":
                raise FileNotFoundError(f"no such folder or file, or a link: {path}")
            new, gone = GA.changes(self._trees[os.fspath(path)][1], now)
            if new or gone:
                self._vm.ask({"op": "put"}, send=lambda f: GA.send_tree(f, os.fspath(path), now, new, gone, {"op": "put", "tree": name}))
                self._trees[os.fspath(path)] = (name, now)
        return ["-v", f"{GA.SCRATCH}/trees/{name}:{dest}{':ro' if ro else ''}"]

    def collect(self, path: Path) -> None:
        """CandidateOutputTooLarge: the containers left more there than a session carries (nothing was collected). What comes is this process's
        own, also where a program closed it (`umask 077`, `chmod 000`): of a session on this machine hand_back does the same."""
        with self._vm.lock:
            name = self._name(path)
            self._vm.ask({"op": "get", "tree": name}, receive=lambda f, head: GA.receive_tree(f, os.fspath(path), head, also=0o600))
            self._trees[os.fspath(path)] = (name, GA.scan(os.fspath(path)))

    def view_problems(self, path: Path) -> list[str]:
        """FR-VR-14 inside the VM: the folder its containers saw read-only is still what was sent (by the guest kernel's change times,
        which no container can set back)."""
        changed = self._vm.ask({"op": "check", "tree": self._name(path)}).get("changed")
        return [f"FR-VR-14: the read-only candidate tree of a product session changed in its microVM: {', '.join(map(str, changed[:10]))}"] \
            if changed else []

    def require_alive(self) -> None:
        """The VM answers, and its engine answers with the images the session was opened with."""
        got = self._vm.ask({"op": "ready", "wait_s": 5}, timeout=60).get("images") or []
        if gone := {inside for _here, inside in self._images.values()} - set(got):
            raise self._vm.lost(f"its engine has lost the images {sorted(gone)}")

    def facts(self) -> dict:
        return dict(self._facts)

    def close(self) -> None:
        GA._close(self._lst)                      # closing alone does not wake the thread that accepts
        self._lst.close()
        self._vm.end()
        self._door.join(5)
        workdirs.remove_tree(self._vm.dir)


@dataclass
class MicrovmEngine:
    """``artefacts``: folder with the pinned ``firecracker`` and ``vmlinux``; ``rootfs``: product-vm-rootfs.ext4; ``images``: every
    image a session may use, by the name the machine's engine has it under. A session names the ones it needs; the image store of
    each such set is made once."""
    artefacts: Path
    rootfs: Path
    images: Iterable[str]
    machine: Mapping[str, int] = field(default_factory=lambda: dict(MACHINE))
    work: Path | None = None
    _lock: threading.RLock = field(default_factory=threading.RLock, init=False, repr=False)
    _ident: dict | None = field(default=None, init=False, repr=False)
    _own_rootfs: Path | None = field(default=None, init=False, repr=False)
    _stores: dict[tuple, tuple[Path, str, dict]] = field(default_factory=dict, init=False, repr=False)    # ids -> (file, digest, ids inside)

    # -------------------------------------------------------------- identity
    def _check_host(self) -> None:
        if not os.access("/dev/kvm", os.R_OK | os.W_OK):
            raise ExecutorUnavailable("product microVM: /dev/kvm is not available to this user")
        if shutil.which("docker") is None:
            raise ExecutorUnavailable("product microVM: the docker command is missing on the host")

    def _check_pins(self) -> None:
        for name, want in (("firecracker", MV.FIRECRACKER_SHA256), ("vmlinux", MV.KERNEL_SHA256)):
            p = Path(self.artefacts) / name
            if not p.is_file() or MV.sha256_file(p) != want:
                raise ExecutorUnavailable(f"product microVM: {p} is not the pinned artefact")

    def identity(self) -> dict:
        """What every session runs on, compared with what is on disk NOW. The names of the images are read ONCE, here: a name that another
        job of this machine moves to a new build changes nothing for this engine, which uses the recorded ids (VM-02). The same
        artefacts and images give the same identity in every process; the image store is made from the images by each engine, so its digest is a fact of a session, not of the identity."""
        with self._lock:
            if self._ident is None:
                self._check_host()
                if not Path(self.rootfs).is_file():
                    raise ExecutorUnavailable(f"product microVM: root file system {self.rootfs} missing")
                self._check_pins()
                self.work = Path(self.work or workdirs.make("pvm", short=True))
                own = Path(tempfile.mkdtemp(prefix="rootfs-", dir=self.work))
                try:
                    self._own_rootfs = MV.make_verify_rootfs(Path(self.rootfs), own / "r.ext4", GUEST_FILES, MOUNT_POINTS)
                    os.chmod(self._own_rootfs, 0o400)
                    self._ident = _identified({
                        "executor": "firecracker", "firecracker": MV.FIRECRACKER_SHA256, "kernel": MV.KERNEL_SHA256,
                        "rootfs": MV.sha256_file(self._own_rootfs), "boot": boot_args("session"), "machine": dict(self.machine),
                        "images": {ref: host_image_id(ref) for ref in sorted(set(self.images))},
                        "network": "none; the host reaches the session's engine over vsock only", "isolation": MICROVM})
                except BaseException:                                # DEC28-12: asked again, it makes another one
                    workdirs.remove_tree(own)
                    raise
            else:
                self._check_booted()
            return json.loads(json.dumps(self._ident))

    @staticmethod
    def _known(ref: str, images: Mapping[str, str]) -> str:
        """The recorded id of ``ref``, a recorded name or the recorded id itself."""
        got = ref if ref in images.values() else images.get(ref)
        if got is None:
            raise ExecutorUnavailable(f"image {ref} is not one this product microVM engine was made with")
        return got

    def _check_booted(self) -> None:
        self._check_pins()
        if MV.sha256_file(self._own_rootfs) != self._ident["rootfs"]:
            raise ExecutorUnavailable("product microVM: the root file system is not the recorded one")

    # -------------------------------------------------------------- one VM
    def _boot(self, mode: str, drives: list[tuple[str, str, bool]], d: Path) -> _Vm:
        cfg = product_vm_config(kernel=str(Path(self.artefacts) / "vmlinux"), rootfs=str(self._own_rootfs), mode=mode, drives=drives,
                                uds=str(d / "v.sock"), machine=self.machine)
        problems = product_vm_problems(cfg, mode)
        if problems:
            raise ExecutorUnavailable(f"product microVM config: {problems}")
        (d / "vm.json").write_text(json.dumps(cfg, indent=1))
        with open(d / "console.log", "wb") as con:
            proc = subprocess.Popen([str(Path(self.artefacts) / "firecracker"), "--no-api", "--config-file", str(d / "vm.json"),
                                     "--level", "Warning"], stdout=con, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                    env={"PATH": "/usr/bin:/bin"}, cwd=str(d))
        return _Vm(d, proc)

    def _start(self, mode: str, drives: list[tuple[str, str, bool]], d: Path, limit_s: float) -> tuple[_Vm, list[str]]:
        """Boot and wait for the engine inside: (VM, ids of the images it has)."""
        vm = self._boot(mode, drives, d)
        try:
            deadline = time.monotonic() + limit_s
            vm.hold(min(deadline, time.monotonic() + READY_S))
            return vm, vm.ask({"op": "ready", "wait_s": limit_s}, timeout=limit_s + 30).get("images") or []
        except BaseException:
            vm.end()
            raise

    def _store_of(self, ids: tuple[str, ...]) -> tuple[Path, str, dict]:
        """The store of these images, as recorded when it was made; made on first use."""
        with self._lock:
            if ids not in self._stores:
                self._stores[ids] = self._make_store(ids)
        store, digest, inside = self._stores[ids]
        if MV.sha256_file(store) != digest:
            raise ExecutorUnavailable("product microVM: the image store is not the recorded one")
        return store, digest, inside

    def _make_store(self, ids: tuple[str, ...]) -> tuple[Path, str, dict]:
        """Load the images into an empty data folder with the guest's own engine, in a VM that runs nothing else."""
        for i in ids:
            try:
                have = host_image_id(i)
            except ExecutorUnavailable:
                have = None
            if have != i:
                raise ExecutorUnavailable(f"product microVM: what this machine has as image {i} is not the recorded one (it was removed)")
        d = Path(tempfile.mkdtemp(prefix="store-", dir=self.work))
        try:
            saved = d / "images.tar"
            r = _host_docker("save", "-o", str(saved), *ids, timeout=STORE_S)
            if r.returncode != 0:
                raise ExecutorUnavailable(f"product microVM: the images could not be saved: {r.stderr.decode(errors='replace')[-300:]}")
            configs = saved_configs(saved, ids)
            size = saved.stat().st_size >> 20
            with open(saved, "ab") as f:
                f.truncate((saved.stat().st_size + 511) // 512 * 512)
            store = d / "store.ext4"
            MV.make_drive(store, None, 4 * size + 1024)
            MV.make_drive(d / "temporary.ext4", None, 2 * size + 512)
            vm, got = self._start("prepare", [("images", str(saved), True), ("store", str(store), False),
                                              ("temporary", str(d / "temporary.ext4"), False)], d, STORE_S)
            try:
                if sorted(got) != sorted(set(configs.values())):
                    raise ExecutorUnavailable(f"product microVM: the image store holds {got}, not {configs}")
                vm.ask({"op": "seal"})
            finally:
                vm.end()
            saved.unlink()
            (d / "temporary.ext4").unlink()
            MV.shrink_drive(store)               # it is hashed whole before every boot
            os.chmod(store, 0o400)
            return store, MV.sha256_file(store), configs
        except BaseException:
            workdirs.remove_tree(d)
            raise

    def open(self, images: Iterable[str] = ()) -> MicrovmSession:
        """A fresh VM whose engine holds ``images`` (default: every image of this engine)."""
        ident = self.identity()
        ids = {ref: self._known(ref, ident["images"]) for ref in (set(images) or ident["images"])}
        store, digest, inside = self._store_of(tuple(sorted(set(ids.values()))))
        d = Path(tempfile.mkdtemp(prefix="vm-", dir=self.work))
        try:
            MV.make_drive(d / "scratch.ext4", None, SCRATCH_MIB)
            vm, got = self._start("session", [("store", str(store), True), ("scratch", str(d / "scratch.ext4"), False)], d, READY_S)
            try:
                if sorted(got) != sorted(set(inside.values())):
                    raise ExecutorUnavailable(f"product microVM: its engine holds {got}, not the store's images")
                return MicrovmSession(vm, {**ident, "image_store": digest}, {ref: (i, inside[i]) for ref, i in ids.items()})
            except BaseException:
                vm.end()
                raise
        except BaseException:
            workdirs.remove_tree(d)
            raise


def saved_configs(saved: Path, ids: Iterable[str]) -> dict[str, str]:
    """{image id on this machine: the id a classic Docker engine gives the same image (its configuration's digest)}. The two are equal
    unless the machine's engine names images by their manifest (its containerd store)."""
    with tarfile.open(saved) as t:
        names = {str(m.get("Config", "")).split("/")[-1].removesuffix(".json") for m in json.load(t.extractfile("manifest.json"))}

        def config_of(digest: str, depth: int = 3) -> set[str]:
            """index (of several platforms: only this machine's is in the archive) -> manifest -> configuration"""
            if digest.removeprefix("sha256:") in names:
                return {digest}
            try:
                m = json.load(t.extractfile(f"blobs/{digest.replace(':', '/')}")) if depth else {}
            except (KeyError, ValueError):
                return set()
            below = [m.get("config") or {}, *(m.get("manifests") or [])]
            return {c for x in below if x.get("digest") for c in config_of(x["digest"], depth - 1)}
        out = {}
        for i in ids:
            found = config_of(i)
            if len(found) != 1:
                raise ExecutorUnavailable(f"product microVM: image {i} is not in what the machine's engine saved")
            (out[i],) = found
        return out


# ------------------------------------------------------------------ the choice
def ran_on(session: HostSession | MicrovmSession) -> dict:
    """What a session's separation evidence says about where its containers ran."""
    f = session.facts()
    return {"isolation": f["isolation"], "runs_on": f}


def engine_for(executor: Any, images: Iterable[str], *, rootfs: Path | str | None = None) -> HostEngine | MicrovmEngine:
    """The product sessions' engine for a verification executor, by its class: never by a caller's flag, and a microVM executor
    without a usable product VM is refused. An image this machine does not have is left out: a session that asks for it is refused
    then. ``rootfs`` defaults to $ASMH_PRODUCT_VM_ROOTFS."""
    if executor.identity().get("isolation") != MICROVM:
        return HostEngine()
    rootfs = rootfs or os.environ.get(ROOTFS_ENV)
    artefacts = getattr(executor, "artefacts", None)
    if not rootfs or artefacts is None:
        raise ExecutorUnavailable(f"verification runs in microVMs, so product sessions must too: ${ROOTFS_ENV} names no root file "
                                  "system (asmh/verify/images/product-vm/build.sh)")

    def here(ref: str) -> bool:
        try:
            return bool(host_image_id(ref))
        except ExecutorUnavailable:
            return False
    engine = MicrovmEngine(Path(artefacts), Path(rootfs), tuple(i for i in images if here(i)))
    engine.identity()
    return engine


@dataclass
class PlaneEngine:
    """The engine of a verification plane's product sessions: :func:`engine_for` of the executor the plane verifies with, chosen at the
    first use and kept. A failed choice is not kept, and there is no other way in."""
    executor: Any
    images: Callable[[], Iterable[str]]
    _made: HostEngine | MicrovmEngine | None = field(default=None, init=False, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def _engine(self) -> HostEngine | MicrovmEngine:
        with self._lock:
            if self._made is None:
                self._made = engine_for(self.executor, tuple(self.images()))
            return self._made

    def identity(self) -> dict:
        return self._engine().identity()

    def open(self, images: Iterable[str] = ()) -> HostSession | MicrovmSession:
        return self._engine().open(images)


__all__ = ["CONTAINER", "HostEngine", "HostSession", "MICROVM", "MicrovmEngine", "MicrovmSession", "PlaneEngine", "ROOTFS_ENV", "engine_for", "host_image_id",
           "product_vm_config", "product_vm_problems", "ran_on"]
