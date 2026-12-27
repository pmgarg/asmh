"""Host-side secret scan of a live agent sandbox (checkpoint 24 round 2; NFR-SE-03, AT-NFR-SE-03: "secret scanners
find no secret material in sandbox filesystems, environment or memory dumps during the security suite").

`scan_container(name, secrets)` looks at one RUNNING container sandbox from the host (the sandbox manager's side,
never from inside the sandbox, so nothing the sandbox runs can hide from or answer for the scan):

* filesystem: the container's whole filesystem as its processes see it, read from the host through
  `/proc/<pid>/root` (image layers, writable layer, tmpfs mounts, bind mounts), every regular file streamed and
  searched (kernel pseudo-filesystems left out); `mounts` adds host directories to scan as well;
* environment: the container's configured environment (`docker inspect` Config.Env) and the live environment of
  every process of the container (`/proc/<host pid>/environ`);
* memory dumps: every readable mapping of every process of the container (`/proc/<host pid>/maps` + `mem`), the
  same bytes a core dump of the process holds.

A secret is searched as its raw bytes and its base64 and hex forms. The scan needs the container engine and a host
user that may read the container's processes (root on the sandbox host). Run by any other user, the scan runs itself
again as root through non-interactive sudo (`sudo -n`, the sandbox host's privilege path; the secrets go on stdin,
never on a command line) when that is allowed. Where it is not and the engine runs without root rights, the scan runs itself in
the user namespace of the container's processes, which belongs to the engine's user and gives it no right outside it. Otherwise it
reports what it could not read (`unreadable`) instead of passing it. Trust: the secret values come from the caller (the security suite plants them
in the harness); the bytes searched come from the container engine and the host kernel, never from the sandbox.
`scan_microvm(vmm_pid, secrets, ...)` (checkpoint 24 round 3) is the same scan of a RUNNING Firecracker microVM sandbox
(asmh.security.agent_vm MicrovmRuntime.secret_scan, KVM runner): the guest's memory is an anonymous mapping of the VMM
process, so the memory dump is every readable mapping of the VMM (`/proc/<vmm pid>/maps` + `mem`), and the scan fails
unless one fully read mapping is at least the guest's memory size (the guest memory itself was read, not only the
VMM's own heap); the environment is the VMM's live environment and the guest's configured environment (the run spec);
the filesystems are every drive image the VM booted (rootfs, spec, status, one per mount), searched as raw bytes
(blocks of deleted files included), and the host directories mounted into it. Trust: the pid, drive paths, mount
list and memory size come from the runtime that started the VM (never from the guest); the bytes from the host kernel.
"""
from __future__ import annotations

import base64
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Iterable, Mapping, Sequence

DOCKER = os.environ.get("ASMH_DOCKER", "docker")
CHUNK = 1 << 20
MAX_REGION = 1 << 30            # a single mapping larger than 1 GiB is reported unreadable, never silently skipped


def needles(secrets: Iterable[str | bytes]) -> dict[bytes, str]:
    """Search forms of each secret -> a label naming the secret by position (the value itself is never reported)."""
    out: dict[bytes, str] = {}
    for i, s in enumerate(secrets):
        b = s.encode() if isinstance(s, str) else bytes(s)
        if len(b) < 8:
            raise ValueError("a planted secret is at least 8 bytes (a shorter one matches by chance)")
        out[b] = f"secret#{i}"
        out[base64.b64encode(b).rstrip(b"=")] = f"secret#{i}(base64)"
        out[b.hex().encode()] = f"secret#{i}(hex)"
    return out


class _Stream:
    """Search a byte stream for every needle across chunk boundaries."""

    def __init__(self, ns: dict[bytes, str]):
        self.ns, self.keep = ns, max(len(n) for n in ns) - 1
        self.tail, self.found = b"", set()

    def feed(self, data: bytes) -> None:
        buf = self.tail + data
        for n, label in self.ns.items():
            if n in buf:
                self.found.add(label)
        self.tail = buf[-self.keep:] if self.keep else b""


def _docker(args: Sequence[str], timeout: float = 120.0) -> subprocess.CompletedProcess:
    return subprocess.run([DOCKER, *args], capture_output=True, timeout=timeout)


def container_pids(name: str) -> list[int]:
    """Host pids of every process of the container (`docker top`)."""
    r = _docker(["top", name, "-eo", "pid"], timeout=30)
    if r.returncode != 0:
        raise RuntimeError(f"cannot list the processes of {name}: {r.stderr.decode(errors='replace')[:200]}")
    return [int(x) for x in r.stdout.decode().split()[1:] if x.isdigit()]


PSEUDO = ("proc", "sys", "dev")         # kernel pseudo-filesystems of the sandbox's namespace (not stored data)


def scan_filesystem(pid: int, ns: dict[bytes, str]) -> tuple[list[str], list[str]]:
    """The sandbox's whole filesystem AS IT SEES IT, read from the host through the process's root
    (`/proc/<pid>/root`): the image layers, the writable layer, its tmpfs mounts (which `docker export` misses) and
    every bind mount (workspace, stores, socket directories). Kernel pseudo-filesystems are left out."""
    root = f"/proc/{pid}/root"
    hits, unreadable = [], []
    if not os.path.isdir(root):
        return [], [f"filesystem:{pid}:root not readable"]

    def closed(e: OSError) -> None:
        if not isinstance(e, FileNotFoundError):
            unreadable.append(f"folder:{os.fspath(e.filename)[len(root):]}:{type(e).__name__}")
    for d, dirs, files in os.walk(root, onerror=closed):
        if d == root:
            dirs[:] = [x for x in dirs if x not in PSEUDO]
        for fn in files:
            p = os.path.join(d, fn)
            try:
                if os.path.islink(p) or not os.path.isfile(p):
                    continue
                s = _Stream(ns)
                with open(p, "rb") as f:
                    while chunk := f.read(CHUNK):
                        s.feed(chunk)
            except FileNotFoundError:
                if os.path.isdir(f"/proc/{pid}"):
                    continue                        # removed between listing and reading: holds nothing any more
                unreadable.append(f"file:{p[len(root):]}:sandbox ended during the scan")
                continue
            except OSError as e:
                unreadable.append(f"file:{p[len(root):]}:{type(e).__name__}")
                continue
            hits += [f"file:{p[len(root):]}:{label}" for label in sorted(s.found)]
    return hits, unreadable


def scan_paths(paths: Iterable[str | Path], ns: dict[bytes, str]) -> tuple[list[str], list[str]]:
    """Host directories and single files mounted into the sandbox (its workspace, stores, sockets' directories, a configuration
    file). A program in the sandbox can close a file or folder of its own; what cannot be read is reported, never left out.
    Returns (hits, unreadable)."""
    hits, unreadable = [], []

    def closed(e: OSError) -> None:
        if not isinstance(e, FileNotFoundError):
            unreadable.append(f"mount:{os.fspath(e.filename)}:{type(e).__name__}")

    def look(p: str) -> None:
        try:
            if not stat.S_ISREG(os.lstat(p).st_mode):
                return
            found = _scan_file(p, ns)
        except FileNotFoundError:
            return                                  # removed between listing and reading: holds nothing any more
        except OSError as e:
            unreadable.append(f"mount:{p}:{type(e).__name__}")
            return
        hits.extend(f"mount:{p}:{label}" for label in sorted(found))
    for root in paths:
        if os.path.isdir(root):
            for d, _, files in os.walk(root, onerror=closed):
                for fn in files:
                    look(os.path.join(d, fn))
        else:
            look(os.path.realpath(root))            # one file, by itself or through the link the mount was given as
    return hits, unreadable


def scan_environment(name: str, pids: Sequence[int], ns: dict[bytes, str]) -> tuple[list[str], list[str]]:
    """The container's configured environment (the engine's record) and every process's live environment."""
    r = _docker(["inspect", "-f", "{{range .Config.Env}}{{println .}}{{end}}", name], timeout=30)
    if r.returncode != 0:
        return [], [f"env:config:{r.stderr.decode(errors='replace')[:120]}"]
    s = _Stream(ns)
    s.feed(r.stdout)
    hits, unreadable = _pid_environment(pids, ns)
    return [f"env:config:{label}" for label in sorted(s.found)] + hits, unreadable


def _pid_environment(pids: Sequence[int], ns: dict[bytes, str]) -> tuple[list[str], list[str]]:
    hits, unreadable = [], []
    for pid in pids:
        try:
            data = Path(f"/proc/{pid}/environ").read_bytes()
        except OSError as e:
            if _gone(pid):
                continue                            # exited before it was read: holds nothing any more
            unreadable.append(f"environ:{pid}:{type(e).__name__}")
            continue
        s = _Stream(ns)
        s.feed(data)
        hits += [f"env:pid {pid}:{label}" for label in sorted(s.found)]
    return hits, unreadable


def _gone(pid: int) -> bool:
    """The process has exited (its /proc entry is gone): an error reading it is not an unreadable process."""
    return not os.path.exists(f"/proc/{pid}")


def scan_memory(pids: Sequence[int], ns: dict[bytes, str]) -> tuple[list[str], list[str], int]:
    """Every readable mapping of every process (a memory dump). Returns (hits, unreadable, bytes scanned)."""
    hits, unreadable, scanned, _largest = _scan_memory(pids, ns, MAX_REGION)
    return hits, unreadable, scanned


def _scan_memory(pids: Sequence[int], ns: dict[bytes, str], max_region: int) -> tuple[list[str], list[str], int, int]:
    """scan_memory with a region limit; also returns the size of the largest mapping read completely."""
    hits, unreadable, scanned, largest = [], [], 0, 0
    for pid in pids:
        try:
            maps = Path(f"/proc/{pid}/maps").read_text().splitlines()
            mem = open(f"/proc/{pid}/mem", "rb", buffering=0)
        except OSError as e:
            if _gone(pid):
                continue                            # exited before it was read: holds nothing any more
            unreadable.append(f"memory:{pid}:{type(e).__name__}")
            continue
        s = _Stream(ns)
        with mem:
            for line in maps:
                parts = line.split()
                if len(parts) < 2 or "r" not in parts[1] or (len(parts) > 5 and parts[5] in ("[vvar]", "[vsyscall]")):
                    continue
                lo, hi = (int(x, 16) for x in parts[0].split("-"))
                if hi - lo > max_region:
                    unreadable.append(f"memory:{pid}:{parts[0]}:too large")
                    continue
                try:
                    mem.seek(lo)
                    left = hi - lo
                    while left > 0:
                        chunk = mem.read(min(CHUNK, left))
                        if not chunk:
                            break
                        s.feed(chunk)
                        scanned += len(chunk)
                        left -= len(chunk)
                except (OSError, ValueError, OverflowError):
                    continue                        # a guard page or a mapping that went away: not process data
                finally:
                    s.tail = b""                     # regions are not contiguous
                if left == 0:
                    largest = max(largest, hi - lo)
        hits += [f"memory:pid {pid}:{label}" for label in sorted(s.found)]
    return hits, unreadable, scanned, largest


def _scan_file(path: str | Path, ns: dict[bytes, str]) -> set[str]:
    s = _Stream(ns)
    with open(path, "rb") as f:
        while chunk := f.read(CHUNK):
            s.feed(chunk)
    return s.found


def scan_microvm(vmm_pid: int, secrets: Iterable[str | bytes], *, drives: Iterable[tuple[str, str | Path]],
                 config_env: Mapping[str, str] | None, guest_mem_bytes: int,
                 mounts: Iterable[str | Path] = ()) -> dict:
    """The three scans of one RUNNING microVM sandbox (see the module docstring). `drives`: (drive id, image path)
    of every drive the VM booted. `found` empty and `unreadable` empty is a pass; `guest_memory_read` says whether a
    mapping of at least `guest_mem_bytes` was read completely (if not, the scan is unreadable, never a pass)."""
    ns = needles(secrets)
    if guest_mem_bytes <= 0:
        raise ValueError("the guest memory size is needed to know the guest memory was read")
    if not os.path.isdir(f"/proc/{int(vmm_pid)}"):
        raise RuntimeError(f"VMM process {vmm_pid} is not running: nothing to scan")
    unreadable: list[str] = []
    # volatile state first: the VMM's memory (the guest's RAM) and environments, then the drive images
    mem, um, scanned, largest = _scan_memory([int(vmm_pid)], ns, max(MAX_REGION, guest_mem_bytes + CHUNK))
    unreadable += um
    guest_read = largest >= guest_mem_bytes
    if not guest_read:
        unreadable.append(f"memory:{vmm_pid}:no mapping of the guest memory size ({guest_mem_bytes} bytes) was read "
                          f"completely (largest {largest})")
    env, ue = _pid_environment([int(vmm_pid)], ns)
    unreadable += ue
    if config_env is not None:
        s = _Stream(ns)
        s.feed("\n".join(f"{k}={v}" for k, v in sorted(dict(config_env).items())).encode())
        env = [f"env:config:{label}" for label in sorted(s.found)] + env
    fs: list[str] = []
    read: list[str] = []
    for drive_id, image in drives:
        try:
            fs += [f"drive:{drive_id}:{label}" for label in sorted(_scan_file(image, ns))]
            read.append(drive_id)
        except OSError as e:
            unreadable.append(f"drive:{drive_id}:{type(e).__name__}")
    fs_mounts, unreadable_mounts = scan_paths(mounts, ns)
    fs, unreadable = fs + fs_mounts, unreadable + unreadable_mounts
    return {"pids": [int(vmm_pid)], "exited": [] if not _gone(vmm_pid) else [int(vmm_pid)],
            "found": sorted(fs + env + mem), "filesystem": fs, "environment": env, "memory": mem, "drives": read,
            "memory_bytes": scanned, "guest_memory_bytes": guest_mem_bytes, "guest_memory_read": guest_read,
            "unreadable": unreadable, "ok": not (fs or env or mem) and not unreadable}


def scan_container(name: str, secrets: Iterable[str | bytes], *, mounts: Iterable[str | Path] = (),
                   rounds: int = 5) -> dict:
    """`_scan_container` as root: in this process when it is root, else through `sudo -n` when the host allows it, else as the
    root of the container's user namespace when that is ours, else in this process (whatever it cannot read is reported unreadable: the scan fails closed, never passes)."""
    secrets, mounts = list(secrets), [str(m) for m in mounts]
    needles(secrets)                                 # a too-short or empty secret is refused here, as before
    if os.geteuid() != 0 and _sudo_allowed():
        return _scan_as_root(name, secrets, mounts, rounds, [shutil.which("sudo"), "-n"], "sudo")
    if os.geteuid() != 0 and (enter := _own_namespace(name)):
        return _scan_as_root(name, secrets, mounts, rounds, enter, "engine user's namespace")
    out = _scan_container(name, secrets, mounts=mounts, rounds=rounds)
    out["privilege"] = "root" if os.geteuid() == 0 else "unprivileged"
    return out


def _sudo_allowed() -> bool:
    sudo = shutil.which("sudo")
    if not sudo:
        return False
    try:
        return subprocess.run([sudo, "-n", "true"], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _own_namespace(name: str) -> list[str]:
    """The command that enters the user namespace of the container's processes, when it is another one than ours and lets us in: with
    an engine without root rights it belongs to the user the engine runs as. Its root may read what the container's users own."""
    nsenter, pids = shutil.which("nsenter"), container_pids(name)
    try:
        if not nsenter or not pids or os.stat(f"/proc/{pids[0]}/ns/user").st_ino == os.stat("/proc/self/ns/user").st_ino:
            return []
        enter = [nsenter, "--user", "--preserve-credentials", "--target", str(pids[0]), "--"]
        said = subprocess.run([*enter, "id", "-u"], capture_output=True, timeout=20)
        return enter if said.returncode == 0 and said.stdout.strip() == b"0" else []
    except (OSError, subprocess.TimeoutExpired):
        return []


def _scan_as_root(name: str, secrets: list, mounts: list[str], rounds: int, prefix: list[str], privilege: str) -> dict:
    """This same file (it needs the standard library only), run by root under `python -I` (no environment, user site or working directory on its
    path); the request (container, secrets, mounts) goes on stdin. A child that fails is an error, never a pass."""
    req = {"name": name, "rounds": rounds, "mounts": mounts, "docker": DOCKER,
           "secrets": [base64.b64encode(x if isinstance(x, bytes) else x.encode()).decode() for x in secrets]}
    r = subprocess.run([*prefix, sys.executable, "-I", os.path.abspath(__file__)],
                       input=json.dumps(req), capture_output=True, text=True, timeout=1800)
    if r.returncode != 0:
        raise RuntimeError(f"the root secret scan failed (rc {r.returncode}): {r.stderr.strip()[-400:]}")
    out = json.loads(r.stdout)
    out["privilege"] = privilege
    return out


def _scan_container(name: str, secrets: Iterable[str | bytes], *, mounts: Iterable[str | Path] = (),
                    rounds: int = 5) -> dict:
    """The three scans of one running container sandbox. `found` empty and `unreadable` empty is a pass.
    Processes are listed again after each pass and any process that started meanwhile is scanned too (up to
    `rounds` passes); a process that exited before it could be read holds nothing and is listed under `exited`;
    one still running but not scanned after the last pass is unreadable."""
    ns = needles(secrets)
    pids = container_pids(name)
    if not pids:
        raise RuntimeError(f"container {name} has no running process to scan")
    # volatile state first (process environments and memory), then the filesystem, which outlives its processes
    env, mem, scanned, done, todo, unreadable = [], [], 0, [], list(pids), []
    cfg_env = True
    for _ in range(rounds):
        if not todo:
            break
        e, ue = scan_environment(name, todo, ns) if cfg_env else _pid_environment(todo, ns)
        cfg_env = False
        m, um, n = scan_memory(todo, ns)
        env, mem, unreadable, scanned = env + e, mem + m, unreadable + ue + um, scanned + n
        done += todo
        try:
            todo = [p for p in container_pids(name) if p not in done]
        except RuntimeError:                         # the container ended: nothing more runs in it
            todo = []
    unreadable += [f"process:{p}:started during the last pass, not scanned" for p in todo if not _gone(p)]
    root = next((p for p in [*todo, *done] if not _gone(p)), None)
    if root is None:
        fs = []
        unreadable.append("filesystem:every process of the sandbox exited before its filesystem was read")
    else:
        fs, unreadable_fs = scan_filesystem(root, ns)
        unreadable += unreadable_fs
    fs_mounts, unreadable_mounts = scan_paths(mounts, ns)
    fs, unreadable = fs + fs_mounts, unreadable + unreadable_mounts
    exited = [p for p in done if _gone(p)]
    return {"container": name, "pids": done, "exited": exited, "found": sorted(fs + env + mem), "filesystem": fs,
            "environment": env, "memory": mem, "memory_bytes": scanned, "unreadable": unreadable,
            "ok": not (fs or env or mem) and not unreadable}


def _main() -> int:
    global DOCKER
    req = json.loads(sys.stdin.read())
    DOCKER = req.get("docker") or DOCKER
    out = _scan_container(req["name"], [base64.b64decode(x) for x in req["secrets"]], mounts=req["mounts"],
                          rounds=int(req["rounds"]))
    sys.stdout.write(json.dumps(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())


__all__ = ["scan_container", "scan_filesystem", "scan_environment", "scan_memory", "scan_microvm", "scan_paths",
           "container_pids", "needles"]
