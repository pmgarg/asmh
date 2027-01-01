"""Guest agent of a product-validation microVM (asmh/verify/product_vm.py). It starts the VM's own Docker engine and serves the
HOST on two vsock ports; it opens no connection itself and the VM has no network device.

* DOCKER_PORT: each connection is one connection to the engine's socket, in frames, so that either side can end its half alone;
* FILE_PORT: ONE connection, held by the host for as long as it wants the VM. Requests in one JSON line each: ``ready``, ``put`` and ``get`` (keep a folder of the session the same on both
  sides: only what changed since the last exchange is sent), ``check`` (what changed in a folder since then), ``seal`` (end the
  engine of the VM that makes the image store, so that its drive is complete).

The functions that list, compare, send and receive a tree are used by the host too. What the guest sends is untrusted there: every
path is checked and no link is followed. Standard library only."""
from __future__ import annotations

import errno
import json
import os
import shutil
import socket
import stat
import struct
import subprocess
import sys
import threading
import time

DOCKER_PORT, FILE_PORT = 2375, 2376
HOST_CID = 2
MAX_LINE = 256 << 20                 # one JSON line (the list of a large tree)
MAX_ENTRIES, MAX_BYTES, MAX_PATH = 1_000_000, 16 << 30, 3000
CHUNK = 1 << 20
HELD_S = 300                         # the host connects within product_vm.READY_S
BASE, SCRATCH, SOCK = "/asmh/base", "/asmh/scratch", "/run/docker.sock"


# ------------------------------------------------------------------ one tree (or one file) on both sides
def scan(root: str) -> dict:
    """{relative path ("" is the root): (type, mode, size, mtime_ns, link target, ctime_ns, inode)}; types d, f, l; anything else (a
    socket, a pipe, a device) is not carried. A directory is compared by its mode only."""
    out: dict = {}

    def add(path: str, rel: str) -> bool:
        s = os.lstat(path)
        if stat.S_ISLNK(s.st_mode):
            out[rel] = ("l", 0o777, 0, 0, os.readlink(path), s.st_ctime_ns, s.st_ino)
        elif stat.S_ISDIR(s.st_mode):
            out[rel] = ("d", stat.S_IMODE(s.st_mode), 0, 0, "", 0, s.st_ino)
            return True
        elif stat.S_ISREG(s.st_mode):
            out[rel] = ("f", stat.S_IMODE(s.st_mode), s.st_size, s.st_mtime_ns, "", s.st_ctime_ns, s.st_ino)
        return False

    todo = [("", root)] if os.path.lexists(root) and add(root, "") else []
    while todo:
        rel, d = todo.pop()
        for name in sorted(os.listdir(d)):
            sub, path = f"{rel}/{name}" if rel else name, f"{d}/{name}"
            try:
                if add(path, sub):
                    todo.append((sub, path))
            except FileNotFoundError:
                pass                             # it went away while the tree was read
    return out


def changes(old: dict, new: dict) -> tuple[list, list]:
    """(paths to send, paths that are gone), parents before what is in them."""
    return sorted(p for p, e in new.items() if old.get(p) != e), sorted(set(old) - set(new))


def too_large(tree: dict, paths: list, gone: list) -> str:
    """Why what a container wrote cannot be carried ("": it can). The other side refuses the same, but as a guest that lies."""
    size = sum(tree[p][2] for p in paths)
    if len(paths) > MAX_ENTRIES or len(gone) > MAX_ENTRIES:
        return f"more than {MAX_ENTRIES} files and folders changed"
    if size > MAX_BYTES:
        return f"its files hold {size >> 20} MB, more than {MAX_BYTES >> 20}"
    if any(len(os.fsencode(p)) > MAX_PATH for p in paths):
        return f"a path below it is longer than {MAX_PATH} bytes"
    if sum(6 * len(p) + 6 * len(tree[p][4]) + 100 for p in paths) + sum(6 * len(p) + 4 for p in gone) > MAX_LINE // 2:
        return "the names of its files are too long together"
    return ""


def write_line(f, obj) -> None:
    f.write(json.dumps(obj).encode() + b"\n")
    f.flush()


def read_line(f) -> dict:
    line = f.readline(MAX_LINE)
    if not line.endswith(b"\n"):
        raise ConnectionError("the other side ended the connection")
    got = json.loads(line)
    if not isinstance(got, dict):
        raise ValueError("not a JSON object")
    return got


def send_tree(f, root: str, tree: dict, paths: list, gone: list, head: dict | None = None) -> None:
    """``head``: what else the first line says."""
    write_line(f, {**(head or {}), "gone": gone, "entries": [[p, *tree[p][:5]] for p in paths]})
    for p in paths:
        if tree[p][0] == "f":
            _send_file(f, f"{root}/{p}" if p else root, tree[p][2])
    f.flush()


def _send_file(f, path: str, size: int) -> None:
    """Exactly ``size`` bytes, whatever happens to the file meanwhile (the next comparison finds the difference)."""
    left = size
    try:
        with open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as src:
            while left and (b := src.read(min(CHUNK, left))):
                f.write(b)
                left -= len(b)
    except OSError:
        pass
    while left:
        n = min(CHUNK, left)
        f.write(bytes(n))
        left -= n


def _safe(rel, *, root_ok: bool) -> bool:
    if rel == "":
        return root_ok
    return isinstance(rel, str) and "\0" not in rel and all(x not in ("", ".", "..") for x in rel.split("/"))


def _kind(path: str) -> str | None:
    """d, f, l, "" (anything else) or None (nothing is there)."""
    try:
        m = os.lstat(path).st_mode
    except FileNotFoundError:
        return None
    return "l" if stat.S_ISLNK(m) else "d" if stat.S_ISDIR(m) else "f" if stat.S_ISREG(m) else ""


def _remove(path: str) -> None:
    if os.path.isdir(path) and not os.path.islink(path):
        shutil.rmtree(path)
    elif os.path.lexists(path):
        os.unlink(path)


def receive_tree(f, root: str, head: dict, *, also: int = 0) -> None:
    """Apply what :func:`send_tree` sent to ``root``. Every path stays below ``root`` and every parent is a real folder there, so a
    link that came before is never followed; ``root`` itself stays the folder (or the file) it is here and is never a link. Anything else
    is a ValueError. ``also``: added to the mode of every file, so that whoever receives it can read what a program closed."""
    entries, gone = head.get("entries"), head.get("gone")
    if not isinstance(entries, list) or not isinstance(gone, list) or len(entries) > MAX_ENTRIES:
        raise ValueError("bad tree")
    total = 0
    for e in entries:
        if not (isinstance(e, list) and len(e) == 6 and _safe(e[0], root_ok=True) and e[1] in ("d", "f", "l")
                and all(type(x) is int and x >= 0 for x in e[2:5]) and isinstance(e[5], str)):
            raise ValueError("bad entry")
        total += e[3]
    if total > MAX_BYTES or not all(_safe(p, root_ok=False) for p in gone):
        raise ValueError("bad tree")
    here = _kind(root)
    if any(e[0] == "" and (e[1] == "l" or here not in (None, e[1])) for e in entries):
        raise ValueError("the root of a tree does not change what it is")

    def real_parent(rel: str) -> None:
        at = root
        for part in ["", *rel.split("/")[:-1]] if rel else []:
            at = f"{at}/{part}" if part else at
            if not stat.S_ISDIR(os.lstat(at).st_mode):
                raise ValueError("a parent is not a folder")

    for p in reversed(gone):
        try:
            real_parent(p)
        except (FileNotFoundError, ValueError):
            continue                             # it went away with its parent
        _remove(f"{root}/{p}")
    for rel, kind, mode, size, mtime, target in entries:
        real_parent(rel)
        path = f"{root}/{rel}" if rel else root
        mode &= 0o777
        if kind == "d":
            if os.path.islink(path) or not os.path.isdir(path):
                _remove(path)
                os.mkdir(path)
            os.chmod(path, mode | 0o700)
            continue
        _remove(path)
        if kind == "l":
            os.symlink(target, path)
            continue
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as dst:
            left = size
            while left:
                b = f.read(min(CHUNK, left))
                if not b:
                    raise ConnectionError("the other side ended the connection")
                dst.write(b)
                left -= len(b)
            dst.flush()
            os.fchmod(dst.fileno(), mode | also)
            os.utime(dst.fileno(), ns=(mtime, mtime))


# ------------------------------------------------------------------ frames: one byte stream each way, ended on its own
def _recv_exact(s: socket.socket, n: int) -> bytes | None:
    buf = bytearray()
    while len(buf) < n:
        b = s.recv(n - len(buf))
        if not b:
            return None
        buf += b
    return bytes(buf)


def _to_frames(plain: socket.socket, framed: socket.socket) -> None:
    try:
        while b := plain.recv(65536):
            framed.sendall(struct.pack(">I", len(b)) + b)
        framed.sendall(struct.pack(">I", 0))
    except OSError:
        _close(plain, framed)


def _from_frames(framed: socket.socket, plain: socket.socket) -> None:
    try:
        while (h := _recv_exact(framed, 4)) is not None:
            n = struct.unpack(">I", h)[0]
            if n == 0:
                plain.shutdown(socket.SHUT_WR)
                return
            if n > 65536 or (b := _recv_exact(framed, n)) is None:
                break
            plain.sendall(b)
    except OSError:
        pass
    _close(plain, framed)


def _close(*socks: socket.socket) -> None:
    for s in socks:
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def join(plain: socket.socket, framed: socket.socket) -> None:
    """Carry one plain connection over a framed one until both directions ended; closes both."""
    t = threading.Thread(target=_to_frames, args=(plain, framed), daemon=True)
    t.start()
    _from_frames(framed, plain)
    t.join()
    plain.close()
    framed.close()


# ------------------------------------------------------------------ guest only from here
class Agent:
    def __init__(self, mode: str):
        self.mode, self.engine, self.error = mode, None, None
        self.trees: dict[str, dict] = {}
        self.lock = threading.Lock()
        self.up, self.held = threading.Event(), threading.Event()

    def start(self) -> None:
        try:
            root = f"{SCRATCH}/docker"
            os.makedirs(root, mode=0o711, exist_ok=True)
            os.makedirs(f"{SCRATCH}/trees", mode=0o711, exist_ok=True)
            env = {"PATH": "/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/tmp"}
            if self.mode == "session":
                link_store(f"{BASE}/docker", root)
            else:
                env["DOCKER_TMPDIR"] = f"{BASE}/tmp"        # the VM that makes the store: its temporary files stay out of it
            with open("/tmp/dockerd.log", "wb") as log:
                self.engine = subprocess.Popen(
                    ["dockerd", "--data-root", root, "--host", f"unix://{SOCK}", "--storage-driver", "overlay2", "--iptables=false",
                     "--ip6tables=false", "--ip-forward=false", "--bridge=none", "--live-restore=false",
                     "--log-driver", "json-file", "--log-opt", "max-size=16m"],
                    stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=env)
            while self._docker("version").returncode != 0:
                if self.engine.poll() is not None:
                    raise RuntimeError("the engine ended: " + _tail("/tmp/dockerd.log"))
                time.sleep(0.1)
            if self.mode == "prepare":
                with open("/dev/vdb", "rb") as saved:
                    r = self._docker("load", stdin=saved)
                if r.returncode != 0:
                    raise RuntimeError("the images did not load: " + r.stderr.decode(errors="replace")[-500:])
        except Exception as e:  # noqa: BLE001 - reported to the host, which refuses the VM
            self.error = f"{type(e).__name__}: {e}"[:1500]
        self.up.set()

    @staticmethod
    def _docker(*args: str, stdin=subprocess.DEVNULL) -> subprocess.CompletedProcess:
        return subprocess.run(["docker", "--host", f"unix://{SOCK}", *args], stdin=stdin, capture_output=True)

    # -------------------------------------------------------------- the file port
    def serve_files(self, s: socket.socket) -> None:
        self.held.set()
        f = s.makefile("rwb")
        try:
            while True:
                q = read_line(f)
                try:
                    self._answer(f, q)
                except (OSError, RuntimeError) as e:
                    if isinstance(e, ConnectionError):
                        raise
                    write_line(f, {"error": f"{type(e).__name__}: {e}"[:1500]})
        except (OSError, ValueError):
            pass
        finally:
            os._exit(0)                          # the host keeps this one connection for the VM's life: when it ends, the VM ends

    def _answer(self, f, q: dict) -> None:
        op = q.get("op")
        if op == "ready":
            if not self.up.wait(float(q.get("wait_s", 60))):
                write_line(f, {"error": "the engine is not ready: " + _tail("/tmp/dockerd.log")})
            elif self.error:
                write_line(f, {"error": self.error})
            else:
                r = self._docker("image", "ls", "--no-trunc", "--quiet")
                write_line(f, {"ok": True, "images": sorted(set(r.stdout.decode().split()))} if r.returncode == 0 else {
                    "error": "the engine does not answer: " + r.stderr.decode(errors="replace")[-300:] + _tail("/tmp/dockerd.log")})
        elif op == "seal":
            self.engine.terminate()
            self.engine.wait(120)
            os.sync()
            r = subprocess.run(["umount", SCRATCH], capture_output=True)
            write_line(f, {"ok": True} if r.returncode == 0 else {"error": "umount: " + r.stderr.decode(errors="replace")[-300:]})
        elif op in ("put", "get", "check") and _safe(q.get("tree"), root_ok=False) and "/" not in q["tree"]:
            with self.lock:
                self._tree(f, q, f"{SCRATCH}/trees/{q['tree']}")
        else:
            write_line(f, {"error": "unknown request"})

    def _tree(self, f, q: dict, root: str) -> None:
        seen = self.trees.get(q["tree"], {})
        if q["op"] == "put":
            receive_tree(f, root, q)
            self.trees[q["tree"]] = scan(root)
            write_line(f, {"ok": True})
            return
        try:
            now = scan(root)
        except OSError as e:
            if e.errno != errno.ENAMETOOLONG:
                raise
            write_line(f, {"too_large": "a path below it is longer than the system can name"})
            return
        new, gone = changes(seen, now)
        if q["op"] == "get" and (why := too_large(now, new, gone)):
            write_line(f, {"too_large": why})          # the containers' doing: said before anything is sent, so the VM stays usable
            return
        if q["op"] == "check":
            write_line(f, {"changed": (new + gone)[:20]})
            return
        send_tree(f, root, now, new, gone, {"ok": True})
        self.trees[q["tree"]] = now

    def end_unheld(self) -> None:
        """A host that died before it took its connection left this VM to nobody."""
        if not self.held.wait(HELD_S):
            os._exit(0)

    def serve_docker(self, s: socket.socket) -> None:
        u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            u.connect(SOCK)
        except OSError:
            u.close()
            s.close()
            return
        join(u, s)


def link_store(base: str, root: str) -> None:
    """A Docker data folder on the scratch drive over the read-only image store: the store's records are copied (small) and each
    image layer's files are a link to the store's own, on its read-only drive. Nothing is unpacked, so a session starts in seconds.
    (Links, not mounts: the engine unmounts what it finds mounted in its data folder when it starts.)"""
    shutil.copytree(f"{base}/image", f"{root}/image")
    os.makedirs(f"{root}/overlay2", mode=0o710)
    shutil.copytree(f"{base}/overlay2/l", f"{root}/overlay2/l", symlinks=True)
    for layer in sorted(os.listdir(f"{base}/overlay2")):
        src, dst = f"{base}/overlay2/{layer}", f"{root}/overlay2/{layer}"
        if layer == "l" or not os.path.isdir(f"{src}/diff"):
            continue
        os.makedirs(f"{dst}/work", mode=0o700)
        os.symlink(f"{src}/diff", f"{dst}/diff")
        for name in ("link", "lower", "committed"):
            if os.path.isfile(f"{src}/{name}"):
                shutil.copy2(f"{src}/{name}", f"{dst}/{name}")


def _tail(path: str) -> str:
    try:
        with open(path, "rb") as f:
            return f.read()[-1200:].decode(errors="replace")
    except OSError:
        return ""


def listener(port: int) -> socket.socket:
    s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    s.bind((socket.VMADDR_CID_ANY, port))
    s.listen(64)
    return s


def accept_loop(s: socket.socket, serve) -> None:
    while True:
        c, peer = s.accept()
        if isinstance(peer, tuple) and peer[0] != HOST_CID:          # only the host: no process of this VM reaches its engine here
            c.close()
            continue
        threading.Thread(target=serve, args=(c,), daemon=True).start()


def main() -> None:
    agent = Agent(sys.argv[1])
    os.umask(0o022)
    ports = [listener(DOCKER_PORT), listener(FILE_PORT)]
    print(f"asmh: the {agent.mode} agent listens", flush=True)          # the console says how far a VM came that the host cannot reach
    threading.Thread(target=agent.start, daemon=True).start()
    threading.Thread(target=agent.end_unheld, daemon=True).start()
    threading.Thread(target=accept_loop, args=(ports[0], agent.serve_docker), daemon=True).start()
    accept_loop(ports[1], agent.serve_files)


if __name__ == "__main__":
    main()
