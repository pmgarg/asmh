"""The file and command tools of one comparison-arm session, as they run inside its sandbox (asmh.evals.arm_isolation).

Standard library only: the module is imported by the harness (asmh.evals.arm_runner's development isolation uses the same
file tools) and is also the one program the session's microVM runs, copied there read-only. As a program
(``arm_guest.py SOCKET WORKSPACE``) it dials the harness's Unix socket and answers its requests one at a time until told
to exit. It decides nothing: every request was decided by the session's policy before the harness sent it. Its answers
are the session's own world (an agent that breaks this process breaks its own tools); the harness trusts none of them for
a verdict and bounds each one.
"""
from __future__ import annotations

import base64
import ctypes
import errno
import json
import os
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Sequence

MAX_FRAME = 16 << 20          # one request or answer
MAX_OUTPUT = 1 << 20          # bytes kept of each output stream of a command
MAX_KEPT = 2 << 30                               # what a session's files may claim on a development sandbox; a VM's drive has its own size
MAX_READ = 4 << 20            # bytes of a file that is read whole


class IsolationRefused(Exception):
    """A sandbox operation the isolation refused (outside the workspace, a link, a masked location, no isolation)."""


_DIR_OPEN = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
_LEAF = os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)     # never follow a link; never block on a FIFO


class WorkspaceFiles:
    """The file tools over one directory."""

    def __init__(self, workspace: Path):
        self.workspace = Path(workspace)

    # ---- file tools: no realpath-then-open window (cold review 1 P2-6)
    def _parts(self, path: str) -> list[str]:
        if not isinstance(path, str) or not path or "\x00" in path:
            raise IsolationRefused("no valid path")
        rel = path
        if os.path.isabs(path):
            ws = str(self.workspace)
            if path.rstrip("/") == ws:
                rel = ""
            elif path.startswith(ws + "/"):
                rel = path[len(ws) + 1:]
            else:
                raise IsolationRefused(f"{path} is outside the session workspace")
        parts = [x for x in rel.split("/") if x not in ("", ".")]
        if ".." in parts:
            raise IsolationRefused(f"{path}: '..' is refused (a path names a location inside the workspace)")
        return parts

    def _refuse_link(self, dfd: int, name: str, path: str, e: OSError) -> None:
        """An O_NOFOLLOW open failed: a link is refused. ELOOP / ENOTDIR on an entry that is now a directory means it
        was a link at the open (swapped since): refused too. Anything else is the plain error (e.g. a file used as a
        directory)."""
        if isinstance(e, FileNotFoundError):
            raise e
        try:
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        except OSError:
            raise e from None
        if stat.S_ISLNK(st.st_mode) or (e.errno in (errno.ELOOP, errno.ENOTDIR) and stat.S_ISDIR(st.st_mode)):
            raise IsolationRefused(f"{path}: {name} is a link (links are never followed)") from None
        raise e

    def _walk(self, parts: Sequence[str], path: str, *, create: bool = False, replace_links: bool = False) -> int:
        """A descriptor of the directory `parts` names, opened component by component from the workspace's own
        descriptor with O_NOFOLLOW (a link is refused; with `replace_links`, the harness's overlay, it is removed
        and a directory made in its place). The caller closes it."""
        fd = os.open(str(self.workspace), _DIR_OPEN)
        try:
            for name in parts:
                try:
                    nfd = os.open(name, _DIR_OPEN, dir_fd=fd)
                except FileNotFoundError:
                    if not create:
                        raise
                    os.mkdir(name, 0o755, dir_fd=fd)
                    nfd = os.open(name, _DIR_OPEN, dir_fd=fd)
                except OSError as e:
                    if not replace_links:
                        self._refuse_link(fd, name, path, e)
                    os.unlink(name, dir_fd=fd)                      # a link or a file: never a directory here
                    os.mkdir(name, 0o755, dir_fd=fd)
                    nfd = os.open(name, _DIR_OPEN, dir_fd=fd)
                os.close(fd)
                fd = nfd
            return fd
        except BaseException:
            os.close(fd)
            raise

    def _leaf(self, dfd: int, name: str, path: str, flags: int) -> int:
        try:
            fd = os.open(name, flags | _LEAF, 0o644, dir_fd=dfd)
        except OSError as e:
            self._refuse_link(dfd, name, path, e)
            raise
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            os.close(fd)
            raise IsolationRefused(f"{path} is not a regular file of the workspace (or has another hard link)")
        return fd

    def read(self, path: str) -> str:
        parts = self._parts(path)
        if not parts:
            raise IsADirectoryError(path)
        dfd = self._walk(parts[:-1], path)
        try:
            fd = self._leaf(dfd, parts[-1], path, os.O_RDONLY)
        finally:
            os.close(dfd)
        with os.fdopen(fd, "rb") as f:
            data = f.read(MAX_READ + 1)                       # never the size on disk: a sparse file states any
        if len(data) > MAX_READ:
            raise ValueError(f"{path} is larger than {MAX_READ} bytes: read a part of it with a command")
        return data.decode("utf-8", "replace")

    def write(self, path: str, content: str) -> None:
        self._write(path, content.encode("utf-8"), create_dirs=True, replace_links=False)

    def put(self, path: str, data: bytes) -> None:
        """The harness's overlay of a file it owns (the task's original visible tests): whatever the session left at
        that path or on the way to it (a link, a file, a modified test) is replaced; nothing outside is touched."""
        self._write(path, data, create_dirs=True, replace_links=True)

    def _write(self, path: str, data: bytes, *, create_dirs: bool, replace_links: bool) -> None:
        parts = self._parts(path)
        if not parts:
            raise IsADirectoryError(path)
        dfd = self._walk(parts[:-1], path, create=create_dirs, replace_links=replace_links)
        try:
            if replace_links:
                try:
                    os.unlink(parts[-1], dir_fd=dfd)
                except FileNotFoundError:
                    pass
            fd = self._leaf(dfd, parts[-1], path, os.O_WRONLY | os.O_CREAT)
        finally:
            os.close(dfd)
        with os.fdopen(fd, "wb") as f:
            f.truncate(0)
            f.write(data)

    def list(self, path: str) -> list[str]:
        parts = self._parts(path or ".")
        fd = self._walk(parts, path or ".")
        try:
            out = []
            for n in os.listdir(fd):
                if n == ".git":
                    continue
                st = os.stat(n, dir_fd=fd, follow_symlinks=False)
                out.append(n + ("/" if stat.S_ISDIR(st.st_mode) else ""))
            return sorted(out)
        finally:
            os.close(fd)


# --------------------------------------------------------------------------------------------- frames, both sides
def send_frame(s: socket.socket, body: dict[str, Any]) -> None:
    raw = json.dumps(body).encode()
    if len(raw) > MAX_FRAME:
        raise ValueError(f"message of {len(raw)} bytes")
    s.sendall(struct.pack(">I", len(raw)) + raw)


def recv_frame(s: socket.socket) -> dict[str, Any]:
    def exactly(n: int) -> bytes:
        out = bytearray()
        while len(out) < n:
            got = s.recv(min(1 << 16, n - len(out)))
            if not got:
                raise ConnectionError("the peer closed the session channel")
            out += got
        return bytes(out)
    n = struct.unpack(">I", exactly(4))[0]
    if n > MAX_FRAME:
        raise ConnectionError(f"a message of {n} bytes on the session channel")
    body = json.loads(exactly(n))
    if not isinstance(body, dict):
        raise ConnectionError("not a session message")
    return body


# --------------------------------------------------------------------------------------------- the guest program
def _descendants() -> list[int]:
    parent = {}
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                stat_line = Path("/proc", p, "stat").read_text()
            except OSError:
                continue
            f = stat_line[stat_line.rindex(")") + 2:].split()
            if f[0] != "Z":
                parent[int(p)] = int(f[1])
    out, front = [], {os.getpid()}
    while front:
        front = {p for p, pp in parent.items() if pp in front and p not in out}
        out += sorted(front)
    return out


def _end_descendants() -> None:
    """Whatever a command left running is killed when it returns (orphans were re-parented here: child subreaper)."""
    for _ in range(200):
        for p in _descendants():
            try:
                os.kill(p, signal.SIGKILL)
            except ProcessLookupError:
                pass
        try:
            while os.waitpid(-1, os.WNOHANG)[0]:
                pass
        except ChildProcessError:
            return
        time.sleep(0.01)


def run_command(argv: list[str], timeout: float, workspace: str) -> tuple[int, str]:
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": workspace, "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
    try:
        p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
                             cwd=workspace, start_new_session=True)
    except OSError as e:
        return 127, f"{type(e).__name__}: {e}"
    kept: list[bytearray] = [bytearray(), bytearray()]

    def drain(i: int, stream: Any) -> None:
        while chunk := stream.read1(1 << 16):
            kept[i] += chunk[:max(0, MAX_OUTPUT - len(kept[i]))]
    readers = [threading.Thread(target=drain, args=(i, f), daemon=True) for i, f in enumerate((p.stdout, p.stderr))]
    for t in readers:
        t.start()
    try:
        code = p.wait(timeout)
    except subprocess.TimeoutExpired:
        code = 124
    _end_descendants()
    p.poll()
    for t in readers:
        t.join(5)
    return code, "timeout" if code == 124 else (kept[0] + kept[1]).decode("utf-8", "replace")


def answer(files: WorkspaceFiles, req: dict[str, Any]) -> dict[str, Any]:
    op = req.get("op")
    try:
        if op == "read":
            return {"out": files.read(req["path"])}
        if op == "write":
            return {"out": files.write(req["path"], req["content"])}
        if op == "put":
            return {"out": files.put(req["path"], base64.b64decode(req["data"]))}
        if op == "list":
            return {"out": files.list(req["path"])}
        if op == "run":
            return {"out": run_command(list(req["argv"]), float(req["timeout"]), str(files.workspace))}
        raise ValueError(f"no operation {op}")
    except IsolationRefused as e:
        return {"refused": str(e)}
    except OSError as e:
        return {"os_error": [e.errno, e.strerror or str(e), str(e.filename or "")]}
    except (ValueError, TypeError, KeyError) as e:
        return {"error": f"{type(e).__name__}: {e}"}


def main(sock: str, workspace: str) -> int:
    ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0)          # PR_SET_CHILD_SUBREAPER
    files = WorkspaceFiles(Path(workspace))
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock)
    while True:
        req = recv_frame(s)
        if req.get("op") == "exit":
            send_frame(s, {"out": "bye"})
            return 0
        try:
            send_frame(s, answer(files, req))
        except ValueError as e:
            send_frame(s, {"error": f"the answer is too large: {e}"})


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
