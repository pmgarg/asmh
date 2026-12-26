"""What candidate code wrote, read with a bound (NFR-SE-01: a candidate must not exhaust the host; internal review VM-04, VM-05).

Every place of the verifier that takes output of candidate code uses these readers: the pipes of a command (:func:`run`) and a
file a container or a guest left behind (:func:`read_file`, :func:`sha256`). More than ``MAX_OUTPUT`` ends the command; the caller judges
it as a fault of the candidate. A file is opened without following a link, and only a regular file is read."""
from __future__ import annotations

import hashlib
import os
import select
import selectors
import stat
import subprocess
import time
from typing import BinaryIO, Mapping

MAX_OUTPUT = 64 << 20
TIMED_OUT, OUTPUT_LIMIT = 124, 122           # exit codes this side gives a command it ended (the first as timeout(1) does)
FLOODED = f"ended: it wrote more than {MAX_OUTPUT >> 20} MB of output"


class Flooded(subprocess.CompletedProcess):
    """A command that was ended because of its output (its ``returncode`` is OUTPUT_LIMIT, which a command can also give itself)."""


def run(cmd: list[str], *, timeout: float, env: Mapping[str, str] | None = None, stdin: bytes | None = None,
        limit: int | None = None, cwd: str | os.PathLike | None = None) -> subprocess.CompletedProcess:
    """``subprocess.run(cmd, capture_output=True)`` that keeps at most ``limit`` bytes (standard output and error together). A command
    that writes more is killed: :class:`Flooded`, with what was read until then and the reason at the end of ``stderr``."""
    limit = MAX_OUTPUT if limit is None else limit
    end, size, todo = time.monotonic() + timeout, 0, memoryview(stdin or b"")
    with subprocess.Popen(cmd, stdin=subprocess.PIPE if todo else subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          cwd=cwd, env=None if env is None else dict(env)) as p, selectors.DefaultSelector() as sel:
        out, err = bytearray(), bytearray()
        try:
            sel.register(p.stdout, selectors.EVENT_READ, out)
            sel.register(p.stderr, selectors.EVENT_READ, err)
            if todo:
                sel.register(p.stdin, selectors.EVENT_WRITE)
            while sel.get_map():
                left = end - time.monotonic()
                if left <= 0:
                    raise subprocess.TimeoutExpired(cmd, timeout, bytes(out), bytes(err))
                for key, _ in sel.select(left):
                    if key.data is None:
                        try:
                            todo = todo[os.write(key.fd, todo[:select.PIPE_BUF]):]
                        except BrokenPipeError:
                            todo = todo[:0]
                        if not todo:
                            sel.unregister(p.stdin)
                            p.stdin.close()
                        continue
                    b = os.read(key.fd, 1 << 16)
                    if not b:
                        sel.unregister(key.fileobj)
                    key.data.extend(b)
                    size += len(b)
                    if size > limit:
                        p.kill()
                        return Flooded(cmd, OUTPUT_LIMIT, bytes(out), bytes(err) + f"\n{FLOODED}".encode())
            p.wait(max(0.0, end - time.monotonic()))
        except BaseException:
            p.kill()
            raise
        return subprocess.CompletedProcess(cmd, p.returncode, bytes(out), bytes(err))


def _open(path: str | os.PathLike) -> BinaryIO | None:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        return None
    return open(fd, "rb")


def open_file(path: str | os.PathLike) -> BinaryIO | None:
    """The regular file at ``path`` itself, open for reading; None for anything else there (a link, a pipe, a folder, nothing)."""
    try:
        return _open(path)
    except OSError:
        return None


def read_file(path: str | os.PathLike, limit: int | None = None) -> bytes | None:
    """The whole content, or None when it is no regular file or larger than ``limit``."""
    limit = MAX_OUTPUT if limit is None else limit
    f = open_file(path)
    if f is None:
        return None
    with f:
        got = f.read(limit + 1)
    return got if len(got) <= limit else None


def read_text(path: str | os.PathLike, limit: int | None = None) -> str | None:
    got = read_file(path, limit)
    return None if got is None else got.decode(errors="replace")


def sha256(path: str | os.PathLike):
    """The hash object of a file, read in pieces. A pipe or a device is never read: it gives the hash of a fixed text. OSError for a file
    that cannot be opened, or a link."""
    h, f = hashlib.sha256(), _open(path)
    if f is None:
        h.update(b"not a regular file")
        return h
    with f:
        while b := f.read(1 << 20):
            h.update(b)
    return h


__all__ = ["FLOODED", "Flooded", "MAX_OUTPUT", "OUTPUT_LIMIT", "TIMED_OUT", "open_file", "read_file", "read_text", "run", "sha256"]
