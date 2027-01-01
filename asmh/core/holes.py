"""Files made of holes that an agent left: they claim any size and cost nothing, until a copy writes the holes out and fills the host's disk
(V-ZF-03, V-YEE-03). :func:`copy_file` keeps the holes of what it copies, and :func:`dig` gives a file its holes back that another program wrote
out."""
from __future__ import annotations

import ctypes
import errno
import os
import shutil
import stat
from typing import Any

CHUNK = 1 << 20
SMALL = 64 << 10                              # a smaller run of zeros stays as it is
_ZERO = bytes(CHUNK)
_KEEP_SIZE, _PUNCH_HOLE = 1, 2
_LIBC = ctypes.CDLL(None, use_errno=True)


def on_disk(st: os.stat_result) -> int:
    """What the file takes of the disk, at most what it claims."""
    return min(st.st_size, st.st_blocks * 512)


def copy_data(a: Any, b: Any) -> None:
    """The content of the open file ``a`` into the open empty file ``b``; a hole stays a hole."""
    at, size = 0, os.fstat(a.fileno()).st_size
    while at < size:
        try:
            at = os.lseek(a.fileno(), at, os.SEEK_DATA)
        except OSError as e:
            if e.errno == errno.ENXIO:                         # only a hole is left
                break
            raise
        end = min(size, os.lseek(a.fileno(), at, os.SEEK_HOLE))
        a.seek(at)
        b.seek(at)
        while at < end and (data := a.read(min(CHUNK, end - at))):
            b.write(data)
            at += len(data)
        if at < end:                                           # it became shorter meanwhile
            break
    b.truncate(size)


def copy_file(src: Any, dst: Any, *, follow_symlinks: bool = True) -> Any:
    """``shutil.copy2`` (for ``copytree`` and ``move`` as well), but a hole stays a hole."""
    if not follow_symlinks and os.path.islink(src):
        return shutil.copy2(src, dst, follow_symlinks=False)
    if os.path.isdir(dst):
        dst = os.path.join(dst, os.path.basename(src))
    st = os.stat(src)
    if not stat.S_ISREG(st.st_mode) or on_disk(st) == st.st_size:
        return shutil.copy2(src, dst)
    if os.path.exists(dst) and os.path.samefile(src, dst):
        raise shutil.SameFileError(f"{src!r} and {dst!r} are the same file")
    with open(src, "rb") as a, open(dst, "wb") as b:
        copy_data(a, b)
    shutil.copystat(src, dst)
    return dst


def copy_for_all(src: Any, dst: Any) -> None:
    """:func:`copy_file` of what every user may read, and run where its owner may: a program wrote it under ``umask 077``, and another user takes it.
    Whether a machine had to give the file back to us first (handback.hand_back opens it) makes no difference to that user."""
    copy_file(src, dst)
    mode = stat.S_IMODE(os.stat(dst).st_mode)
    os.chmod(dst, mode | 0o444 | (0o111 if mode & 0o100 else 0))


def dig(path: str | os.PathLike | bytes) -> None:
    """Free what the zeros in the caller's own regular file take of the disk; its content, size and mode stay. Where the disk has no holes
    nothing changes."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        zeros, at = [], 0
        while data := os.pread(fd, CHUNK, at):
            for n in range(0, len(data), SMALL):
                part = data[n:n + SMALL]
                if part == _ZERO[:len(part)]:
                    if zeros and sum(zeros[-1]) == at + n:
                        zeros[-1][1] += len(part)
                    else:
                        zeros.append([at + n, len(part)])
            at += len(data)
        if not zeros:
            return
        mode = stat.S_IMODE(os.fstat(fd).st_mode)
        os.fchmod(fd, mode | 0o200)
        try:
            w = os.open(f"/proc/self/fd/{fd}", os.O_WRONLY)
        finally:
            os.fchmod(fd, mode)
        try:
            for start, length in zeros:
                if _LIBC.fallocate(w, _KEEP_SIZE | _PUNCH_HOLE, ctypes.c_long(start), ctypes.c_long(length)):
                    e = ctypes.get_errno()
                    if e in (errno.EOPNOTSUPP, errno.ENOSYS):
                        return
                    raise OSError(e, os.strerror(e), os.fsdecode(path))
        finally:
            os.close(w)
    finally:
        os.close(fd)


__all__ = ["copy_data", "copy_file", "copy_for_all", "dig", "on_disk"]
