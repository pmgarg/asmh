"""Files that hold one record per line and only grow (P0A-10): what a crash or a full disk in the middle of a write leaves behind.

A line counts once it is whole, with its line end, and flushed: only then does the writer return. So what follows the last line end was
never acknowledged to anybody. `append_line` takes back what a failed write left. After a crash nobody is there to do so: `whole_lines`
then refuses the file by name with what to do (:class:`TornLine`), and `repair` drops the incomplete last line and nothing else. It keeps
the dropped bytes in `<file>.torn`. Every line before it is left as it is, for the reader's own checks (its hash chain)."""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
from pathlib import Path
from typing import BinaryIO

from asmh.core.interfaces import ValidationError


class TornLine(ValidationError):
    """The last line of the file was cut off while it was written."""


def whole_lines(raw: bytes, path: str | os.PathLike) -> list[bytes]:
    if raw and not raw.endswith(b"\n"):
        raise TornLine(f"the last line of {path} was cut off while it was written (a crash or a full disk); it was never acknowledged. "
                       f"Drop it with: python tools/repair_line_log.py {path}")
    return raw.split(b"\n")[:-1]


def written_lines(raw: bytes) -> list[bytes]:
    """The lines whose end is there, for a reader that can go on without the one a crash cut off (it was never acknowledged)."""
    return raw[:raw.rfind(b"\n") + 1].split(b"\n")[:-1]


def append_line(f: BinaryIO, line: bytes) -> None:
    """Write one line at the end of `f` (open for reading and writing, locked by the caller), or leave the file as it was. Past `f`'s own
    buffer: what a failed flush leaves in it is written later, behind the truncation, as a whole line that is no record (FR-01-1)."""
    size, fd, left = f.seek(0, os.SEEK_END), f.fileno(), memoryview(line + b"\n")
    try:
        while left:
            left = left[os.write(fd, left):]
        os.fsync(fd)
    except BaseException:
        os.ftruncate(fd, size)
        os.fsync(fd)
        raise


class LostLines(ValidationError):
    """Lines that were acknowledged are not in the file any more."""


class CountedLines:
    """A line log whose loss is noticed (V-YCC-05): `<file>.count` beside it says how many lines were acknowledged and their digest. A file
    that is gone, emptied, shortened or altered is refused by name. The count follows each line, so after a crash one line more than the
    count is taken; an incomplete last line is dropped. Whoever can write both files can still shorten both. The caller holds the lock."""

    def __init__(self, path: str | os.PathLike):
        self.path = Path(path)
        self.count = self.path.with_name(self.path.name + ".count")

    def read(self) -> list[bytes]:
        """The whole lines, each without its end; [] when nothing was ever written."""
        try:
            raw = self.path.read_bytes()
        except FileNotFoundError:
            raw = b""
        lines = written_lines(raw)
        try:
            said = json.loads(self.count.read_bytes())
            n, digest = said["lines"], said["sha256"]
            if type(n) is not int or n < 0:
                raise ValueError("not a number of lines")
        except FileNotFoundError:
            if lines:
                raise LostLines(f"the count beside {self.path} is gone, so nobody can say whether lines are missing") from None
            return []
        except (ValueError, KeyError, TypeError) as e:
            raise LostLines(f"the count {self.count} cannot be read ({type(e).__name__})") from None
        if not n <= len(lines) <= n + 1:
            raise LostLines(f"{self.path} has {len(lines)} whole lines, but {n} were written")
        if self._digest(lines[:n]) != digest:
            raise LostLines(f"{self.path} is not what was written: its first {n} lines were changed")
        return lines

    def begin(self) -> None:
        """An empty file with its count, before anything depends on it."""
        self.path.touch(mode=0o600)
        self._say([])

    def append(self, line: bytes) -> None:
        """Returns when line and count are on the disk; a write that fails leaves both as they were."""
        lines = self.read()
        if not self.count.exists():                                  # before the first line: a line without a count is a loss
            self.begin()
        with os.fdopen(os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600), "r+b") as f:
            size = sum(len(x) + 1 for x in lines)
            f.truncate(size)
            append_line(f, line)
            try:
                self._say([*lines, line])
            except BaseException:
                f.truncate(size)
                raise

    def recount(self) -> int:
        """The operator accepts the file as it is now; the number of its lines."""
        raw = self.path.read_bytes()
        lines = whole_lines(raw, self.path)
        self._say(lines)
        return len(lines)

    @staticmethod
    def _digest(lines: list[bytes]) -> str:
        return hashlib.sha256(b"".join(x + b"\n" for x in lines)).hexdigest()

    def _say(self, lines: list[bytes]) -> None:
        half = self.count.with_name(self.count.name + ".tmp")
        with os.fdopen(os.open(half, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
            f.write(json.dumps({"lines": len(lines), "sha256": self._digest(lines)}).encode())
            f.flush()
            os.fsync(f.fileno())
        os.replace(half, self.count)


def repair(path: str | os.PathLike) -> bytes:
    """Drop an incomplete last line of `path`; the dropped bytes (b"": the file is whole and was not touched)."""
    path = Path(path)
    with open(path, "r+b") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        raw = f.read()
        keep = raw.rfind(b"\n") + 1
        torn = raw[keep:]
        if torn:
            with open(path.with_name(path.name + ".torn"), "ab") as kept:
                kept.write(torn + b"\n")
                kept.flush()
                os.fsync(kept.fileno())
            f.truncate(keep)
            os.fsync(f.fileno())
    return torn


__all__ = ["CountedLines", "LostLines", "TornLine", "append_line", "repair", "whole_lines", "written_lines"]
