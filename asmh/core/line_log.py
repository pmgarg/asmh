"""Files that hold one record per line and only grow (P0A-10): what a crash or a full disk in the middle of a write leaves behind.

A line counts once it is whole, with its line end, and flushed: only then does the writer return. So what follows the last line end was
never acknowledged to anybody. `append_line` takes back what a failed write left. After a crash nobody is there to do so: `whole_lines`
then refuses the file by name with what to do (:class:`TornLine`), and `repair` drops the incomplete last line and nothing else. It keeps
the dropped bytes in `<file>.torn`. Every line before it is left as it is, for the reader's own checks (its hash chain)."""
from __future__ import annotations

import fcntl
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


def append_line(f: BinaryIO, line: bytes) -> None:
    """Write one line at the end of `f` (open for reading and writing, locked by the caller), or leave the file as it was."""
    size = f.seek(0, os.SEEK_END)
    try:
        f.write(line + b"\n")
        f.flush()
        os.fsync(f.fileno())
    except BaseException:
        os.ftruncate(f.fileno(), size)
        raise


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


__all__ = ["TornLine", "append_line", "repair", "whole_lines"]
