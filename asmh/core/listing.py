"""Directories as they are (review finding V-XE-02). ``Path.glob`` leaves out what it may not read, without a word: a folder of
another account then looks empty, and a caller that decides on "nothing there" decides wrong."""
from __future__ import annotations

import os
from fnmatch import fnmatchcase
from pathlib import Path


def entries(root: str | os.PathLike, *patterns: str) -> list[Path]:
    """What ``Path(root).glob("/".join(patterns))`` finds, sorted; an OSError when a directory on the way cannot be read. A root that
    is not there holds nothing."""
    try:
        with os.scandir(root) as found:
            names = sorted(e.name for e in found if fnmatchcase(e.name, patterns[0]))
    except FileNotFoundError:
        return []
    here = [Path(root) / n for n in names]
    if len(patterns) == 1:
        return here
    out: list[Path] = []
    for p in here:
        try:
            out += entries(p, *patterns[1:])
        except NotADirectoryError:
            continue
    return out


def unread(e: OSError) -> None:
    """``onerror`` of ``os.walk``, which otherwise leaves a directory it cannot read out. One that is gone holds nothing."""
    if not isinstance(e, FileNotFoundError):
        raise e


__all__ = ["entries", "unread"]
