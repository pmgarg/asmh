"""Whether two paths are one place on the disk, or one lies inside the other (external review DEC28-08). Two names say nothing about
that: a link, a second mount or ``x/.`` gives one directory several names. Compared by name, by what the links lead to, and by the
directory itself (device and inode) at each level that exists; a path that does not exist yet is judged by the part of it that does."""
from __future__ import annotations

import os
from itertools import combinations
from pathlib import Path
from typing import Mapping


def _names(path: str | os.PathLike) -> set[Path]:
    p = os.path.abspath(path)
    return {Path(p), Path(os.path.realpath(p))}


def _marks(names: set[Path], *, may_be_closed: bool) -> tuple[set[tuple[int, int]], set[tuple[int, int]]]:
    """(the place itself, the place and everything above it), as the disk numbers them."""
    own, line = set(), set()
    for n in names:
        for at in (n, *n.parents):
            try:
                st = os.stat(at)
            except (FileNotFoundError, NotADirectoryError):
                continue
            except PermissionError:
                if may_be_closed:
                    continue
                raise
            line.add((st.st_dev, st.st_ino))
            if at == n:
                own.add((st.st_dev, st.st_ino))
    return own, line


def shared(places: Mapping[str, str | os.PathLike], *, may_be_closed: bool = False) -> list[str]:
    """Which of the named `places` are the same or inside one another (empty: each is on its own). What cannot be looked at is a problem
    too, unless `may_be_closed`: directories of other users, of which only the way there can be seen."""
    out, seen = [], {}
    for name, path in places.items():
        try:
            names = _names(path)
            seen[name] = (names, *_marks(names, may_be_closed=may_be_closed))
        except (OSError, ValueError) as e:
            out.append(f"{name} ({path}) cannot be compared with the others: {type(e).__name__}")
    for (a, (names_a, own_a, line_a)), (b, (names_b, own_b, line_b)) in combinations(seen.items(), 2):
        if names_a & names_b or own_a & own_b:
            out.append(f"{a} ({places[a]}) and {b} ({places[b]}) are the same place")
        elif any(x in y.parents for x in names_a for y in names_b) or own_a & line_b:
            out.append(f"{b} ({places[b]}) is inside {a} ({places[a]})")
        elif any(y in x.parents for x in names_a for y in names_b) or own_b & line_a:
            out.append(f"{a} ({places[a]}) is inside {b} ({places[b]})")
    return out


__all__ = ["shared"]
