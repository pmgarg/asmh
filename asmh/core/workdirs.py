"""Plane working directories in the temporary root (NFR-PR-01/03; phase 2 paid run 51758007523, 2026-12-25).

Tool working trees, bundles and verifier outputs cannot be sealed per project: in the data-protection boundary they are
protected by the volume encryption of the temporary root and by deletion only (ControlPlane._content_encryption_problems).
Before this module, about fifteen plane components created ``asmh-*`` directories with ``tempfile.mkdtemp`` and never
removed them, so every process left its plaintext working copies behind and a protected trial started with dozens of
them (57 on the paid runner): data protection could never hold.

``make`` creates the directory with its owner process in the name (``asmh-<what>-p<pid>s<start>-<random>``), keeps it
for that process only, and removes it when the process exits (and at once with ``release``). ``leftovers`` lists the
``asmh-*`` entries of a temporary root that no running process owns: an unmarked entry (written before this module, or
by a component that does not use it) or one whose owner process has ended. The owner is the pid AND its start time, so a
reused pid never adopts an ended process's directory. ``sweep`` deletes leftovers; it is for a process that holds the
runner exclusively (the paid trial driver), never for the data-protection check itself, which only reports."""
from __future__ import annotations

import atexit
import os
import re
import shutil
import tempfile
import threading
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Iterator

__all__ = ["make", "held", "release", "owned", "leftovers", "sweep", "owner_tag", "owner_ended"]

PREFIX = "asmh-"
_OWNER = re.compile(r"-p([0-9a-f]+)s([0-9a-f]+)-")     # hex: socket paths below stay short
OWNER_FILE = ".owner"
_LOCK = threading.Lock()
_MINE: dict[str, int] = {}            # path -> pid that made it (a forked child never removes its parent's directories)


def _start_time(pid: int) -> int | None:
    """The process's start time in clock ticks since boot (/proc/<pid>/stat field 22), None if it is not running."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return None
    try:
        return int(stat[stat.rindex(")") + 2:].split()[19])
    except (ValueError, IndexError):
        return None


def owner_tag(pid: int | None = None) -> str:
    pid = os.getpid() if pid is None else pid
    return f"p{pid:x}s{_start_time(pid) or 0:x}"


def make(what: str, dir: str | os.PathLike | None = None, *, short: bool = False) -> Path:
    """A new private (0700) working directory ``asmh-<what>-<owner>-<random>`` for this process, removed at its exit.
    ``short``: the owner stands in the file ``.owner`` inside instead of the name, for a root of microVMs, whose socket
    paths must fit an AF_UNIX address (107 bytes; the protected temporary root and the owner's name together do not)."""
    what = str(what).strip("-")
    d = Path(tempfile.mkdtemp(prefix=f"{PREFIX}{what}-" + ("" if short else f"{owner_tag()}-"), dir=dir))
    if short:
        (d / OWNER_FILE).write_text(f"-{owner_tag()}-")
    with _LOCK:
        _MINE[os.fspath(d)] = os.getpid()
    return d


def _remove(path: str | os.PathLike) -> None:
    for d, _dirs, _files in os.walk(path):                            # a frozen candidate in it is read-only, its directories too
        with suppress(OSError):                                       # a container that ran as root left it: as much as this user can
            os.chmod(d, 0o700)
    shutil.rmtree(path, ignore_errors=True)


def release(path: str | os.PathLike) -> None:
    """Remove a working directory this process made (idempotent)."""
    p = os.fspath(path)
    with _LOCK:
        mine = _MINE.pop(p, None) == os.getpid()
    if mine:
        _remove(p)


@contextmanager
def held(what: str, dir: str | os.PathLike | None = None) -> Iterator[Path]:
    """``make`` for the length of a ``with`` block. While the block runs, the directory has a running owner, so a data-protection
    check at that moment does not read it as a leftover (a ``tempfile.TemporaryDirectory("asmh-...")`` would be one)."""
    d = make(what, dir)
    try:
        yield d
    finally:
        release(d)


def owned(path: str | os.PathLike) -> bool:
    with _LOCK:
        return _MINE.get(os.fspath(path)) == os.getpid()


def _alive_owner(entry: Path) -> bool:
    m = _OWNER.search(entry.name)
    if m is None:
        try:
            m = _OWNER.fullmatch((entry / OWNER_FILE).read_text())
        except (OSError, UnicodeDecodeError):
            m = None
    return m is not None and _runs(m)


def _runs(m: re.Match) -> bool:
    pid, start = int(m.group(1), 16), int(m.group(2), 16)
    return start != 0 and _start_time(pid) == start


def owner_ended(tag: str) -> bool:
    """``tag`` is an :func:`owner_tag` whose process has ended; False for anything that is not one."""
    m = _OWNER.fullmatch(f"-{tag}-")
    return m is not None and not _runs(m)


def leftovers(root: str | os.PathLike) -> list[str]:
    """``asmh-*`` entries of ``root`` that no running process owns (sorted names)."""
    try:
        names = os.listdir(root)
    except OSError:
        return []
    return sorted(n for n in names if n.startswith(PREFIX) and not _alive_owner(Path(root) / n))


def sweep(root: str | os.PathLike) -> list[str]:
    """Delete the leftovers of ``root``; returns the names removed. Only for a process that holds the runner alone."""
    gone = []
    for n in leftovers(root):
        p = Path(root) / n
        if p.is_symlink() or not p.is_dir():
            p.unlink(missing_ok=True)
        else:
            _remove(p)
        if not os.path.lexists(p):
            gone.append(n)
    return gone


@atexit.register
def _remove_mine() -> None:
    with _LOCK:
        mine = [p for p, pid in _MINE.items() if pid == os.getpid()]
        _MINE.clear()
    for p in mine:
        _remove(p)
