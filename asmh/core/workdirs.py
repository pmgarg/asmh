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
import logging
import os
import re
import shutil
import stat
import tempfile
import threading
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any, Callable, Iterator

from asmh.core.handback import hand_back, open_folder_to_owner

__all__ = ["make", "held", "release", "owned", "leftovers", "sweep", "owner_tag", "owner_ended", "remove_tree", "each_of"]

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


def remove_tree(path: str | os.PathLike) -> bool:
    """Remove a folder that a program we do not trust may have written into. V-YDD-01: what a sandbox's own user wrote there is handed back
    to this process first when it is in the way. No link is followed. Never raises for what it cannot remove; that is logged, and the answer
    is whether the folder is gone."""
    if _remove(path):
        return True
    why = hand_back(path)
    if not why and _remove(path):
        return True
    if not os.path.lexists(path):
        return True
    logging.getLogger("asmh.workdirs").warning("a working copy stays, it could not be removed: %s%s", os.fspath(path), f" ({why})" if why else "")
    return False


def each_of(*steps: Callable[[], Any]) -> None:
    """Every step of a clean-up, also those after one that fails; the first failure is raised at the end."""
    failed: BaseException | None = None
    for step in steps:
        try:
            step()
        except BaseException as e:  # noqa: BLE001 - raised below
            failed = failed or e
    if failed is not None:
        raise failed


def _remove(path: str | os.PathLike) -> bool:
    """However deep folders are nested (V-YC-03: shutil.rmtree ends in a RecursionError, and a path longer than PATH_MAX opens nothing):
    each folder is emptied into the top one, so nothing here goes deeper than two."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        shutil.rmtree(path)
        return True
    except (OSError, RecursionError):
        pass
    try:
        with suppress(OSError):                                      # closed by its owner: a frozen candidate is read-only
            open_folder_to_owner(path)
        top = os.open(path, flags)
    except OSError:
        return not os.path.lexists(path)
    try:
        stuck: set[str] = set()                                      # by name: what could not be moved or removed
        number = 0
        while names := [n for n in os.listdir(top) if n not in stuck]:
            for name in names:
                try:
                    if not stat.S_ISDIR(os.stat(name, dir_fd=top, follow_symlinks=False).st_mode):
                        os.unlink(name, dir_fd=top)
                        continue
                    with suppress(OSError):                          # a folder its owner closed
                        open_folder_to_owner(name, top)
                    here = os.open(name, flags, dir_fd=top)
                    try:
                        for inner in os.listdir(here):
                            with suppress(OSError):                  # the others go all the same; the folder then stays
                                if stat.S_ISDIR(os.stat(inner, dir_fd=here, follow_symlinks=False).st_mode):
                                    number += 1
                                    with suppress(OSError):          # a closed folder is not moved either, except by root
                                        open_folder_to_owner(inner, here)
                                    os.rename(inner, f".asmh-gone-{number}", src_dir_fd=here, dst_dir_fd=top)
                                else:
                                    os.unlink(inner, dir_fd=here)
                    finally:
                        os.close(here)
                    os.rmdir(name, dir_fd=top)
                except OSError:
                    stuck.add(name)
        if not stuck:
            os.rmdir(path)
    except OSError:
        pass
    finally:
        os.close(top)
    return not os.path.lexists(path)


def release(path: str | os.PathLike) -> None:
    """Remove a working directory this process made (idempotent)."""
    p = os.fspath(path)
    with _LOCK:
        mine = _MINE.pop(p, None) == os.getpid()
    if mine:
        remove_tree(p)


@contextmanager
def held(what: str, dir: str | os.PathLike | None = None) -> Iterator[Path]:
    """``make`` for the length of a ``with`` block. While the block runs, the directory has a running owner, so a data-protection
    check at that moment does not read it as a leftover (a ``tempfile.TemporaryDirectory("asmh-...")`` would be one)."""
    d = make(what, dir)
    try:
        yield d
    finally:
        release(d)


@contextmanager
def held_after_sweep(what: str, dir: str | os.PathLike) -> Iterator[Path]:
    """``held``, for a directory that others use too: what a killed process of this user left there under the same ``what`` goes first, and
    nothing else. A copy of keys or content that stayed would outlive every deletion."""
    for n in leftovers(dir):
        p = Path(dir) / n
        with suppress(OSError):
            if n.startswith(f"{PREFIX}{what}-") and stat.S_ISDIR((st := os.lstat(p)).st_mode) and st.st_uid == os.geteuid():
                remove_tree(p)
    with held(what, dir) as d:
        yield d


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
            remove_tree(p)
        if not os.path.lexists(p):
            gone.append(n)
    return gone


@atexit.register
def _remove_mine() -> None:
    with _LOCK:
        mine = [p for p, pid in _MINE.items() if pid == os.getpid()]
        _MINE.clear()
    for p in mine:
        remove_tree(p)
