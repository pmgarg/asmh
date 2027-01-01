"""Files that a program we do not trust left on this host, given back to the user this process runs as (V-YDD-01, V-YDD-02).

Two things keep an ordinary user from what lies in its own folder; root, as which the cloud machines run, sees neither:

* A container's user is another user of the host (uid 10001 and others, or their sub-uids with rootless Docker): :func:`hand_back`.
* A program closed a file or folder against its own user (``chmod 000``): :func:`open_to_owner`."""
from __future__ import annotations

import os
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Iterable, NamedTuple

RUNNER_IMAGE = os.environ.get("ASMH_EVAL_RUNNER_IMAGE", "asmh-eval-runner:dev")
TIMEOUT_S = 300
# /me is a folder of the caller: whatever the engine maps users to, its owner is who the files go to. A path too long for `find` keeps its
# mode, but not its owner (`chown -R` walks by folder).
_GIVE = ('find /ws ! -uid "$(stat -c %u /me)" ! -type l -exec chmod u+rwX,go+rwX {} + ; exec chown -hR --reference=/me /ws')


def foreign(root: str | os.PathLike) -> bool:
    """Something under ``root`` belongs to another user, or cannot be looked at. No link is followed."""
    me = os.geteuid()

    def unread(e: OSError) -> None:
        raise e
    try:
        if os.lstat(root).st_uid != me:
            return True
        for _at, dirs, files, here in os.fwalk(root, onerror=unread, follow_symlinks=False):
            if any(os.stat(n, dir_fd=here, follow_symlinks=False).st_uid != me for n in (*dirs, *files)):
                return True
    except (OSError, RecursionError):
        return True
    return False


def hand_back(root: str | os.PathLike, image: str | None = None) -> str:
    """Give everything under ``root`` that a sandbox user wrote to the user of this process, readable and writable. Files that are the
    caller's already stay as they are. For a folder of the caller's own, once no program we do not trust runs on it. A maintenance container
    of ours does it: no network, nothing of the candidate is run, and its root may only change owners and modes. Returns "" when all of it
    is the caller's, else why not; it never raises."""
    root = Path(os.path.abspath(root))
    try:
        if not stat.S_ISDIR(os.lstat(root).st_mode):
            return f"{root.name} is no folder"
        if not foreign(root):
            return ""
        root = root.parent.resolve() / root.name
        if ":" in os.fspath(root):
            return f"the engine cannot mount {root}"
        name = f"asmh-vk-{os.urandom(6).hex()}"
        me = tempfile.mkdtemp(prefix="hand-back-")
    except FileNotFoundError:
        return "" if not os.path.lexists(root) else "it changed meanwhile"
    except OSError as e:
        return f"{type(e).__name__}: {e.strerror}"
    try:
        r = subprocess.run(["docker", "run", "--rm", "--name", name, "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN",
                            "--cap-add", "FOWNER", "--cap-add", "DAC_READ_SEARCH", "--security-opt", "no-new-privileges", "--read-only",
                            "--env-file", "/dev/null", "--user", "0:0", "-v", f"{me}:/me:ro", "-v", f"{root}:/ws",
                            image or RUNNER_IMAGE, "sh", "-c", _GIVE], capture_output=True, timeout=TIMEOUT_S)
        said = r.stderr.decode(errors="replace").strip()[-300:]
        return f"the maintenance container failed: {said}" if r.returncode else ""
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "kill", name], capture_output=True, check=False)
        return "the maintenance container did not end in time"
    except OSError as e:
        return f"no container engine: {type(e).__name__}"
    finally:
        os.rmdir(me)


class Opened(NamedTuple):
    """One folder or file whose mode :func:`open_to_owner` changed: what it was then, not only where."""
    root: str
    top: tuple[int, int]
    parts: tuple[str, ...]
    ident: tuple[int, int]
    was: int
    given: int


def _reach(top: int, parts: Iterable[str]) -> int:
    """A handle on the folder at ``parts`` below ``top``, one name after the other and through no link."""
    at = os.dup(top)
    for name in parts:
        try:
            below = os.open(name, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=at)
        finally:
            os.close(at)
        at = below
    return at


def _chmod(handle: int, mode: int) -> None:
    os.chmod(f"/proc/self/fd/{handle}", mode)                         # the thing itself; a handle of a closed file has no fchmod


def open_folder_to_owner(name: str | os.PathLike, dir_fd: int | None = None) -> None:
    """Mode 0700 for this folder; OSError for anything else, a link to a folder too."""
    handle = os.open(name, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
    try:
        _chmod(handle, 0o700)
    finally:
        os.close(handle)


def open_to_owner(root: str | os.PathLike, *, write: bool = False) -> list[Opened]:
    """Make every folder and file under ``root`` that was closed against its own owner readable (with ``write`` also writable), so that
    nothing is left out or fails a reader. Git records none of these mode bits. Programs we do not trust may work in the tree meanwhile:
    everything is reached by handles and through no link, so a folder that is swapped for a link leads nowhere (V-XCC-03); with ``write``,
    which is for a folder inside such a tree, ``root`` itself neither (V-TAA-01); Git's objects
    stay read-only, because another clone may share them. What is not the caller's stays closed, and whoever reads it
    then says so. Returns what was changed, for :func:`close_again`."""
    root, was, todo = os.fspath(root), [], [()]
    for_folder, for_file = (0o700, 0o600) if write else (0o500, 0o400)

    def look(handle: int, parts: tuple[str, ...]) -> bool:
        st = os.fstat(handle)
        need = 0 if not stat.S_ISREG(st.st_mode) else 0o400 if parts[:1] == ("objects",) else for_file
        need = for_folder if stat.S_ISDIR(st.st_mode) else need
        mode = stat.S_IMODE(st.st_mode)
        if mode & need != need:
            try:
                _chmod(handle, mode | need)
                was.append(Opened(root, ident, parts, (st.st_dev, st.st_ino), mode, mode | need))
            except OSError:
                pass
        return stat.S_ISDIR(st.st_mode)
    try:
        top = os.open(root, os.O_PATH | os.O_DIRECTORY | (os.O_NOFOLLOW if write else 0))
    except OSError:
        return was
    last, held = (), os.dup(top)                                      # the folder just read: the next one is mostly in it
    try:
        ident = (st := os.fstat(top)).st_dev, st.st_ino
        while todo:                                                  # from the top: a folder is opened before it is read
            parts = todo.pop()
            try:
                at = _reach(held, parts[-1:]) if parts[:-1] == last else _reach(top, parts)
            except OSError:
                continue                                             # gone, or something else now
            try:
                look(at, parts)
                listed = os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=at)
                try:
                    names = os.listdir(listed)
                finally:
                    os.close(listed)
                for name in names:
                    try:
                        entry = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=at)
                    except OSError:
                        continue
                    try:
                        if look(entry, (*parts, name)):
                            todo.append((*parts, name))
                    finally:
                        os.close(entry)
            except OSError:
                pass
            finally:
                os.close(held)
                last, held = parts, at
    finally:
        os.close(held)
        os.close(top)
    return was


def close_again(was: Iterable[Opened]) -> None:
    """The modes :func:`open_to_owner` changed, as they were: only on the same file or folder, and only where nobody changed the mode
    since."""
    for o in reversed(list(was)):
        try:
            top = os.open(o.root, os.O_PATH | os.O_DIRECTORY)
            try:
                if ((st := os.fstat(top)).st_dev, st.st_ino) != o.top:
                    continue                                         # another folder is there now
                at = _reach(top, o.parts[:-1])
            finally:
                os.close(top)
            try:
                handle = os.open(o.parts[-1] if o.parts else ".", os.O_PATH | os.O_NOFOLLOW, dir_fd=at)
            finally:
                os.close(at)
            try:
                st = os.fstat(handle)
                if (st.st_dev, st.st_ino) == o.ident and stat.S_IMODE(st.st_mode) == o.given:
                    _chmod(handle, o.was)
            finally:
                os.close(handle)
        except OSError:
            pass


__all__ = ["close_again", "foreign", "hand_back", "open_folder_to_owner", "open_to_owner"]
