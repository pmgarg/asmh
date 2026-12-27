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


def open_to_owner(root: str | os.PathLike) -> dict[str, int]:
    """Make every folder and file under ``root`` that was closed against its own owner readable, so that nothing is left out or fails a
    reader. Git records none of these mode bits. No link is followed; what is not the caller's stays closed, and whoever reads it then says so.
    Returns the modes that were changed, by path, for :func:`close_again`."""
    was: dict[str, int] = {}

    def look(path: str) -> None:
        try:
            mode = os.lstat(path).st_mode
            need = 0o500 if stat.S_ISDIR(mode) else 0o400 if stat.S_ISREG(mode) else 0
            if mode & need != need:
                os.chmod(path, stat.S_IMODE(mode) | need)
                was[path] = stat.S_IMODE(mode)
        except OSError:
            pass
    look(os.fspath(root))
    for at, dirs, files in os.walk(root):                            # from the top: a folder is opened before it is walked
        for n in (*dirs, *files):
            look(os.path.join(at, n))
    return was


def close_again(was: dict[str, int]) -> None:
    """The modes :func:`open_to_owner` changed, as they were."""
    for path, mode in reversed(was.items()):
        try:
            if not os.path.islink(path):
                os.chmod(path, mode)
        except OSError:
            pass


__all__ = ["close_again", "foreign", "hand_back", "open_to_owner"]
