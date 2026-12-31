"""CR-0137 (PROPOSED, not approved): the data of a rehearsal does not outlive it. The environment in which one runs has a limited time, it is looked up that nothing
of it is left, and what a killed process left is removed by the next one: at the start of the verification service, and before each rehearsal."""
from __future__ import annotations

import os
import subprocess
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from asmh.core.api import AsmhError, Unavailable, workdirs
from asmh.verify.api import sweep_engine

FOLDERS = ("asmh-release-rehearsal-", "asmh-release-data-", "asmh-release-drill-")          # they can hold what a product stored
_OWED: list[Any] = []                      # environments of ended checks of this very process, until the engine and the disk show nothing of them
_ENV = {k: os.environ[k] for k in ("PATH", "HOME", "DOCKER_HOST") if k in os.environ}


def killed_ones() -> list[str]:
    """Removes what ended processes of this user left of rehearsals and drills, and what an ended check of this process still owes: containers, volumes, networks and
    folders; their names. What cannot be removed refuses the next rehearsal, because its data would stay unseen."""
    root = Path(tempfile.gettempdir())
    for place in tuple(_OWED):
        ended(place)
    try:
        gone = sweep_engine(lambda *a: subprocess.run(["docker", *a], capture_output=True, env=_ENV, timeout=60), strict=True)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Unavailable(f"the container engine did not answer: {type(e).__name__}") from None
    for name in workdirs.leftovers(root):
        if name.startswith(FOLDERS) and os.lstat(root / name).st_uid == os.geteuid():
            if not workdirs.remove_tree(root / name):
                raise Unavailable(f"{root / name}, which a killed process left, cannot be removed")
            gone.append(f"folder {name}")
    return gone


class NotKept(Unavailable):
    """The rehearsal was over its time, or something of it is still there: nothing that it found counts."""


def ended(place: Any) -> None:
    """Removes the environment, and forgets it only when nothing of it is found any more: until then each later :func:`killed_ones` tries again."""
    if place not in _OWED:
        _OWED.append(place)
    place.remove()
    if left := place.here():
        raise NotKept(f"the environment of the check was not removed whole: {', '.join(left[:5])}")
    if place in _OWED:
        _OWED.remove(place)


@contextmanager
def gone_after(place: Any, limit_s: float) -> Iterator[None]:
    """`place`: the ContainerTarget of one check. It ends with the block, or after `limit_s` in the middle of it, and then the check has no result."""
    over = threading.Event()

    def end() -> None:
        over.set()
        place.closed = True                                      # nothing is started or stored there any more
        try:
            place.remove()
        except AsmhError:                                        # the block's own end tries again and says so
            pass
    timer = threading.Timer(limit_s, end)
    timer.daemon = True
    timer.start()
    try:
        yield
    except Exception as e:
        if over.is_set():
            raise NotKept(f"it was not done within {limit_s:.0f} s, and its data was removed") from e
        raise
    finally:
        timer.cancel()
        if over.is_set():
            timer.join(300)
        ended(place)
    if over.is_set():
        raise NotKept(f"it was not done within {limit_s:.0f} s, and its data was removed")


__all__ = ["NotKept", "ended", "gone_after", "killed_ones"]
