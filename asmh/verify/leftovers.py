"""Containers, volumes and networks a killed process left in the Docker engine of this machine (CR-0096 clause 2, FR-VR-19 executor).

A verification or product session removes what it made, also when it is stopped. A process that is killed cannot, and what it left stays for good:
an engine has address space for about thirty networks, and once they are used up no black-box test on this machine can start any more. So whatever
outlives its command carries its owner (:func:`labels`), and the first session of a process that uses the engine removes what ended owners left.

The owner is the process and its start time, in its process namespace and of its user: another user's or namespace's objects are never judged
from here, because this process cannot see whether their owner still runs. Something without a readable owner is left alone."""
from __future__ import annotations

import logging
import os
import subprocess
import threading
from typing import Callable, Mapping

from asmh.core.api import Unavailable, workdirs

__all__ = ["LABEL", "labels", "sweep", "sweep_once"]

LABEL = "asmh.owner"
_LOCK, _SWEPT = threading.Lock(), set()
Docker = Callable[..., subprocess.CompletedProcess]


def _place() -> str:
    return f"u{os.getuid()}-n{os.stat('/proc/self/ns/pid').st_ino}"


def labels() -> list[str]:
    return ["--label", f"{LABEL}={workdirs.owner_tag()}@{_place()}"]


def _ended(value: str) -> bool:
    tag, _, place = value.partition("@")
    return place == _place() and workdirs.owner_ended(tag)


def sweep(docker: Docker, *, strict: bool = False) -> list[str]:
    """Removes what ended owners left and returns its names. An engine that does not answer is the caller's next command's problem.
    `strict`: not to know, or not to have removed one, is an error (CR-0137: stored data of a rehearsal may lie there)."""
    gone = []
    for kind, listed, name, remove in (("container", ("ps", "-a"), "{{.Names}}", ("rm", "-f")), ("volume", ("volume", "ls"), "{{.Name}}", ("volume", "rm", "-f")),
                                       ("network", ("network", "ls"), "{{.Name}}", ("network", "rm"))):
        r = docker(*listed, "--filter", f"label={LABEL}", "--format", f'{name}\t{{{{.Label "{LABEL}"}}}}')
        if r.returncode != 0:
            if strict:
                raise Unavailable("the container engine does not say what killed processes left in it")
            break
        for line in r.stdout.decode(errors="replace").splitlines():
            what, _, owner = line.partition("\t")
            if what and _ended(owner):
                if docker(*remove, what).returncode == 0:
                    gone.append(f"{kind} {what}")
                elif strict:
                    raise Unavailable(f"the {kind} {what}, which a killed process left, cannot be removed")
    if gone:
        logging.getLogger("asmh.verify").warning("removed what killed processes left in the engine: %s", ", ".join(gone))
    return gone


def sweep_once(env: Mapping[str, str]) -> None:
    """Once per process: a leftover of a process killed later waits for the next process."""
    with _LOCK:
        if os.getpid() in _SWEPT:
            return
        _SWEPT.add(os.getpid())
    try:
        sweep(lambda *a: subprocess.run(["docker", *a], capture_output=True, env=dict(env), timeout=60))
    except subprocess.TimeoutExpired:
        pass                                  # the engine is asked next, by a command whose failure is told
