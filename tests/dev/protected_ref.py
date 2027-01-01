"""Files of the protected governance ref as they are now (origin/governance/phase1-controls, fetched read-only): the registers of the
owner's, reviewers' and QA keys, the acceptance suites, the policy signers. An older copy is never used in place of a failed read.

Two kinds of caller. Before a trial opens, or in the standing job, nothing waits for the answer: `patient`, three attempts of up to 20 s.
Inside a running trial the caller holds the plane's lock, which every live agent run needs for its heartbeat (V-SCC-01): it waits three
seconds at most, then the ref is unavailable for this turn (the trial waits, EV2-01) while the fetch goes on in its own thread. A later
turn takes that fetch's result once, if it began within the last half minute; otherwise every read is a fetch of its own.

Trusted: the origin of this checkout and its branch protection, which no agent run can reach. Who can write the ref: a merged, owner-approved
change. git is asked to stop before it is killed, so it leaves no lock file in the checkout (V-SCC-02), and it ends with this process.
Its helper for http(s) knows no such request and holds git's pipes while the connection hangs (V-UD-01): git runs in a session of its own
whose whole group is ended, the helper gives up by itself on a silent connection, and a fetch past its time never stands in for a new one."""
from __future__ import annotations

import atexit
import os
import signal
import subprocess
import threading
import time
from pathlib import Path

GOVERNANCE_REF = "governance/phase1-controls"
FETCH_TIMEOUT_S, STOP_S, PAUSES_S = 20.0, 10.0, (1, 4)
TURN_WAIT_S, LEFT_OVER_S = 3.0, 30.0
_running: set[subprocess.Popen] = set()


class RefUnreadable(RuntimeError):
    """The ref could not be read now."""


def _git(root: Path, *args: str) -> subprocess.CompletedProcess:
    try:
        p = subprocess.Popen(["git", "-C", str(root), "-c", "http.lowSpeedLimit=1", "-c", f"http.lowSpeedTime={int(FETCH_TIMEOUT_S)}", *args],
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
                             env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    except OSError as exc:
        return subprocess.CompletedProcess(args, 255, b"", type(exc).__name__.encode())
    _running.add(p)
    try:
        out, err = p.communicate(timeout=FETCH_TIMEOUT_S)
        return subprocess.CompletedProcess(args, p.returncode, out, err)
    except subprocess.TimeoutExpired:
        _end(p, STOP_S)
        for pipe in (p.stdout, p.stderr):
            pipe.close()
        return subprocess.CompletedProcess(args, 255, b"", b"no answer in time")
    finally:
        _running.discard(p)


def _end(p: subprocess.Popen, stop_s: float) -> None:
    p.terminate()                                             # git removes its lock files when it is asked to stop
    try:
        p.wait(timeout=stop_s)
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(p.pid, signal.SIGKILL)                      # what git started and left: it would hold the pipes
    except ProcessLookupError:
        pass
    p.wait()


@atexit.register
def _stop_all() -> None:
    for p in list(_running):
        _end(p, 2.0)


class _Fetch:
    def __init__(self, root: Path):
        self.root, self.began, self.done = root, time.monotonic(), threading.Event()
        self.commit: str | None = None
        self.why = "still being fetched"
        threading.Thread(target=self._run, name="asmh-protected-ref", daemon=True).start()

    def _run(self) -> None:
        try:
            ref = f"refs/remotes/origin/{GOVERNANCE_REF}"
            got = _git(self.root, "fetch", "--no-tags", "--depth=1", "origin", f"+refs/heads/{GOVERNANCE_REF}:{ref}")
            head = _git(self.root, "rev-parse", "--verify", "-q", ref) if got.returncode == 0 else got
            if head.returncode == 0:
                self.commit = head.stdout.decode().strip()
            else:
                self.why = got.stderr.decode(errors="replace").strip()[-300:] or "git failed"
        finally:
            self.done.set()


_guard = threading.Lock()
_left: dict[str, _Fetch] = {}                                 # root -> the fetch a turn gave up waiting for


def _commit(root: Path, patient: bool) -> str:
    key = str(Path(root).resolve())
    with _guard:
        f = _left.pop(key, None)
        age = 0.0 if f is None else time.monotonic() - f.began
        if f is None or age > FETCH_TIMEOUT_S + STOP_S or f.done.is_set() and (f.commit is None or age > LEFT_OVER_S):
            f = _Fetch(root)
        if not f.done.wait(None if patient else max(0.0, f.began + TURN_WAIT_S - time.monotonic())):
            _left[key] = f
    if f.commit is None:
        raise RefUnreadable(f"the protected governance ref could not be fetched: {f.why}")
    return f.commit


def read(path: str, root: Path, *, patient: bool) -> bytes | None:
    """The content of `path` on the ref now; None when the ref does not have it (or it is empty). RefUnreadable: nobody can say."""
    for pause in (*PAUSES_S, None) if patient else (None,):
        try:
            commit = _commit(root, patient)
            break
        except RefUnreadable:
            if pause is None:
                raise
            time.sleep(pause)
    show = _git(root, "show", f"{commit}:{path}")
    if show.returncode == 0:
        return show.stdout if show.stdout.strip() else None
    listed = _git(root, "ls-tree", commit, "--", path)
    if listed.returncode != 0 or listed.stdout.strip():
        raise RefUnreadable(f"{path} of the protected governance ref could not be read")
    return None


__all__ = ["GOVERNANCE_REF", "RefUnreadable", "read"]
