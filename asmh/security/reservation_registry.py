"""Runner-local consumed-reservation registry: runtime single use of a reservation for EVERY purpose (cold review 2
N2-10).

The ledger rules (asmh.security.reservation_rules) make a reservation single use once its actual spend is recorded on
the governance branch. Between a dispatch and that record the same still-open reservation would pass the gate and the
gateway again on every later dispatch. This registry closes that window on the runner: before the FIRST paid call of a
process, B's RoutedGateway claims the reservation id here (`claim`), and an id claimed by one process is refused to
every other process, for good: a process that crashed or was killed keeps its claim (no reuse after a crash; the owner
records the actual and reserves anew). Claims by the same process (several gateways of one trial generation, one
benchmark batch's sessions, one smoke run) are the same claim.

A claim records the claiming process: pid, its start time (/proc/<pid>/stat field 22, clock ticks since boot) and the
boot id, so a later process that reuses the pid is another process; and the purpose the reservation was claimed for.

The file. JSON {"version": 1, "claims": {<reservation id>: {pid, process_start, boot_id, purpose, claimed_at}}},
read and rewritten under an exclusive fcntl.flock on a sibling lock file, written to a temporary file, fsynced,
renamed over the registry and the directory fsynced. An unreadable or malformed registry refuses every claim (fail
closed; it is never reset here). Location: $ASMH_RESERVATION_REGISTRY, else $XDG_STATE_HOME/asmh/, else
~/.config/asmh/ (consumed-reservations.json), never inside a git work tree or this source tree (a file the dispatched
checkout carries or a branch could replace is not a record of what this runner spent).
"""
from __future__ import annotations

import fcntl
import json
import os
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from asmh.core.api import PolicyDenied

ENV = "ASMH_RESERVATION_REGISTRY"
FILE_NAME = "consumed-reservations.json"
VERSION = 1
_SOURCE_ROOT = Path(__file__).resolve().parents[2]
_LOCK = threading.Lock()
_CLAIMED: dict[tuple[int, str, str], str] = {}   # (pid, registry path, reservation) -> purpose, claimed by this process
_FALLBACK_START: dict[int, str] = {}              # no /proc: one random start token per pid of this interpreter


def default_path() -> Path:
    env = os.environ.get(ENV, "")
    if env:
        return Path(env)
    state = os.environ.get("XDG_STATE_HOME", "")
    base = Path(state) / "asmh" if state else Path.home() / ".config" / "asmh"
    return base / FILE_NAME


def location_problem(path: Path) -> str:
    """Why `path` may not hold the registry (empty: it may): it lies in this source tree or in any git work tree."""
    p = Path(os.path.abspath(path)).resolve()
    try:
        p.relative_to(_SOURCE_ROOT)
        return f"the reservation registry {p} lies inside the source tree {_SOURCE_ROOT}"
    except ValueError:
        pass
    for d in (p.parent, *p.parent.parents):
        if (d / ".git").exists():
            return f"the reservation registry {p} lies inside the git work tree {d}"
    return ""


def process_identity(pid: int | None = None) -> dict[str, Any]:
    """This process as a claimant: pid, start time and boot id (a reused pid after a restart is another process)."""
    pid = os.getpid() if pid is None else pid
    start: str | None = None
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
        start = stat.rsplit(")", 1)[1].split()[19]          # field 22 (starttime); fields after ")" start at 3
    except (OSError, IndexError):
        start = None
    if start is None:
        start = "token:" + _FALLBACK_START.setdefault(pid, uuid.uuid4().hex)
    try:
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        boot = ""
    return {"pid": pid, "process_start": start, "boot_id": boot}


def _same_process(claim: Any, me: dict[str, Any]) -> bool:
    return isinstance(claim, dict) and all(claim.get(k) == me[k] for k in ("pid", "process_start", "boot_id"))


def _read(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"version": VERSION, "claims": {}}
    try:
        d = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError) as e:
        raise PolicyDenied(f"[REGISTRY] the reservation registry {path} cannot be read: {type(e).__name__} "
                           f"(fail closed)") from e
    if not isinstance(d, dict) or d.get("version") != VERSION or not isinstance(d.get("claims"), dict):
        raise PolicyDenied(f"[REGISTRY] the reservation registry {path} is malformed (fail closed)")
    return d


def _write(path: Path, d: dict[str, Any]) -> None:
    fd, tmp = tempfile.mkstemp(prefix=".consumed-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(d, f, indent=1, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    dfd = os.open(str(path.parent), os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def claims(path: Path | str | None = None) -> dict[str, Any]:
    """The recorded claims (read-only view; for reports and tests)."""
    return dict(_read(Path(path) if path is not None else default_path())["claims"])


def claim(reservation: str, purpose: str, path: Path | str | None = None) -> None:
    """Claim `reservation` for this process (PolicyDenied `[CONSUMED] ...` when another process, alive or not, already
    claimed it; `[REGISTRY] ...` when the registry cannot be used). Idempotent within one process."""
    if not isinstance(reservation, str) or not reservation:
        raise PolicyDenied("[REGISTRY] a reservation id is required to claim it")
    path = Path(path) if path is not None else default_path()
    why = location_problem(path)
    if why:
        raise PolicyDenied(f"[REGISTRY] {why}; set {ENV} to a runner-local path outside the repository")
    me = process_identity()
    key = (me["pid"], os.path.abspath(path), reservation)
    with _LOCK:
        if key in _CLAIMED:
            if _CLAIMED[key] != purpose:
                raise PolicyDenied(f"[CONSUMED] reservation {reservation!r} was claimed by this process for "
                                   f"{_CLAIMED[key]}, not {purpose}; a reservation serves one kind of run")
            return
        try:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            lock_fd = os.open(str(path) + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        except OSError as e:
            raise PolicyDenied(f"[REGISTRY] the reservation registry {path} cannot be opened: {type(e).__name__} "
                               f"(fail closed)") from e
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            d = _read(path)
            held = d["claims"].get(reservation)
            if held is not None:
                if not _same_process(held, me) or held.get("purpose") != purpose:
                    raise PolicyDenied(
                        f"[CONSUMED] reservation {reservation!r} was already claimed by another process (pid "
                        f"{held.get('pid') if isinstance(held, dict) else '?'}, purpose "
                        f"{held.get('purpose') if isinstance(held, dict) else '?'}); a reservation is single use: "
                        f"record its actual spend and reserve anew")
            else:
                d["claims"][reservation] = {**me, "purpose": purpose,
                                            "claimed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
                _write(path, d)
            _CLAIMED[key] = purpose
        finally:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)
