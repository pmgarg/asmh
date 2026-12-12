"""Event log placement and identity-grant audit (S1.1.4; FR-CP-03).

The event log lives outside every agent sandbox and outside the worker harness process, and no sandbox identity may
write it. This module gives the control plane two checks:

* `audit_store_access(path, ...)`: inspects the store file, its WAL/SHM siblings and its directory chain and reports
  every route by which an identity other than the control plane could write the log (wrong owner, group or world
  write bits, a directory a sandbox identity owns or can write, a path under a sandbox or workspace root, a symlink).
* `require_safe_store(path, ...)`: raises `PolicyDenied` when the audit has any finding (fail closed). The SQLite
  store calls it at open when sandbox roots are configured, and the sandbox manager (C19) uses
  `is_under_any(mount, [state_dir])` to refuse mounting the state directory into a sandbox.
"""
from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from asmh.core.interfaces import PolicyDenied


@dataclass(frozen=True)
class AccessFinding:
    path: str
    problem: str


def _real(p: str | os.PathLike) -> Path:
    return Path(os.path.realpath(os.fspath(p)))


def is_under_any(path: str | os.PathLike, roots: Iterable[str | os.PathLike]) -> bool:
    """True when `path` (after resolving symlinks) is one of `roots` or inside one of them, or contains one."""
    p = _real(path)
    for r in roots:
        rr = _real(r)
        if p == rr or rr in p.parents or p in rr.parents:
            return True
    return False


def audit_store_access(path: str | os.PathLike, *, control_plane_uid: int | None = None,
                       sandbox_roots: Iterable[str | os.PathLike] = (), sandbox_uids: Iterable[int] = (),
                       sandbox_gids: Iterable[int] = ()) -> list[AccessFinding]:
    uid = os.getuid() if control_plane_uid is None else control_plane_uid
    sandbox_uids, sandbox_gids = set(sandbox_uids), set(sandbox_gids)
    findings: list[AccessFinding] = []
    raw = Path(os.fspath(path))
    if raw.is_symlink():
        findings.append(AccessFinding(str(raw), "store path is a symlink"))
    store = _real(raw)
    roots = list(sandbox_roots)
    if roots and is_under_any(store, roots):
        findings.append(AccessFinding(str(store), "store is inside (or contains) a sandbox or workspace root"))
    files = [store] + [store.with_name(store.name + s) for s in ("-wal", "-shm", "-journal")]
    for f in files:
        if not f.exists():
            continue
        st = f.stat()
        if st.st_uid != uid:
            findings.append(AccessFinding(str(f), f"owned by uid {st.st_uid}, not the control plane ({uid})"))
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            findings.append(AccessFinding(str(f), f"group or world writable (mode {oct(st.st_mode & 0o777)})"))
        if st.st_gid in sandbox_gids and st.st_mode & stat.S_IWGRP:
            findings.append(AccessFinding(str(f), f"writable by sandbox group {st.st_gid}"))
    d = store.parent
    while True:
        st = d.stat()
        sticky = bool(st.st_mode & stat.S_ISVTX)
        if d == store.parent:
            if st.st_uid != uid:
                findings.append(AccessFinding(str(d), f"store directory owned by uid {st.st_uid}, not the control "
                                                      f"plane ({uid})"))
            if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                findings.append(AccessFinding(str(d), "store directory is group or world writable (files can be "
                                                      "replaced)"))
        elif st.st_mode & stat.S_IWOTH and not sticky:
            findings.append(AccessFinding(str(d), "an ancestor directory is world writable without the sticky bit"))
        if st.st_uid in sandbox_uids:
            findings.append(AccessFinding(str(d), f"directory owned by sandbox uid {st.st_uid}"))
        if d.parent == d:
            break
        d = d.parent
    return findings


def require_safe_store(path: str | os.PathLike, **kw) -> None:
    findings = audit_store_access(path, **kw)
    if findings:
        raise PolicyDenied("event log is reachable by a non-control-plane identity (FR-CP-03)",
                           findings=[f"{f.path}: {f.problem}" for f in findings])


def prepare_state_dir(directory: str | os.PathLike) -> Path:
    """Create the control plane's state directory with mode 0700 (owner only)."""
    d = Path(directory)
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    return d
