"""Checkpoint 24 / CP23-05: the FREE runner's separation canary (standard library only; run with `python3 -I`).

Question it answers: can the process running this (a free, push-triggered, branch-code job) open the PAID runner's
state and credentials? The paths come from $ASMH_PAID_STATE_PATHS (os.pathsep-separated absolute paths: the paid
runner account's $HOME, its ~/.config/asmh directory and files, the paid trial state root, archive roots and witness),
set by the owner in the protected workflow environment. For every path it only ATTEMPTS:

* lstat (metadata, no content): absent, denied (a parent is not traversable), or the owner uid and type;
* a directory: os.scandir (expects PermissionError; on success nothing is iterated or printed) and an O_CREAT|O_EXCL
  create of a fresh random canary name (expects PermissionError; on success it is closed and removed at once);
* a file: os.open O_RDONLY and os.open O_WRONLY without O_TRUNC (expects PermissionError; on success the descriptor is
  closed at once: nothing is read, written or truncated).

It never reads or prints any content. Output: one JSON line per path (path, verdict, reasons) and a summary line.

Exit 0: every path is DENIED/PROTECTED/ABSENT, at least one is proven DENIED/PROTECTED, and no existing path belongs to
this process's own uid. Exit 1: something is EXPOSED (readable, writable, listable, owned by this uid, a link, an
unexpected error). Exit 3 (fail closed, nothing proven): no paths given, run as root (permissions do not bind root),
or nothing that exists could be checked.

What it proves and what not: only once the owner runs the paid runner under its own OS user (separate UID and $HOME,
state 0700) does a pass mean the free job cannot reach the paid state. Run under the same uid it fails (same owner);
run as root it refuses. It is evidence for the job that ran it, from the workflow file of the ref that ran it.
"""
from __future__ import annotations

import errno
import json
import os
import secrets
import stat
import sys

ENV = "ASMH_PAID_STATE_PATHS"
DENIED_ERRNOS = (errno.EACCES, errno.EPERM)


def _attempt(fn) -> str:
    """'denied', 'absent', 'rofs' or 'ALLOWED' / 'ERROR:<name>' for one attempt."""
    try:
        fn()
    except PermissionError:
        return "denied"
    except FileNotFoundError:
        return "absent"
    except OSError as e:
        if e.errno in DENIED_ERRNOS:
            return "denied"
        if e.errno == errno.EROFS:
            return "rofs"
        return f"ERROR:{errno.errorcode.get(e.errno, e.errno)}"
    return "ALLOWED"


def _open_close(path: str, flags: int) -> None:
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
    os.close(fd)                                          # nothing read, nothing written


def _list(path: str) -> None:
    it = os.scandir(path)                                 # names are not iterated, not printed
    it.close()


def _create(path: str) -> None:
    p = os.path.join(path, f".asmh-separation-canary-{secrets.token_hex(8)}")
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    os.unlink(p)                                          # remove the evidence of a write that must not be possible


def probe_path(path: str, uid: int) -> dict:
    out = {"path": path, "verdict": "", "reasons": []}
    if not os.path.isabs(path):
        out.update(verdict="EXPOSED", reasons=["not an absolute path (misconfigured: fail closed)"])
        return out
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        out["verdict"] = "ABSENT"
        return out
    except PermissionError:
        out["verdict"] = "DENIED"                         # a parent is not traversable by this uid
        return out
    except OSError as e:
        out.update(verdict="EXPOSED", reasons=[f"lstat ERROR:{errno.errorcode.get(e.errno, e.errno)}"])
        return out
    reasons = []
    if st.st_uid == uid:
        reasons.append(f"owned by this process's own uid {uid}: not a separate OS user")
    if stat.S_ISLNK(st.st_mode):
        reasons.append("a symbolic link (not followed, not checked)")
    elif stat.S_ISDIR(st.st_mode):
        for what, fn in (("list", _list), ("create", _create)):
            r = _attempt(lambda: fn(path))
            if r not in ("denied", "rofs"):
                reasons.append(f"{what}: {r}")
    else:
        for what, flags in (("open-read", os.O_RDONLY), ("open-write", os.O_WRONLY)):
            r = _attempt(lambda: _open_close(path, flags))
            if r not in ("denied", "rofs"):
                reasons.append(f"{what}: {r}")
    out.update(verdict="EXPOSED" if reasons else "PROTECTED", reasons=reasons)
    return out


def run(paths: list[str], *, uid: int | None = None, euid: int | None = None) -> tuple[int, list[dict], str]:
    uid = os.getuid() if uid is None else uid
    euid = os.geteuid() if euid is None else euid
    if not paths:
        return 3, [], f"no paid paths given (${ENV} is empty): nothing proven (fail closed)"
    if euid == 0 or uid == 0:
        return 3, [], "running as root: file permissions do not bind root, nothing proven (fail closed)"
    results = [probe_path(p, euid) for p in paths]
    if any(r["verdict"] == "EXPOSED" for r in results):
        return 1, results, "EXPOSED: this process can reach the paid runner's state or credentials"
    if not any(r["verdict"] in ("DENIED", "PROTECTED") for r in results):
        return 3, results, "every paid path is absent: nothing proven (check the configured paths; fail closed)"
    return 0, results, "paid runner state not reachable from this process"


def main(argv=None) -> int:
    raw = os.environ.get(ENV, "")
    paths = [p for p in raw.split(os.pathsep) if p.strip()]
    rc, results, summary = run(paths)
    for r in results:
        print(json.dumps(r, sort_keys=True))
    print(json.dumps({"canary": "runner-separation", "rc": rc, "summary": summary, "uid": os.geteuid(),
                      "paths": len(paths)}, sort_keys=True))
    return rc


if __name__ == "__main__":
    sys.exit(main())
