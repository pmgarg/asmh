"""Durable files of the human review ports on the runner (cold review CP21 P2-9, equivalent-defect search CP21).

The person's review is carried in and out of an unattended run through files in a review directory: the packet the
person reads, the signed decision they place beside it, the refusal they read when a decision is not taken, and the
refused or applied decisions moved aside for the audit trail. Both ports
(:mod:`asmh.evals.test_review_packet`, :mod:`asmh.evals.source_review`) write and move them with these helpers:

* :func:`write_text_atomic` / :func:`write_json_atomic`: a reader sees the old file or the whole new one, durably
  (unique temporary name per writer + fsync + rename + directory fsync); a crash mid-write keeps the old file.
* :func:`install_file`: the same for a file another program wrote to a temporary name (e.g. ``git archive -o``).
* :func:`move_aside`: a decision file moved aside under a durable unique name (UTC time to the microsecond and the
  digest of its bytes, plus a suffix checked against the disk), never a per-process counter, so a restarted process
  never overwrites a file an earlier one moved aside.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import same_json

DECISION_SETTLE_S = 5.0     # a decision file that is still not complete JSON this long after its last change: refused


_SEEN: dict[str, tuple[bytes, float]] = {}


def settling(path: Any, raw: bytes, mtime: float) -> bool:
    """Whether a decision file that is no complete JSON may still be being written: it changed within DECISION_SETTLE_S. A date after now
    (V-XE-05: a copy that keeps the date of a machine whose clock is ahead) says nothing about that: then the time counts since this
    process first saw these bytes."""
    age = time.time() - mtime
    if age >= 0:
        return age < DECISION_SETTLE_S
    seen = _SEEN.get(str(path))
    if seen is None or seen[0] != raw:
        _SEEN[str(path)] = seen = (raw, time.monotonic())
    return time.monotonic() - seen[1] < DECISION_SETTLE_S


_SAID: dict[str, str] = {}


def placed(path: Any, log: Callable[[str], None]) -> tuple[bytes, float] | None:
    """(bytes, date) of a file that a person puts here, or None: nothing there yet, or it is there and cannot be read (another account's
    file, a folder of that name). The second is said once to `log`, and the file is asked for again at the next round: it neither stops the
    trial nor looks like an answer that never came."""
    f = Path(path)
    try:
        raw, mtime = f.read_bytes(), f.stat().st_mtime
    except FileNotFoundError:
        _SAID.pop(str(f), None)
        return None
    except OSError as e:
        why = f"{f} is there but cannot be read ({type(e).__name__}): make it a file that the account of this process may read; until then it waits"
        if _SAID.get(str(f)) != why:
            _SAID[str(f)] = why
            log(why)
        return None
    _SAID.pop(str(f), None)
    return raw, mtime


def holds(path: Any, document: Mapping[str, Any]) -> bool:
    """Whether the file holds exactly this JSON document. One that is not there, cut off or not readable does not: it is written again."""
    try:
        return same_json(json.loads(Path(path).read_bytes().decode("utf-8")), json.loads(json.dumps(dict(document))))
    except (OSError, ValueError, RecursionError):
        return False


def _fsync_dir(d: Path) -> None:
    fd = os.open(d, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def temp_name(path: Any) -> Path:
    """A temporary name beside `path`, unique per writer (process id and random part): two processes writing the same
    file (e.g. two refusals of one review) never write into each other's temporary file."""
    path = Path(path)
    return path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp")


def install_file(tmp: Any, path: Any) -> None:
    """Make the complete file `tmp` (same directory) durable and rename it to `path` (the old `path`, if any, stays
    until then); the temporary file is removed when this fails."""
    tmp, path = Path(tmp), Path(path)
    try:
        fd = os.open(tmp, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    _fsync_dir(path.parent)


def write_text_atomic(path: Any, text: str, *, private: bool = False) -> None:
    """Write text so a reader sees the old file or the whole new one, durably (tmp + fsync + rename + dir fsync). ``private``: no other
    account can read it, from its first byte on."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = temp_name(path)
    try:
        with open(tmp, "w", encoding="utf-8", opener=(lambda p, flags: os.open(p, flags, 0o600)) if private else None) as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    _fsync_dir(path.parent)


def write_json_atomic(path: Any, data: Mapping[str, Any], *, private: bool = False) -> None:
    """Write JSON so a reader sees the old file or the whole new one, durably (:func:`write_text_atomic`)."""
    write_text_atomic(path, json.dumps(dict(data), indent=1, sort_keys=True) + "\n", private=private)


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")


def move_aside(f: Any, raw: bytes, kind: str) -> Path | None:
    """Move the decision file `f` aside as ``<name>.<kind>-<UTC µs>-<sha256(raw)[:16]>`` (a ``-<n>`` suffix when that
    name is already on disk), only while it still holds exactly the bytes `raw` that were judged, and make the move
    durable. Returns the new path, or None when the file was replaced or removed meanwhile (the new one is read at the
    next ask)."""
    f = Path(f)
    base = f"{f.name}.{kind}-{_stamp()}-{hashlib.sha256(raw).hexdigest()[:16]}"
    dest, i = f.with_name(base), 1
    while dest.exists():
        dest, i = f.with_name(f"{base}-{i}"), i + 1
    try:
        if f.read_bytes() != raw:
            return None
        os.rename(f, dest)
    except FileNotFoundError:
        return None
    _fsync_dir(f.parent)
    return dest


def refuse_aside(f: Any, raw: bytes, msg: str, refusal_file: Any) -> Path | None:
    """A refused decision: moved aside (:func:`move_aside`, kind ``refused``), the reason written durably beside it
    (``<moved name>.reason.txt``) and as the review's current refusal `refusal_file` (atomic: a crash never leaves a
    half-written or empty refusal in place of the last one). Returns where the decision went (None: it was replaced or
    removed meanwhile)."""
    dest = move_aside(f, raw, "refused")
    write_text_atomic(refusal_file, msg + "\n")
    if dest is not None:
        write_text_atomic(dest.with_name(dest.name + ".reason.txt"), msg + "\n")
    return dest


__all__ = ["DECISION_SETTLE_S", "install_file", "move_aside", "refuse_aside", "settling", "temp_name", "write_json_atomic",
           "write_text_atomic"]
