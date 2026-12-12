"""Backups and the restore drill (S1.13.4; NFR-PR-07; RPO/RTO targets from NFR-RE-01).

`backup_all` takes a consistent online copy (SQLite backup API) of every store: the state store with its
hash-chained event log, the evidence store and the protected data store. `restore_drill` restores the latest backup
into a CLEAN directory, then proves it usable: the event chain verifies, projections rebuilt from the restored log
equal the restored projections, the evidence and data stores open and their row counts match the backup manifest.
It measures RTO (wall time from start of restore to verified) and RPO (age of the newest committed event in the
backup relative to the live store's newest event at drill time, i.e. the data a restore from this backup would lose)
and compares both with the targets. A drill whose checks fail is FAIL regardless of timing. The monthly schedule
is a scheduler job (workstream A); continuous event-log shipping (RPO 0) is the core event log's (not here).
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import SqliteStateStore, ValidationError, rebuild


def _copy(src: Path, dest: Path) -> None:
    s = sqlite3.connect(os.fspath(src))
    d = sqlite3.connect(os.fspath(dest))
    with d:
        s.backup(d)
    s.close()
    d.close()


def _counts(path: Path) -> dict[str, int]:
    c = sqlite3.connect(os.fspath(path))
    try:
        names = [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        return {n: c.execute(f'SELECT COUNT(*) FROM "{n}"').fetchone()[0] for n in sorted(names)}
    finally:
        c.close()


def _newest_event_ts(state: SqliteStateStore) -> str | None:
    last = None
    for ev in state.iter_events():
        last = ev.envelope.get("ts") or last
    return last


def backup_all(stores: Mapping[str, str | os.PathLike], dest: str | os.PathLike, *,
               clock: Callable[[], float] = time.time) -> dict[str, Any]:
    """stores: {"state": <SqliteStateStore path>, "evidence": ..., "data": ...}; "state" is required."""
    if "state" not in stores:
        raise ValidationError("the state store (event log) is part of every backup")
    out = Path(dest)
    out.mkdir(parents=True, exist_ok=False)
    manifest = {"taken_at": clock(), "stores": {}}
    for name, src in sorted(stores.items()):
        target = out / f"{name}.db"
        _copy(Path(src), target)
        manifest["stores"][name] = {"file": target.name, "sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
                                    "counts": _counts(target)}
    st = SqliteStateStore(out / "state.db", verify_on_open=False)
    manifest["newest_event"] = _newest_event_ts(st)
    manifest["events"] = sum(1 for _ in st.iter_events())
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1, sort_keys=True))
    return manifest


def restore_drill(backup_dir: str | os.PathLike, clean_dir: str | os.PathLike, *, live_state: str | os.PathLike,
                  rpo_target_s: float, rto_target_s: float, clock: Callable[[], float] = time.time,
                  parse_ts: Callable[[str], float]) -> dict[str, Any]:
    b, clean = Path(backup_dir), Path(clean_dir)
    if clean.exists() and any(clean.iterdir()):
        raise ValidationError("restore target must be a clean (empty) directory")
    manifest = json.loads((b / "manifest.json").read_text())
    problems: list[str] = []
    t0 = time.monotonic()
    clean.mkdir(parents=True, exist_ok=True)
    for name, m in manifest["stores"].items():
        src = b / m["file"]
        if hashlib.sha256(src.read_bytes()).hexdigest() != m["sha256"]:
            problems.append(f"{name}: backup file digest differs from the manifest")
            continue
        shutil.copyfile(src, clean / m["file"])
        if _counts(clean / m["file"]) != m["counts"]:
            problems.append(f"{name}: restored row counts differ from the manifest")
    state = SqliteStateStore(clean / "state.db", verify_on_open=False)
    chain = state.verify_chain()
    if not chain.ok:
        problems.append(f"event chain does not verify: {[p for p in chain.problems][:3]}")
    with state.read() as u:
        before = u.projections.digest()
    if rebuild(state) != before:
        problems.append("projections rebuilt from the restored log differ from the restored projections")
    rto = time.monotonic() - t0
    live = SqliteStateStore(live_state, verify_on_open=False)
    newest_live, newest_backup = _newest_event_ts(live), manifest.get("newest_event")
    if newest_live is None:
        rpo = 0.0
    elif newest_backup is None:
        rpo = float("inf")
    else:
        rpo = max(0.0, parse_ts(newest_live) - parse_ts(newest_backup))
    lost_events = max(0, sum(1 for _ in live.iter_events()) - manifest["events"])
    verdict = "PASS" if not problems and rpo <= rpo_target_s and rto <= rto_target_s else "FAIL"
    return {"verdict": verdict, "problems": problems, "rto_s": round(rto, 3), "rto_target_s": rto_target_s,
            "rpo_s": rpo, "rpo_target_s": rpo_target_s, "events_restored": chain.events,
            "events_after_backup": lost_events, "drill_at": clock(), "backup_taken_at": manifest["taken_at"]}
