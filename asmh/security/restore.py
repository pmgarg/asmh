"""Backups and the restore drill (S1.13.4; NFR-PR-07; RPO/RTO targets from NFR-RE-01).

`backup_all` takes a consistent online copy (SQLite backup API) of every store: the state store with its
hash-chained event log and the protected data store, then every file of the store TREES (SEC-02: the evidence stores,
one SQLite file per project, the artifact objects and the protected tests). The state is copied first: evidence and
artifacts are written before the state names them, so whatever the copied state names is in the trees copied after it.
Trees only grow, but for what was deleted at the end of its retention period, so another file that the previous backup held and
this one does not is LOST: recorded with the backup, and the drill FAILs on it. `restore_drill` restores the latest backup
into a CLEAN directory, then proves it usable: the event chain verifies, projections rebuilt from the restored log
equal the restored projections, the evidence and data stores open and their row counts match the backup manifest.
It measures RTO (wall time from start of restore to verified) and RPO, and compares both with the targets. The events
after the backup come from the continuous event-log shipping (SEC-07, asmh.security.event_shipping): the drill restores
them too, and the RPO is the age of the oldest committed event that is not shipped when the drill begins. The other
stores are as of the full backup: evidence recorded after it is named by the shipped events and has to be produced
again. A drill whose checks fail is FAIL regardless of timing. After a loss, `restore_backup` is the operator's restore
(tools/restore.md).

`BackupSchedule` is the job pair the control plane's maintenance jobs run once the plane's data protection is composed
(`ControlPlane.compose_data_protection(backups_root=...)`, cp22 Fpolicy-05; CP19-07): `backup()` (daily) takes a full
backup of the plane's stores into a new directory and records it (`record:backup`); `drill()` (monthly, or the
`ControlPlane.maintenance(restore=)` override) restores the newest recorded backup into a fresh clean
directory, records the report (`record:restore_drill`) and raises on FAIL, so the job shows FAILED and is retried.
No backup at all, or a newest backup older than `full_every_s`, is a FAIL: a drill never passes on nothing.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import quote

from asmh.core.api import PolicyDenied, SqliteStateStore, Unavailable, ValidationError, documents, listing, new_id, rebuild, thaw, workdirs
from asmh.security.event_shipping import COALESCE_S, EventShipper, LogDiverged, apply_shipped, shipped_path, stored_answers
from asmh.security.machine_clock import dated_ahead

BACKUP_RECORD = "backup"
DRILL_RECORD = "restore_drill"
IDLE_OF = "idle_of"           # in the notes of a copy the store itself does not record (BackupSchedule.copy_idle)
ACTOR = {"id": "asmh-backup", "kind": "service"}
DAY_S = 86400.0
RPO_TARGET_S = 5.0            # how long a committed event may exist only on the data volume (shipping takes a fraction of 1 s)


def copy_database(src: str | os.PathLike, dest: str | os.PathLike) -> None:
    """A consistent copy of a database that others may be writing."""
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


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _is_sqlite(path: Path) -> bool:
    """Asked through SQLite, never with a plain open: closing ANY descriptor of a file ends all POSIX locks this process has on
    it, so SQLite's own locks on a live database were lost, and another process then deleted its write-ahead log (V-SA-05)."""
    if path.stat().st_size < 512:                       # less than one page: no database
        return False
    c = sqlite3.connect(f"file:{quote(os.fspath(path.resolve()))}?mode=ro", uri=True)
    try:
        c.execute("PRAGMA schema_version").fetchone()
        return True
    except sqlite3.DatabaseError as e:
        if getattr(e, "sqlite_errorcode", None) == sqlite3.SQLITE_NOTADB:
            return False
        raise                                            # locked, unreadable: a problem of the backup, not "another file"
    finally:
        c.close()


def tree_files(root: str | os.PathLike) -> list[str]:
    """The store files under `root`, relative, sorted. A database's -wal, -shm and -journal files are part of the
    database (its online copy covers them), a hidden file is what a writer has not finished; a symbolic link is never followed."""
    base = Path(root)
    out = []
    for d, _dirs, names in os.walk(base, onerror=listing.unread):
        for n in names:
            p = Path(d) / n
            if p.is_file() and not p.is_symlink() and not _unfinished(n) and not n.endswith(("-wal", "-shm", "-journal")):
                out.append(p.relative_to(base).as_posix())
    return sorted(out)


def make_private(root: Path) -> None:
    """0700 and 0600 for `root` and everything in it: the stores refuse protected tests and keys that others can reach
    (V-RB-02). `root` itself comes first, so nobody else reads meanwhile."""
    os.chmod(root, 0o700)
    for d, dirs, names in os.walk(root, onerror=listing.unread):
        for n in (*dirs, *names):
            p = Path(d) / n
            if not p.is_symlink():
                os.chmod(p, 0o700 if n in dirs else 0o600)


def _unfinished(name: str) -> bool:
    """The temporary name under which a store writes a file before it is whole (asmh.thread.stores)."""
    return name.startswith(".") and name.endswith((".tmp", ".expired"))


# (the tree's name, the file, a time) -> whether the deletion of the file is recorded and was made since then
Gone = Callable[[str, Path, int], bool]


def _backup_tree(name: str, root: Path, target: Path, gone: Gone) -> dict[str, dict[str, Any]]:
    """All trials share the volume, so the job of another one can delete a file at the end of its retention period between the listing and
    the copy. Only a file whose deletion is recorded (`gone`) may be missing; for any other one the backup fails and names it."""
    files: dict[str, dict[str, Any]] = {}
    target.mkdir(mode=0o700, parents=True)
    began = target.stat().st_mtime_ns                    # the time as the file system writes it, before the listing
    for rel in tree_files(root):
        src, dest = root / rel, target / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        try:
            db = _is_sqlite(src)
            if db:
                copy_database(src, dest)
            else:
                shutil.copy2(src, dest)                  # with its time: the retention check reads it
        except (OSError, sqlite3.Error) as e:
            if os.path.lexists(src):
                raise
            if not gone(name, src, began):
                raise Unavailable(f"{name}/{rel} was there when the backup began and is gone, and no deletion of it is recorded") from e
            dest.unlink(missing_ok=True)
            continue
        files[rel] = {"sha256": _sha256(dest), **({"counts": _counts(dest)} if db else {})}
    return files


def _write_whole(path: Path, data: bytes) -> None:
    """V-XE-04: the whole file or none, also when the disk is full or the power goes."""
    tmp = path.with_name(f".{path.name}.tmp")
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _manifest(backup: Path) -> dict[str, Any] | None:
    """The manifest of a backup on the shared volume; None when it does not read (`BackupSchedule.damaged` names it)."""
    try:
        m = json.loads((backup / "manifest.json").read_text())
    except (OSError, ValueError):
        return None
    return m if isinstance(m, dict) and isinstance(m.get("stores"), dict) else None


def backup_all(stores: Mapping[str, str | os.PathLike], dest: str | os.PathLike, *,
               clock: Callable[[], float] = time.time, notes: Mapping[str, Any] | None = None,
               trees: Mapping[str, str | os.PathLike] | None = None, gone: Gone = lambda _tree, _file, _since: False) -> dict[str, Any]:
    """stores: {"state": <SqliteStateStore path>, "evidence": ..., "data": ...}; "state" is required. `notes` are
    recorded in the manifest (e.g. where the data keys are backed up, cp22 Fpolicy-08). trees: name -> a directory whose
    every file is copied (module doc); `gone`: see `_backup_tree`."""
    if "state" not in stores:
        raise ValidationError("the state store (event log) is part of every backup")
    out = Path(dest)
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    try:
        return _backup_into(out, stores, clock, notes, trees, gone)
    except BaseException:
        shutil.rmtree(out, ignore_errors=True)              # no manifest, so no backup, and nobody would ever remove it
        raise


def _backup_into(out: Path, stores: Mapping[str, str | os.PathLike], clock: Callable[[], float], notes: Mapping[str, Any] | None,
                 trees: Mapping[str, str | os.PathLike] | None, gone: Gone) -> dict[str, Any]:
    manifest = {"taken_at": clock(), "stores": {}}
    if notes:
        manifest["notes"] = dict(notes)
    for name, src in sorted(stores.items(), key=lambda kv: (kv[0] != "state", kv[0])):       # the state first (module doc)
        target = out / f"{name}.db"
        copy_database(Path(src), target)
        manifest["stores"][name] = {"file": target.name, "sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
                                    "counts": _counts(target)}
    manifest["trees"] = {name: _backup_tree(name, Path(root), out / "trees" / name, gone) for name, root in sorted(dict(trees or {}).items())}
    st = SqliteStateStore(out / "state.db", verify_on_open=False)
    manifest["newest_event"] = _newest_event_ts(st)
    manifest["events"] = sum(1 for _ in st.iter_events())
    make_private(out)
    _write_whole(out / "manifest.json", json.dumps(manifest, indent=1, sort_keys=True).encode())      # last: with it, it is a backup
    return manifest


def _restore_files(b: Path, clean: Path) -> tuple[dict[str, Any], list[str]]:
    """Copy a backup's stores and trees into the empty directory `clean`: (manifest, problems)."""
    if clean.exists() and any(clean.iterdir()):
        raise ValidationError("restore target must be a clean (empty) directory")
    manifest = documents.read(b / "manifest.json", "the backup's manifest")
    if not isinstance(manifest.get("stores"), dict):
        raise ValidationError(f"{b / 'manifest.json'} is no backup manifest: it names no stores")
    problems: list[str] = []
    clean.mkdir(parents=True, exist_ok=True)
    make_private(clean)
    for name, m in manifest["stores"].items():
        src = b / m["file"]
        if _sha256(src) != m["sha256"]:
            problems.append(f"{name}: backup file digest differs from the manifest")
            continue
        shutil.copyfile(src, clean / m["file"])
        if _counts(clean / m["file"]) != m["counts"]:
            problems.append(f"{name}: restored row counts differ from the manifest")
    for name, files in (manifest.get("trees") or {}).items():
        for rel, m in files.items():
            src, dest = b / "trees" / name / rel, clean / "trees" / name / rel
            if not src.is_file() or _sha256(src) != m["sha256"]:
                problems.append(f"{name}/{rel}: missing from the backup or its digest differs from the manifest")
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)
            if "counts" in m and _counts(dest) != m["counts"]:
                problems.append(f"{name}/{rel}: restored row counts differ from the manifest")
    make_private(clean)
    return manifest, problems


def _open_restored(clean: Path, opener: Callable[[Path, Mapping[str, Any]], Any] | None, manifest: Mapping[str, Any],
                   *, after_events: bool = False) -> tuple[SqliteStateStore, Any, list[str]]:
    """The restored state store: its chain verified and its projections rebuilt from the log with the restored keys.
    Without `after_events` the rebuilt projections must be the restored ones."""
    problems: list[str] = []
    state = SqliteStateStore(clean / "state.db", verify_on_open=False)
    chain = state.verify_chain()
    if not chain.ok:
        problems.append(f"event chain does not verify: {[p for p in chain.problems][:3]}")
    try:
        if opener is not None:
            state.content_cipher = opener(clean, manifest)
        with state.read() as u:
            before = u.projections.digest()
        if rebuild(state) != before and not after_events:
            problems.append("projections rebuilt from the restored log differ from the restored projections")
    except Exception as e:  # noqa: BLE001 - content that does not open with the restored KMS: FAIL
        problems.append(f"restored state store content could not be opened and rebuilt: {e!r}"[:300])
    return state, chain, problems


def restore_backup(backup_dir: str | os.PathLike, dest: str | os.PathLike, *, shipped: str | os.PathLike | None = None,
                   cipher: Callable[[Path, Mapping[str, Any]], Any] | None = None) -> dict[str, Any]:
    """The operator's restore (tools/data_protection_job.py restore; tools/restore.md): the backup into the empty directory
    `dest`, then every shipped event after it, the chain verified and the projections rebuilt. PolicyDenied when anything
    does not verify: `dest` is then kept for inspection and is no store to start from."""
    b, clean = Path(backup_dir), Path(dest)
    manifest, problems = _restore_files(b, clean)
    added = 0
    if not problems and shipped is not None:
        try:
            added = apply_shipped(clean / "state.db", shipped)
        except (LogDiverged, sqlite3.Error, OSError) as e:
            problems.append(f"the shipped events do not continue the backup: {e}"[:300])
    if not problems:
        state, chain, problems = _open_restored(clean, cipher, manifest, after_events=True)
        newest = _newest_event_ts(state)
        state.close()
    if problems:
        raise PolicyDenied(f"the restore of {b.name} does not verify: " + "; ".join(problems[:5]), issues=problems)
    return {"backup": b.name, "taken_at": manifest["taken_at"], "events": chain.events, "events_shipped": added,
            "newest_event": newest, "trees": {k: len(v) for k, v in (manifest.get("trees") or {}).items()}}


def restore_drill(backup_dir: str | os.PathLike, clean_dir: str | os.PathLike, *, live_state: str | os.PathLike,
                  rpo_target_s: float, rto_target_s: float, clock: Callable[[], float] = time.time,
                  parse_ts: Callable[[str], float],
                  verify_restored: Callable[[Path, Mapping[str, Any]], list[str]] | None = None,
                  restored_cipher: Callable[[Path, Mapping[str, Any]], Any] | None = None,
                  shipped: "Shipped | None" = None) -> dict[str, Any]:
    """`shipped` (SEC-07): the plane's event-log shipping: the events after the backup are restored from it, and the RPO is
    the age of the oldest committed event it does not hold now (without it: of what the backup alone does not hold).
    `verify_restored(clean_dir, manifest)` (cp22 Fpolicy-08): store-specific proof that the restored copies are
    usable beyond their row counts (e.g. a sample of the restored protected records decrypts to its digest); its
    problems make the drill FAIL. `restored_cipher(clean_dir, manifest)` (cp23 B1): the per-project content cipher
    over a KMS RESTORED from its backup (never the live KMS); the restored state store's sealed events and
    projections are opened with it, so the projection rebuild proves every readable project's content decrypts."""
    b, clean = Path(backup_dir), Path(clean_dir)
    t0 = time.monotonic()
    manifest, problems = _restore_files(b, clean)
    state, chain, more = _open_restored(clean, restored_cipher, manifest)
    problems += more
    from_backup = chain.events
    if verify_restored is not None:
        try:
            problems += list(verify_restored(clean, manifest))
        except Exception as e:  # noqa: BLE001 - a check that cannot run proves nothing: FAIL
            problems.append(f"restored stores could not be verified: {e!r}"[:300])
    shipped_events, unshipped, lag = 0, 0, 0.0
    if shipped is not None:
        answers = stored_answers(live_state)
        unshipped, lag = shipped.lag                         # as it was when the drill began: nothing is caught up for it
        try:
            if shipped.path is None or not Path(shipped.path).is_file():
                raise LogDiverged("no shipped event log")
            state.close()
            shipped_events = apply_shipped(clean / "state.db", shipped.path)
            state, chain, more = _open_restored(clean, shipped.cipher, manifest, after_events=True)
            problems += [f"with the shipped events: {p}" for p in more]
            lost = answers - stored_answers(clean / "state.db")
            if lost and not unshipped:                           # FR-11-2: one written just before the drill may still be on its way
                time.sleep(20 * COALESCE_S)
                lost -= stored_answers(shipped.path)
            if lost:
                problems.append(f"{len(lost)} of {len(answers)} stored answers (idempotency records) are neither in the backup nor shipped")
        except (LogDiverged, sqlite3.Error, OSError) as e:
            problems.append(f"the shipped events could not be restored: {e}"[:300])
    rto = time.monotonic() - t0
    live = SqliteStateStore(live_state, verify_on_open=False)
    newest_live, newest_backup = _newest_event_ts(live), manifest.get("newest_event")
    if shipped is not None:
        rpo = lag
    elif newest_live is None:
        rpo = 0.0
    elif newest_backup is None:
        rpo = float("inf")
    else:
        rpo = max(0.0, parse_ts(newest_live) - parse_ts(newest_backup))
    lost_events = max(0, sum(1 for _ in live.iter_events()) - manifest["events"])
    state.close()
    live.close()
    verdict = "PASS" if not problems and rpo <= rpo_target_s and rto <= rto_target_s else "FAIL"
    return {"verdict": verdict, "problems": problems, "rto_s": round(rto, 3), "rto_target_s": rto_target_s,
            "rpo_s": rpo, "rpo_target_s": rpo_target_s, "events_restored": from_backup,
            "events_after_backup": lost_events, "events_shipped": shipped_events, "events_unshipped": unshipped, "drill_at": clock(), "backup_taken_at": manifest["taken_at"]}


@dataclass(frozen=True)
class Shipped:
    """What a drill needs of the event-log shipping: the shipped file, (events, age of the oldest) not shipped, and the
    content cipher over the newest custodian keys (a project begun after the backup has its key only there)."""
    path: Path | None
    lag: tuple[int, float]
    cipher: Callable[[Path, Mapping[str, Any]], Any] | None = None


def event_ts(s: str) -> float:
    """The state store's event timestamp (RFC 3339 UTC with milliseconds) in epoch seconds."""
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc).timestamp()


def _lost(before: Mapping[str, Any] | None, root: Path, manifest: Mapping[str, Any],
          deleted: Callable[[str, Path], bool] = lambda _tree, _file: False) -> list[dict[str, Any]]:
    """The store files the previous backup held and this one does not, and the evidence databases that hold fewer rows
    now: {file, rows} (rows: how many the previous backup held; None for another file). `deleted(tree, the file in the previous
    backup)`: whether its deletion is recorded (SEC-01: its retention period ended); then it is not lost."""
    if before is None:
        return []
    old = (_manifest(root / before["dir"]) or {}).get("trees") or {}
    was = [{"file": f"{name}/{rel}", "rows": (m.get("counts") or {}).get("evidence")}
           for name, files in sorted(old.items()) for rel, m in sorted(files.items())]
    return [x for x in was if not _holds(manifest, x) and not _unfinished(x["file"].rsplit("/", 1)[-1])
            and not deleted(x["file"].split("/", 1)[0], root / before["dir"] / "trees" / x["file"])]


def _holds(manifest: Mapping[str, Any], want: Mapping[str, Any]) -> bool:
    name, rel = str(want["file"]).split("/", 1)
    m = (manifest.get("trees") or {}).get(name, {}).get(rel)
    return m is not None and (want["rows"] is None or (m.get("counts") or {}).get("evidence", 0) >= want["rows"])


def _still_lost(records: list[dict[str, Any]], newest: Path) -> list[str]:
    """What some backup found lost and the newest backup still does not hold (a file put back counts as found)."""
    m = documents.read(newest / "manifest.json", "the newest backup's manifest")
    return sorted({str(x["file"]) for r in records for x in r.get("lost") or () if not _holds(m, x)})


def _age_order(b: Mapping[str, Any]) -> tuple[int, float]:
    """Backups of ONE log, oldest first: by its length, which only grows. A trial's own clock and the maintenance job's differ."""
    return b["events"], b["taken_at"]


class DrillFailed(RuntimeError):
    """A restore drill that did not PASS (the job is recorded FAILED and retried)."""


class BackupSchedule:
    """The plane's backup and restore-drill jobs (NFR-PR-07). `engine` is the plane's TransitionEngine over the live
    SqliteStateStore; `stores` names the other stores' files (evidence, data); every backup and drill report is a
    record of `project_id` (the operations project the maintenance jobs run under)."""

    def __init__(self, engine: Any, project_id: str, *, stores: Mapping[str, str | os.PathLike],
                 backups_root: str | os.PathLike, drills_root: str | os.PathLike, rpo_target_s: float = RPO_TARGET_S,
                 rto_target_s: float = 300.0, keep: int = 7, clock: Callable[[], float] = time.time,
                 verify_restored: Callable[[Path, Mapping[str, Any]], list[str]] | None = None,
                 notes: Mapping[str, Any] | None = None, kms_custody: Callable[[], str] | None = None,
                 restored_cipher: Callable[[Path, Mapping[str, Any]], Any] | None = None,
                 trees: Mapping[str, str | os.PathLike] | None = None, full_every_s: float = DAY_S,
                 keep_keys: Callable[[Any], None] | None = None,
                 newest_cipher: Callable[[Path, Mapping[str, Any]], Any] | None = None,
                 deleted: Callable[[str, Path], bool] = lambda _tree, _file: False, gone: Gone = lambda _tree, _file, _since: False):
        """The plane's event log is shipped to `backups_root` from here on (SEC-07, asmh.security.event_shipping), so
        `rpo_target_s` is about the shipping and `full_every_s` about the age of the newest full backup. `keep_keys` and
        `newest_cipher`: a new project's key goes to the custodian before its events are shipped, and the drill opens
        them with the newest custodian copy.

        `deleted` (SEC-01): whether the plane's log records the deletion of a file an earlier backup held (`_lost`). `gone`: the same for a
        file that vanishes while a backup is made (`_backup_tree`).

        `trees` (SEC-02): the store directories whose every file is backed up (evidence, artifacts, protected tests).

        `kms_custody` (cp22d Fpolicy-05/08): takes the KMS key backup at the separate custodian target right after
        each data backup and returns its name, recorded with the backup (`kms_custody`); the drill then passes it to
        `verify_restored` in the manifest (`manifest["kms_custody"]`) so the restored data is decrypted with a KMS
        restored from the custodian, not with the live KMS. A backup recorded without it FAILs that drill."""
        path = getattr(engine.store, "path", None)
        if not isinstance(engine.store, SqliteStateStore) or not path:
            raise ValidationError("backups need the plane's durable SqliteStateStore")
        if "state" in stores:
            raise ValidationError("the state store is the engine's own; name only the other stores")
        if keep < 1:
            raise ValidationError("keep at least one backup")
        self.engine, self.project_id, self.clock = engine, project_id, clock
        self.stores = {"state": path, **{k: os.fspath(v) for k, v in stores.items()}}
        self.backups_root, self.drills_root = Path(backups_root), Path(drills_root)
        self.rpo_target_s, self.rto_target_s, self.keep = rpo_target_s, rto_target_s, keep
        self.verify_restored, self.notes = verify_restored, dict(notes or {})
        self.kms_custody, self.deleted, self.gone = kms_custody, deleted, gone
        self.trees = {k: os.fspath(v) for k, v in dict(trees or {}).items()}
        self.full_every_s, self.newest_cipher = full_every_s, newest_cipher or restored_cipher
        self.shipper = EventShipper(engine.store, backups_root, keep_keys=keep_keys)
        self.restored_cipher = restored_cipher          # cp23 B1: open the restored state store's sealed content

    def _put(self, record: str, data: Mapping[str, Any]) -> str:
        rid = new_id("art")
        self.engine.put_record(record, rid, dict(data), project_id=self.project_id, actor=dict(ACTOR),
                               idempotency_key=rid)
        return rid

    def _records(self, record: str) -> list[dict[str, Any]]:
        with self.engine.store.read() as u:
            return [thaw(p.data) for p in u.projections.list(f"record:{record}")
                    if p.data.get("project_id") == self.project_id]

    def backup(self) -> dict[str, Any]:
        now = self.clock()
        dest = self.backups_root / f"backup-{int(now * 1000)}-{new_id('art')[-6:]}"
        self.backups_root.mkdir(parents=True, exist_ok=True)
        before = self._newest(readable=True)
        manifest = backup_all(self.stores, dest, clock=lambda: now, notes=self.notes, trees=self.trees, gone=self.gone)
        digest = hashlib.sha256((dest / "manifest.json").read_bytes()).hexdigest()
        data = {"project_id": self.project_id, "dir": dest.name, "taken_at": now, "manifest_sha256": digest,
                "events": manifest["events"], "stores": sorted(manifest["stores"]),
                "files": {name: len(files) for name, files in manifest["trees"].items()}}
        lost = _lost(before, self.backups_root, manifest, self.deleted)
        if lost:                                                  # never silently: the next drill FAILs on it
            data["lost"], data["lost_count"] = lost[:200], len(lost)
        if self.kms_custody is not None:
            data["kms_custody"] = self.kms_custody()          # after the data copy: every backed-up key is in it
        self._put(BACKUP_RECORD, data)
        recorded = sorted(self._records(BACKUP_RECORD), key=_age_order)
        for old in recorded[:-self.keep]:                     # retention: the newest `keep` backups stay on disk
            shutil.rmtree(self.backups_root / old["dir"], ignore_errors=True)
        for old in self._idle_copies():                       # this backup holds what they do
            shutil.rmtree(old, ignore_errors=True)
        return data

    def copy_idle(self) -> bool:
        """V-SA-02: a full copy of a store whose trial may still be resumed. Nothing is written to that store: an event of a
        maintenance process would move the resumed trial's clock. The copy is known by its own manifest (`notes.idle_of`: the
        log). Nobody writes to the store meanwhile, so one copy per wait is enough. False: there is one already."""
        log_ = shipped_path(self.backups_root, self.stores["state"])
        if log_ is None:
            return False
        copies = self._idle_copies()
        with self.engine.store.read() as u:
            last = u.events.last_seq()
        if any((_manifest(d) or {}).get("notes", {}).get("last_event") == last for d in copies):
            return False
        now = self.clock()
        self.backups_root.mkdir(parents=True, exist_ok=True)
        backup_all(self.stores, self.backups_root / f"backup-{int(now * 1000)}-{new_id('art')[-6:]}", clock=lambda: now,
                   notes={**self.notes, IDLE_OF: log_.stem, "last_event": last}, trees=self.trees, gone=self.gone)
        if self.kms_custody is not None:
            self.kms_custody()
        for old in copies:
            shutil.rmtree(old, ignore_errors=True)
        return True

    def _idle_copies(self) -> list[Path]:
        log_ = shipped_path(self.backups_root, self.stores["state"])
        return [b for b in self._backups() if log_ is not None and ((_manifest(b) or {}).get("notes") or {}).get(IDLE_OF) == log_.stem]

    def _backups(self) -> list[Path]:
        """Every finished backup on the volume, of every trial."""
        return [m.parent for m in listing.entries(self.backups_root, "backup-*", "manifest.json")]

    def damaged(self) -> list[str]:
        """V-XE-04: the backups whose manifest does not read, of whichever trial. They are left out everywhere and stop nothing."""
        return [b.name for b in self._backups() if _manifest(b) is None and (b / "manifest.json").exists()]      # else it was rotated away

    def _newest(self, *, readable: bool = False) -> dict[str, Any] | None:
        rows = [r for r in self._records(BACKUP_RECORD) if (self.backups_root / r["dir"] / "manifest.json").is_file()
                and (not readable or _manifest(self.backups_root / r["dir"]) is not None)]
        return max(rows, key=_age_order) if rows else None

    def _lag(self) -> tuple[int, float]:
        """What the shipping has not copied now, after the pass that is under way (a commit is shipped within a fraction
        of a second, on another thread)."""
        for _ in range(20):
            n, age = self.shipper.lag()
            if n == 0 or self.shipper.problem is not None:
                break
            time.sleep(0.1)
        return n, age

    def shipping_problems(self) -> list[str]:
        """Why a loss now would cost more than the RPO target (the plane's data-protection check)."""
        n, age = self._lag()
        if self.shipper.problem is not None and n:
            return [f"event-log shipping fails, {n} events exist only on the data volume: {self.shipper.problem}"]
        return [f"{n} events are not shipped, the oldest for {age:.0f} s"] if n and age > self.rpo_target_s else []

    def drill(self) -> dict[str, Any]:
        now = self.clock()
        problems: list[str] = []
        report: dict[str, Any] = {}
        lag = self._lag()
        try:
            live = [r for r in self._records(BACKUP_RECORD) if (self.backups_root / r["dir"]).is_dir()]
        except Exception as e:  # noqa: BLE001 - cp23 B1: the plane's own sealed records do not open (key lost)
            live = []
            problems.append(f"the KMS cannot decrypt the plane's backup records: {e}"[:300])
        if problems:
            pass
        elif not live:
            problems.append("no recorded backup on disk to restore")
        else:
            newest = max(live, key=_age_order)
            b = self.backups_root / newest["dir"]
            if hashlib.sha256((b / "manifest.json").read_bytes()).hexdigest() != newest["manifest_sha256"]:
                problems.append(f"{newest['dir']}: manifest differs from the recorded backup")
            else:
                verify, opener = self.verify_restored, self.restored_cipher
                if self.kms_custody is not None:
                    custody_name = newest.get("kms_custody")
                    if not custody_name:
                        problems.append(f"{newest['dir']}: no KMS custodian backup was taken with this backup")
                    inner = self.verify_restored

                    def verify(clean_dir: Path, m: Mapping[str, Any]) -> list[str]:
                        return list(inner(clean_dir, {**m, "kms_custody": custody_name})) if inner else []
                    outer = self.restored_cipher
                    if outer is not None:
                        def opener(clean_dir: Path, m: Mapping[str, Any]) -> Any:
                            return outer(clean_dir, {**m, "kms_custody": custody_name})
                self.drills_root.mkdir(mode=0o700, parents=True, exist_ok=True)
                with workdirs.held_after_sweep("drill", dir=self.drills_root) as clean:      # proves the restore; no copy is kept
                    report = restore_drill(b, clean, live_state=self.stores["state"],
                                           rpo_target_s=self.rpo_target_s, rto_target_s=self.rto_target_s,
                                           clock=lambda: now, parse_ts=event_ts,
                                           verify_restored=verify, restored_cipher=opener,
                                           shipped=Shipped(self.shipper.path(), lag, self.newest_cipher))
                problems += report["problems"]
                report["backup"] = newest["dir"]
                gone = _still_lost(self._records(BACKUP_RECORD), b)
                if gone:
                    problems.append(f"{len(gone)} store files that an earlier backup held are gone, or lost rows, and the "
                                    f"newest backup does not hold them: {', '.join(gone[:5])}")
                age = now - newest["taken_at"]
                report["backup_age_s"] = age
                if dated_ahead(newest["taken_at"], now):
                    problems.append(f"newest full backup is dated {-age:.0f} s from now, so its age is not known: the clock was ahead; the "
                                    "next full backup puts it right")
                if age > self.full_every_s:
                    problems.append(f"newest full backup is {age:.0f} s old (one is due every {self.full_every_s:.0f} s)")
        verdict = "PASS" if not problems and report.get("verdict") == "PASS" else "FAIL"
        data = {"project_id": self.project_id, **report, "verdict": verdict, "problems": problems, "drill_at": now}
        if data.get("rpo_s") == float("inf"):
            data["rpo_s"] = None                                # no event in the backup: unmeasurable, never PASS
        self._put(DRILL_RECORD, data)
        if verdict != "PASS":
            raise DrillFailed(f"restore drill FAIL: {problems or [report.get('verdict')]}")
        return data
