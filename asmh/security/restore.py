"""Backups and the restore drill (S1.13.4; NFR-PR-07; RPO/RTO targets from NFR-RE-01).

`backup_all` takes a consistent online copy (SQLite backup API) of every store: the state store with its
hash-chained event log, the evidence store and the protected data store, and of every file under the evidence and
artifact roots (`trees`, SEC-02: the per-project evidence stores are made while the plane runs). `restore_drill` restores the latest backup
into a CLEAN directory, then proves it usable: the event chain verifies, projections rebuilt from the restored log
equal the restored projections, the evidence and data stores open and their row counts match the backup manifest.
It measures RTO (wall time from start of restore to verified) and RPO (age of the newest committed event in the
backup relative to the live store's newest event at drill time, i.e. the data a restore from this backup would lose)
and compares both with the targets. A drill whose checks fail is FAIL regardless of timing. The monthly schedule
is a scheduler job (workstream A); continuous event-log shipping (RPO 0) is the core event log's (not here).

`BackupSchedule` is the job pair the control plane's maintenance jobs run once the plane's data protection is composed
(`ControlPlane.compose_data_protection(backups_root=...)`, cp22 Fpolicy-05; CP19-07): `backup()` (daily) takes a full
backup of the plane's stores into a new directory and records it (`record:backup`); `drill()` (monthly, or the
`ControlPlane.maintenance(restore=)` override) restores the newest recorded backup into a fresh clean
directory, records the report (`record:restore_drill`) and raises on FAIL, so the job shows FAILED and is retried.
No backup at all, or a newest backup older than the RPO target, is a FAIL: a drill never passes on nothing.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import SqliteStateStore, ValidationError, new_id, rebuild, thaw

BACKUP_RECORD = "backup"
DRILL_RECORD = "restore_drill"
ACTOR = {"id": "asmh-backup", "kind": "service"}
DAY_S = 86400.0


def _copy(src: Path, dest: Path) -> None:
    s = sqlite3.connect(os.fspath(src))
    d = sqlite3.connect(os.fspath(dest))
    with d:
        s.backup(d)
    s.close()
    d.close()


def _is_sqlite(path: Path) -> bool:
    with open(path, "rb") as f:
        return f.read(16) == b"SQLite format 3\0"


def _sync(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _tree_files(root: Path) -> list[Path]:
    """Every regular file below `root` (a SQLite journal belongs to its database: the online copy reads it), relative."""
    out = []
    for d, _subs, files in os.walk(root):
        for f in files:
            p = Path(d) / f
            if p.is_file() and not p.is_symlink() and not (f.endswith(("-wal", "-shm", "-journal"))
                                                           and p.with_name(f.rsplit("-", 1)[0]).is_file()):
                out.append(p.relative_to(root))
    return sorted(out)


def _copy_tree(root: Path, dest: Path) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for rel in _tree_files(root):
        src, target = root / rel, dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if db := _is_sqlite(src):
            _copy(src, target)
        else:
            shutil.copyfile(src, target)
        _sync(target)
        out[rel.as_posix()] = {"sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
                               **({"counts": _counts(target)} if db else {})}
    return out


def _lost(prior: Mapping[str, Any] | None, trees: Mapping[str, Mapping[str, Any]]) -> dict[str, dict[str, int]]:
    """SEC-02: what an earlier backup held and this one does not: the evidence and artifact stores only grow, so a file that is gone or
    a database with fewer rows is a loss. {tree: {file: the rows it had}}; carried from backup to backup until the file is back."""
    out: dict[str, dict[str, int]] = {}
    for name, files in ((prior or {}).get("trees") or {}).items():
        had = {rel: sum((m.get("counts") or {}).values()) for rel, m in files.items()}
        for rel, n in (((prior or {}).get("lost") or {}).get(name) or {}).items():
            had[rel] = max(n, had.get(rel, 0))
        now = {rel: sum((m.get("counts") or {}).values()) for rel, m in (trees.get(name) or {}).items()}
        gone = {rel: n for rel, n in had.items() if now.get(rel, -1) < n}
        if gone:
            out[name] = gone
    return out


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
               clock: Callable[[], float] = time.time, notes: Mapping[str, Any] | None = None,
               trees: Mapping[str, str | os.PathLike] | None = None,
               prior: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """stores: {"state": <SqliteStateStore path>, "evidence": ..., "data": ...}; "state" is required. `notes` are
    recorded in the manifest (e.g. where the data keys are backed up, cp22 Fpolicy-08). `trees` (SEC-02): directories
    copied file by file ({"evidence": root, "artifacts": root}); a root that does not exist holds no file. The state store is
    copied FIRST: evidence and artifacts are written before the state names them, so what it names is in the later copies.
    `prior`: the manifest of the backup before this one, for the files that are gone since (`lost`)."""
    if "state" not in stores:
        raise ValidationError("the state store (event log) is part of every backup")
    if set(trees or {}) & {*(f"{n}.db" for n in stores), "manifest.json"}:
        raise ValidationError("a backed-up directory is named like a store file")
    out = Path(dest)
    out.mkdir(parents=True, exist_ok=False)
    manifest = {"taken_at": clock(), "stores": {}}
    if notes:
        manifest["notes"] = dict(notes)
    for name, src in sorted(stores.items(), key=lambda s: (s[0] != "state", s[0])):
        target = out / f"{name}.db"
        _copy(Path(src), target)
        _sync(target)
        manifest["stores"][name] = {"file": target.name, "sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
                                    "counts": _counts(target)}
    manifest["trees"] = {name: _copy_tree(Path(root), out / name) for name, root in sorted((trees or {}).items())}
    manifest["lost"] = _lost(prior, manifest["trees"])
    st = SqliteStateStore(out / "state.db", verify_on_open=False)
    manifest["newest_event"] = _newest_event_ts(st)
    manifest["events"] = sum(1 for _ in st.iter_events())
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1, sort_keys=True))
    _sync(out / "manifest.json")
    return manifest


def restore_drill(backup_dir: str | os.PathLike, clean_dir: str | os.PathLike, *, live_state: str | os.PathLike,
                  rpo_target_s: float, rto_target_s: float, clock: Callable[[], float] = time.time,
                  parse_ts: Callable[[str], float],
                  verify_restored: Callable[[Path, Mapping[str, Any]], list[str]] | None = None,
                  restored_cipher: Callable[[Path, Mapping[str, Any]], Any] | None = None) -> dict[str, Any]:
    """`verify_restored(clean_dir, manifest)` (cp22 Fpolicy-08): store-specific proof that the restored copies are
    usable beyond their row counts (e.g. a sample of the restored protected records decrypts to its digest); its
    problems make the drill FAIL. `restored_cipher(clean_dir, manifest)` (cp23 B1): the per-project content cipher
    over a KMS RESTORED from its backup (never the live KMS); the restored state store's sealed events and
    projections are opened with it, so the projection rebuild proves every readable project's content decrypts."""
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
    for name, files in (manifest.get("trees") or {}).items():
        for rel, m in files.items():
            src, target = b / name / rel, clean / name / rel
            if not src.is_file() or hashlib.sha256(src.read_bytes()).hexdigest() != m["sha256"]:
                problems.append(f"{name}/{rel}: backup file is missing or its digest differs from the manifest")
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, target)
            if "counts" in m and _counts(target) != m["counts"]:
                problems.append(f"{name}/{rel}: restored row counts differ from the manifest")
    for name, files in (manifest.get("lost") or {}).items():
        problems.append(f"{name}: {len(files)} file(s) of an earlier backup are gone or hold fewer rows, e.g. {sorted(files)[0]}: "
                        f"lost from the live store; restore them from an earlier backup")
    state = SqliteStateStore(clean / "state.db", verify_on_open=False)
    chain = state.verify_chain()
    if not chain.ok:
        problems.append(f"event chain does not verify: {[p for p in chain.problems][:3]}")
    try:
        if restored_cipher is not None:
            state.content_cipher = restored_cipher(clean, manifest)
        with state.read() as u:
            before = u.projections.digest()
        if rebuild(state) != before:
            problems.append("projections rebuilt from the restored log differ from the restored projections")
    except Exception as e:  # noqa: BLE001 - content that does not open with the restored KMS: FAIL
        problems.append(f"restored state store content could not be opened and rebuilt: {e!r}"[:300])
    if verify_restored is not None:
        try:
            problems += list(verify_restored(clean, manifest))
        except Exception as e:  # noqa: BLE001 - a check that cannot run proves nothing: FAIL
            problems.append(f"restored stores could not be verified: {e!r}"[:300])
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
            "files_restored": {n: len(fs) for n, fs in (manifest.get("trees") or {}).items()},
            "events_after_backup": lost_events, "drill_at": clock(), "backup_taken_at": manifest["taken_at"]}


def _age(r: Mapping[str, Any]) -> tuple:
    """The order of recorded backups (two of one clock reading: by the events they hold, the earlier backup's record is one)."""
    return (r["taken_at"], r.get("events", 0))


def event_ts(s: str) -> float:
    """The state store's event timestamp (RFC 3339 UTC with milliseconds) in epoch seconds."""
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc).timestamp()


class DrillFailed(RuntimeError):
    """A restore drill that did not PASS (the job is recorded FAILED and retried)."""


class BackupSchedule:
    """The plane's backup and restore-drill jobs (NFR-PR-07). `engine` is the plane's TransitionEngine over the live
    SqliteStateStore; `stores` names the other stores' files (evidence, data); every backup and drill report is a
    record of `project_id` (the operations project the maintenance jobs run under)."""

    def __init__(self, engine: Any, project_id: str, *, stores: Mapping[str, str | os.PathLike],
                 backups_root: str | os.PathLike, drills_root: str | os.PathLike, rpo_target_s: float = DAY_S,
                 rto_target_s: float = 300.0, keep: int = 7, clock: Callable[[], float] = time.time,
                 verify_restored: Callable[[Path, Mapping[str, Any]], list[str]] | None = None,
                 notes: Mapping[str, Any] | None = None, kms_custody: Callable[[], str] | None = None,
                 restored_cipher: Callable[[Path, Mapping[str, Any]], Any] | None = None,
                 trees: Mapping[str, str | os.PathLike] | None = None):
        """`trees` (SEC-02): the directories backed up file by file (the evidence and artifact roots).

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
        self.trees = {k: os.fspath(v) for k, v in dict(trees or {}).items() if v is not None}
        self.backups_root, self.drills_root = Path(backups_root), Path(drills_root)
        self.rpo_target_s, self.rto_target_s, self.keep = rpo_target_s, rto_target_s, keep
        self.verify_restored, self.notes = verify_restored, dict(notes or {})
        self.kms_custody = kms_custody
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
        before = sorted((r for r in self._records(BACKUP_RECORD) if (self.backups_root / r["dir"] / "manifest.json").is_file()),
                        key=_age)
        prior = json.loads((self.backups_root / before[-1]["dir"] / "manifest.json").read_text()) if before else None
        manifest = backup_all(self.stores, dest, clock=lambda: now, notes=self.notes, trees=self.trees, prior=prior)
        digest = hashlib.sha256((dest / "manifest.json").read_bytes()).hexdigest()
        data = {"project_id": self.project_id, "dir": dest.name, "taken_at": now, "manifest_sha256": digest,
                "events": manifest["events"], "stores": sorted(manifest["stores"]),
                "files": {n: len(fs) for n, fs in manifest["trees"].items()},
                **({"lost": {n: sorted(fs)[:20] for n, fs in manifest["lost"].items()}} if manifest["lost"] else {})}
        if self.kms_custody is not None:
            data["kms_custody"] = self.kms_custody()          # after the data copy: every backed-up key is in it
        self._put(BACKUP_RECORD, data)
        recorded = sorted(self._records(BACKUP_RECORD), key=_age)
        # retention: the newest `keep` backups stay on disk; while something is lost (SEC-02) no older backup is deleted, one of
        # them holds it
        for old in [] if manifest["lost"] else recorded[:-self.keep]:
            shutil.rmtree(self.backups_root / old["dir"], ignore_errors=True)
        return data

    def drill(self) -> dict[str, Any]:
        now = self.clock()
        problems: list[str] = []
        report: dict[str, Any] = {}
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
            newest = max(live, key=_age)
            b = self.backups_root / newest["dir"]
            if hashlib.sha256((b / "manifest.json").read_bytes()).hexdigest() != newest["manifest_sha256"]:
                problems.append(f"{newest['dir']}: manifest differs from the recorded backup")
            else:
                clean = self.drills_root / f"drill-{int(now * 1000)}-{new_id('art')[-6:]}"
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
                try:
                    report = restore_drill(b, clean, live_state=self.stores["state"],
                                           rpo_target_s=self.rpo_target_s, rto_target_s=self.rto_target_s,
                                           clock=lambda: now, parse_ts=event_ts,
                                           verify_restored=verify, restored_cipher=opener)
                finally:
                    shutil.rmtree(clean, ignore_errors=True)    # the drill proves the restore; it keeps no copy
                problems += report["problems"]
                report["backup"] = newest["dir"]
                age = now - newest["taken_at"]
                report["backup_age_s"] = age
                if age > self.rpo_target_s:
                    problems.append(f"newest backup is {age:.0f} s old (RPO target {self.rpo_target_s:.0f} s)")
        verdict = "PASS" if not problems and report.get("verdict") == "PASS" else "FAIL"
        data = {"project_id": self.project_id, **report, "verdict": verdict, "problems": problems, "drill_at": now}
        if data.get("rpo_s") == float("inf"):
            data["rpo_s"] = None                                # no event in the backup: unmeasurable, never PASS
        self._put(DRILL_RECORD, data)
        if verdict != "PASS":
            raise DrillFailed(f"restore drill FAIL: {problems or [report.get('verdict')]}")
        return data
