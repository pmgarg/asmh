"""Data lifecycle: data-class tags, encryption at rest with per-project keys, retention with proofs of deletion,
legal holds and crypto-shredding (S1.13.1 NFR-PR-01/02/04, S1.13.2 NFR-PR-03; LLD C19.4).

* `Kms` (the Z2 key service, local file-backed in phase 1): one key-encryption key per project; one data key per
  record, stored ONLY wrapped (AES key wrap) in the KMS's own table, never next to the data, so data backups hold
  ciphertext without keys. Destroying a record's data key crypto-shreds it everywhere, backups included; the KMS's
  own backups rotate within `backup_window_s` (after which no copy of a destroyed key exists).
* `ProtectedStore`: every write carries a K5 data-class tag (SECRET is refused: secrets live in the vault only);
  content is AES-256-GCM encrypted with the record's data key (record id, project and class bound as associated
  data); a sha256 digest of the plaintext and the metadata are kept. Reads are project-scoped.
* Retention: a period per (project, data class) with defaults per class; `retention_job(now)` and `delete(...)`
  reconcile with legal holds (held records are retained and the conflict is logged) and with audit retention
  (EVIDENCE_AUDIT keeps digest and metadata, its content is crypto-shredded); every run writes a deletion proof signed
  by `asmh-lifecycle-manager` (predicate urn:asmh:predicate:deletion-proof:v1 of the trust policy).
* `tls13_server_context` / `probe_tls` (NFR-PR-04 in transit): service ports accept TLS 1.3 only.
"""
from __future__ import annotations

import hashlib
import json
import os
import socket
import sqlite3
import ssl
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap, aes_key_unwrap, aes_key_wrap

from asmh.core.api import NotFound, PolicyDenied, ValidationError, canonical_json, new_id
from asmh.security.dsse import IN_TOTO_PAYLOAD_TYPE

DATA_CLASSES = ("SOURCE_CODE", "SPEC", "PROMPT_TRACE", "PROJECT_MEMORY", "TEST_DATA", "SECRET", "CUSTOMER_DATA",
                "EVIDENCE_AUDIT")
DEFAULT_RETENTION_DAYS = {"SOURCE_CODE": 3650, "SPEC": 3650, "PROMPT_TRACE": 90, "PROJECT_MEMORY": 730,
                          "TEST_DATA": 365, "CUSTOMER_DATA": 30, "EVIDENCE_AUDIT": 2555}   # TBC per project
AUDIT_RETAINED = frozenset({"EVIDENCE_AUDIT"})
DELETION_PREDICATE = "urn:asmh:predicate:deletion-proof:v1"
LIFECYCLE = "asmh-lifecycle-manager"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"


def _db(path: str | os.PathLike, *, secure_delete: bool = False) -> sqlite3.Connection:
    c = sqlite3.connect(os.fspath(path), isolation_level=None, check_same_thread=False)
    if secure_delete:
        # cp22 Fpolicy-04 (a): deleted content is overwritten with zeros in the database file (no destroyed key
        # left in a free page or cell), and the file is not in WAL mode, so no old page image of a destroyed key
        # survives in a write-ahead log beside it (see Kms.destroy)
        c.execute("PRAGMA secure_delete=ON")
        if c.execute("PRAGMA secure_delete").fetchone()[0] != 1:
            raise PolicyDenied("this SQLite build cannot overwrite deleted content: crypto-shredding refused")
        c.execute("PRAGMA journal_mode=DELETE")
    else:
        c.execute("PRAGMA journal_mode=WAL")
    return c


class Kms:
    """Per-project KEKs and wrapped per-record data keys. Phase 1: a local SQLite file owned by the KMS service user
    (0600); production: an external KMS with the same operations."""

    def __init__(self, path: str | os.PathLike, *, clock: Callable[[], float] = time.time,
                 backup_window_s: float = 7 * 86400):
        self.path, self.clock, self.backup_window_s = Path(path), clock, backup_window_s
        self.custody: "KmsCustody | None" = None         # cp22d Fpolicy-05/08: the separate custodian backup target
        new = not self.path.exists()
        if not new:
            _leave_wal(self.path)                          # a KMS file from before cp22: fold its WAL in first
        self._c = _db(self.path, secure_delete=True)
        if new:
            os.chmod(self.path, 0o600)
        self._lock = threading.Lock()
        self._c.executescript("""
            CREATE TABLE IF NOT EXISTS kek (project TEXT PRIMARY KEY, key BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS dek (record TEXT PRIMARY KEY, project TEXT NOT NULL, wrapped BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS backups (taken_at REAL NOT NULL, snapshot BLOB NOT NULL);""")

    def _kek(self, project: str) -> bytes:
        row = self._c.execute("SELECT key FROM kek WHERE project=?", (project,)).fetchone()
        if row:
            return row[0]
        k = AESGCM.generate_key(256)
        self._c.execute("INSERT INTO kek VALUES (?, ?)", (project, k))
        return k

    def new_data_key(self, project: str, record: str) -> bytes:
        with self._lock:
            dek = AESGCM.generate_key(256)
            self._c.execute("INSERT INTO dek VALUES (?, ?, ?)", (record, project, aes_key_wrap(self._kek(project), dek)))
            return dek

    def data_key(self, project: str, record: str) -> bytes | None:
        with self._lock:
            row = self._c.execute("SELECT project, wrapped FROM dek WHERE record=?", (record,)).fetchone()
            if row is None:
                return None
            if row[0] != project:
                raise PolicyDenied("data key belongs to another project")
            try:
                return aes_key_unwrap(self._kek(project), row[1])
            except InvalidUnwrap as e:
                raise PolicyDenied("data key does not unwrap with the project key") from e

    def destroy(self, record: str) -> bool:
        """Crypto-shred `record`: its wrapped data key is deleted and its bytes overwritten in the file (secure_delete,
        no write-ahead log). Idempotent: True when no key for `record` remains afterwards."""
        with self._lock:
            self._c.execute("DELETE FROM dek WHERE record=?", (record,))
            return self._c.execute("SELECT 1 FROM dek WHERE record=?", (record,)).fetchone() is None

    def project_keys_distinct(self) -> bool:
        keys = [r[0] for r in self._c.execute("SELECT key FROM kek")]
        return len(keys) == len(set(keys))

    def backup(self) -> None:
        """The KMS's own backup of its wrapped-key table (kept only for backup_window_s)."""
        with self._lock:
            snap = json.dumps([[r, p, w.hex()] for r, p, w in self._c.execute("SELECT * FROM dek")]).encode()
            self._c.execute("INSERT INTO backups VALUES (?, ?)", (self.clock(), snap))

    def rotate_backups(self) -> int:
        """Drop the KMS's own snapshots older than backup_window_s, and the custodian's backups too (cp22d): after the
        window no copy of a destroyed data key exists anywhere, so crypto-shredding reaches every backup."""
        with self._lock:
            n = self._c.execute("DELETE FROM backups WHERE taken_at < ?",
                                (self.clock() - self.backup_window_s,)).rowcount
        if self.custody is not None:
            n += self.custody.rotate(self.backup_window_s)
        return n

    def export_state(self) -> dict[str, Any]:
        """Every project key and wrapped data key (for the custodian's encrypted backup only)."""
        with self._lock:
            return {"kek": [[p, k.hex()] for p, k in self._c.execute("SELECT project, key FROM kek ORDER BY project")],
                    "dek": [[r, p, w.hex()] for r, p, w in
                            self._c.execute("SELECT record, project, wrapped FROM dek ORDER BY record")]}

    def import_state(self, state: Mapping[str, Any]) -> None:
        with self._lock:
            if self._c.execute("SELECT 1 FROM kek").fetchone() or self._c.execute("SELECT 1 FROM dek").fetchone():
                raise PolicyDenied("a KMS is restored only into an empty key store")
            self._c.executemany("INSERT INTO kek VALUES (?, ?)", [(p, bytes.fromhex(k)) for p, k in state["kek"]])
            self._c.executemany("INSERT INTO dek VALUES (?, ?, ?)",
                                [(r, p, bytes.fromhex(w)) for r, p, w in state["dek"]])

    def backups_containing(self, record: str) -> int:
        return sum(1 for (snap,) in self._c.execute("SELECT snapshot FROM backups")
                   if any(e[0] == record for e in json.loads(snap)))


CUSTODY_AAD = b"asmh-kms-custody-v1"


class KmsCustody:
    """cp22d Fpolicy-05/Fpolicy-08 (owner decision 2026-12-18): the KMS's key backup at a SEPARATE custodian target.
    `export(kms)` writes every project key and wrapped data key, AES-256-GCM encrypted with the CUSTODIAN's own key
    (never a KMS key, never stored beside the data, the data backups or the KMS), to `root` (0700, files 0600);
    `restore(name, dest)` rebuilds a KMS from one backup into a new file (recovery from a lost KMS, and the restore
    drill's proof that a data backup decrypts without the live KMS); `rotate(window_s)` deletes custodian backups
    older than the KMS backup window, so a crypto-shredded data key is gone from every custodian copy within it."""

    def __init__(self, root: str | os.PathLike, key: bytes, *, clock: Callable[[], float] = time.time):
        if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
            raise ValidationError("the KMS custodian key is a 32-byte AES-256 key")
        self.root, self._key, self.clock = Path(root), bytes(key), clock
        self.root.mkdir(parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)

    def export(self, kms: "Kms") -> str:
        now = self.clock()
        body = canonical_json({"taken_at": now, **kms.export_state()})
        nonce = os.urandom(12)
        name = f"kms-custody-{int(now * 1000):015d}-{new_id('art')[-6:]}.bin"
        fd = os.open(self.root / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(nonce + AESGCM(self._key).encrypt(nonce, body, CUSTODY_AAD))
            f.flush()
            os.fsync(f.fileno())
        return name

    def _open(self, name: str) -> dict[str, Any]:
        if not name or "/" in name or not name.startswith("kms-custody-"):
            raise ValidationError(f"not a KMS custodian backup name: {name!r}")
        raw = (self.root / name).read_bytes()
        try:
            return json.loads(AESGCM(self._key).decrypt(raw[:12], raw[12:], CUSTODY_AAD))
        except Exception as e:  # noqa: BLE001 - wrong key or tampered backup: refuse
            raise PolicyDenied(f"KMS custodian backup {name} does not decrypt with the custodian key") from e

    def backups(self) -> list[str]:
        return sorted(p.name for p in self.root.glob("kms-custody-*.bin"))

    def restore(self, name: str, dest: str | os.PathLike) -> "Kms":
        if Path(dest).exists():
            raise ValidationError("a KMS is restored into a new file only")
        kms = Kms(dest, clock=self.clock)
        kms.import_state(self._open(name))
        return kms

    def rotate(self, window_s: float) -> int:
        n, cutoff = 0, self.clock() - window_s
        for name in self.backups():
            if self._open(name)["taken_at"] < cutoff:
                (self.root / name).unlink()
                n += 1
        return n

    def backups_containing(self, record: str) -> int:
        return sum(1 for name in self.backups() if any(e[0] == record for e in self._open(name)["dek"]))


@dataclass(frozen=True)
class StoredRecord:
    record_id: str
    project_id: str
    data_class: str
    content_digest: str
    status: str                        # ACTIVE | DELETED | SHREDDED
    created_at: float
    retain_until: float


class ProtectedStore:
    def __init__(self, path: str | os.PathLike, kms: Kms, *, clock: Callable[[], float] = time.time,
                 retention_days: Mapping[tuple[str, str], int] | None = None,
                 log: Callable[[Mapping[str, Any]], None] = lambda e: None):
        self.path, self.kms, self.clock, self.log = Path(path), kms, clock, log
        self.retention = dict(retention_days or {})
        self._c = _db(self.path)
        self._c.executescript("""
            CREATE TABLE IF NOT EXISTS rec (id TEXT PRIMARY KEY, project TEXT NOT NULL, class TEXT NOT NULL,
                nonce BLOB, ct BLOB, digest TEXT NOT NULL, status TEXT NOT NULL, created REAL NOT NULL,
                retain_until REAL NOT NULL, meta TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS hold (project TEXT NOT NULL, scope TEXT NOT NULL, by TEXT NOT NULL,
                reason TEXT NOT NULL, PRIMARY KEY (project, scope));
            CREATE TABLE IF NOT EXISTS proof (id TEXT PRIMARY KEY, project TEXT NOT NULL, envelope TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS proof_body (id TEXT PRIMARY KEY, body TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS pending (id TEXT PRIMARY KEY, project TEXT NOT NULL, reason TEXT NOT NULL,
                at REAL NOT NULL, records TEXT NOT NULL);""")

    def _days(self, project: str, data_class: str) -> int:
        return int(self.retention.get((project, data_class), DEFAULT_RETENTION_DAYS[data_class]))

    @staticmethod
    def _aad(record: str, project: str, data_class: str) -> bytes:
        return canonical_json({"record": record, "project": project, "class": data_class})

    def write(self, project_id: str, data_class: Any, content: bytes, *, meta: Mapping[str, Any] | None = None) -> str:
        if data_class not in DATA_CLASSES:
            raise ValidationError(f"write refused: data-class tag {data_class!r} is not a K5 data class (NFR-PR-01)")
        if data_class == "SECRET":
            raise PolicyDenied("SECRET is stored only in the vault, never in a project store")
        if not isinstance(content, (bytes, bytearray)):
            raise ValidationError("content must be bytes")
        rid = new_id("art")
        dek = self.kms.new_data_key(project_id, rid)
        nonce = os.urandom(12)
        ct = AESGCM(dek).encrypt(nonce, bytes(content), self._aad(rid, project_id, data_class))
        now = self.clock()
        self._c.execute("INSERT INTO rec VALUES (?,?,?,?,?,?,?,?,?,?)",
                        (rid, project_id, data_class, nonce, ct, "sha256:" + hashlib.sha256(content).hexdigest(),
                         "ACTIVE", now, now + self._days(project_id, data_class) * 86400,
                         json.dumps(dict(meta or {}), sort_keys=True)))
        return rid

    def get(self, record_id: str) -> StoredRecord:
        r = self._c.execute("SELECT id, project, class, digest, status, created, retain_until FROM rec WHERE id=?",
                            (record_id,)).fetchone()
        if r is None:
            raise NotFound(f"no record {record_id}")
        return StoredRecord(*r)

    def read(self, project_id: str, record_id: str) -> bytes:
        r = self._c.execute("SELECT project, class, nonce, ct, status FROM rec WHERE id=?", (record_id,)).fetchone()
        if r is None or r[0] != project_id:
            raise NotFound(f"no record {record_id} in this project")   # cross-project ids are not even confirmed
        if r[4] != "ACTIVE" or r[3] is None:
            raise NotFound(f"record {record_id} was deleted")
        dek = self.kms.data_key(project_id, record_id)
        if dek is None:
            raise NotFound(f"record {record_id} was crypto-shredded")
        return AESGCM(dek).decrypt(r[2], r[3], self._aad(record_id, project_id, r[1]))

    # ---- holds and deletion -------------------------------------------------------------------------------
    def place_hold(self, project_id: str, scope: str, *, by: Mapping[str, str], reason: str) -> None:
        """scope: a record id or `class:<DATA_CLASS>`. Legal holds are human decisions."""
        if by.get("kind") != "human":
            raise PolicyDenied("legal holds are placed by a human")
        self._c.execute("INSERT OR REPLACE INTO hold VALUES (?,?,?,?)", (project_id, scope, by["id"], reason))

    def release_hold(self, project_id: str, scope: str, *, by: Mapping[str, str]) -> None:
        if by.get("kind") != "human":
            raise PolicyDenied("legal holds are released by a human")
        self._c.execute("DELETE FROM hold WHERE project=? AND scope=?", (project_id, scope))

    def _held(self, project: str, record: str, data_class: str) -> bool:
        return self._c.execute("SELECT 1 FROM hold WHERE project=? AND scope IN (?, ?)",
                               (project, record, f"class:{data_class}")).fetchone() is not None

    def delete(self, project_id: str, record_ids: Iterable[str], *, reason: str, signer: Any) -> dict[str, Any]:
        """Delete (or, for audit-retained classes, crypto-shred) the records and return the signed proof.

        cp22 Fpolicy-04 (b): a durable PENDING deletion intent (proof id, project, reason, record ids) is written
        BEFORE any key is destroyed or row changed, and removed in the transaction that stores the signed proof. A
        signer failure or a crash in between leaves the intent, and `complete_pending` (run first by every
        `retention_job`) finishes it: no record is ever deleted without its proof being produced eventually."""
        ids = list(dict.fromkeys(record_ids))
        proof_id = new_id("evd")
        self._c.execute("INSERT INTO pending VALUES (?,?,?,?,?)",
                        (proof_id, project_id, reason, self.clock(), json.dumps(ids)))
        return self._complete(proof_id, project_id, reason, ids, signer)

    def _apply(self, project_id: str, rid: str, reason: str, done: Mapping[str, str]) -> dict[str, Any]:
        r = self._c.execute("SELECT class, digest, status FROM rec WHERE id=? AND project=?",
                            (rid, project_id)).fetchone()
        if r is None:
            return {"record": rid, "outcome": "NOT_FOUND"}
        cls, digest, status = r
        if status != "ACTIVE":
            if rid in done:                    # this intent already deleted it before an interruption
                self.kms.destroy(rid)          # idempotent: the key is gone either way
                return {"record": rid, "digest": digest, "outcome": done[rid]}
            return {"record": rid, "digest": digest, "outcome": status}
        if self._held(project_id, rid, cls):
            self.log({"event": "deletion.conflict", "project_id": project_id, "record": rid,
                      "reason": "legal hold", "request": reason})
            return {"record": rid, "digest": digest, "outcome": "RETAINED_LEGAL_HOLD"}
        if not self.kms.destroy(rid):                                # crypto-shred: no key anywhere live
            raise PolicyDenied(f"the data key of {rid} could not be destroyed")
        if cls in AUDIT_RETAINED:
            self._c.execute("UPDATE rec SET ct=NULL, nonce=NULL, status='SHREDDED' WHERE id=?", (rid,))
            return {"record": rid, "digest": digest, "outcome": "SHREDDED_DIGEST_RETAINED"}
        self._c.execute("UPDATE rec SET ct=NULL, nonce=NULL, meta='{}', status='DELETED' WHERE id=?", (rid,))
        return {"record": rid, "digest": digest, "outcome": "DELETED"}

    def _complete(self, proof_id: str, project_id: str, reason: str, ids: list[str], signer: Any) -> dict[str, Any]:
        row = self._c.execute("SELECT records FROM pending WHERE id=?", (proof_id,)).fetchone()
        done: dict[str, str] = {}
        if row is not None:
            raw = json.loads(row[0])
            done = dict(raw.get("done") or {}) if isinstance(raw, dict) else {}
        outcomes = []
        for rid in ids:
            o = self._apply(project_id, rid, reason, done)
            if o["outcome"] in ("DELETED", "SHREDDED_DIGEST_RETAINED") and rid not in done:
                done[rid] = o["outcome"]
                self._c.execute("UPDATE pending SET records=? WHERE id=?",
                                (json.dumps({"ids": ids, "done": done}), proof_id))
            outcomes.append(o)
        proof = {"proof_id": proof_id, "project_id": project_id, "reason": reason,
                 "at": self.clock(), "records": outcomes}
        st = {"_type": STATEMENT_TYPE, "predicateType": DELETION_PREDICATE, "predicate": proof,
              "subject": [{"name": o["record"], "digest": {"sha256": o["digest"].split(":", 1)[1]}}
                          for o in outcomes if o.get("digest")] or [{"name": proof["proof_id"],
                                                                     "digest": {"sha256": "0" * 64}}]}
        env = signer.sign(LIFECYCLE, canonical_json(st), IN_TOTO_PAYLOAD_TYPE)
        self._c.execute("BEGIN IMMEDIATE")
        try:
            self._c.execute("INSERT INTO proof VALUES (?,?,?)", (proof["proof_id"], project_id, json.dumps(env)))
            self._c.execute("INSERT INTO proof_body VALUES (?,?)", (proof["proof_id"], json.dumps(proof)))
            self._c.execute("DELETE FROM pending WHERE id=?", (proof_id,))
            self._c.execute("COMMIT")
        except BaseException:
            self._c.execute("ROLLBACK")
            raise
        self.log({"event": "deletion.completed", "project_id": project_id, "proof_id": proof["proof_id"],
                  "records": len(outcomes)})
        return {"proof": proof, "envelope": env}

    def pending_deletions(self) -> list[str]:
        return [r[0] for r in self._c.execute("SELECT id FROM pending ORDER BY at, id")]

    def complete_pending(self, *, signer: Any) -> list[dict[str, Any]]:
        """Finish every deletion intent an earlier run left (signer down, crash): destroy what is left and sign the
        proof. Raises (and keeps the intent) while the signer is unavailable."""
        out = []
        for pid, project, reason, records in self._c.execute(
                "SELECT id, project, reason, records FROM pending ORDER BY at, id").fetchall():
            raw = json.loads(records)
            ids = list(raw["ids"]) if isinstance(raw, dict) else list(raw)
            out.append(self._complete(pid, project, reason, ids, signer))
        return out

    def proofs(self) -> list[dict[str, Any]]:
        """Every stored deletion proof with its envelope: [{"proof": ..., "envelope": ...}]."""
        return [{"proof": json.loads(b), "envelope": json.loads(e)} for b, e in self._c.execute(
            "SELECT b.body, p.envelope FROM proof_body b JOIN proof p ON p.id = b.id ORDER BY b.id")]

    def retention_job(self, *, signer: Any) -> list[dict[str, Any]]:
        out = self.complete_pending(signer=signer)          # an interrupted deletion gets its proof first
        now = self.clock()
        due: dict[str, list[str]] = {}
        for rid, project in self._c.execute("SELECT id, project FROM rec WHERE status='ACTIVE' AND retain_until<=?",
                                            (now,)).fetchall():
            due.setdefault(project, []).append(rid)
        return out + [self.delete(p, ids, reason="retention period expired", signer=signer)
                      for p, ids in sorted(due.items())]

    def backup(self, dest: str | os.PathLike) -> None:
        """Data backup (ciphertext and metadata only; keys stay in the KMS)."""
        out = sqlite3.connect(os.fspath(dest))
        with out:
            self._c.backup(out)
        out.close()


def restored_sample_problems(kms: "Kms", data_file: str | os.PathLike, *, live: "ProtectedStore | None" = None,
                             sample: int = 8) -> list[str]:
    """cp22 Fpolicy-08: decrypt up to `sample` ACTIVE records of a RESTORED protected data file with the KMS's data
    keys and compare each with its recorded plaintext digest. A record without a key is expected only when the live
    store deleted or shredded it since the backup; a key missing for a record the live store still holds (a lost or
    unbacked KMS), or a record that does not decrypt to its digest, is a problem."""
    c = sqlite3.connect(f"file:{os.fspath(data_file)}?mode=ro", uri=True)
    try:
        rows = c.execute("SELECT id, project, class, nonce, ct, digest FROM rec WHERE status='ACTIVE' "
                         "ORDER BY created DESC LIMIT ?", (int(sample),)).fetchall()
    finally:
        c.close()
    problems: list[str] = []
    for rid, project, cls, nonce, ct, digest in rows:
        try:
            dek = kms.data_key(project, rid)
        except PolicyDenied as e:
            problems.append(f"{rid}: {e}")
            continue
        if dek is None:
            try:
                still = live is None or live.get(rid).status == "ACTIVE"
            except NotFound:
                still = True
            if still:
                problems.append(f"{rid}: no data key for a record that is not deleted (the KMS cannot decrypt it)")
            continue                                       # shredded after the backup: unreadable by design
        try:
            plain = AESGCM(dek).decrypt(nonce, ct, ProtectedStore._aad(rid, project, cls))
        except Exception as e:  # noqa: BLE001 - authentication failure: the restored ciphertext is not usable
            problems.append(f"{rid}: restored ciphertext does not decrypt ({type(e).__name__})")
            continue
        if "sha256:" + hashlib.sha256(plain).hexdigest() != digest:
            problems.append(f"{rid}: restored content differs from its digest")
    return problems


def _leave_wal(path: Path) -> None:
    """Checkpoint and leave WAL mode on an existing file (its -wal file holds old page images)."""
    c = sqlite3.connect(os.fspath(path), isolation_level=None)
    try:
        c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        c.execute("PRAGMA journal_mode=DELETE")
    finally:
        c.close()


# ---- in transit (NFR-PR-04) --------------------------------------------------------------------------------
DELETION_RECORD = "deletion_proof"
LIFECYCLE_ACTOR = {"id": LIFECYCLE, "kind": "service"}


class LifecycleJob:
    """The control plane's data-lifecycle maintenance job (CP19-07, S1.13.1/S1.13.2): `run()` deletes every record
    whose retention period has expired (legal holds reconciled: held records are retained and the conflict logged),
    rotates the KMS key backups out of their window (so a destroyed data key leaves every backup in time), and records
    each signed deletion proof on the plane (`record:deletion_proof` of the data's project: proof id, reason, outcome
    per record and the DSSE envelope's digest; the envelope itself stays in the store's proof table). Register it on
    the plane's MaintenanceJobs (daily)."""

    def __init__(self, store: "ProtectedStore", *, signer: Any, engine: Any):
        self.store, self.signer, self.engine = store, signer, engine

    def run(self) -> dict[str, Any]:
        outs = self.store.retention_job(signer=self.signer)
        recorded = {o["proof"]["proof_id"] for o in outs}
        # cp22 Fpolicy-04 (b): a proof the store kept whose plane record did not commit (the process stopped between
        # the two) is recorded now
        with self.engine.store.read() as u:
            missing = [o for o in self.store.proofs() if o["proof"]["proof_id"] not in recorded and u.projections.get(
                f"record:{DELETION_RECORD}", o["proof"]["proof_id"].replace("evd_", "art_", 1)) is None]
        for out in outs + missing:
            proof = out["proof"]
            self.engine.put_record(DELETION_RECORD, proof["proof_id"].replace("evd_", "art_", 1),
                                   {"proof_id": proof["proof_id"], "project_id": proof["project_id"],
                                    "reason": proof["reason"], "at": proof["at"],
                                    "outcomes": [{k: r[k] for k in ("record", "outcome") if k in r}
                                                 for r in proof["records"]],
                                    "envelope_sha256": hashlib.sha256(canonical_json(out["envelope"])).hexdigest()},
                                   project_id=proof["project_id"], actor=dict(LIFECYCLE_ACTOR),
                                   idempotency_key=proof["proof_id"])
        rotated = self.store.kms.rotate_backups()
        return {"proofs": [o["proof"]["proof_id"] for o in outs + missing], "kms_backups_rotated": rotated}


def tls13_server_context(certfile: str, keyfile: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile, keyfile)
    return ctx


def probe_tls(host: str, port: int, *, cafile: str, server_name: str, timeout: float = 5.0) -> dict[str, bool]:
    """Probe a service port: plaintext must be refused, TLS 1.2 must be refused, TLS 1.3 must work."""
    out = {}
    try:
        with socket.create_connection((host, port), timeout) as s:
            s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            data = s.recv(64)
            out["plaintext_refused"] = not data.startswith(b"HTTP/")
    except OSError:
        out["plaintext_refused"] = True
    for name, ver in (("tls12_refused", ssl.TLSVersion.TLSv1_2), ("tls13_ok", ssl.TLSVersion.TLSv1_3)):
        ctx = ssl.create_default_context(cafile=cafile)
        ctx.minimum_version = ctx.maximum_version = ver
        try:
            with socket.create_connection((host, port), timeout) as s, \
                    ctx.wrap_socket(s, server_hostname=server_name) as t:
                ok = t.version() == ("TLSv1.3" if name == "tls13_ok" else "TLSv1.2")
        except (ssl.SSLError, OSError):
            ok = False
        out[name] = ok if name == "tls13_ok" else not ok
    out["pass"] = all(out.values())
    return out
