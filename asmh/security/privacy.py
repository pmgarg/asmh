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


def _db(path: str | os.PathLike) -> sqlite3.Connection:
    c = sqlite3.connect(os.fspath(path), isolation_level=None, check_same_thread=False)
    c.execute("PRAGMA journal_mode=WAL")
    return c


class Kms:
    """Per-project KEKs and wrapped per-record data keys. Phase 1: a local SQLite file owned by the KMS service user
    (0600); production: an external KMS with the same operations."""

    def __init__(self, path: str | os.PathLike, *, clock: Callable[[], float] = time.time,
                 backup_window_s: float = 7 * 86400):
        self.path, self.clock, self.backup_window_s = Path(path), clock, backup_window_s
        new = not self.path.exists()
        self._c = _db(self.path)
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
        with self._lock:
            return self._c.execute("DELETE FROM dek WHERE record=?", (record,)).rowcount == 1

    def project_keys_distinct(self) -> bool:
        keys = [r[0] for r in self._c.execute("SELECT key FROM kek")]
        return len(keys) == len(set(keys))

    def backup(self) -> None:
        """The KMS's own backup of its wrapped-key table (kept only for backup_window_s)."""
        with self._lock:
            snap = json.dumps([[r, p, w.hex()] for r, p, w in self._c.execute("SELECT * FROM dek")]).encode()
            self._c.execute("INSERT INTO backups VALUES (?, ?)", (self.clock(), snap))

    def rotate_backups(self) -> int:
        with self._lock:
            return self._c.execute("DELETE FROM backups WHERE taken_at < ?",
                                   (self.clock() - self.backup_window_s,)).rowcount

    def backups_containing(self, record: str) -> int:
        return sum(1 for (snap,) in self._c.execute("SELECT snapshot FROM backups")
                   if any(e[0] == record for e in json.loads(snap)))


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
            CREATE TABLE IF NOT EXISTS proof (id TEXT PRIMARY KEY, project TEXT NOT NULL, envelope TEXT NOT NULL);""")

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
        outcomes = []
        for rid in record_ids:
            r = self._c.execute("SELECT class, digest, status FROM rec WHERE id=? AND project=?",
                                (rid, project_id)).fetchone()
            if r is None:
                outcomes.append({"record": rid, "outcome": "NOT_FOUND"})
                continue
            cls, digest, status = r
            if status != "ACTIVE":
                outcomes.append({"record": rid, "digest": digest, "outcome": status})
                continue
            if self._held(project_id, rid, cls):
                self.log({"event": "deletion.conflict", "project_id": project_id, "record": rid,
                          "reason": "legal hold", "request": reason})
                outcomes.append({"record": rid, "digest": digest, "outcome": "RETAINED_LEGAL_HOLD"})
                continue
            self.kms.destroy(rid)                                    # crypto-shred: no key anywhere live
            if cls in AUDIT_RETAINED:
                self._c.execute("UPDATE rec SET ct=NULL, nonce=NULL, status='SHREDDED' WHERE id=?", (rid,))
                outcomes.append({"record": rid, "digest": digest, "outcome": "SHREDDED_DIGEST_RETAINED"})
            else:
                self._c.execute("UPDATE rec SET ct=NULL, nonce=NULL, meta='{}', status='DELETED' WHERE id=?", (rid,))
                outcomes.append({"record": rid, "digest": digest, "outcome": "DELETED"})
        proof = {"proof_id": new_id("evd"), "project_id": project_id, "reason": reason,
                 "at": self.clock(), "records": outcomes}
        st = {"_type": STATEMENT_TYPE, "predicateType": DELETION_PREDICATE, "predicate": proof,
              "subject": [{"name": o["record"], "digest": {"sha256": o["digest"].split(":", 1)[1]}}
                          for o in outcomes if o.get("digest")] or [{"name": proof["proof_id"],
                                                                     "digest": {"sha256": "0" * 64}}]}
        env = signer.sign(LIFECYCLE, canonical_json(st), IN_TOTO_PAYLOAD_TYPE)
        self._c.execute("INSERT INTO proof VALUES (?,?,?)", (proof["proof_id"], project_id, json.dumps(env)))
        self.log({"event": "deletion.completed", "project_id": project_id, "proof_id": proof["proof_id"],
                  "records": len(outcomes)})
        return {"proof": proof, "envelope": env}

    def retention_job(self, *, signer: Any) -> list[dict[str, Any]]:
        now = self.clock()
        due: dict[str, list[str]] = {}
        for rid, project in self._c.execute("SELECT id, project FROM rec WHERE status='ACTIVE' AND retain_until<=?",
                                            (now,)):
            due.setdefault(project, []).append(rid)
        return [self.delete(p, ids, reason="retention period expired", signer=signer) for p, ids in sorted(due.items())]

    def backup(self, dest: str | os.PathLike) -> None:
        """Data backup (ciphertext and metadata only; keys stay in the KMS)."""
        out = sqlite3.connect(os.fspath(dest))
        with out:
            self._c.backup(out)
        out.close()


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
        for out in outs:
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
        return {"proofs": [o["proof"]["proof_id"] for o in outs], "kms_backups_rotated": rotated}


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
