"""Data lifecycle: data-class tags, encryption at rest with per-project keys, retention with proofs of deletion,
legal holds and crypto-shredding (S1.13.1 NFR-PR-01/02/04, S1.13.2 NFR-PR-03; LLD C19.4).

* `Kms` (the Z2 key service, local file-backed in phase 1): one key-encryption key per project; one data key per
  record, stored ONLY wrapped (AES key wrap) in the KMS's own table, never next to the data, so data backups hold
  ciphertext without keys. Destroying a record's data key crypto-shreds it everywhere, backups included; the KMS's
  own backups and the custodian's copies lose it at the same time. A backup away from the computer cannot: `away_copies` names them.
* A deletion proof says that nothing can open the content any more. So it is signed only when no copy of the key can exist
  (`ProtectedStore.withheld`, DEC28-05): while a backup away from the computer that was made before the end is not gone, what is said is
  that the key is destroyed here and which copies may still hold it, and that is not called a proof.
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

import fcntl
import hashlib
import json
import logging
import os
import socket
import sqlite3
import ssl
import threading
import time
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Mapping, Sequence

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap, aes_key_unwrap, aes_key_wrap

from asmh.core.api import NotFound, PolicyDenied, SharedConnection, Unavailable, ValidationError, canonical_json, listing, new_id
from asmh.security.dsse import IN_TOTO_PAYLOAD_TYPE
from asmh.security.machine_clock import dated_ahead
from asmh.security.wrapping import LEGACY_BYTES, WRAPPED, NotWrapped, RemoteWrappingKeys, WrappingKeys

log = logging.getLogger("asmh.privacy")

DATA_CLASSES = ("SOURCE_CODE", "SPEC", "PROMPT_TRACE", "PROJECT_MEMORY", "TEST_DATA", "SECRET", "CUSTOMER_DATA",
                "EVIDENCE_AUDIT")
DEFAULT_RETENTION_DAYS = {"SOURCE_CODE": 3650, "SPEC": 3650, "PROMPT_TRACE": 90, "PROJECT_MEMORY": 730,
                          "TEST_DATA": 365, "CUSTOMER_DATA": 30, "EVIDENCE_AUDIT": 2555}   # TBC per project
AUDIT_RETAINED = frozenset({"EVIDENCE_AUDIT"})
DELETION_PREDICATE = "urn:asmh:predicate:deletion-proof:v1"
LIFECYCLE = "asmh-lifecycle-manager"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"


KEK_BYTES = 32                # a project key as it is; wrapped under a master key it is 8 bytes longer
CONTENT_KEY_PREFIX = "pck:"            # cp23 B1: the KMS record of a project's content key (ProjectCipher)
SCOPE_KEY_PREFIX = "scope:"            # SEC-01: the KMS record of the key of one scope of a project's content (`scope_record`)


def scope_record(project: str, scope: str) -> str:
    """The KMS record of the key of `scope` (`<data class>/<epoch>`, asmh.security.project_crypto)."""
    if not isinstance(scope, str) or ":" in scope or scope.count("/") != 1:
        raise ValidationError(f"not a content scope: {scope!r}")
    return f"{SCOPE_KEY_PREFIX}{project}:{scope}"


def _is_content_key(record: str, project: str) -> bool:
    return record == CONTENT_KEY_PREFIX + project or record.startswith(f"{SCOPE_KEY_PREFIX}{project}:")


class KeyUnavailable(PolicyDenied):
    """cp23 B1: a project key that may not or cannot be used: REVOKED, SHREDDED or MISSING (fail closed)."""

    def __init__(self, message: str, *, status: str):
        super().__init__(message, key_status=status)
        self.key_status = status


def content_kid(key: bytes) -> str:
    """The public id of a content key (a one-way commitment; it reveals nothing of the key)."""
    return "pck-" + hashlib.sha256(b"asmh-project-content-key-id-v1\0" + key).hexdigest()[:32]


def _db(path: str | os.PathLike, *, secure_delete: bool = False) -> SharedConnection:
    c = SharedConnection(sqlite3.connect(os.fspath(path), isolation_level=None, check_same_thread=False))
    if secure_delete:
        # cp22 Fpolicy-04 (a): deleted content is overwritten with zeros in the database file (no destroyed key
        # left in a free page or cell), and the file is not in WAL mode, so no old page image of a destroyed key
        # survives in a write-ahead log beside it (see Kms.destroy)
        c.execute("PRAGMA secure_delete=ON")
        if c.execute("PRAGMA secure_delete").fetchone()[0] != 1:
            raise PolicyDenied("this SQLite build cannot overwrite deleted content: crypto-shredding refused")
        # SEC-09: the rollback journal holds the page as it was BEFORE a deletion. It is kept (not unlinked) so that
        # Kms._scrub_journal can overwrite it: an unlinked journal left the key in free disk blocks
        c.execute("PRAGMA journal_mode=PERSIST")
    else:
        c.execute("PRAGMA journal_mode=WAL")
    return c


@contextmanager
def _readable(path: Path) -> Iterator[None]:
    """V-XBB-05: a file that SQLite calls damaged or no database at all is named, with the way on. Its other errors pass."""
    try:
        yield
    except sqlite3.DatabaseError as e:
        if type(e) is not sqlite3.DatabaseError:                     # a locked file, a full disk: subclasses
            raise
        raise Unavailable(f"OWNER: the key file {path} is damaged ({e}): put it back from a backup (tools/restore.md; for the signer or the "
                          "verification controller: tools/setup_zones.md)") from None


class Kms:
    """Per-project KEKs and wrapped per-record data keys. Phase 1: a local SQLite file owned by the KMS service user
    (0600); production: an external KMS with the same operations.

    `master` (SEC-09): a 32-byte key kept elsewhere (the deployment's `kms_master_key_file`), or the port to the service that holds it
    (asmh.security.wrapping: this process then never has it). The project keys are then stored wrapped under it, so a copy of this file, or of the whole data volume, opens nothing. A file from before is
    wrapped when it is first opened with a master key; from then on it opens only with that key, and a project key written into it
    unwrapped is refused."""

    def __init__(self, path: str | os.PathLike, *, clock: Callable[[], float] = time.time,
                 backup_window_s: float = 7 * 86400, master: bytes | WrappingKeys | RemoteWrappingKeys | None = None):
        self._keys = WrappingKeys.of(master)
        self.path, self.clock, self.backup_window_s = Path(path), clock, backup_window_s
        self.clock_check: Callable[[], str | None] | None = None      # V-XE-03: why `clock` may not be believed
        self.before_destroy: Callable[[str], Any] | None = None     # DEC28-05: notes the record where this user cannot write; raises: nothing is destroyed
        self.custody: "KmsCustody | None" = None         # cp22d Fpolicy-05/08: the separate custodian backup target
        self._scope_keys: dict[str, tuple[tuple, bytes, str]] = {}      # record -> (the rows it was unwrapped from, key, key id)
        with _readable(self.path):
            new = not self.path.exists()
            if not new:
                _leave_wal(self.path)                          # a KMS file from before cp22: fold its WAL in first
            self._c = _db(self.path, secure_delete=True)
            if new:
                os.chmod(self.path, 0o600)
            self._lock = threading.RLock()
            self._writing = False                                   # this process has the KMS alone (`_alone`)
            self._c.executescript("""
                CREATE TABLE IF NOT EXISTS kek (project TEXT PRIMARY KEY, key BLOB NOT NULL);
                CREATE TABLE IF NOT EXISTS dek (record TEXT PRIMARY KEY, project TEXT NOT NULL, wrapped BLOB NOT NULL);
                CREATE TABLE IF NOT EXISTS backups (taken_at REAL NOT NULL, snapshot BLOB NOT NULL);
                CREATE TABLE IF NOT EXISTS project_key (project TEXT PRIMARY KEY, status TEXT NOT NULL, at REAL NOT NULL,
                    reason TEXT NOT NULL, content_kid TEXT);
                CREATE TABLE IF NOT EXISTS key_loss (project TEXT NOT NULL, what TEXT NOT NULL, at REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS key_recovery (project TEXT NOT NULL, backup TEXT NOT NULL, at REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS dek_destroyed (record TEXT PRIMARY KEY, at REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS undated (project TEXT NOT NULL, what TEXT NOT NULL, since REAL, PRIMARY KEY (project, what));
                CREATE TABLE IF NOT EXISTS away_copy (name TEXT PRIMARY KEY, made_at REAL NOT NULL, gone TEXT);
                CREATE TABLE IF NOT EXISTS master_check (one INTEGER PRIMARY KEY CHECK (one = 1), wrapped BLOB NOT NULL);""")
            self._bind_master()

    # ---- SEC-09: the project keys under a key that is not in this file
    @staticmethod
    def holds_unmarked_keys(path: str | os.PathLike) -> bool:
        """Whether the file holds project keys without the mark of a master key. Read before the file is opened as a KMS."""
        if not Path(path).is_file():
            return False
        with closing(sqlite3.connect(os.fspath(path))) as c:
            tables = {t for (t,) in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            marked = "master_check" in tables and c.execute("SELECT 1 FROM master_check").fetchone() is not None
            return not marked and "kek" in tables and c.execute("SELECT 1 FROM kek").fetchone() is not None

    def _bind_master(self) -> None:
        self._c.execute("BEGIN IMMEDIATE")
        try:
            row = self._c.execute("SELECT wrapped FROM master_check").fetchone()
            if not self._keys.wraps:
                if row is not None:
                    raise KeyUnavailable("this KMS file is wrapped under a master key that was not given "
                                         "(kms_master_key_file)", status="LOCKED")
            elif row is None:
                if any(len(k) != KEK_BYTES for (k,) in self._c.execute("SELECT key FROM kek")):     # V-SB-08
                    raise KeyUnavailable("this KMS file holds wrapped project keys but not the mark of its master key: altered",
                                         status="LOCKED")
                plain = self._c.execute("SELECT project, key FROM kek").fetchall()
                if plain and isinstance(self._keys, RemoteWrappingKeys):
                    self._keys.unwrap_legacy(b"")                      # refused, with the owner's step: these keys lay here in clear
                self._c.execute("INSERT INTO master_check VALUES (1, ?)", (self._keys.mark(),))
                for project, key in plain:
                    self._c.execute("UPDATE kek SET key=? WHERE project=?", (self._stored(project, key), project))
            else:
                if not self._keys.is_mark(row[0]):
                    raise KeyUnavailable("this KMS file is wrapped under another master key", status="LOCKED")
                for project, key in self._c.execute("SELECT project, key FROM kek WHERE length(key)=?", (LEGACY_BYTES,)).fetchall():
                    self._c.execute("UPDATE kek SET key=? WHERE project=?", (self._stored(project, self._legacy(key)), project))
            self._mark = self._mark_now()
            self._c.execute("COMMIT")
        except BaseException:
            self._c.execute("ROLLBACK")
            self._c.close()
            raise
        # V-SB-07: at every open, not only after the wrap: a process stopped between a commit and its scrub (here, in destroy or in
        # rotate_backups) left the journal's pages with the keys as they were
        self._scrub_journal()

    def _mark_now(self) -> bytes | None:
        row = self._c.execute("SELECT wrapped FROM master_check").fetchone()
        return None if row is None else row[0]

    def _require_same_master(self) -> None:
        """V-OAA-03: the wrapping key this process opened the file with is still the file's. After a renewal it would keep a new project key
        and seal a key copy under keys that nobody has any more. No verdict on any key: a new process with the new keys opens them all."""
        if self._mark_now() != self._mark:
            raise Unavailable("the wrapping keys were renewed since this process opened the KMS file: end it and start it again")

    def renew_master(self, new: bytes) -> list[str]:
        """V-RAA-03: wrap every project key under another wrapping key, all or none. Returns the projects whose key did not open under the old
        one: forged or damaged, so it opened nothing before either, and stays as it is."""
        keys, bad = WrappingKeys(master=new), []
        with self._lock:
            self._c.execute("BEGIN IMMEDIATE")
            try:
                self._require_same_master()
                for project, key in self._c.execute("SELECT project, key FROM kek").fetchall():
                    try:
                        self._c.execute("UPDATE kek SET key=? WHERE project=?", (keys.wrap(project, self._plain(project, key)), project))
                    except KeyUnavailable:
                        bad.append(project)
                self._c.execute("INSERT OR REPLACE INTO master_check VALUES (1, ?)", (keys.mark(),))
                self._c.execute("COMMIT")
            except BaseException:
                self._c.execute("ROLLBACK")
                raise
            self._keys, self._mark = keys, keys.mark()
        self._scrub_journal()
        return bad

    def serves(self, project: str) -> bool:
        """Whether this process may have the project's key at all (asmh.security.wrapping: a session is for its own projects)."""
        return self._keys.serves(project)

    def _legacy(self, stored: bytes) -> bytes:
        try:
            return self._keys.unwrap_legacy(stored)
        except NotWrapped as e:
            raise KeyUnavailable("a project key in the KMS file is not wrapped under its master key: forged or damaged", status="LOCKED") from e

    def _stored(self, project: str, key: bytes) -> bytes:
        return self._keys.wrap(project, key) if self._keys.wraps else key

    def _plain(self, project: str, stored: bytes) -> bytes:
        if not self._keys.wraps:
            self._require_same_master()
            return stored
        try:
            return self._keys.unwrap(project, stored)
        except NotWrapped as e:
            self._require_same_master()
            raise KeyUnavailable("a project key in the KMS file is not wrapped under its master key: forged or damaged",
                                 status="MISSING") from e

    def _scrub_journal(self) -> None:
        """Overwrite the rollback journal, whose pages still hold what was just deleted. Under the write lock: no other process
        has a transaction, and so a journal in use, meanwhile."""
        path = Path(f"{self.path}-journal")
        self._c.execute("BEGIN IMMEDIATE")
        try:
            if path.is_file():
                with open(path, "r+b") as f:
                    left = os.fstat(f.fileno()).st_size
                    while left > 0:
                        left -= f.write(bytes(min(left, 1 << 20)))
                    f.flush()
                    os.fsync(f.fileno())
        finally:
            self._c.execute("COMMIT")

    # ---- cp23 B1 (Fpolicy-05, owner decision 2026-12-18): project key status, revocation and crypto-shredding
    def project_status(self, project: str) -> str | None:
        """ACTIVE | REVOKED | SHREDDED, or None for a project the KMS has never keyed."""
        row = self._c.execute("SELECT status FROM project_key WHERE project=?", (project,)).fetchone()
        if row:
            return row[0]
        return "ACTIVE" if self._c.execute("SELECT 1 FROM kek WHERE project=?", (project,)).fetchone() else None

    def project_statuses(self) -> dict[str, str]:
        """Checkpoint 23 pass 3 (P3-PC-03): project -> the status this KMS file records (REVOKED / SHREDDED / ACTIVE),
        for the plane to compare with the statuses its hash-chained log recorded (the KMS file is not authority)."""
        with self._lock:
            return {p: st for p, st in self._c.execute("SELECT project, status FROM project_key ORDER BY project")}

    def _usable(self, project: str) -> None:
        st = self.project_status(project)
        if st == "SHREDDED":
            raise KeyUnavailable(f"project {project}'s key was crypto-shredded: its content is unrecoverable",
                                 status="SHREDDED")
        if st == "REVOKED":
            raise KeyUnavailable(f"project {project}'s key is revoked: reads and writes are refused", status="REVOKED")

    @contextmanager
    def _alone(self) -> Iterator[None]:
        """What is looked up before a key is made or brought back still holds when it is written: the jobs of several trials share the
        KMS of the operations project (V-ZB-05)."""
        with self._lock:
            if self._writing:
                yield
                return
            with self._c.transaction():
                self._writing = True
                try:
                    yield
                finally:
                    self._writing = False

    def _kek(self, project: str) -> bytes:
        self._usable(project)
        row = self._c.execute("SELECT key FROM kek WHERE project=?", (project,)).fetchone()
        if not row:
            with self._alone():
                minted = self._new_kek(project)
            if minted is not None:
                return minted
            self._usable(project)
            row = self._c.execute("SELECT key FROM kek WHERE project=?", (project,)).fetchone()
        return self._plain(project, row[0])

    def _new_kek(self, project: str) -> bytes | None:
        """A new project key, or None when there is one now: from the custodian, or another process made it meanwhile.
        Called with the KMS alone (`_alone`), so no renewal of the wrapping keys can come in between."""
        self._require_same_master()
        if self._c.execute("SELECT 1 FROM kek WHERE project=?", (project,)).fetchone() or self._recover(project):
            return None
        self._usable(project)
        if self._c.execute("SELECT 1 FROM project_key WHERE project=?", (project,)).fetchone():
            # the KMS keyed this project before and its key is gone (deleted row, partial loss): a new key is minted
            # only so that NEW writes can proceed; the loss is recorded (never silent) and reported by
            # key_losses() -> ControlPlane.data_protection_problems; content sealed under the lost key stays refused
            self._c.execute("INSERT INTO key_loss VALUES (?, 'project key', ?)", (project, self.clock()))
            self._c.execute("UPDATE project_key SET content_kid=NULL WHERE project=?", (project,))
        k = AESGCM.generate_key(256)
        self._c.execute("INSERT INTO kek VALUES (?, ?)", (project, self._stored(project, k)))
        self._c.execute("INSERT OR IGNORE INTO project_key VALUES (?, 'ACTIVE', ?, '', NULL)", (project, self.clock()))
        return k

    def _recover(self, project: str) -> bool:
        """cp23 B1 (Fpolicy-08 recovery): a project key (and its content key) missing from this KMS is recovered from
        the NEWEST custodian backup that holds it, never a record data key (a destroyed record key stays destroyed)
        and never a key the custodian recorded SHREDDED (custody purges shredded keys). Recorded in key_recovery."""
        if self.custody is None:
            return False
        for name, body in self.custody.bodies():
            status = {e[0]: e for e in body.get("project_key", [])}
            if project in status and status[project][1] == "SHREDDED":
                return False
            kek = [k for p, k in body["kek"] if p == project]
            if not kek:
                continue
            self._c.execute("INSERT INTO kek VALUES (?, ?)", (project, self._from_copy(body, project, kek[0])))
            for r, p, w in body["dek"]:
                if p == project and _is_content_key(r, project) and not self._c.execute(
                        "SELECT 1 FROM dek WHERE record=? UNION SELECT 1 FROM dek_destroyed WHERE record=?", (r, r)).fetchone():
                    self._c.execute("INSERT INTO dek VALUES (?, ?, ?)", (r, p, bytes.fromhex(w)))
            if project in status and not self._c.execute("SELECT 1 FROM project_key WHERE project=?",
                                                         (project,)).fetchone():
                self._c.execute("INSERT INTO project_key VALUES (?, ?, ?, ?, ?)", tuple(status[project]))
            self._recover_undated(body, project)
            self._c.execute("INSERT INTO key_recovery VALUES (?, ?, ?)", (project, name, self.clock()))
            return True
        return False

    def _recover_undated(self, copy: Mapping[str, Any], project: str) -> None:
        """With a key comes what its copy knows about the dates of the project's content: without it a wrong day would count again."""
        self._c.executemany("INSERT OR IGNORE INTO undated VALUES (?, ?, ?)", [tuple(r) for r in copy.get("undated", ()) if r[0] == project])

    def key_recoveries(self) -> list[tuple[str, str, float]]:
        return [tuple(r) for r in self._c.execute("SELECT project, backup, at FROM key_recovery ORDER BY at")]

    def key_losses(self) -> list[tuple[str, str, float]]:
        """(project, what, when) of every key this KMS registered and later found missing (cp23 B1)."""
        return [tuple(r) for r in self._c.execute("SELECT project, what, at FROM key_loss ORDER BY at, project")]

    def project_content_key(self, project: str, *, create: bool) -> tuple[bytes, str]:
        """(key, key id) of the project's content key (one data key per project, wrapped by the project's KEK): the
        key of ProjectCipher's envelope encryption of the plane's stores. `create` only on a write: a read never mints
        a key, and a project whose content key was minted once and is gone is refused (never re-minted)."""
        out = self._content_key(project, create=create)
        return out[0], out[1]

    def _content_key(self, project: str, *, create: bool) -> tuple[bytes, str, bool]:
        record = CONTENT_KEY_PREFIX + project
        with self._lock:
            kek = self._kek(project)
            if self._c.execute("SELECT 1 FROM dek WHERE record=?", (record,)).fetchone() is None and not self._writing:
                with self._alone():                            # it is made, or brought back: nobody else does so meanwhile
                    return self._content_key(project, create=create)
            row = self._c.execute("SELECT project, wrapped FROM dek WHERE record=?", (record,)).fetchone()
            kid_row = self._c.execute("SELECT content_kid FROM project_key WHERE project=?", (project,)).fetchone()
            recorded = kid_row[0] if kid_row else None
            if row is None:
                row = self._recover_key(project, record)       # a lost content key is recovered from the custodian
            if row is None:
                if not create:
                    raise KeyUnavailable(f"project {project}'s content key is missing from the KMS", status="MISSING")
                if recorded:                               # registered once, now gone: recorded, never silent
                    self._c.execute("INSERT INTO key_loss VALUES (?, ?, ?)",
                                    (project, f"content key {recorded}", self.clock()))
                key = AESGCM.generate_key(256)
                self._c.execute("INSERT INTO dek VALUES (?, ?, ?)", (record, project, aes_key_wrap(kek, key)))
                kid = content_kid(key)
                self._c.execute("INSERT INTO project_key VALUES (?, 'ACTIVE', ?, '', ?) ON CONFLICT(project) DO "
                                "UPDATE SET content_kid=excluded.content_kid", (project, self.clock(), kid))
                return key, kid, True
            if row[0] != project:
                raise PolicyDenied("content key belongs to another project")
            try:
                key = aes_key_unwrap(kek, row[1])
            except InvalidUnwrap as e:
                raise KeyUnavailable(f"project {project}'s content key does not unwrap with its project key",
                                     status="MISSING") from e
            kid = content_kid(key)
            if recorded and recorded != kid:
                raise KeyUnavailable(f"project {project}'s content key is not the one the KMS registered",
                                     status="MISSING")
            return key, kid, False

    # ---- SEC-01: the keys of a project's content scopes (one per data class and period: what a retention period ends)
    def scope_key(self, project: str, scope: str, *, create: bool) -> tuple[bytes, str]:
        """(key, key id) of one scope of the project's content, wrapped by the project's key like its content key. A missing key
        is looked for at the custodian. A destroyed one is never minted again (KeyUnavailable DESTROYED: whether that was a
        recorded deletion is the caller's to know, ProjectCipher)."""
        record = scope_record(project, scope)
        with self._lock:
            row = self._c.execute("SELECT s.status, k.key, d.project, d.wrapped FROM project_key s JOIN kek k ON k.project = s.project "
                                  "JOIN dek d ON d.record=? WHERE s.project=?", (record, project)).fetchone()
            held = self._scope_keys.get(record)
            if row is not None and held is not None and row == held[0]:
                return held[1], held[2]                    # unwrapped before, and neither its rows nor the status changed
            self._scope_keys.pop(record, None)
            kek = self._kek(project)
            if self._c.execute("SELECT 1 FROM dek WHERE record=?", (record,)).fetchone() is None and not self._writing:
                with self._alone():
                    return self.scope_key(project, scope, create=create)
            row = self._c.execute("SELECT project, wrapped FROM dek WHERE record=?", (record,)).fetchone()
            if row is None:
                if self._c.execute("SELECT 1 FROM dek_destroyed WHERE record=?", (record,)).fetchone():
                    raise KeyUnavailable(f"the key of {scope} of project {project} was destroyed", status="DESTROYED")
                row = self._recover_key(project, record)
            if row is None:
                if not create:
                    raise KeyUnavailable(f"the key of {scope} of project {project} is missing from the KMS", status="MISSING")
                self._c.execute("INSERT INTO dek VALUES (?, ?, ?)", (record, project, aes_key_wrap(kek, AESGCM.generate_key(256))))
                row = self._c.execute("SELECT project, wrapped FROM dek WHERE record=?", (record,)).fetchone()
            if row[0] != project:
                raise PolicyDenied("content key belongs to another project")
            try:
                key = aes_key_unwrap(kek, row[1])
            except InvalidUnwrap as e:
                raise KeyUnavailable(f"the key of {scope} of project {project} does not unwrap with its project key",
                                     status="MISSING") from e
            kid = content_kid(key)
            state = self._c.execute("SELECT s.status, k.key FROM project_key s JOIN kek k ON k.project = s.project "
                                    "WHERE s.project=?", (project,)).fetchone()
            if state is not None and state[0] == "ACTIVE":
                self._scope_keys[record] = ((*state, *row), key, kid)
            return key, kid

    def _recover_key(self, project: str, record: str) -> tuple[str, bytes] | None:
        for name, body in self.custody.bodies() if self.custody is not None else ():
            got = [w for r, p, w in body["dek"] if r == record and p == project]
            if got:
                self._recover_undated(body, project)
                self._c.execute("INSERT INTO dek VALUES (?, ?, ?)", (record, project, bytes.fromhex(got[0])))
                self._c.execute("INSERT INTO key_recovery VALUES (?, ?, ?)", (project, name, self.clock()))
                return project, bytes.fromhex(got[0])
        return None

    def take_back(self, copies: Iterable[Iterable[Sequence[str]]]) -> None:
        """FR-11-4: before the custodian's old copies (the `dek` rows of each) go, every content key that this KMS lost and only they
        may still hold comes back. A key that was destroyed on purpose was taken out of every copy, and is not brought back by this one's word."""
        with self._alone():
            self._require_same_master()
            for record, project in sorted({(r, p) for rows in copies for r, p, _w in rows if _is_content_key(r, p)}):
                if self.project_status(project) != "SHREDDED" and not self._c.execute(
                        "SELECT 1 FROM dek WHERE record=? UNION SELECT 1 FROM dek_destroyed WHERE record=?", (record, record)).fetchone():
                    if not self._c.execute("SELECT 1 FROM kek WHERE project=?", (project,)).fetchone() and not self._recover(project):
                        continue                                     # shredded, by a newer copy's word
                    if not self._c.execute("SELECT 1 FROM dek WHERE record=?", (record,)).fetchone():
                        self._recover_key(project, record)
                    log.warning("the key %s was missing in the KMS and is back from a custodian copy", record)

    def scopes(self, project: str) -> set[str]:
        """The scopes of the project's content whose key this KMS holds."""
        with self._lock:
            return {r.split(":", 2)[2] for r, p in self._c.execute("SELECT record, project FROM dek WHERE project=?", (project,))
                    if r.startswith(SCOPE_KEY_PREFIX)}

    def every_scope(self) -> set[tuple[str, str]]:
        """(project, scope) of every scope whose key this KMS holds."""
        with self._lock:
            return {(p, r.split(":", 2)[2]) for r, p in self._c.execute("SELECT record, project FROM dek") if r.startswith(SCOPE_KEY_PREFIX)}

    @staticmethod
    def records_in(path: str | os.PathLike) -> dict[str, list[list[Any]]]:
        """What a KMS file says of its keys, without a key: `dek_destroyed`, `project_key` and `away_copy` as `export_state` gives them. A file from
        before one of these tables has none of it."""
        columns = {"dek_destroyed": "record, at", "project_key": "project, status, at, reason", "away_copy": "name, made_at, gone"}
        with closing(sqlite3.connect(os.fspath(path))) as c:
            there = {t for (t,) in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            return {t: [list(r) for r in c.execute(f"SELECT {cols} FROM {t}")] if t in there else [] for t, cols in columns.items()}

    def destroyed_scopes(self) -> set[tuple[str, str]]:
        """(project, scope) of every scope key this KMS file says was destroyed."""
        with self._lock:
            return {(r.split(":", 2)[1], r.split(":", 2)[2]) for (r,) in self._c.execute("SELECT record FROM dek_destroyed")
                    if r.startswith(SCOPE_KEY_PREFIX)}

    def destroy_scope(self, project: str, scope: str) -> dict[str, int]:
        """Destroy the key of one scope here, in this KMS's snapshots and in every custodian copy that opens. Safe to repeat."""
        return self._destroy(scope_record(project, scope))

    def _destroy(self, record: str) -> dict[str, int]:
        if self.before_destroy is not None:
            self.before_destroy(record)
        with self._lock:
            self._scope_keys.pop(record, None)
            # checkpoint 23 fix wave 2 (P2-POLICY-CORE-04): the destruction is remembered (record id only, no key), so
            # a missing data key is told apart: destroyed here (a deletion with its proof) or lost (an older KMS copy)
            self._c.execute("INSERT OR IGNORE INTO dek_destroyed VALUES (?, ?)", (record, self.clock()))
            n = self._c.execute("DELETE FROM dek WHERE record=?", (record,)).rowcount
            snaps = 0
            for rowid, snap in self._c.execute("SELECT rowid, snapshot FROM backups").fetchall():
                entries = json.loads(snap)
                kept = [e for e in entries if e[0] != record]
                if len(kept) != len(entries):
                    self._c.execute("UPDATE backups SET snapshot=? WHERE rowid=?", (json.dumps(kept).encode(), rowid))
                    snaps += 1
            self._scrub_journal()
        return {"data_keys_destroyed": n, "kms_snapshots_rewritten": snaps,
                "custody_backups_rewritten": 0 if self.custody is None else self.custody.purge_record(record)}

    def keep_scope(self, project: str, scope: str) -> None:
        """A legal hold stopped a destruction that had begun: what a custodian copy still holds may be recovered again."""
        with self._lock:
            self._c.execute("DELETE FROM dek_destroyed WHERE record=?", (scope_record(project, scope),))

    def scope_copies(self, project: str, scope: str) -> list[str]:
        """`copies` of the key of a scope."""
        return self.copies(scope_record(project, scope))

    def copies(self, record: str) -> list[str]:
        """Where the key of `record` still is on this computer, or may be: this KMS, its snapshots, a custodian copy that holds it or does
        not open."""
        out = ["the KMS"] if self.has_data_key(record) else []
        if self.backups_containing(record):
            out.append("a snapshot of the KMS")
        if self.custody is not None:
            for name in self.custody.backups():
                try:
                    if any(r == record for r, _p, _w in self.custody._open(name)["dek"]):
                        out.append(f"custodian copy {name}")
                except FileNotFoundError:                      # rotated away since it was listed (V-ZB-05)
                    continue
                except (PolicyDenied, OSError, ValueError):
                    out.append(f"custodian copy {name} (it does not open)")
        return out

    def leave_out(self, records: Iterable[str], shredded: Iterable[str], revoked: Iterable[str]) -> list[str]:
        """DEC28-05: in a KMS that was just restored: `KmsCustody.leave_out`. What it held of that."""
        out = []
        for record in sorted(set(records)):
            if self.has_data_key(record):
                out.append(record)
            self._destroy(record)
        for project in sorted(set(shredded)):
            if self.shred_project(project, reason="crypto-shredded after this backup")["data_keys_destroyed"]:
                out.append(f"all keys of {project}")
        for project in sorted(set(revoked) - set(shredded)):
            if self.project_status(project) == "ACTIVE":
                self.revoke_project(project, reason="revoked after this backup")
        return out

    # ---- DEC28-05: the backups away from the computer, which hold content keys that no deletion here reaches
    def note_away_copy(self, name: str, made_at: float) -> None:
        """A backup away from the computer is about to be made. Noted before its first byte, so none is unknown."""
        with self._lock:
            self._c.execute("INSERT OR IGNORE INTO away_copy VALUES (?, ?, NULL)", (name, made_at))

    def away_copies_gone(self, names: Iterable[str], how: str) -> None:
        """`how`: the command that makes a new one deleted them, or the owner signed that they are destroyed."""
        self.away_copies()                                               # so that one known from the custodian's copies only is there
        with self._lock:
            self._c.executemany("UPDATE away_copy SET gone=? WHERE name=? AND gone IS NULL", [(how, n) for n in names])

    def away_copies(self) -> dict[str, tuple[float, str | None]]:
        """name -> (made at, how it went or None: it may still exist). The custodian's copies carry the same list, so a KMS file that was
        lost or put back from an older one does not forget a backup."""
        rows = [tuple(r) for _name, body in (self.custody.bodies() if self.custody is not None else ()) for r in body.get("away_copy", ())]
        with self._lock:
            self._c.executemany("INSERT INTO away_copy VALUES (?, ?, ?) ON CONFLICT(name) DO UPDATE SET gone=COALESCE(gone, excluded.gone)", rows)
            return {n: (at, gone) for n, at, gone in self._c.execute("SELECT name, made_at, gone FROM away_copy ORDER BY made_at, name")}

    def revoke_project(self, project: str, *, reason: str) -> None:
        """Key revocation: every read and write under the project's keys is refused until reinstated."""
        with self._lock:
            st = self.project_status(project)
            if st is None:
                raise NotFound(f"project {project} has no key to revoke")
            if st == "SHREDDED":
                raise PolicyDenied(f"project {project}'s key is shredded")
            self._c.execute("INSERT INTO project_key VALUES (?, 'REVOKED', ?, ?, NULL) ON CONFLICT(project) DO "
                            "UPDATE SET status='REVOKED', at=excluded.at, reason=excluded.reason",
                            (project, self.clock(), reason))

    def reinstate_project(self, project: str, *, reason: str) -> None:
        with self._lock:
            if self.project_status(project) != "REVOKED":
                raise PolicyDenied(f"project {project}'s key is not revoked (a shredded key is never reinstated)")
            self._c.execute("UPDATE project_key SET status='ACTIVE', at=?, reason=? WHERE project=?",
                            (self.clock(), reason, project))

    def shred_project(self, project: str, *, reason: str) -> dict[str, Any]:
        """Crypto-shred a whole project: its KEK and every data key it wraps (content key and ProtectedStore record
        keys) are deleted and overwritten in the file (secure_delete), its entries are removed from every KMS snapshot
        and every custodian backup, and the project is marked SHREDDED (a key is never minted for it again). Every
        copy of its ciphertext (stores, data backups, drills) is unrecoverable from then on."""
        with self._lock:
            self._scope_keys = {r: v for r, v in self._scope_keys.items() if v[0][2] != project}
            n = self._c.execute("DELETE FROM dek WHERE project=?", (project,)).rowcount
            self._c.execute("DELETE FROM kek WHERE project=?", (project,))
            self._c.execute("INSERT INTO project_key VALUES (?, 'SHREDDED', ?, ?, NULL) ON CONFLICT(project) DO "
                            "UPDATE SET status='SHREDDED', at=excluded.at, reason=excluded.reason, content_kid=NULL",
                            (project, self.clock(), reason))
            snaps = 0
            for rowid, snap in self._c.execute("SELECT rowid, snapshot FROM backups").fetchall():
                entries = json.loads(snap)
                kept = [e for e in entries if e[1] != project]
                if len(kept) != len(entries):
                    self._c.execute("UPDATE backups SET snapshot=? WHERE rowid=?", (json.dumps(kept).encode(), rowid))
                    snaps += 1
            left = (self._c.execute("SELECT COUNT(*) FROM dek WHERE project=?", (project,)).fetchone()[0]
                    + self._c.execute("SELECT COUNT(*) FROM kek WHERE project=?", (project,)).fetchone()[0])
            self._scrub_journal()
        custody, unreadable = 0, []
        if self.custody is not None:
            # checkpoint 23 fix Fpolicy-04: every custodian copy that opens is purged; one that does not open stops
            # nothing and is reported (ControlPlane.data_protection_problems) for the owner's action
            custody = self.custody.purge_project(project)
            unreadable = self.custody.unreadable()
        return {"project": project, "data_keys_destroyed": n, "kms_snapshots_rewritten": snaps,
                "custody_backups_rewritten": custody, "custody_unreadable": unreadable, "keys_left": left}

    def has_content_key(self, project: str, kid: str, scope: str | None = None) -> bool:
        """Checkpoint 23 fix Fpolicy-05: whether this KMS can produce the content key `kid` of `project` (read only:
        never mints, recovers or records anything; status is not consulted)."""
        with self._lock:
            kek = self._c.execute("SELECT key FROM kek WHERE project=?", (project,)).fetchone()
            row = self._c.execute("SELECT project, wrapped FROM dek WHERE record=?",
                                  (CONTENT_KEY_PREFIX + project if scope is None else scope_record(project, scope),)).fetchone()
        if kek is None or row is None or row[0] != project:
            return False
        try:
            return content_kid(aes_key_unwrap(self._plain(project, kek[0]), row[1])) == kid
        except (InvalidUnwrap, KeyUnavailable):
            return False

    def record_key_loss(self, project: str, what: str) -> None:
        """Checkpoint 23 fix Fpolicy-05: a key the plane's sealed content names and this KMS no longer holds (a KMS
        rolled back to before the project was keyed knows nothing of it): recorded, reported by key_losses()."""
        with self._lock:
            if not self._c.execute("SELECT 1 FROM key_loss WHERE project=? AND what=?", (project, what)).fetchone():
                self._c.execute("INSERT INTO key_loss VALUES (?, ?, ?)", (project, what, self.clock()))

    def new_data_key(self, project: str, record: str) -> bytes:
        with self._lock:
            dek = AESGCM.generate_key(256)
            self._c.execute("INSERT INTO dek VALUES (?, ?, ?)", (record, project, aes_key_wrap(self._kek(project), dek)))
            return dek

    def has_data_key(self, record: str) -> bool:
        """Checkpoint 23 fix wave 2 (P2-POLICY-CORE-04): whether this KMS holds a wrapped data key for `record` (read
        only: never unwraps, mints, recovers or records anything)."""
        with self._lock:
            return self._c.execute("SELECT 1 FROM dek WHERE record=?", (record,)).fetchone() is not None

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
        no write-ahead log), in the snapshots and in every custodian copy that opens. Idempotent: True when no key for `record`
        remains in this file afterwards; `copies` says whether one is left elsewhere on this computer."""
        self._destroy(record)
        return not self.has_data_key(record)

    # ---- V-ZB-03: what was written while the machine's time could not be believed
    def note_undated(self, project: str, what: str) -> None:
        """`what` (a scope, or a record of the ProtectedStore) is written to now, and nobody can say on which day: its period has not
        begun. Noted before the content is sealed."""
        with self._lock:
            row = self._c.execute("SELECT since FROM undated WHERE project=? AND what=?", (project, what)).fetchone()
            if row is None or row[0] is not None:
                self._c.execute("INSERT OR REPLACE INTO undated VALUES (?, ?, NULL)", (project, what))

    def undated(self) -> dict[tuple[str, str], float | None]:
        """(project, what) -> from when its retention period counts: the first look with a clock that may be believed; None while the
        clock may not be. It was written before that, so it is never deleted too early."""
        with self._lock:
            if self._c.execute("SELECT 1 FROM undated WHERE since IS NULL").fetchone() and (self.clock_check is None or self.clock_check() is None):
                self._c.execute("UPDATE undated SET since=? WHERE since IS NULL", (self.clock(),))
            return {(p, w): at for p, w, at in self._c.execute("SELECT project, what, since FROM undated")}

    def counts_already(self, project: str, what: str) -> bool:
        """Whether `what` was undated and its period has begun since."""
        with self._lock:
            return self._c.execute("SELECT 1 FROM undated WHERE project=? AND what=? AND since IS NOT NULL", (project, what)).fetchone() is not None

    def was_destroyed(self, record: str) -> bool:
        """Whether this KMS destroyed `record`'s data key (crypto-shred of a record; a project shred is its status)."""
        with self._lock:
            return self._c.execute("SELECT 1 FROM dek_destroyed WHERE record=?", (record,)).fetchone() is not None

    def project_keys_distinct(self) -> bool:
        keys = [self._plain(p, k) for p, k in self._c.execute("SELECT project, key FROM kek").fetchall()]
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
            old = self.clock() - self.backup_window_s
            why = self.clock_check() if self.clock_check is not None else None
            if why is not None:                                          # V-XE-03: old or not, nobody can say
                if self._c.execute("SELECT 1 FROM backups WHERE taken_at < ?", (old,)).fetchone() or \
                        self.custody is not None and self.custody.older_than(old):
                    raise Unavailable(f"no old key copy was deleted: {why}")
                return 0
            # a copy made while the clock was ahead would be kept until that date has come: from now on its time counts from now
            now = self.clock()
            for (at,) in self._c.execute("SELECT DISTINCT taken_at FROM backups").fetchall():
                if dated_ahead(at, now):
                    log.warning("a snapshot of the KMS was dated %.0f s ahead: its retention counts from now", at - now)
                    self._c.execute("UPDATE backups SET taken_at = ? WHERE taken_at = ?", (now, at))
            n = self._c.execute("DELETE FROM backups WHERE taken_at < ?", (old,)).rowcount
            if n:
                self._scrub_journal()
        if self.custody is not None:
            n += self.custody.rotate(self.backup_window_s, self)
        return n

    def content_keys(self, projects: Iterable[str] | None = None) -> set[str]:
        """The records of the content keys (a project's own, and its scopes') this KMS holds, of `projects` or all."""
        want = None if projects is None else set(projects)
        with self._lock:
            return {r for r, p in self._c.execute("SELECT record, project FROM dek")
                    if _is_content_key(r, p) and (want is None or p in want)}

    def export_state(self) -> dict[str, Any]:
        """Every project key, wrapped data key and project key status (for the custodian's encrypted backup only)."""
        with self._lock:
            state = {"master": self._keys.wraps,          # V-SB-08: KmsCustody.require_same_binding
                    WRAPPED: self._keys.wraps,           # owner choice A: who opens a copy has no project key yet
                    "kek": [[p, k.hex()] for p, k in self._c.execute("SELECT project, key FROM kek ORDER BY project")],
                    "dek": [[r, p, w.hex()] for r, p, w in
                            self._c.execute("SELECT record, project, wrapped FROM dek ORDER BY record")],
                    "project_key": [list(r) for r in self._c.execute(
                        "SELECT project, status, at, reason, content_kid FROM project_key ORDER BY project")],
                    # SEC-09: which record keys were destroyed, so that a KMS restored from the custodian still knows
                    "dek_destroyed": [list(r) for r in self._c.execute(
                        "SELECT record, at FROM dek_destroyed ORDER BY record")],
                    "undated": [list(r) for r in self._c.execute("SELECT project, what, since FROM undated ORDER BY project, what")],
                    "away_copy": [list(r) for r in self._c.execute("SELECT name, made_at, gone FROM away_copy ORDER BY name")]}
            self._require_same_master()              # after the reading: then every key above was read before any renewal
            return state

    def _from_copy(self, copy: Mapping[str, Any], project: str, key: str) -> bytes:
        """A project key of a key copy as this file stores it. It must be this project's under this wrapping key; one from a copy of
        before the keys in it were wrapped is wrapped now."""
        raw = bytes.fromhex(key)
        if not copy.get(WRAPPED):
            return self._stored(project, raw)
        if not self._keys.wraps:
            raise KeyUnavailable("this key copy is wrapped under a master key that was not given (kms_master_key_file)", status="LOCKED")
        return raw

    def import_state(self, state: Mapping[str, Any]) -> None:
        with self._lock:
            if self._c.execute("SELECT 1 FROM kek").fetchone() or self._c.execute("SELECT 1 FROM dek").fetchone():
                raise PolicyDenied("a KMS is restored only into an empty key store")
            self._c.executemany("INSERT INTO kek VALUES (?, ?)", [(p, self._from_copy(state, p, k)) for p, k in state["kek"]])
            destroyed = [tuple(r) for r in state.get("dek_destroyed", [])]
            gone = {r for r, _at in destroyed}
            self._c.executemany("INSERT INTO dek VALUES (?, ?, ?)",
                                [(r, p, bytes.fromhex(w)) for r, p, w in state["dek"] if r not in gone])
            self._c.executemany("INSERT INTO dek_destroyed VALUES (?, ?)", destroyed)
            self._c.executemany("INSERT INTO undated VALUES (?, ?, ?)", [tuple(r) for r in state.get("undated", [])])
            self._c.executemany("INSERT INTO project_key VALUES (?, ?, ?, ?, ?)",
                                [tuple(r) for r in state.get("project_key", [])])
            self._c.executemany("INSERT INTO away_copy VALUES (?, ?, ?)", [tuple(r) for r in state.get("away_copy", [])])

    def backups_containing(self, record: str) -> int:
        return sum(1 for (snap,) in self._c.execute("SELECT snapshot FROM backups")
                   if any(e[0] == record for e in json.loads(snap)))


class KmsCustody:
    """cp22d Fpolicy-05/Fpolicy-08 (owner decision 2026-12-18): the KMS's key backup at a SEPARATE custodian target.
    `export(kms)` writes every project key and wrapped data key, AES-256-GCM encrypted with the CUSTODIAN's own key
    (never a KMS key, never stored beside the data, the data backups or the KMS), to `root` (0700, files 0600);
    `restore(name, dest)` rebuilds a KMS from one backup into a new file (recovery from a lost KMS, and the restore
    drill's proof that a data backup decrypts without the live KMS); `rotate(window_s)` deletes custodian backups
    older than the KMS backup window, so a crypto-shredded data key is gone from every custodian copy within it."""

    def __init__(self, root: str | os.PathLike, key: bytes | WrappingKeys | RemoteWrappingKeys, *, clock: Callable[[], float] = time.time,
                 master: bytes | WrappingKeys | RemoteWrappingKeys | None = None):
        """`key`: the custodian key, or the port to its holder. `master`: the KMS master key a restored KMS file is wrapped under (Kms)."""
        if key is None:
            raise ValidationError("the KMS custodian key is a 32-byte AES-256 key")
        self._master = master
        self.root, self._key, self.clock = Path(root), WrappingKeys.of(key, custodian=True), clock
        self._opened: dict[bytes, dict[str, Any]] = {}
        self._held, self._holding = threading.RLock(), False
        self.root.mkdir(parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)

    def export(self, kms: "Kms") -> str:
        with self._alone():                                    # so no key that another plane is destroying comes back with this copy
            now = self.clock()
            body = canonical_json({"taken_at": now, **kms.export_state()})
            name = f"kms-custody-{int(now * 1000):015d}-{new_id('art')[-6:]}.bin"
            self._write(name, self._key.seal(body))
        return name

    def _write(self, name: str, sealed: bytes) -> None:
        """The whole copy or none, also when the disk is full or the power goes (V-XE-04)."""
        with self._alone():
            tmp = self.root / f".{name}.tmp"
            with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
                f.write(sealed)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.root / name)

    @contextmanager
    def _alone(self) -> Iterator[None]:
        """The planes of all trials write here, one at a time, and a change of a copy is one step from its reading to its writing (V-ZB-05:
        else two jobs undo each other's, or write a copy again that was rotated away). What a killed one left half written holds keys
        too: it goes first."""
        with self._held:
            if self._holding:
                yield
                return
            fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                self._holding = True
                for left in listing.entries(self.root, ".kms-custody-*.tmp"):
                    left.unlink()
                yield
            finally:
                self._holding = False
                os.close(fd)

    def _open(self, name: str) -> dict[str, Any]:
        if not name or "/" in name or not name.startswith("kms-custody-"):
            raise ValidationError(f"not a KMS custodian backup name: {name!r}")
        raw = (self.root / name).read_bytes()
        at = hashlib.sha256(raw).digest()                                # the copy as it is now; its content is kept by these very bytes
        if at not in self._opened:
            try:
                body = json.loads(self._key.open(raw))
            except (PolicyDenied, ValueError) as e:                      # wrong key or tampered backup; a holder that is away is no verdict
                raise PolicyDenied(f"KMS custodian backup {name} does not decrypt with the custodian key: {e}") from e
            if len(self._opened) >= 64:
                self._opened.clear()
            self._opened[at] = body
        return dict(self._opened[at])

    def backups(self) -> list[str]:
        """Oldest first; two taken in the same millisecond in the order they were written."""
        found = []
        for p in listing.entries(self.root, "kms-custody-*.bin"):
            try:
                found.append((p.name.rsplit("-", 1)[0], p.stat().st_mtime_ns, p.name))
            except FileNotFoundError:                              # rotated away since it was listed
                continue
        return [name for _taken, _written, name in sorted(found)]

    def readable(self) -> Iterator[str]:
        """The copies that open, newest first. A damaged one is named by `unreadable` and keeps nobody from the others (V-XE-04)."""
        return (name for name, _body in self.bodies())

    def bodies(self) -> Iterator[tuple[str, dict[str, Any]]]:
        """`readable`, each with its content: another plane may rotate a copy away between two looks."""
        for name in reversed(self.backups()):
            try:
                body = self._open(name)
            except (PolicyDenied, OSError, ValueError):
                continue
            yield name, body

    def content_keys(self, name: str) -> set[str]:
        """The records of the content keys this custodian copy holds; none when it was rotated away."""
        try:
            return {r for r, p, _w in self._open(name)["dek"] if _is_content_key(r, p)}
        except FileNotFoundError:
            return set()

    def require_same_binding(self, kms_file: str | os.PathLike) -> None:
        """V-SB-08: once a KMS file is wrapped under a master key it stays so. The copies here, sealed under another key on another
        volume, say whether it was: a file without the mark is then an older or an altered one, whose plain keys anybody who can
        write the data volume may have put there."""
        if not Path(kms_file).exists() and self.backups():
            log.warning("%s is not there and is made new, though the custodian holds copies of it: it was lost. Each key comes back from "
                        "them when it is needed, and before the last copy with it is rotated away", kms_file)
        if Kms.holds_unmarked_keys(kms_file) and any(body.get("master") for _name, body in self.bodies()):
            raise PolicyDenied("the KMS file is not wrapped under its master key any more, though a custodian copy says it was: "
                               "an older or altered file (restore the KMS from the custodian's copy)")

    def holding(self, projects: Iterable[str]) -> str | None:
        """The copy to open the content of `projects` with: the one that holds keys of most of them, of equals the one that holds most
        of their content keys, then the one that knows most record keys, then the newest; None when no copy opens. Never by the time
        in its name alone: planes with different clocks (a trial's own, the standing job's) write here (V-SA-03)."""
        want, best = set(projects), None
        for i, name in enumerate(self.backups()):
            try:
                body = self._open(name)
            except (PolicyDenied, OSError, ValueError):       # listed by unreadable()
                continue
            have = [p for r, p, _w in body["dek"] if p in want and _is_content_key(r, p)]
            rank = (len(set(have)), len(have), len(body["dek"]) + len(body.get("dek_destroyed", ())), i)
            best = max(best or (rank, name), (rank, name))
        return None if best is None else best[1]

    def restore(self, name: str, dest: str | os.PathLike) -> "Kms":
        if Path(dest).exists():
            raise ValidationError("a KMS is restored into a new file only")
        kms = Kms(dest, clock=self.clock, master=self._master)
        kms.import_state(self._open(name))
        return kms

    def older_than(self, cutoff: float) -> list[str]:
        return [n for n, body in self.bodies() if body["taken_at"] < cutoff]

    def rotate(self, window_s: float, kms: "Kms | None" = None) -> int:
        """Delete the copies older than the window. When one of them alone holds the key of a project that `kms` still has (another
        plane's, on another clock), a new copy is taken first: its backups and shipped events need it (V-SA-03)."""
        with self._alone():
            now = self.clock()
            for name in [*self.readable()]:                                  # made while the clock was ahead: counts from now, or it stays too long
                body = self._open(name)
                if dated_ahead(body["taken_at"], now):
                    log.warning("the custodian's copy %s was dated %.0f s ahead: its retention counts from now", name, body["taken_at"] - now)
                    self._rewrite(name, {**body, "taken_at": now})
            old = self.older_than(now - window_s)
            if old and kms is not None:
                kept = set().union(*(self.content_keys(n) for n in self.readable() if n not in old))
                kms.take_back(self._open(n)["dek"] for n in old)
                if set().union(*(self.content_keys(n) for n in old)) & kms.content_keys() - kept:
                    self.export(kms)
            for name in old:
                (self.root / name).unlink()
            return len(old)

    def backups_containing(self, record: str) -> int:
        return sum(1 for name in self.readable() if any(e[0] == record for e in self._open(name)["dek"]))

    def unreadable(self) -> list[str]:
        """Custodian files that do not open with the custodian key (garbage, truncated, another key): they cannot be
        purged or restored from, and are reported for the owner's action (checkpoint 23 fix Fpolicy-04)."""
        out = []
        for name in self.backups():
            try:
                self._open(name)
            except FileNotFoundError:                              # rotated away since it was listed
                continue
            except (PolicyDenied, OSError, ValueError):
                out.append(name)
        return out

    def purge_project(self, project: str) -> int:
        """cp23 B1: remove a crypto-shredded project's keys from every custodian backup (each is rewritten under the
        custodian key, atomically) and record it SHREDDED there, so no custodian copy can bring its content back.
        Checkpoint 23 fix Fpolicy-04: a file that does not open is skipped (never stops the purge of the others) and
        listed by `unreadable()`."""
        n = 0
        with self._alone():
            for name in self.backups():
                try:
                    body = self._open(name)
                except (PolicyDenied, OSError, ValueError):
                    continue
                kek = [e for e in body["kek"] if e[0] != project]
                dek = [e for e in body["dek"] if e[1] != project]
                if len(kek) == len(body["kek"]) and len(dek) == len(body["dek"]):
                    continue
                status = [e for e in body.get("project_key", []) if e[0] != project]
                status.append([project, "SHREDDED", self.clock(), "crypto-shredded after this backup", None])
                self._rewrite(name, {**body, "kek": kek, "dek": dek, "project_key": sorted(status)})
                n += 1
        return n

    def purge_record(self, record: str) -> int:
        """SEC-01: remove one destroyed data key from every custodian copy that opens, and note there that it was destroyed."""
        n = 0
        with self._alone():
            for name in self.backups():
                try:
                    body = self._open(name)
                except (PolicyDenied, OSError, ValueError):
                    continue                                          # reported by Kms.scope_copies and unreadable()
                gone = [e for e in body.get("dek_destroyed", []) if e[0] != record]
                if all(e[0] != record for e in body["dek"]) and len(gone) != len(body.get("dek_destroyed", [])):
                    continue
                self._rewrite(name, {**body, "dek": [e for e in body["dek"] if e[0] != record],
                                     "dek_destroyed": sorted([*gone, [record, self.clock()]])})
                n += 1
        return n

    def leave_out(self, records: Iterable[str], shredded: Iterable[str], revoked: Iterable[str]) -> list[str]:
        """DEC28-05: before a restoration from copies that are older than a deletion: every copy here that opens loses the destroyed data keys
        `records` and all of the `shredded` projects, and a `revoked` project is revoked in it. What it held of that."""
        records, gone, revoked, found, now = set(records), set(shredded), set(revoked) - set(shredded), set(), self.clock()
        with self._alone():
            for name in [*self.readable()]:
                body = self._open(name)
                out = {e[0] for e in body["dek"] if e[0] in records or e[1] in gone}
                found |= out | {f"all keys of {e[0]}" for e in body["kek"] if e[0] in gone}
                known = {e[0] for e in body.get("dek_destroyed", [])}
                status = {e[0]: list(e) for e in body.get("project_key", [])}
                for project in gone:
                    status[project] = [project, "SHREDDED", now, "crypto-shredded after this backup", None]
                for project in revoked:
                    status[project] = [project, "REVOKED", now, "revoked after this backup", (status.get(project) or [None] * 5)[4]]
                self._rewrite(name, {**body, "dek": [e for e in body["dek"] if e[0] not in out], "kek": [e for e in body["kek"] if e[0] not in gone],
                                     "dek_destroyed": sorted([*body.get("dek_destroyed", []), *([r, now] for r in records - known)]),
                                     "project_key": sorted(status.values())})
        return sorted(found)

    def _rewrite(self, name: str, body: Mapping[str, Any]) -> None:
        """Replace a copy's content under the custodian key, atomically."""
        self._write(name, self._key.seal(canonical_json(dict(body))))

    def renew(self, custodian: bytes, master: bytes) -> int:
        """V-RAA-03: every copy that opens, sealed and its project keys wrapped under two other keys; a copy from before its project keys were
        wrapped as well. The others are named by `unreadable` of a custody with the new keys. Returns how many."""
        new, seal, n = WrappingKeys(master=master), WrappingKeys(custodian=custodian), 0
        old = WrappingKeys.of(self._master)
        with self._alone():
            for name in [*self.readable()]:
                body, kek = self._open(name), []
                for p, k in body["kek"]:
                    raw = bytes.fromhex(k)
                    try:
                        kek.append([p, new.wrap(p, old.unwrap(p, raw) if body.get(WRAPPED) else raw).hex()])
                    except (NotWrapped, ValidationError):             # it opened nothing before either
                        log.warning("the key of %s in the custodian's copy %s does not open: left out", p, name)
                self._write(name, seal.seal(canonical_json({**body, "master": True, WRAPPED: True, "kek": kek})))
                n += 1
        return n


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
                at REAL NOT NULL, records TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS ended (proof_id TEXT PRIMARY KEY, at REAL NOT NULL, away TEXT NOT NULL);""")

    def _days(self, project: str, data_class: str) -> int:
        """The project's own period of the class, else the deployment's ("*"), else the default."""
        return int(self.retention.get((project, data_class),
                                      self.retention.get(("*", data_class), DEFAULT_RETENTION_DAYS[data_class])))

    def active(self, project_id: str, data_class: str) -> list[str]:
        """The records of one class that a project still has here (S6.1.5: what its end leaves)."""
        return [i for (i,) in self._c.execute("SELECT id FROM rec WHERE project=? AND class=? AND status='ACTIVE' ORDER BY id", (project_id, data_class))]

    @staticmethod
    def _aad(record: str, project: str, data_class: str) -> bytes:
        return canonical_json({"record": record, "project": project, "class": data_class})

    # checkpoint 23 fix Fpolicy-08: set by the control plane's data protection: (data class) -> None or raises for
    # a sensitive class while protection is not proved
    sensitive_gate: Callable[[str], None] | None = None
    # checkpoint 23 pass 3 (P3-PC-03): set by the control plane's data protection: (project) -> the project's latest
    # key status in the plane's hash-chained log (SHRED_PENDING / SHREDDED: an owner-verified crypto-shred) or None.
    # The KMS's own tables (dek_destroyed, project_key) are never proof of a shred: a KMS-file writer can write them.
    shred_status: Callable[[str], str | None] | None = None

    def _destruction_attested(self, project_id: str, record_id: str) -> str | None:
        """Why the missing data key of an ACTIVE record is a genuine destruction, from sources other than the KMS
        file; None = not attested (a key LOSS). Attested: a deletion intent of this store naming the record (a
        deletion in flight: the key is destroyed before the record's status changes, the signed proof follows), or
        the project's crypto-shred recorded in the plane's log (SHRED_PENDING or SHREDDED). The KMS's tombstone and
        project status count for nothing here when the control plane composed this store (`shred_status` set); a
        standalone store has nothing else to go by."""
        for (records,) in self._c.execute("SELECT records FROM pending WHERE project=?", (project_id,)).fetchall():
            try:
                raw = json.loads(records)
            except ValueError:
                continue
            ids = raw.get("ids") if isinstance(raw, dict) else raw
            if isinstance(ids, list) and record_id in ids:
                return "a recorded deletion of this record is being completed"
        if self.shred_status is None:
            # a standalone store (no control plane: a data backup opened by hand, a unit test) has no log to check
            # against; the KMS is its only signal. Every store the plane composes sets `shred_status` (strict).
            if self.kms.was_destroyed(record_id) or self.kms.project_status(project_id) == "SHREDDED":
                return "the KMS records its destruction (standalone store: no plane log to check it against)"
            return None
        try:
            st = self.shred_status(project_id)
        except Exception:  # noqa: BLE001 - an unreadable status is no proof
            st = None
        if st in ("SHRED_PENDING", "SHREDDED"):
            return f"the project's crypto-shred is recorded ({st})"
        return None

    def _key_loss(self, project_id: str, record_id: str, *, kms_says: str | None) -> KeyUnavailable:
        self.kms.record_key_loss(project_id, f"data key of record {record_id}")
        extra = (f" The KMS claims it was {kms_says}, but no deletion or recorded shred of the record exists (a "
                 f"forged KMS tombstone or an incomplete deletion: a data-protection problem).") if kms_says else ""
        return KeyUnavailable(f"record {record_id}'s data key is missing from the KMS: the key was lost (no deletion "
                              f"or shred was recorded for it); recover the KMS from its custodian backup.{extra}",
                              status="LOST")

    def write(self, project_id: str, data_class: Any, content: bytes, *, meta: Mapping[str, Any] | None = None) -> str:
        if data_class not in DATA_CLASSES:
            raise ValidationError(f"write refused: data-class tag {data_class!r} is not a K5 data class (NFR-PR-01)")
        if data_class == "SECRET":
            raise PolicyDenied("SECRET is stored only in the vault, never in a project store")
        # CR-0029 R3-a: a class the runtime phase does not admit (phase 1: CUSTOMER_DATA) is refused whatever the
        # data protection status (before, only the plane's sensitive gate refused it, and only while unproved)
        from asmh.core.api import RUNTIME_PHASE, store_class_refusal
        store_class_refusal(data_class, RUNTIME_PHASE, f"{data_class} write")
        if self.sensitive_gate is not None:
            self.sensitive_gate(data_class)
        if not isinstance(content, (bytes, bytearray)):
            raise ValidationError("content must be bytes")
        rid = new_id("art")
        if self.kms.clock_check is not None and self.kms.clock_check() is not None:
            self.kms.note_undated(project_id, rid)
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
        try:
            dek = self.kms.data_key(project_id, record_id)
        except KeyUnavailable as e:
            # checkpoint 23 pass 3 (P3-PC-03): the KMS's own project status SHREDDED is no proof either
            if e.key_status != "SHREDDED" or self._destruction_attested(project_id, record_id):
                raise
            raise self._key_loss(project_id, record_id, kms_says="shredded with its project") from e
        if dek is None:
            why = self._destruction_attested(project_id, record_id)
            if why is not None:
                raise NotFound(f"record {record_id} was crypto-shredded (its data key was destroyed: {why})")
            # checkpoint 23 fix wave 2 (P2-POLICY-CORE-04) / pass 3 (P3-PC-03): an ACTIVE record (no deletion, no
            # recorded shred, no proof) whose data key the KMS lacks is a KEY LOSS (an older KMS copy, a lost key file,
            # a forged KMS tombstone), recorded and never reported as a crypto-shred
            kms_says = ("destroyed (its tombstone)" if self.kms.was_destroyed(record_id) else
                        "shredded with its project" if self.kms.project_status(project_id) == "SHREDDED" else None)
            raise self._key_loss(project_id, record_id, kms_says=kms_says)
        return AESGCM(dek).decrypt(r[2], r[3], self._aad(record_id, project_id, r[1]))

    def missing_data_keys(self) -> list[tuple[str, str]]:
        """Checkpoint 23 fix wave 2 (P2-POLICY-CORE-04): (project, record) of every ACTIVE record holding ciphertext
        whose data key the KMS does not hold: a lost key, never a deletion (a deletion or shred changes the record's
        status and leaves a signed proof). Pass 3 (P3-PC-03): only a deletion in flight or the project's shred
        recorded in the plane's log excuses it (`_destruction_attested`); the KMS's own tombstone or project status
        does not (a KMS-file writer can write both)."""
        out = []
        for rid, project in self._c.execute("SELECT id, project FROM rec WHERE status='ACTIVE' AND ct IS NOT NULL "
                                            "ORDER BY project, id").fetchall():
            if not self.kms.has_data_key(rid) and self._destruction_attested(project, rid) is None:
                out.append((project, rid))
        return out

    # ---- holds and deletion -------------------------------------------------------------------------------
    # SEC-04 (NFR-PR-03): set by the control plane's data protection: (project) -> its legal holds in the plane's
    # hash-chained log, each an owner-signed decision ([{scope, by, reason, record}]). With it, a hold is placed and
    # released only through ControlPlane.place_legal_hold / release_legal_hold; a row in this file's own table can only
    # add a hold, never take one away. None = a standalone store (no plane log).
    recorded_holds: Callable[[str], list[dict[str, str]]] | None = None
    away_elsewhere: Callable[[], Mapping[str, Any]] | None = None          # DEC28-05: the backups away that the verification controller's service knows
    of_this_log: Callable[[str], bool] = staticmethod(lambda _project: True)     # V-SB-01: whose holds the plane's log knows

    def _standalone_hold(self) -> None:
        if self.recorded_holds is not None:
            raise PolicyDenied("legal holds of this plane are the owner's signed decisions "
                               "(ControlPlane.place_legal_hold / release_legal_hold), never a caller's word")

    def place_hold(self, project_id: str, scope: str, *, by: Mapping[str, str], reason: str) -> None:
        """scope: a record id, `class:<DATA_CLASS>` or `project`. Legal holds are human decisions."""
        self._standalone_hold()
        if by.get("kind") != "human":
            raise PolicyDenied("legal holds are placed by a human")
        self._c.execute("INSERT OR REPLACE INTO hold VALUES (?,?,?,?)", (project_id, scope, by["id"], reason))

    def release_hold(self, project_id: str, scope: str, *, by: Mapping[str, str]) -> None:
        self._standalone_hold()
        if by.get("kind") != "human":
            raise PolicyDenied("legal holds are released by a human")
        self.drop_hold_row(project_id, scope)

    def drop_hold_row(self, project_id: str, scope: str) -> None:
        """Remove a hold of this file's own table (the plane calls it after it recorded the owner's release)."""
        self._c.execute("DELETE FROM hold WHERE project=? AND scope=?", (project_id, scope))

    def holds(self, project_id: str) -> list[dict[str, str]]:
        """Every legal hold on the project (record, class and project scope): the plane's log and this file's table.
        Raises PolicyDenied when the plane's hold records cannot be trusted: nothing is deleted then."""
        own = {sc: {"scope": sc, "by": by, "reason": r} for sc, by, r in self._c.execute(
            "SELECT scope, by, reason FROM hold WHERE project=?", (project_id,))}
        logged = {h["scope"]: dict(h) for h in self.recorded_holds(project_id)} if self.recorded_holds else {}
        return [h for _scope, h in sorted({**own, **logged}.items())]

    def _held(self, project: str, record: str, data_class: str) -> bool:
        return any(h["scope"] in (record, f"class:{data_class}", "project") for h in self.holds(project))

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
        wait = self.withheld(proof_id, sorted({c for rid in done for c in self.kms.copies(rid)})) if done else []
        if wait:
            self.log({"event": "deletion.proof_withheld", "project_id": project_id, "proof_id": proof_id, "records": len(done), "copies": wait})
            return {"proof": None, "envelope": None, "proof_id": proof_id, "project_id": project_id, "records": outcomes, "withheld": wait}
        proof = {"proof_id": proof_id, "project_id": project_id, "reason": reason,
                 "at": self.clock(), "records": outcomes}
        st = {"_type": STATEMENT_TYPE, "predicateType": DELETION_PREDICATE, "predicate": proof,
              "subject": [{"name": o["record"], "digest": {"sha256": o["digest"].split(":", 1)[1]}}
                          for o in outcomes if o.get("digest")] or [{"name": proof["proof_id"],
                                                                     "digest": {"sha256": "0" * 64}}]}
        env = signer.sign(LIFECYCLE, canonical_json(st), IN_TOTO_PAYLOAD_TYPE)
        with self._c.transaction():
            self._c.execute("INSERT INTO proof VALUES (?,?,?)", (proof["proof_id"], project_id, json.dumps(env)))
            self._c.execute("INSERT INTO proof_body VALUES (?,?)", (proof["proof_id"], json.dumps(proof)))
            self._c.execute("DELETE FROM pending WHERE id=?", (proof_id,))
        self.log({"event": "deletion.completed", "project_id": project_id, "proof_id": proof["proof_id"],
                  "records": len(outcomes)})
        return {"proof": proof, "envelope": env}

    # ---- DEC28-05: when a deletion may be called proved
    def withheld(self, proof_id: str, here: Iterable[str]) -> list[str]:
        """Because of which copies the proof `proof_id` may not be signed yet; empty: no copy of the key can exist. `here`: the copies left on
        this computer. When there is none for the first time, the backups away that exist then are noted: one that is begun later reads
        the key copies after that and holds no such key. No clock is asked."""
        here = list(here)
        if here:
            self._c.execute("DELETE FROM ended WHERE proof_id=?", (proof_id,))
            return here
        try:
            known = self._away_known()
        except Unavailable as e:                                        # before anything is noted: which backups there are is not known
            return [f"a backup that nobody can name now: {e.detail}"]
        self._c.execute("INSERT OR IGNORE INTO ended VALUES (?, ?, ?)", (proof_id, self.clock(), json.dumps(
            {n: at for n, (at, gone) in known.items() if gone is None})))
        return self._still_away(self._c.execute("SELECT away FROM ended WHERE proof_id=?", (proof_id,)).fetchone()[0], known)

    def _away_known(self) -> dict[str, tuple[float, str | None]]:
        """`Kms.away_copies` and what `away_elsewhere` knows. An older KMS file agrees with itself and forgets a backup, or says of one that it is
        gone: gone is what both say, where both know it."""
        out = self.kms.away_copies()
        for name, (at, gone) in (self.away_elsewhere() if self.away_elsewhere is not None else {}).items():
            if name not in out and gone is None:
                self.kms.note_away_copy(name, at)                       # it must be reported once it counts no longer, by either
            out[name] = (at, gone if out.get(name, (at, gone))[1] is not None else None)
        return out

    def _still_away(self, noted: str, known: Mapping[str, tuple[float, str | None]]) -> list[str]:
        out = []
        for name, made_at in json.loads(noted).items():
            if name not in known:                                       # the KMS file is an older one
                self.kms.note_away_copy(name, made_at)
            if known.get(name, (0.0, None))[1] is None:
                out.append(name)
        return sorted(out)

    def proofs_withheld(self) -> dict[str, list[str]]:
        """proof id -> the backups away from the computer that it waits for (reported)."""
        rows = self._c.execute("SELECT proof_id, away FROM ended WHERE proof_id NOT IN (SELECT id FROM proof) ORDER BY at, proof_id").fetchall()
        try:
            known = self._away_known() if rows else {}
        except Unavailable:                                             # the job says that it does not answer
            known = self.kms.away_copies()
        return {pid: names for pid, away in rows if (names := self._still_away(away, known))}

    def pending_deletions(self) -> list[str]:
        return [r[0] for r in self._c.execute("SELECT id FROM pending ORDER BY at, id")]

    def complete_pending(self, *, signer: Any) -> list[dict[str, Any]]:
        """Finish every deletion intent an earlier run left (signer down, crash): destroy what is left and sign the
        proof. Raises (and keeps the intent) while the signer is unavailable."""
        out = []
        for pid, project, reason, records in self._c.execute(
                "SELECT id, project, reason, records FROM pending ORDER BY at, id").fetchall():
            if not self.of_this_log(project):
                continue
            raw = json.loads(records)
            ids = list(raw["ids"]) if isinstance(raw, dict) else list(raw)
            out.append(self._complete(pid, project, reason, ids, signer))
        return out

    def proofs(self) -> list[dict[str, Any]]:
        """Every stored deletion proof with its envelope: [{"proof": ..., "envelope": ...}]."""
        return [{"proof": json.loads(b), "envelope": json.loads(e)} for b, e in self._c.execute(
            "SELECT b.body, p.envelope FROM proof_body b JOIN proof p ON p.id = b.id ORDER BY b.id")]

    def period(self, project: str, data_class: str) -> int:
        """The days for which the project keeps a class."""
        return self._days(project, data_class)

    def past_period(self) -> list[tuple[str, str]]:
        """(record, project) of every record past its period."""
        return self._due()

    def any_due(self) -> bool:
        return bool(self._due())

    def _due(self) -> list[tuple[str, str]]:
        """(record, project) of every record of this log past its period. V-ZB-03: one written while the clock could not be believed
        counts from the first look with a right clock."""
        now, undated, out = self.clock(), self.kms.undated(), []
        for rid, project, tag, until in self._c.execute("SELECT id, project, class, retain_until FROM rec WHERE status='ACTIVE'").fetchall():
            if (project, rid) in undated:
                since = undated[(project, rid)]
                until = None if since is None else since + self._days(project, tag) * 86400
            if until is not None and until <= now and self.of_this_log(project):
                out.append((rid, project))
        return out

    def retention_job(self, *, signer: Any) -> list[dict[str, Any]]:
        out = self.complete_pending(signer=signer)          # an interrupted deletion gets its proof first
        due: dict[str, list[str]] = {}
        for rid, project in self._due():
            due.setdefault(project, []).append(rid)
        return out + [self.delete(p, ids, reason="retention period expired", signer=signer)
                      for p, ids in sorted(due.items())]

    def project_shred_proof(self, proof_id: str, project_id: str, reason: str, outcome: Mapping[str, Any],
                            authorized_by: Mapping[str, Any], signer: Any) -> dict[str, Any]:
        """Checkpoint 23 fix Fpolicy-02 (LLD C19.4): the signed proof of deletion of a whole project's crypto-shred
        (predicate DELETION_PREDICATE, signed as asmh-lifecycle-manager), stored with the record proofs. Idempotent per
        proof id (an interrupted shred resumes and gets exactly one proof)."""
        return self._shred_proof(proof_id, project_id, reason, f"project:{project_id}", "PROJECT_CRYPTO_SHREDDED", outcome,
                                 {"authorized_by": dict(authorized_by)}, signer)

    def _shred_proof(self, proof_id: str, project_id: str, reason: str, name: str, said: str, outcome: Mapping[str, Any],
                     extra: Mapping[str, Any], signer: Any, *, keyed: bool = True) -> dict[str, Any]:
        row = self._c.execute("SELECT b.body, p.envelope FROM proof_body b JOIN proof p ON p.id = b.id WHERE b.id=?",
                              (proof_id,)).fetchone()
        if row is not None:
            return {"proof": json.loads(row[0]), "envelope": json.loads(row[1])}
        wait = self.withheld(proof_id, ()) if keyed else []
        if wait:                                                        # the callers ask first and record what waits
            raise PolicyDenied(f"no proof of deletion while a copy of the key may exist: {', '.join(wait)}")
        digest = hashlib.sha256(canonical_json(dict(outcome))).hexdigest()
        proof = {"proof_id": proof_id, "project_id": project_id, "reason": reason, "at": self.clock(),
                 "records": [{"record": name, "digest": f"sha256:{digest}", "outcome": said, **dict(outcome)}], **extra}
        st = {"_type": STATEMENT_TYPE, "predicateType": DELETION_PREDICATE, "predicate": proof,
              "subject": [{"name": name, "digest": {"sha256": digest}}]}
        env = signer.sign(LIFECYCLE, canonical_json(st), IN_TOTO_PAYLOAD_TYPE)
        with self._c.transaction():
            self._c.execute("INSERT INTO proof VALUES (?,?,?)", (proof_id, project_id, json.dumps(env)))
            self._c.execute("INSERT INTO proof_body VALUES (?,?)", (proof_id, json.dumps(proof)))
        return {"proof": proof, "envelope": env}

    def scope_proof(self, proof_id: str, project_id: str, scope: str, reason: str, outcome: Mapping[str, Any],
                    signer: Any) -> dict[str, Any]:
        """SEC-01: the signed proof of deletion of one scope of the project's content (`outcome`: what it held, as counts and the
        digest of the list, and where its key was destroyed). One proof per id, however often it is asked for."""
        return self._shred_proof(proof_id, project_id, reason, f"content:{project_id}/{scope}", "CONTENT_CRYPTO_SHREDDED", outcome,
                                 {}, signer)

    def place_proof(self, proof_id: str, project_id: str, data_class: str, place: str, reason: str, outcome: Mapping[str, Any],
                    signer: Any) -> dict[str, Any]:
        """FR-OP-05: the signed proof that data outside the plane's stores is gone (what a retired product had stored where it ran). It was
        deleted there and had no key of this KMS, so no copy of a key can be waited for and the proof claims no crypto-shredding."""
        if data_class not in DATA_CLASSES:
            raise ValidationError(f"{data_class!r} is no K5 data class")
        return self._shred_proof(proof_id, project_id, reason, f"content:{project_id}/{data_class}/{place}", "DELETED", outcome, {}, signer, keyed=False)

    def mark_project_shredded(self, project_id: str) -> int:
        """cp23 B1: after the KMS shredded the whole project, its records' ciphertext is dropped here too (their keys
        are already gone everywhere); digest and metadata stay (audit)."""
        return self._c.execute("UPDATE rec SET status='SHREDDED', nonce=NULL, ct=NULL WHERE project=?",
                               (project_id,)).rowcount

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
    unbacked KMS), or a record that does not decrypt to its digest, is a problem. The volume is shared by all trials: the records of a
    project that this process's key session is not for are left to that project's own drill."""
    c = sqlite3.connect(f"file:{os.fspath(data_file)}?mode=ro", uri=True)
    try:
        mine = [p for (p,) in c.execute("SELECT DISTINCT project FROM rec WHERE status='ACTIVE'") if kms.serves(p)]
        rows = c.execute("SELECT id, project, class, nonce, ct, digest FROM rec WHERE status='ACTIVE' AND project IN "
                         "(SELECT value FROM json_each(?)) ORDER BY created DESC LIMIT ?", (json.dumps(mine), int(sample))).fetchall()
    finally:
        c.close()
    problems: list[str] = []
    for rid, project, cls, nonce, ct, digest in rows:
        try:
            dek = kms.data_key(project, rid)
        except KeyUnavailable as e:
            if e.key_status != "SHREDDED":
                problems.append(f"{rid}: {e}")
            continue                                       # the whole project was shredded: unreadable by design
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
        every = self.store.retention_job(signer=self.signer)
        outs = [o for o in every if o["proof"] is not None]
        recorded = {o["proof"]["proof_id"] for o in outs}
        # cp22 Fpolicy-04 (b): a proof the store kept whose plane record did not commit (the process stopped between
        # the two) is recorded now
        readable = getattr(self.engine.store, "content_readable", lambda _p: True)

        def recorded_before(u: Any, proof_id: str) -> bool:
            try:
                return u.projections.get(f"record:{DELETION_RECORD}", proof_id.replace("evd_", "art_", 1)) is not None
            except KeyUnavailable as e:
                if e.key_status != "EXPIRED":
                    raise
                return True                                   # recorded, and past its own retention period since
        with self.engine.store.read() as u:
            # a proof of a project whose key is revoked or shredded cannot be recorded in that project any more (its
            # content key refuses every write); a project shred's own proof is recorded by the control plane in the
            # operations project (checkpoint 23 fix Fpolicy-02/04)
            # nor in a project whose content expired: that proof is in the operations project's log too (SEC-01)
            missing = [o for o in self.store.proofs() if o["proof"]["proof_id"] not in recorded
                       and not o["proof"]["records"][0]["record"].startswith("content:")
                       and self.store.of_this_log(o["proof"]["project_id"])
                       and readable(o["proof"]["project_id"]) and not recorded_before(u, o["proof"]["proof_id"])]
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
        return {"proofs": [o["proof"]["proof_id"] for o in outs + missing], "kms_backups_rotated": rotated,
                "proofs_withheld": {o["proof_id"]: o["withheld"] for o in every if o["proof"] is None}}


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
