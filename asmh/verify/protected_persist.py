"""Persistent tier-2 protected test store (S1.9.2; FR-VR-04/05/06, LLD C13.3; checkpoint 12 review RC3/A4).

``persistent_protected_store(root, project_id, clock, ...)`` returns a ProtectedTestStore whose whole state survives a
process restart of the composed application, identically: the admitted tests (record, body, critical flag, reviewed_by,
stale, authoring job), the requirement versions in force, the K5 references handed to the proposal pipeline, and the
hash-chained access log (``verify_log`` passes after reload).

Storage
* one SQLite file per project, ``<root>/<project_id>.protected-tests.sqlite``, under a controller-only root: the root
  is created 0700, and the store refuses to open when the root or the file is readable or writable by group or others,
  is a symlink, is owned by another uid, or lies inside (or contains) a sandbox or workspace root (B's sandbox manager
  refuses to mount it through ``is_under_any``; asmh.core storage_guard checks the rest). No run ever mounts it.
* every public call of the store is ONE SQLite transaction (``BEGIN IMMEDIATE``, ``synchronous=FULL``, WAL): the state
  change and the access-log entries it produced (an allowed or a denied access) are written together or not at all.
  A kill between two calls (e.g. between ``admit`` and ``record_review``) leaves the state of the earlier call; a
  failed write restores the in-memory state from the file, so memory never runs ahead of disk.
* a seal over the complete state (tests, versions, refs, access-log length and head hash) is written in the same
  transaction: HMAC-SHA256 under ``seal_key`` when the composition gives one, else SHA-256. On load the log chain is
  verified and the seal recomputed; a tampered, truncated or reordered file is REFUSED (``PolicyDenied``), never reset.
  Without ``seal_key`` the seal detects corruption and naive edits; with it, an edit by anyone without the key.
* on a plane with per-project encryption (``cipher``; SEC-03, NFR-PR-04) the content columns (a test's record, body and
  author job, its dispute and its notes) are sealed under the project's key, bound to their test and column; ids, digests
  and the access log stay in clear. A file with content in clear is refused then: it was written before or beside the plane.
* SEC-01, DEC28-05: that key is the one of the day the test was registered on, for all that is written about it later too. No use renews
  it: a test ends with its retention period, also one that is in use (`retire_store`), and the store goes on. Its id, content digest and
  flags stay under the seal; it is not loaded any more, and QA may register it again. The seal is over the content's digests for that
  reason (FORMAT 2; a store of FORMAT 1 is read and written on as 2).
* a second writer is detected: the persisted log length must equal what this process last wrote (else ``Conflict``).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sqlite3
import stat
import threading
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator
from urllib.parse import quote

from asmh.core.api import (Conflict, NotFound, PolicyDenied, ValidationError, audit_store_access, canonical_json,
                           prepare_state_dir)
from asmh.verify.protected_store import DEFAULT_REVIEWER_ROLES, AccessRecord, ProtectedTestStore, _Entry

FORMAT, OLD_FORMAT = "asmh-protected-test-store/2", "asmh-protected-test-store/1"
SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tests (handle TEXT PRIMARY KEY, record TEXT NOT NULL, body BLOB NOT NULL,
    critical INTEGER NOT NULL, reviewed_by TEXT, stale INTEGER NOT NULL, authored_by TEXT);
CREATE TABLE IF NOT EXISTS req_versions (requirement TEXT PRIMARY KEY, version INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS refs (ref TEXT PRIMARY KEY, handle TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS disputes (handle TEXT PRIMARY KEY, dispute TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS notes (handle TEXT PRIMARY KEY, notes TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS contents (handle TEXT PRIMARY KEY, digest TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS access_log (seq INTEGER PRIMARY KEY, principal TEXT NOT NULL, action TEXT NOT NULL,
    purpose TEXT NOT NULL, suite_digest TEXT NOT NULL, target TEXT NOT NULL, allowed INTEGER NOT NULL, at TEXT NOT NULL,
    prev TEXT NOT NULL, hash TEXT NOT NULL);
"""
# calls that change nothing and log nothing: no transaction needed
_PURE = frozenset({"status", "usable_for_pass", "suite_digest", "access_log", "verify_log", "handle_of",
                   "current_requirement_version", "requirement_version_problems", "review_binding_problems", "semantic_review",
                   "qualification_evidence", "vacuity_verified"})


_COLUMN = {"disputes": "dispute", "notes": "notes"}


def _sealed_test(content: str, scope: str | None, **flags: Any) -> dict:
    """What the store's seal covers of one test (FORMAT 2)."""
    return {"content": content, "scope": scope, **flags}


def _json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True).encode("utf-8")


@contextmanager
def _reading(path: str | os.PathLike) -> Iterator[sqlite3.Connection]:
    """A read-only connection. V-TBB-03: a store whose process was killed in a write has a journal beside it that SQLite must roll back first,
    which a read-only connection cannot; so the file is then opened for writing once, by its own user, and nothing else is done there."""
    uri = f"file:{quote(os.fspath(path))}"
    for again in (True, False):
        with closing(sqlite3.connect(f"{uri}?mode=ro", uri=True)) as c:
            try:
                c.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()
            except sqlite3.OperationalError as x:
                if not again or x.sqlite_errorcode & 0xFF != sqlite3.SQLITE_READONLY:
                    raise
            else:
                yield c
                return
        with closing(sqlite3.connect(f"{uri}?mode=rw", uri=True)) as c:
            c.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()


def stored_content(path: str | os.PathLike) -> list[tuple[str, Any]]:
    """(test handle, stored value) of every content value of a protected test store file, as it lies there."""
    with _reading(path) as c:
        rows = [(h, v) for h, *vs in c.execute("SELECT handle, record, body, authored_by FROM tests") for v in vs]
        rows += [r for t, col in (("disputes", "dispute"), ("notes", "notes")) for r in c.execute(f"SELECT handle, {col} FROM {t}")]
    return [(h, v) for h, v in rows if v is not None]


def access_entries(root: str | os.PathLike, project_id: str) -> int:
    """How many uses the project's stores have logged since its beginning, those that a retention period ended too. It never gets less: a
    smaller number is a loss (V-XBB-02). A file without the table is empty."""
    n = 0
    for path in sorted(Path(root).glob(f"{store_path(root, project_id).name.split('.', 1)[0]}.*.sqlite")):
        try:
            with _reading(path) as c:
                if c.execute("SELECT 1 FROM sqlite_master WHERE name = 'access_log'").fetchone():
                    n += c.execute("SELECT COUNT(*) FROM access_log").fetchone()[0]
        except sqlite3.DatabaseError as x:
            raise PolicyDenied(f"protected store {path.name} is unreadable or truncated ({x}); refused, not reset") from None
    return n


def unsealed_content(path: str | os.PathLike) -> int:
    """How many content values of a protected test store file are stored in clear."""
    from asmh.security.api import is_sealed_bytes
    return sum(1 for _h, v in stored_content(path) if not is_sealed_bytes(v))


def retire_store(path: str | os.PathLike, scope: str) -> bool:
    """SEC-01: the retention period of the tests under `scope` ended; its key is destroyed. Their content is deleted, also of a test that is
    still in use (DEC28-05): QA registers it again. Ids, digests and the access log stay for the audit, and the store goes on. A store of an
    older format, which does not say what its tests were without their key, is moved to a file beside it that no plane opens as a store.
    False: nothing in the file is under that scope."""
    from asmh.security.api import ProjectCipher
    p = Path(path)
    if p.is_file():
        ended = {h for h, v in stored_content(p) if ProjectCipher.header(v).get("scope") == scope}
        with closing(sqlite3.connect(p, isolation_level=None)) as c:
            if ended and ended <= {h for (h,) in c.execute("SELECT handle FROM contents")}:
                def empty(v: Any) -> Any:
                    return None if v is None else v[:ProjectCipher.header(v)["_end"]]
                c.create_function("emptied", 1, empty, deterministic=True)
                c.execute("PRAGMA secure_delete=ON")
                c.execute("BEGIN IMMEDIATE")
                for h in sorted(ended):
                    c.execute("UPDATE tests SET record=emptied(record), body=emptied(body), authored_by=emptied(authored_by) WHERE handle=?", (h,))
                    c.execute("UPDATE disputes SET dispute=emptied(dispute) WHERE handle=?", (h,))
                    c.execute("UPDATE notes SET notes=emptied(notes) WHERE handle=?", (h,))
                c.execute("COMMIT")
                c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                return True
    old = p.with_name(f"{p.name.split('.', 1)[0]}.expired-tests.{scope.rsplit('/', 1)[1]}.sqlite")
    if p.is_file() and any(ProjectCipher.header(v).get("scope") == scope for _h, v in stored_content(p)):
        with closing(sqlite3.connect(p, isolation_level=None)) as c:
            c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            c.execute("PRAGMA journal_mode=DELETE")                      # one file, without a log beside it
        os.replace(p, old)
    if not old.is_file():
        return False
    with closing(sqlite3.connect(old, isolation_level=None)) as c:
        c.executescript("BEGIN IMMEDIATE; UPDATE tests SET record='', body=x'', authored_by=NULL; DELETE FROM disputes; "
                        "DELETE FROM notes; COMMIT; VACUUM;")
    return True


def store_path(root: str | os.PathLike, project_id: str) -> Path:
    if not isinstance(project_id, str) or not project_id.startswith("prj_") or "/" in project_id:
        raise ValidationError("a protected store belongs to one project (prj_<ULID>)")
    return Path(root) / f"{project_id}.protected-tests.sqlite"


def _private_problems(path: Path, sandbox_roots: Iterable[str | os.PathLike]) -> list[str]:
    """Tier 2: nobody but the controller's uid may read or write the store (beyond storage_guard's write checks)."""
    out = [f"{f.path}: {f.problem}" for f in audit_store_access(path, sandbox_roots=sandbox_roots)]
    for p in [path.parent] + [x for x in (path, *(path.with_name(path.name + s) for s in ("-wal", "-shm")))
                              if x.exists()]:
        if p.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            out.append(f"{p}: readable or writable by group or others (tier 2 store, mode "
                       f"{oct(p.stat().st_mode & 0o777)})")
    return out


@dataclass
class PersistentProtectedTestStore(ProtectedTestStore):
    """ProtectedTestStore with write-through SQLite persistence (see the module docstring). Build it with
    :func:`persistent_protected_store`, which loads (and verifies) the persisted state."""
    path: Path | None = None
    seal_key: bytes | None = None
    cipher: Any = None
    _persisted_log: int = 0
    _on_disk: dict[str, tuple[str, str | None]] = field(default_factory=dict, repr=False)   # handle -> (content digest, scope)
    _ended: dict[str, dict] = field(default_factory=dict, repr=False)      # handle -> what the seal covers of a deleted test
    _unread: bool = field(default=False, repr=False)   # the last load failed: what is in memory is no state (FR-07-1)
    _depth: int = field(default=0, repr=False)        # nested public calls flush once, at the outermost
    # A's cp21 drill: one object shared across threads (a worker and a proposal committer) must not interleave public
    # calls, or a reader sees half-applied state and _depth/flush race. Every public call, pure ones included, holds
    # this re-entrant lock for its whole length (flush included). Long work (vacuity sandboxes) runs outside the store
    # (vacuity_job / record_vacuity), so the lock is never held across a sandbox run.
    _lock: threading.RLock = field(default_factory=threading.RLock, repr=False, compare=False)

    def _entry(self, handle: str) -> _Entry:
        if handle in self._ended and handle not in self._tests:
            raise NotFound(f"protected test {handle} ({self._ended[handle]['scope']}) was deleted at the end of its retention period: QA registers it "
                           "again, or the owner signs a legal hold before the period of a test is over")
        return super()._entry(handle)

    # ------------------------------------------------------------------ the seal
    @staticmethod
    def _content(e: _Entry) -> dict:
        return {"record": e.record, "body": base64.b64encode(e.body).decode(), "authored_by": e.authored_by,
                **({"disputed": e.disputed} if e.disputed is not None else {}), **({"notes": e.notes} if e.notes else {})}      # CR-0024

    def _content_digest(self, e: _Entry) -> str:
        return "sha256:" + hashlib.sha256(canonical_json(self._content(e))).hexdigest()

    def _state(self, fmt: str = FORMAT) -> dict:
        def flags(e: _Entry) -> dict:
            return {"critical": e.critical, "reviewed_by": e.reviewed_by, "stale": e.stale}
        tests = {h: {**self._content(e), **flags(e)} for h, e in self._tests.items()} if fmt == OLD_FORMAT else {
            **{h: _sealed_test(*self._on_disk[h], disputed=e.disputed is not None, **flags(e)) for h, e in self._tests.items()},
            **self._ended}
        return {"format": fmt, "project_id": self.project_id, "tests": dict(sorted(tests.items())),
                "req_versions": dict(sorted(self._req_versions.items())), "refs": dict(sorted(self._refs.items())),
                "log": {"length": len(self._log), "head": self._log[-1].hash if self._log else None}}

    def _seal(self, fmt: str = FORMAT) -> str:
        data = canonical_json(self._state(fmt))
        if self.seal_key:
            return "hmac-sha256:" + hmac.new(self.seal_key, data, hashlib.sha256).hexdigest()
        return "sha256:" + hashlib.sha256(data).hexdigest()

    # ------------------------------------------------------------------ content columns
    def _put(self, handle: str, column: str, data: bytes, scope: str | None) -> Any:
        """The stored form of a content column: sealed bytes under a cipher, else the value itself."""
        if self.cipher is not None:
            return self.cipher.seal(self.project_id, {"store": "protected_tests", "test": handle, "column": column}, data, scope=scope)
        return data if column == "body" else data.decode("utf-8")

    def _get(self, handle: str, column: str, stored: Any) -> bytes:
        if self.cipher is None:
            return stored if isinstance(stored, bytes) else str(stored).encode("utf-8")
        if not isinstance(stored, bytes):
            raise PolicyDenied(f"protected store {self.path.name}: the {column} of {handle} is not sealed under its project's "
                               "key; refused")
        return self.cipher.open(self.project_id, {"store": "protected_tests", "test": handle, "column": column}, stored)

    # ------------------------------------------------------------------ disk
    def _connect(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.path, isolation_level=None, timeout=10)
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA synchronous=FULL")
        return c

    def _flush(self) -> None:
        with closing(self._connect()) as c:
            c.execute("BEGIN IMMEDIATE")
            try:
                n = c.execute("SELECT COUNT(*) FROM access_log").fetchone()[0]
                if n != self._persisted_log:
                    raise Conflict(f"protected store {self.path.name} was written by another process "
                                   f"({n} log entries on disk, {self._persisted_log} expected)")
                for r in self._log[self._persisted_log:]:
                    c.execute("INSERT INTO access_log VALUES (?,?,?,?,?,?,?,?,?,?)",
                              (r.seq, r.principal, r.action, r.purpose, r.suite_digest, r.target, int(r.allowed),
                               r.at, r.prev, r.hash))
                today = None if self.cipher is None else self.cipher.day_scope("TEST_DATA", self.project_id)
                # DEC28-05: a test ends with the period of the day it was registered on, with all that was written about it later. No use renews it
                on_disk = {}
                for h, e in self._tests.items():
                    if (was_ended := self._ended.pop(h, None)) is not None and (was_ended["stale"] or was_ended["disputed"]):
                        raise Conflict(f"protected test {h} was stale or disputed when its retention period ended: it is not registered again")
                    digest = self._content_digest(e)
                    was, scope = self._on_disk.get(h, (None, None))
                    if was == digest and (scope or self.cipher is None or e.stale or e.disputed is not None):          # as it lies there
                        on_disk[h] = self._on_disk[h]
                        c.execute("UPDATE tests SET critical=?, reviewed_by=?, stale=? WHERE handle=?",
                                  (int(e.critical), e.reviewed_by, int(e.stale), h))
                        continue
                    scope = scope or today
                    on_disk[h] = (digest, scope)
                    c.execute("INSERT INTO tests VALUES (?,?,?,?,?,?,?) ON CONFLICT(handle) DO UPDATE SET record=excluded.record, body=excluded.body, "
                              "critical=excluded.critical, reviewed_by=excluded.reviewed_by, stale=excluded.stale, authored_by=excluded.authored_by",
                              (h, self._put(h, "record", _json(e.record), scope), self._put(h, "body", e.body, scope), int(e.critical),
                               e.reviewed_by, int(e.stale),
                               None if e.authored_by is None else self._put(h, "authored_by", _json(e.authored_by), scope)))
                    c.execute("INSERT OR REPLACE INTO contents VALUES (?,?)", (h, digest))
                    for table, value in (("disputes", e.disputed), ("notes", e.notes or None)):
                        c.execute(f"DELETE FROM {table} WHERE handle=?", (h,))
                        if value is not None:
                            c.execute(f"INSERT INTO {table} VALUES (?,?)", (h, self._put(h, _COLUMN[table], _json(value), scope)))
                c.executemany("INSERT OR REPLACE INTO req_versions VALUES (?,?)", list(self._req_versions.items()))
                c.executemany("INSERT OR REPLACE INTO refs VALUES (?,?)", list(self._refs.items()))
                self._on_disk = on_disk
                c.execute("INSERT OR REPLACE INTO meta VALUES ('format', ?), ('seal', ?)", (FORMAT, self._seal()))
                c.execute("COMMIT")
            except BaseException:
                c.execute("ROLLBACK")
                raise
        self._persisted_log = len(self._log)

    def _load(self) -> None:
        try:
            with closing(self._connect()) as c:
                c.executescript(SCHEMA)
                meta = dict(c.execute("SELECT key, value FROM meta").fetchall())
                tests = c.execute("SELECT handle, record, body, critical, reviewed_by, stale, authored_by FROM tests ORDER BY rowid"
                                  ).fetchall()
                versions = c.execute("SELECT requirement, version FROM req_versions").fetchall()
                refs = c.execute("SELECT ref, handle FROM refs").fetchall()
                disputes = dict(c.execute("SELECT handle, dispute FROM disputes").fetchall())
                notes = dict(c.execute("SELECT handle, notes FROM notes").fetchall())
                digests = dict(c.execute("SELECT handle, digest FROM contents").fetchall())
                log = c.execute("SELECT seq, principal, action, purpose, suite_digest, target, allowed, at, prev, hash "
                                "FROM access_log ORDER BY seq").fetchall()
                if not meta:                                 # a new store: write its identity and the empty seal
                    c.execute("BEGIN IMMEDIATE")
                    c.execute("INSERT INTO meta VALUES ('format', ?), ('project_id', ?), ('seal', ?)",
                              (FORMAT, self.project_id, self._seal()))
                    c.execute("COMMIT")
                    return
        except sqlite3.DatabaseError as x:
            raise PolicyDenied(f"protected store {self.path.name} is unreadable or truncated ({x}); refused, "
                               "not reset") from None
        fmt = meta.get("format")
        if fmt not in (FORMAT, OLD_FORMAT) or meta.get("project_id") != self.project_id:
            raise PolicyDenied(f"protected store {self.path.name} is not this project's ({meta.get('project_id')})")
        try:
            def load(h: str, column: str, stored: Any) -> Any:
                return json.loads(self._get(h, column, stored))
            scopes = {t[0]: None if self.cipher is None or not isinstance(t[1], bytes) else self.cipher.scope_of(t[1]) for t in tests}
            self._ended = {h: _sealed_test(digests[h], scopes[h], critical=bool(crit), reviewed_by=rev, stale=bool(st), disputed=h in disputes)
                           for h, _rec, _body, crit, rev, st, _auth in tests
                           if h in digests and scopes[h] and self.cipher.expired(self.project_id, scopes[h])}
            tests = [t for t in tests if t[0] not in self._ended]
            self._tests = {h: _Entry(load(h, "record", rec), self._get(h, "body", body), h, critical=bool(crit),
                                     reviewed_by=rev, stale=bool(st),
                                     authored_by=None if auth is None else load(h, "authored_by", auth),
                                     disputed=load(h, "dispute", disputes[h]) if h in disputes else None,
                                     notes=load(h, "notes", notes[h]) if h in notes else {})
                           for h, rec, body, crit, rev, st, auth in tests}
            self._on_disk = {h: (self._content_digest(e), scopes[h]) for h, e in self._tests.items()}
            self._req_versions = {r: int(v) for r, v in versions}
            self._refs = dict(refs)
            self._log = [AccessRecord(seq=s, principal=p, action=a, purpose=pu, suite_digest=sd, target=t,
                                      allowed=bool(al), at=at, prev=pr, hash=hs)
                         for s, p, a, pu, sd, t, al, at, pr, hs in log]
        except (ValueError, TypeError) as x:
            raise PolicyDenied(f"protected store {self.path.name} has malformed rows ({type(x).__name__}); refused") \
                from None
        problems = ProtectedTestStore.verify_log(self)
        if problems or not hmac.compare_digest(self._seal(fmt), str(meta.get("seal"))):
            raise PolicyDenied(f"protected store {self.path.name} was altered, truncated or reordered since it was "
                               f"written (refused, not reset): {problems or ['state seal mismatch']}")
        self._persisted_log = len(self._log)

    def _reload(self) -> None:
        self._unread = True                  # until the load is through: a store that is only half read is neither used nor written
        self._tests, self._req_versions, self._refs, self._log, self._on_disk, self._ended = {}, {}, {}, [], {}, {}
        self._load()
        self._unread = False

    def _readable(self) -> None:
        """Before every public call: after a full disk, what the last load could not read is read first, or the call is refused."""
        if self._unread:
            self._reload()


def _transactional(name: str):
    plain = getattr(ProtectedTestStore, name)

    def call(self, *a, **kw):
        with self._lock:
            self._readable()
            self._depth += 1
            try:
                out = plain(self, *a, **kw)
            except BaseException:
                self._depth -= 1
                if not self._depth:
                    self._flush_or_reload()      # a denied access is logged durably too
                raise
            self._depth -= 1
            if not self._depth:
                self._flush_or_reload()
            return out
    call.__name__, call.__doc__ = name, plain.__doc__
    return call


def _locked(name: str):
    plain = getattr(ProtectedTestStore, name)

    def call(self, *a, **kw):
        with self._lock:
            self._readable()
            return plain(self, *a, **kw)
    call.__name__, call.__doc__ = name, plain.__doc__
    return call


def _flush_or_reload(self) -> None:
    try:
        self._flush()
    except BaseException:
        self._reload()                       # memory never runs ahead of disk
        raise


PersistentProtectedTestStore._flush_or_reload = _flush_or_reload
for _n, _v in list(vars(ProtectedTestStore).items()):
    if callable(_v) and not _n.startswith("_") and not isinstance(_v, (staticmethod, classmethod, type)):
        setattr(PersistentProtectedTestStore, _n, _locked(_n) if _n in _PURE else _transactional(_n))


def persistent_protected_store(root: str | os.PathLike, project_id: str, clock: Callable[[], str], *,
                               human_roles: Callable[[str], Iterable[str]] = lambda _id: (),
                               operator_allowed: Callable[[str], bool] = lambda _pid: False,
                               reviewer_roles: frozenset[str] = DEFAULT_REVIEWER_ROLES,
                               sandbox_roots: Iterable[str | os.PathLike] = (),
                               seal_key: bytes | None = None, cipher: Any = None, owner_retires: bool = False) -> PersistentProtectedTestStore:
    """The project's tier-2 protected test store under the controller-only ``root``, loaded and verified (see the
    module docstring). Refused when the location is reachable by anyone but the controller, or the file was altered."""
    if not os.path.lexists(root):
        prepare_state_dir(root)              # a new root is created 0700; an existing one is checked, never repaired
    path = store_path(root, project_id)
    roots = list(sandbox_roots)
    bad = _private_problems(path, roots)
    if bad:
        raise PolicyDenied("protected store location is reachable by a non-controller identity (tier 2, FR-VR-04)",
                           findings=bad)
    existed = path.exists()
    s = PersistentProtectedTestStore(project_id, clock, human_roles=human_roles, reviewer_roles=reviewer_roles,
                                     operator_allowed=operator_allowed, path=path, seal_key=seal_key, cipher=cipher, owner_retires=owner_retires)
    s._load()
    if not existed:
        os.chmod(path, 0o600)
    return s


__all__ = ["FORMAT", "PersistentProtectedTestStore", "access_entries", "persistent_protected_store", "retire_store", "store_path", "stored_content",
           "unsealed_content"]
