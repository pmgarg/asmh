"""Content-addressed artifact store and append-only evidence store (S1.12.2; FR-DT-03; LLD C18.1; K3 sections 2, 4).

ArtifactStore: write-once by SHA-256 digest. `put(bytes)` stores under its digest; writing the same bytes again is a
no-op returning the same digest; nothing can replace a stored object (the path is created exclusively and made
read-only), and `get` re-hashes on read, so a modified file is detected and refused rather than served.

EvidenceStore: append-only SQLite (WAL, synchronous=FULL). Rows are DSSE envelopes keyed by record id, with an index
(evidence_id, subject, outcome) for evidence and (revocation_id, evidence_id) for revocations. Only VERIFIED envelopes
are appended (the caller passes the verifier). Inserting an id that exists is refused (a byte-identical repeat is a
no-op); UPDATE and DELETE are blocked by triggers. Revocation is a new row, never a change to the evidence row.

Owner review A11: a store is bound to ONE project (`project_id`): it refuses evidence of another project, its subject
index key starts with the project, and every read (get, by_subject) returns only that project's records, verified on
read. A revocation is followed, after it commits, by every registered `on_revocation(evidence_id)` listener (the
composition wires gate and approval invalidation); consumers also re-derive status at use (REVOKED never satisfies),
so a persisted PASS is never authoritative by itself.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import sqlite3
import stat
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Mapping

from asmh.core.api import Conflict, NotFound, PolicyDenied, SharedConnection, ValidationError, canonical_json, listing

_HEX = set("0123456789abcdef")


# K5 data classes a plane store may hold (SECRET lives only in the vault). Mirrors common.schema.json#/$defs/dataClass
STORE_DATA_CLASSES = frozenset({"SOURCE_CODE", "SPEC", "PROMPT_TRACE", "PROJECT_MEMORY", "TEST_DATA", "CUSTOMER_DATA",
                                "EVIDENCE_AUDIT"})


def _require_tag(tag: Any, what: str) -> str:
    """cp22d Fpolicy-05 (NFR-PR-01): a write without a valid K5 data-class tag is refused (fail closed)."""
    if tag == "SECRET":
        raise PolicyDenied(f"{what} refused: SECRET is stored only in the vault")
    if not isinstance(tag, str) or tag not in STORE_DATA_CLASSES:
        raise ValidationError(f"{what} refused: data-class tag {tag!r} is not a K5 data class (NFR-PR-01)")
    return tag


def _phase_gate(tag: str, what: str) -> None:
    """CR-0029 R3-a (owner decision 2026-12-21: "Stores also refuse customer data in phase 1"): a write of a class the
    runtime phase's governance profile does not admit (phase 1: CUSTOMER_DATA) is refused by every store, with or
    without the plane's cipher and whatever the data protection status."""
    from asmh.core.api import RUNTIME_PHASE, store_class_refusal
    store_class_refusal(tag, RUNTIME_PHASE, what)


def _sensitive_gate(cipher: Any, tag: str) -> None:
    """Checkpoint 23 fix wave 2 (Fpolicy-08 / P2-POLICY-CORE-03): a store built with the plane's cipher applies the
    plane's sensitive-class gate (CUSTOMER_DATA refused while data protection is not proved), whoever built it."""
    gate = getattr(cipher, "sensitive_gate", None)
    if gate is not None:
        gate(tag)


class ArtifactStore:
    """cp22d Fpolicy-05: every object carries its K5 data class (`put(data, data_class=...)`, kept beside the object as
    `<digest>.class`, read-only); an untagged put is refused, and the same bytes stored again under another class are
    refused (one object, one class: its retention and model exposure follow it)."""

    def __init__(self, root: str | os.PathLike, *, project_id: str | None = None, cipher: Any = None):
        """cp23 B1 (Fpolicy-05, NFR-PR-04): with `cipher` (asmh.security ProjectCipher) the store is bound to ONE
        project and every object is sealed on disk under that project's content key, its digest and data class bound
        as associated data (the path stays the plaintext digest: content addressing); `get` opens and re-hashes.
        SEC-01: the key is the one of the object's class and day of writing. `expire` deletes the objects of such a scope at the
        end of its retention period; the digest and the class stay (`<digest>.class`, `<digest>.expired`), and must be the
        ones the plane's log lists for that scope."""
        if cipher is not None and not (isinstance(project_id, str) and project_id.startswith("prj_")):
            raise ValidationError("an encrypted artifact store is bound to one project (prj_ id)")
        self.root, self.project_id, self.cipher = Path(root), project_id, cipher
        self.root.mkdir(parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)

    def _aad(self, digest: str, tag: str) -> dict[str, Any]:
        return {"store": "artifact", "digest": digest, "class": tag}

    def _path(self, digest: str) -> Path:
        if not (isinstance(digest, str) and digest.startswith("sha256:") and len(digest) == 71
                and set(digest[7:]) <= _HEX):
            raise ValidationError(f"not a sha256 digest: {digest!r}")
        h = digest[7:]
        return self.root / h[:2] / h

    def put(self, data: bytes, *, data_class: str | None = None) -> str:
        tag = _require_tag(data_class, "artifact write")
        _phase_gate(tag, "artifact write")
        _sensitive_gate(self.cipher, tag)
        if not isinstance(data, (bytes, bytearray)):
            raise ValidationError("artifacts are stored as bytes")
        digest = "sha256:" + hashlib.sha256(data).hexdigest()
        p = self._path(digest)
        p.parent.mkdir(exist_ok=True)
        with self._alone():
            new = not self._whole(p, digest)
            if new:
                self._write(p.with_name(p.name + ".class"), tag.encode())
                self._write(p, self._stored(digest, tag, bytes(data)))          # last: with it, the object is there
        if new:
            return digest
        try:
            return self._put_again(p, digest, tag, data, data_class)
        except (NotFound, FileNotFoundError):              # its period ended just now, by the job of another trial: a new object
            if os.path.lexists(p):
                raise
            return self.put(data, data_class=data_class)

    def _put_again(self, p: Path, digest: str, tag: str, data: bytes, data_class: str | None) -> str:
        """`put` of bytes that are there."""
        if self.cipher is not None and self.cipher.expired(self.project_id, self.cipher.scope_of(p.read_bytes())):
            # V-UB-09: its key is destroyed and only its deletion is not finished (a crash); written again, it is a new object
            self._require_listed(str(self.cipher.scope_of(p.read_bytes())))
            self._remove(p, str(self.cipher.scope_of(p.read_bytes())))
            return self.put(data, data_class=data_class)
        self.get(digest)                    # existing object must still match its digest
        if self.data_class(digest) != tag:
            raise Conflict(f"artifact {digest} is stored as {self.data_class(digest)}, not {tag}")
        if self.cipher is not None and self.cipher.scope_of(p.read_bytes()) != self.cipher.day_scope(tag, self.project_id):
            with self._alone():                # the same bytes on a later day: their retention period starts again, the content stays
                self._write(p, self._stored(digest, tag, bytes(data)))
        return digest

    @contextmanager
    def _alone(self) -> Iterator[None]:
        """One writer of this store at a time, in whatever process; the lock ends with it."""
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def _whole(self, p: Path, digest: str) -> bool:
        """Whether an object is there. V-XE-07: an empty file that is no empty object was left by a writer that was killed before it wrote
        (it opened the final name first): nothing was ever stored there."""
        try:
            size = os.lstat(p).st_size
        except FileNotFoundError:
            return False
        return size > 0 or self.cipher is None and digest == "sha256:" + hashlib.sha256(b"").hexdigest()

    @staticmethod
    def _write(path: Path, data: bytes) -> None:
        """The whole file or none, read-only. Under `_alone`, so what a killed writer left under the same temporary name is written over."""
        tmp = path.with_name(f".{path.name}.tmp")
        tmp.unlink(missing_ok=True)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise

    def _stored(self, digest: str, tag: str, data: bytes) -> bytes:
        return data if self.cipher is None else self.cipher.seal(self.project_id, self._aad(digest, tag), data,
                                                                 scope=self.cipher.day_scope(tag, self.project_id))

    def expire(self, scope: str) -> list[str]:
        """Delete every object sealed under `scope` (its key is destroyed). Returns their digests; safe to repeat."""
        out = []
        for tag_path in listing.entries(self.root, "??", "*.class"):
            p = tag_path.with_suffix("")
            if p.is_file() and self.cipher.scope_of(p.read_bytes()) == scope:
                self._remove(p, scope)
                out.append("sha256:" + p.name)
        return out

    @staticmethod
    def _ended(p: Path) -> list[str]:
        """The scopes `p` was deleted with: one line each in `<digest>.expired`, which stays when the same bytes are written again."""
        try:
            return p.with_name(p.name + ".expired").read_text().split()
        except FileNotFoundError:
            return []

    def _remove(self, p: Path, scope: str) -> None:
        ended = self._ended(p)
        if scope not in ended:
            note = p.with_name(p.name + ".expired")
            tmp = note.with_name(f".{p.name}.{os.getpid()}-{threading.get_ident()}.expired")
            tmp.write_text("\n".join([*ended, scope]))
            os.replace(tmp, note)
        p.unlink()

    def named(self) -> dict[str, set[str]]:
        """Scope -> the digests of every object that is sealed under it or, by its note, was deleted with it."""
        out: dict[str, set[str]] = {}
        for tag_path in listing.entries(self.root, "??", "*.class"):
            p = tag_path.with_suffix("")
            scopes = set(self._ended(p))
            if p.is_file():
                try:
                    with open(p, "rb") as f:
                        scopes.add(str(self.cipher.scope_of(f.read(1024))))
                except FileNotFoundError:
                    scopes |= set(self._ended(p))           # deleted since the look: its note, which comes first, says with what
                except PolicyDenied:
                    pass                                    # not sealed: reported where the boundary is checked, refused where it is read
            for scope in scopes:
                out.setdefault(scope, set()).add("sha256:" + p.name)
        return out

    def _require_listed(self, scope: str) -> None:
        """V-WB-05: a header or a note that names an expired scope proves nothing by itself; the log lists what was deleted."""
        self.cipher.require_listed(self.project_id, scope, "artifacts", self.named().get(scope, set()))

    def get(self, digest: str) -> bytes:
        p = self._path(digest)
        try:
            st = os.lstat(p)
            data = p.read_bytes() if stat.S_ISREG(st.st_mode) else b""
        except FileNotFoundError:
            ended = [s for s in self._ended(p) if self.cipher is not None and self.cipher.expired(self.project_id, s)]
            for scope in ended:
                self._require_listed(scope)
            if ended:
                raise NotFound(f"artifact {digest} was deleted at the end of its retention period ({ended[-1]})") from None
            raise NotFound(f"artifact {digest} not found") from None
        if not stat.S_ISREG(st.st_mode):
            raise Conflict(f"artifact {digest} is not a regular file")
        if self.cipher is not None:
            scope = self.cipher.scope_of(data)
            if self.cipher.expired(self.project_id, scope):
                self._require_listed(str(scope))
            data = self.cipher.open(self.project_id, self._aad(digest, self.data_class(digest)), data)
        if "sha256:" + hashlib.sha256(data).hexdigest() != digest:
            raise Conflict(f"artifact {digest} was modified on disk (content no longer matches its digest)")
        return data

    def exists(self, digest: str) -> bool:
        return self._path(digest).exists()

    def data_class(self, digest: str) -> str:
        """The object's K5 data class. An object without its tag (stored before cp22d) is refused, not guessed."""
        p = self._path(digest)
        try:
            return _require_tag(p.with_name(p.name + ".class").read_text().strip(), f"artifact {digest}")
        except FileNotFoundError:
            raise PolicyDenied(f"artifact {digest} carries no data-class tag (NFR-PR-01)") from None

    def overwrite(self, digest: str, data: bytes) -> None:
        """There is no overwrite: every attempt is refused (FR-DT-03)."""
        raise Conflict(f"artifact {digest} is write-once; overwrite refused")


_SCHEMA = """
CREATE TABLE IF NOT EXISTS evidence (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  record_id TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL CHECK (kind IN ('EVIDENCE','REVOCATION')),
  evidence_id TEXT NOT NULL,
  subject_key TEXT NOT NULL,
  outcome TEXT,
  signer TEXT NOT NULL,
  payload_digest TEXT NOT NULL,
  envelope TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS evidence_by_subject ON evidence(subject_key, kind);
CREATE INDEX IF NOT EXISTS evidence_by_evidence ON evidence(evidence_id, kind);
CREATE TRIGGER IF NOT EXISTS evidence_no_update BEFORE UPDATE ON evidence
  BEGIN SELECT RAISE(ABORT, 'evidence store is append-only'); END;
CREATE TRIGGER IF NOT EXISTS evidence_no_delete BEFORE DELETE ON evidence
  BEGIN SELECT RAISE(ABORT, 'evidence store is append-only'); END;
"""


def subject_key(record: Mapping[str, Any]) -> str:
    """Index key of what evidence is about: project, scope, and the requirement criterion or gate item."""
    s = record["subject"]
    if "requirement" in s:
        r = s["requirement"]
        about = f"req:{r['id']}@{r['version']}#{r.get('criterion_id', '')}"
    elif "gate_item" in s:
        about = f"gate:{s['gate_item']['gate']}/{s['gate_item']['item']}"
    else:
        about = "commit:" + s["source_commit"]
    project = record.get("project_id")
    if not isinstance(project, str) or not project:
        raise ValidationError("an evidence subject is always project-scoped")
    return f"{project}|{record['scope']}|{about}"


class EvidenceStore:
    def __init__(self, path: str | os.PathLike, verifier: Any, *, project_id: str, cipher: Any = None):
        """cp23 B1: with `cipher` every stored envelope (the evidence payload body) is sealed under the project's
        content key; the index columns (ids, subject key, outcome, signer, payload digest) stay in clear and are bound
        as associated data, so a row cannot be moved to another record, store or project."""
        if not isinstance(project_id, str) or not project_id.startswith("prj_"):
            raise ValidationError("an evidence store is bound to one project (prj_ id)")
        self.project_id, self.cipher = project_id, cipher
        self._listeners: list[Callable[[str], None]] = []
        self.verifier = verifier
        self._lock = threading.Lock()
        self._conn = SharedConnection(sqlite3.connect(os.fspath(path), isolation_level=None, check_same_thread=False))
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.executescript(_SCHEMA)

    def close(self) -> None:
        self._conn.close()

    _COLS = "record_id, kind, evidence_id, subject_key, outcome, signer, payload_digest, envelope"

    def _aad(self, row: tuple) -> dict[str, Any]:
        return {"store": "evidence", "record_id": row[0], "kind": row[1], "evidence_id": row[2],
                "subject_key": row[3], "outcome": row[4], "signer": row[5], "payload_digest": row[6]}

    def _text(self, row: tuple) -> str:
        """The envelope text of a stored row, opened when the store is encrypted (a plaintext row in an encrypted
        store, or a sealed row that does not open for this row, is refused)."""
        if self.cipher is None:
            return row[7]
        try:
            sealed = json.loads(row[7])
        except ValueError:
            sealed = None
        return self.cipher.open_json(self.project_id, self._aad(row), sealed)

    def require_open(self, record_ids: Iterable[str]) -> None:
        """Each of these rows opens for its own columns under the key its header names; PolicyDenied for the first that does not."""
        for rid in record_ids:
            self._text(self._conn.execute(f"SELECT {self._COLS} FROM evidence WHERE record_id = ?", (rid,)).fetchone())

    def _expired(self, row: tuple) -> bool:
        """SEC-01: the row's retention period ended and its key was destroyed. The row stays, with its digest and metadata, and is no
        evidence any more: lists leave it out, `get` says that it expired."""
        if self.cipher is None:
            return False
        try:
            return self.cipher.expired(self.project_id, self.cipher.scope_of(json.loads(row[7])))
        except (ValueError, PolicyDenied):
            return False                                       # not a sealed row: refused where it is read

    def _insert(self, row: tuple, data_class: str = "EVIDENCE_AUDIT") -> None:
        record_id, envelope = row[0], row[-1]
        with self._lock:
            cur = self._conn.execute(f"SELECT {self._COLS} FROM evidence WHERE record_id = ?", (record_id,)).fetchone()
            if cur is not None:
                if self._text(cur) == envelope:
                    return                                     # byte-identical repeat: no-op
                raise Conflict(f"record {record_id} already stored; evidence is append-only (overwrite refused)")
            if self.cipher is not None:
                row = row[:-1] + (canonical_json(self.cipher.seal_json(
                    self.project_id, self._aad(row), envelope, scope=self.cipher.day_scope(data_class, self.project_id))).decode("utf-8"),)
            self._conn.execute(f"INSERT INTO evidence ({self._COLS}) VALUES (?,?,?,?,?,?,?,?)", row)

    def on_revocation(self, listener: Callable[[str], None]) -> None:
        """Called with the evidence id after each NEW signed revocation is stored (gate/approval invalidation)."""
        self._listeners.append(listener)

    def append_evidence(self, envelope: Mapping[str, Any]) -> str:
        v = self.verifier.verify_evidence(envelope)
        rec = v.record
        if rec["project_id"] != self.project_id:
            raise PolicyDenied(f"evidence of project {rec['project_id']} refused by the store of {self.project_id}")
        _require_tag(rec.get("data_class"), f"evidence {rec.get('id')}")      # cp22d Fpolicy-05 (NFR-PR-01)
        _phase_gate(rec["data_class"], f"evidence {rec.get('id')}")
        _sensitive_gate(self.cipher, rec["data_class"])
        env_text = canonical_json(envelope).decode("utf-8")
        self._insert((rec["id"], "EVIDENCE", rec["id"], subject_key(rec), rec["result"]["outcome"],
                      v.signer_identity, v.payload_digest, env_text), rec["data_class"])
        return rec["id"]

    def append_revocation(self, envelope: Mapping[str, Any]) -> str:
        v = self.verifier.verify_revocation(envelope)
        rec = v.record
        if getattr(v, "key_project", None) not in (None, self.project_id):
            raise PolicyDenied(f"revocation signed with project {v.key_project}'s key refused by the store of "
                               f"{self.project_id} (re-review CP16-05)")
        self.get(rec["evidence_id"])                 # this project's, verified (NotFound otherwise)
        new = self._conn.execute("SELECT 1 FROM evidence WHERE record_id = ?", (rec["revocation_id"],)).fetchone() is None
        self._insert((rec["revocation_id"], "REVOCATION", rec["evidence_id"], "", None, v.signer_identity,
                      v.payload_digest, canonical_json(envelope).decode("utf-8")))
        if new:
            self.notify_revoked(rec["evidence_id"])
        return rec["revocation_id"]

    def notify_revoked(self, evidence_id: str) -> None:
        """Tell every listener that `evidence_id` is revoked. A caller that finds its revocation already stored (it was ended
        before the listeners had all run) calls this again; the listeners are safe to repeat (V-IB-01)."""
        if evidence_id not in self.revoked_ids():
            raise NotFound(f"evidence {evidence_id} is not revoked")
        for listener in list(self._listeners):
            listener(evidence_id)

    def _row(self, evidence_id: str, kind: str):
        row = self._conn.execute(f"SELECT {self._COLS} FROM evidence WHERE evidence_id = ? AND kind = ? ORDER BY seq "
                                 "LIMIT 1", (evidence_id, kind)).fetchone()
        return None if row is None else (self._text(row),)

    def _envelopes(self, where: str, params: tuple = ()) -> list[str]:
        rows = self._conn.execute(f"SELECT {self._COLS} FROM evidence WHERE {where} ORDER BY seq", params).fetchall()
        gone = [r for r in rows if self._expired(r)]
        if gone:                                       # V-UB-03: left out only when the log lists exactly these rows as deleted
            named: dict[str, list[str]] = {}
            for rid, envelope in self._conn.execute("SELECT record_id, envelope FROM evidence").fetchall():
                named.setdefault(str(self.cipher.scope_of(json.loads(envelope))), []).append(rid)
            for scope in {str(self.cipher.scope_of(json.loads(r[7]))) for r in gone}:
                self.cipher.require_listed(self.project_id, scope, "evidence", named[scope])
            gone_ids = {r[0] for r in gone}
            rows = [r for r in rows if r[0] not in gone_ids]
        return [self._text(r) for r in rows]

    def unsealed_count(self) -> int:
        """cp23 B1: rows whose envelope is not sealed (0 on an encrypted store written only through it)."""
        n = 0
        for (e,) in self._conn.execute("SELECT envelope FROM evidence"):
            try:
                v = json.loads(e)
            except ValueError:
                v = None
            if not (isinstance(v, dict) and v.get("asmh_sealed") == "v1"):
                n += 1
        return n

    def get(self, evidence_id: str) -> Mapping[str, Any]:
        """The evidence record, re-verified on every read (a tampered row is rejected, not served)."""
        row = self._row(evidence_id, "EVIDENCE")
        if row is None:
            raise NotFound(f"evidence {evidence_id} not found")
        rec = self.verifier.verify_evidence(json.loads(row[0])).record
        if rec["project_id"] != self.project_id:
            raise NotFound(f"evidence {evidence_id} not found in project {self.project_id}")
        return rec

    def envelope(self, evidence_id: str) -> dict[str, Any]:
        """The signed envelope of this project's evidence `evidence_id`, verified before it is returned (a replay can
        re-verify the signature itself rather than trust a seal). Read-only: a copy, never the stored row."""
        row = self._row(evidence_id, "EVIDENCE")
        if row is None:
            raise NotFound(f"evidence {evidence_id} not found")
        env = json.loads(row[0])
        if self.verifier.verify_evidence(env).record["project_id"] != self.project_id:
            raise NotFound(f"evidence {evidence_id} not found in project {self.project_id}")
        return env

    def revocation_envelopes(self) -> list[dict[str, Any]]:
        """Every signed revocation envelope of this store, each verified before it is returned, in storage order."""
        out = []
        for e in self._envelopes("kind = 'REVOCATION'"):
            env = json.loads(e)
            self.verifier.verify_revocation(env)
            out.append(env)
        return out

    def revoked_ids(self) -> set[str]:
        out = set()
        for env in self._envelopes("kind = 'REVOCATION'"):
            out.add(self.verifier.verify_revocation(json.loads(env)).record["evidence_id"])
        return out

    def all_evidence(self) -> list[Mapping[str, Any]]:
        """Every evidence record of this project, re-verified on read (a tampered row raises, it is never served)."""
        recs = [self.verifier.verify_evidence(json.loads(e)).record for e in self._envelopes("kind = 'EVIDENCE'")]
        return [r for r in recs if r["project_id"] == self.project_id]

    def by_subject(self, record_like: Mapping[str, Any]) -> list[Mapping[str, Any]]:
        """This project's evidence about exactly the subject of `record_like` (its project_id, when given, must be
        this store's)."""
        if record_like.get("project_id", self.project_id) != self.project_id:
            raise PolicyDenied("cross-project evidence lookup refused")
        key = subject_key({**record_like, "project_id": self.project_id})
        return [self.verifier.verify_evidence(json.loads(e)).record
                for e in self._envelopes("subject_key = ? AND kind = 'EVIDENCE'", (key,))]
