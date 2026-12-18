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

import hashlib
import json
import os
import sqlite3
import stat
import threading
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import Conflict, NotFound, PolicyDenied, ValidationError, canonical_json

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


class ArtifactStore:
    """cp22d Fpolicy-05: every object carries its K5 data class (`put(data, data_class=...)`, kept beside the object as
    `<digest>.class`, read-only); an untagged put is refused, and the same bytes stored again under another class are
    refused (one object, one class: its retention and model exposure follow it)."""

    def __init__(self, root: str | os.PathLike):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)

    def _path(self, digest: str) -> Path:
        if not (isinstance(digest, str) and digest.startswith("sha256:") and len(digest) == 71
                and set(digest[7:]) <= _HEX):
            raise ValidationError(f"not a sha256 digest: {digest!r}")
        h = digest[7:]
        return self.root / h[:2] / h

    def put(self, data: bytes, *, data_class: str | None = None) -> str:
        tag = _require_tag(data_class, "artifact write")
        if not isinstance(data, (bytes, bytearray)):
            raise ValidationError("artifacts are stored as bytes")
        digest = "sha256:" + hashlib.sha256(data).hexdigest()
        p = self._path(digest)
        p.parent.mkdir(exist_ok=True)
        tag_path = p.with_name(p.name + ".class")
        try:
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
        except FileExistsError:
            self.get(digest)                    # existing object must still match its digest
            if self.data_class(digest) != tag:
                raise Conflict(f"artifact {digest} is stored as {self.data_class(digest)}, not {tag}")
            return digest
        try:
            tag_path.unlink(missing_ok=True)          # a tag left by an interrupted put of these same bytes
            tfd = os.open(tag_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
            with os.fdopen(tfd, "w") as f:
                f.write(tag)
        except BaseException:
            os.close(fd)
            os.unlink(p)
            raise
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        except BaseException:
            os.unlink(p)
            tag_path.unlink(missing_ok=True)
            raise
        return digest

    def get(self, digest: str) -> bytes:
        p = self._path(digest)
        try:
            st = os.lstat(p)
        except FileNotFoundError:
            raise NotFound(f"artifact {digest} not found")
        if not stat.S_ISREG(st.st_mode):
            raise Conflict(f"artifact {digest} is not a regular file")
        data = p.read_bytes()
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
    def __init__(self, path: str | os.PathLike, verifier: Any, *, project_id: str):
        if not isinstance(project_id, str) or not project_id.startswith("prj_"):
            raise ValidationError("an evidence store is bound to one project (prj_ id)")
        self.project_id = project_id
        self._listeners: list[Callable[[str], None]] = []
        self.verifier = verifier
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(os.fspath(path), isolation_level=None, check_same_thread=False)
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.executescript(_SCHEMA)

    def close(self) -> None:
        self._conn.close()

    def _insert(self, row: tuple) -> None:
        record_id, envelope = row[0], row[-1]
        with self._lock:
            cur = self._conn.execute("SELECT envelope FROM evidence WHERE record_id = ?", (record_id,)).fetchone()
            if cur is not None:
                if cur[0] == envelope:
                    return                                     # byte-identical repeat: no-op
                raise Conflict(f"record {record_id} already stored; evidence is append-only (overwrite refused)")
            self._conn.execute("INSERT INTO evidence (record_id, kind, evidence_id, subject_key, outcome, signer, "
                               "payload_digest, envelope) VALUES (?,?,?,?,?,?,?,?)", row)

    def on_revocation(self, listener: Callable[[str], None]) -> None:
        """Called with the evidence id after each NEW signed revocation is stored (gate/approval invalidation)."""
        self._listeners.append(listener)

    def append_evidence(self, envelope: Mapping[str, Any]) -> str:
        v = self.verifier.verify_evidence(envelope)
        rec = v.record
        if rec["project_id"] != self.project_id:
            raise PolicyDenied(f"evidence of project {rec['project_id']} refused by the store of {self.project_id}")
        _require_tag(rec.get("data_class"), f"evidence {rec.get('id')}")      # cp22d Fpolicy-05 (NFR-PR-01)
        env_text = canonical_json(envelope).decode("utf-8")
        self._insert((rec["id"], "EVIDENCE", rec["id"], subject_key(rec), rec["result"]["outcome"],
                      v.signer_identity, v.payload_digest, env_text))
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
            for listener in list(self._listeners):
                listener(rec["evidence_id"])
        return rec["revocation_id"]

    def _row(self, evidence_id: str, kind: str):
        return self._conn.execute("SELECT envelope FROM evidence WHERE evidence_id = ? AND kind = ? ORDER BY seq "
                                  "LIMIT 1", (evidence_id, kind)).fetchone()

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
        for (e,) in self._conn.execute("SELECT envelope FROM evidence WHERE kind = 'REVOCATION' ORDER BY seq"):
            env = json.loads(e)
            self.verifier.verify_revocation(env)
            out.append(env)
        return out

    def revoked_ids(self) -> set[str]:
        out = set()
        for (env,) in self._conn.execute("SELECT envelope FROM evidence WHERE kind = 'REVOCATION'"):
            out.add(self.verifier.verify_revocation(json.loads(env)).record["evidence_id"])
        return out

    def all_evidence(self) -> list[Mapping[str, Any]]:
        """Every evidence record of this project, re-verified on read (a tampered row raises, it is never served)."""
        rows = self._conn.execute("SELECT envelope FROM evidence WHERE kind = 'EVIDENCE' ORDER BY seq").fetchall()
        recs = [self.verifier.verify_evidence(json.loads(e)).record for (e,) in rows]
        return [r for r in recs if r["project_id"] == self.project_id]

    def by_subject(self, record_like: Mapping[str, Any]) -> list[Mapping[str, Any]]:
        """This project's evidence about exactly the subject of `record_like` (its project_id, when given, must be
        this store's)."""
        if record_like.get("project_id", self.project_id) != self.project_id:
            raise PolicyDenied("cross-project evidence lookup refused")
        key = subject_key({**record_like, "project_id": self.project_id})
        rows = self._conn.execute("SELECT envelope FROM evidence WHERE subject_key = ? AND kind = 'EVIDENCE' "
                                  "ORDER BY seq", (key,)).fetchall()
        return [self.verifier.verify_evidence(json.loads(e)).record for (e,) in rows]
