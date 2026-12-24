"""The product evidence store of a composed control plane (FR-VR-39, FR-EV-21; S2.8.4): evidence bundles outlive the session call.

A committed product validation session names its bundle (every action and observation, exploration, comparisons) by digest. The
composed plane built a new in-memory store for every call, so the bundle was gone as soon as the session ended and nobody could
review what a verdict rests on. :func:`product_evidence_stores` gives one store per project:

* with the plane's controller-only ``root`` (``protected_root``) in one SQLite file, ``<project>.product-evidence.sqlite``, under the
  same location rules as the protected test store (0700 directory, not reachable by a sandbox, group or others; else refused). A
  bundle and its access-log entry are one transaction;
* without one (development and tests) in memory for the life of the plane.

TRUST: only the controller's uid can write the file. A read recomputes the bundle's digest, which the hash-chained event log binds
through the session record, so an altered bundle is refused even if the file's own row digest was altered with it; the access log
is a hash chain checked when the file is opened. The session RECORD is not kept here: the event log is its only copy."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from contextlib import closing
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import NotFound, PolicyDenied, ValidationError, canonical_json, prepare_state_dir
from asmh.verify.product_store import AccessRecord, ProductEvidenceStore, _digest
from asmh.verify.protected_persist import _private_problems, store_path

SCHEMA = """
CREATE TABLE IF NOT EXISTS evidence (digest TEXT PRIMARY KEY, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS access_log (seq INTEGER PRIMARY KEY, entry TEXT NOT NULL);
"""


class DurableProductEvidenceStore(ProductEvidenceStore):
    """The product evidence store backed by ``path``; one process holds it (a second writer's log entry is refused)."""

    def __init__(self, path: Path, project_id: str, clock: Callable[[], str], *, human_roles=lambda _id: ()):
        super().__init__(project_id, clock, human_roles)
        self.path, self._lock = path, threading.RLock()
        try:
            with closing(self._connect()) as c:
                c.executescript(SCHEMA)
                rows = c.execute("SELECT entry FROM access_log ORDER BY seq").fetchall()
            self._log = [AccessRecord(**json.loads(e)) for (e,) in rows]
        except (sqlite3.DatabaseError, ValueError, TypeError) as x:
            raise PolicyDenied(f"product evidence store {path.name} is unreadable ({type(x).__name__}); refused, not reset") from None
        if self.verify_log():
            raise PolicyDenied(f"product evidence store {path.name}: its access log was altered; refused, not reset")
        self._persisted = len(self._log)

    def _connect(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.path, isolation_level=None, timeout=10)
        c.execute("PRAGMA synchronous=FULL")
        return c

    def _commit(self, evidence: tuple[str, str] | None = None) -> None:
        """The new access-log entries, with the bundle they admitted, in one transaction."""
        with closing(self._connect()) as c:
            c.execute("BEGIN IMMEDIATE")
            try:
                if evidence is not None:
                    c.execute("INSERT OR IGNORE INTO evidence VALUES (?, ?)", evidence)
                c.executemany("INSERT INTO access_log VALUES (?, ?)",
                              [(r.seq, json.dumps(vars(r), sort_keys=True)) for r in self._log[self._persisted:]])
                c.execute("COMMIT")
            except BaseException:
                c.execute("ROLLBACK")
                del self._log[self._persisted:]
                raise
        self._persisted = len(self._log)

    def _gate(self, principal, action, kind, target, purpose, roles) -> None:
        try:
            super()._gate(principal, action, kind, target, purpose, roles)
        except (PolicyDenied, ValidationError):
            self._commit()                               # a denied access is logged durably too
            raise

    def put(self, principal: Mapping, kind: str, item_id: str, body: Mapping, *, purpose: str) -> str:
        with self._lock:
            self._gate(principal, "write", kind, item_id, purpose, {"controller"})
            got = _digest(body)
            if kind == "session":
                self._commit()                           # committed in the event log; only the access is recorded here
                return got
            if kind != "evidence" or got != item_id:
                del self._log[self._persisted:]
                raise ValidationError(f"product evidence is stored under its own digest ({kind} {item_id})")
            self._commit((item_id, canonical_json(body).decode()))
            return got

    def get(self, principal: Mapping, kind: str, item_id: str, *, purpose: str) -> dict:
        with self._lock:
            self._gate(principal, "read", kind, item_id, purpose, {"controller", "reader"})
            self._commit()
            with closing(self._connect()) as c:
                row = c.execute("SELECT body FROM evidence WHERE digest = ?", (item_id,)).fetchone() if kind == "evidence" else None
        if row is None:
            raise NotFound(f"no product {kind} {item_id}")
        body = json.loads(row[0])
        if _digest(body) != item_id:
            raise PolicyDenied(f"product evidence {item_id} was altered in the store; refused")
        return body


class _PlaneMemoryStore(ProductEvidenceStore):
    """Without a root: evidence for the life of the plane; a session id is written again when its first commit failed."""

    def put(self, principal: Mapping, kind: str, item_id: str, body: Mapping, *, purpose: str) -> str:
        if self._role(principal) == "controller" and (kind == "session" or self._items.get((kind, item_id)) == dict(body)):
            self._items.pop((kind, item_id), None)
        return super().put(principal, kind, item_id, body, purpose=purpose)


def evidence_path(root: str | os.PathLike, project_id: str) -> Path:
    return store_path(root, project_id).with_name(f"{project_id}.product-evidence.sqlite")


def product_evidence_stores(clock: Callable[[], str], *, human_roles: Callable[[str], Iterable[str]], root: Any = None,
                            sandbox_roots: Iterable[str | os.PathLike] = ()) -> Callable[[str], ProductEvidenceStore]:
    """``store_of(project_id)`` for :class:`asmh.verify.product_loop.ProductValidation`: one store per project and plane."""
    held: dict[str, ProductEvidenceStore] = {}
    lock, sandbox_roots = threading.Lock(), list(sandbox_roots)

    def store_of(project_id: str) -> ProductEvidenceStore:
        with lock:
            if project_id not in held:
                if root is None:
                    held[project_id] = _PlaneMemoryStore(project_id, clock, human_roles)
                else:
                    if not os.path.lexists(root):
                        prepare_state_dir(root)
                    path = evidence_path(root, project_id)
                    if not os.path.lexists(path):
                        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
                    bad = _private_problems(path, sandbox_roots)
                    if bad:
                        raise PolicyDenied("the product evidence store is reachable by a non-controller identity (FR-VR-39)", findings=bad)
                    held[project_id] = DurableProductEvidenceStore(path, project_id, clock, human_roles=human_roles)
            return held[project_id]
    return store_of


__all__ = ["DurableProductEvidenceStore", "evidence_path", "product_evidence_stores"]
