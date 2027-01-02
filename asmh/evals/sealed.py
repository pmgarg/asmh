"""Set registry and Z6 sealed store (FR-EV-05 mandatory control, FR-EV-02 mandatory control; LLD C17.3; S0.3.3;
review 02 IR09, IR10).

* Sets: TRAINING and VALIDATION may be used for iteration; PUBLIC_DEV sets (tasks whose hidden material is public or
  known to the builder) may be used for development and descriptive reports only, never for a final comparison;
  each SEALED-n set is consumed by exactly one final comparison. A sealed set found exposed is marked CONTAMINATED
  and can never be consumed (IR09).
* Single use is transactional (IR10). The registry is a SQLite database; every read goes to the database (no cached
  state), every change runs in one `BEGIN IMMEDIATE` transaction together with its hash-chained audit event, and the
  consuming step is a conditional update (`state = 'AVAILABLE'`), so two registry objects, threads or processes
  racing for the same set cannot both win. Final use is two-phase: `reserve_final` (AVAILABLE -> RESERVED, tasks
  released only after the commit) then `complete_final` (RESERVED -> RETIRED with the report digest). A crash
  between them leaves RESERVED; `recover` turns every RESERVED set into RETIRED/ABORTED. A reserved set never becomes
  AVAILABLE again: its material may already have been read.
* Identity (IR10): callers present a credential; the registry and the store accept only identities proven by an
  `Authenticator`. `HmacAuthenticator` verifies service tokens signed with a key held by the evaluation service.
  This is authentication inside one process, NOT runtime Z6 isolation: in the real environment the store runs in its
  own zone and binds to the platform workload identity (C19.2). No claim of runtime Z6 isolation is made here.
* Z6 store: hidden tests and sealed material are read only through `SealedStore.read`; every attempt, granted or
  denied, is appended under a file lock to a hash-chained access log.
* Sealed material never lives in the public repository (IR09): `check_corpus` refuses SEALED tasks in the repository
  corpus.
"""
from __future__ import annotations

import base64
import fcntl
import hashlib
import hmac
import json
import os
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Protocol

from asmh.core.api import Conflict, PolicyDenied, ValidationError, line_log, record_digest

EVALUATION_SERVICE = "asmh-evaluation-service"
ZONE_POLICY = {"Z6": frozenset({EVALUATION_SERVICE})}       # allow-list; everything else is denied
GENESIS = "sha256:" + "0" * 64
KINDS = ("TRAINING", "VALIDATION", "PUBLIC_DEV", "SEALED")
ITERATION_KINDS = ("TRAINING", "VALIDATION", "PUBLIC_DEV")


# ---------------------------------------------------------------- authentication
class Authenticator(Protocol):
    def identity(self, credential: str) -> str:
        """The authenticated identity of a credential; raises PolicyDenied when it does not verify."""
        ...


class HmacAuthenticator:
    """Service tokens `v1.<identity>.<expiry>.<mac>`; the MAC key never leaves the evaluation service."""

    def __init__(self, key: bytes, clock=time.time):
        if not isinstance(key, bytes) or len(key) < 32:
            raise ValidationError("authenticator key must be at least 32 random bytes")
        self._key, self._clock = key, clock

    def _mac(self, msg: str) -> str:
        return base64.urlsafe_b64encode(hmac.new(self._key, msg.encode(), hashlib.sha256).digest()).decode().rstrip("=")

    def issue(self, identity: str, ttl_s: int = 900) -> str:
        if not identity or "." in identity:
            raise ValidationError("identity must be non-empty and contain no '.'")
        msg = f"v1.{identity}.{int(self._clock()) + int(ttl_s)}"
        return f"{msg}.{self._mac(msg)}"

    def identity(self, credential: str) -> str:
        if not isinstance(credential, str) or credential.count(".") != 3:
            raise PolicyDenied("credential is not a service token")
        v, ident, exp, mac = credential.split(".")
        if v != "v1" or not hmac.compare_digest(mac, self._mac(f"{v}.{ident}.{exp}")):
            raise PolicyDenied("credential signature does not verify")
        if not exp.isdigit() or int(exp) < self._clock():
            raise PolicyDenied("credential expired")
        return ident


def _who(auth: Authenticator, credential: str) -> tuple[str | None, str]:
    try:
        return auth.identity(credential), ""
    except PolicyDenied as e:
        return None, str(e)


# ---------------------------------------------------------------- Z6 store access log (file, locked)
class AccessLog:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.touch(exist_ok=True)

    def entries(self) -> list[dict]:
        out = []
        for n, line in enumerate(line_log.whole_lines(self.path.read_bytes(), self.path), 1):
            try:
                out.append(dict(json.loads(line)))
            except (ValueError, TypeError):
                raise ValidationError(f"line {n} of the access log {self.path} is no entry: the log was altered") from None
        return out

    def append(self, identity: str, action: str, resource: str, granted: bool, reason: str = "") -> dict:
        with self.path.open("r+b") as f:
            fcntl.flock(f, fcntl.LOCK_EX)              # read-last + append is one critical section across processes
            lines = [ln for ln in line_log.whole_lines(f.read(), self.path) if ln]
            prev = json.loads(lines[-1])["digest"] if lines else GENESIS
            body = {"seq": len(lines) + 1, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "identity": identity, "action": action, "resource": resource, "granted": granted,
                    "reason": reason, "prev": prev}
            body["digest"] = record_digest(body)
            line_log.append_line(f, json.dumps(body, sort_keys=True).encode())
        return body

    def verify(self) -> list[str]:
        return _verify_chain(self.entries())


def _verify_chain(entries: list[dict]) -> list[str]:
    prev = GENESIS
    for i, e in enumerate(entries, 1):
        body = {k: v for k, v in e.items() if k != "digest"}
        if e.get("seq") != i or e.get("prev") != prev or record_digest(body) != e.get("digest"):
            return [f"audit chain broken at entry {i}"]
        prev = e["digest"]
    return []


class SealedStore:
    """Z6: tier 3 material (hidden tests, sealed-set tasks). `root` is the store directory."""

    def __init__(self, root: Path, log: AccessLog, auth: Authenticator):
        self.root, self.log, self.auth = Path(root), log, auth

    def read(self, credential: str, relpath: str) -> bytes:
        ident, why = _who(self.auth, credential)
        target = (self.root / relpath).resolve()
        if ident is None:
            self.log.append("unauthenticated", "read", relpath, False, why)
            raise PolicyDenied(f"sealed store: {why}")
        if self.root.resolve() not in target.parents:
            self.log.append(ident, "read", relpath, False, "path outside store")
            raise PolicyDenied("path outside the sealed store")
        if ident not in ZONE_POLICY["Z6"]:
            self.log.append(ident, "read", relpath, False, "identity not allowed in Z6")
            raise PolicyDenied(f"{ident} may not read the sealed store (Z6)")
        if not target.is_file():
            self.log.append(ident, "read", relpath, False, "not found")
            raise ValidationError(f"{relpath} not in the sealed store")
        self.log.append(ident, "read", relpath, True)
        return target.read_bytes()


# ---------------------------------------------------------------- set registry (SQLite, transactional)
@dataclass(frozen=True)
class SetEntry:
    id: str
    kind: str
    tasks: tuple[str, ...]
    state: str                      # AVAILABLE | RESERVED | RETIRED | CONTAMINATED
    used_by: dict | None


@dataclass(frozen=True)
class Reservation:
    set_id: str
    reservation_id: str
    tasks: tuple[str, ...]


class SetRegistry:
    def __init__(self, path: Path, auth: Authenticator, timeout_s: float = 30.0):
        self.path, self.auth = Path(path), auth
        self._timeout = timeout_s
        with self._tx() as db:
            db.execute("CREATE TABLE IF NOT EXISTS sets (id TEXT PRIMARY KEY, kind TEXT NOT NULL, tasks TEXT NOT "
                       "NULL, state TEXT NOT NULL, used_by TEXT)")
            db.execute("CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, body TEXT NOT NULL)")

    @contextmanager
    def _tx(self):
        db = sqlite3.connect(self.path, timeout=self._timeout, isolation_level=None)
        try:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
            except BaseException:
                db.execute("ROLLBACK")
                raise
            db.execute("COMMIT")
        finally:
            db.close()

    @staticmethod
    def _event(db, identity: str, action: str, resource: str, granted: bool, detail: str = "") -> None:
        row = db.execute("SELECT seq, body FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        seq, prev = (row[0] + 1, json.loads(row[1])["digest"]) if row else (1, GENESIS)
        body = {"seq": seq, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "identity": identity,
                "action": action, "resource": resource, "granted": granted, "reason": detail, "prev": prev}
        body["digest"] = record_digest(body)
        db.execute("INSERT INTO events (seq, body) VALUES (?, ?)", (seq, json.dumps(body, sort_keys=True)))

    def _refuse(self, identity: str, action: str, resource: str, reason: str, exc):
        with self._tx() as db:
            self._event(db, identity, action, resource, False, reason)
        raise exc(reason)

    def _service(self, credential: str, action: str, resource: str) -> str:
        ident, why = _who(self.auth, credential)
        if ident is None:
            self._refuse("unauthenticated", action, resource, why, PolicyDenied)
        if ident != EVALUATION_SERVICE:
            self._refuse(ident, action, resource, f"{ident} may not {action} sealed sets", PolicyDenied)
        return ident

    def _read(self, sql: str, args: tuple = ()) -> list:
        db = sqlite3.connect(self.path, timeout=self._timeout)
        try:
            return db.execute(sql, args).fetchall()
        finally:
            db.close()

    # -- reads (always from the database)
    def get(self, set_id: str) -> SetEntry | None:
        r = self._read("SELECT id, kind, tasks, state, used_by FROM sets WHERE id = ?", (set_id,))
        if not r:
            return None
        r = r[0]
        return SetEntry(r[0], r[1], tuple(json.loads(r[2])), r[3], json.loads(r[4]) if r[4] else None)

    def all(self) -> list[SetEntry]:
        return [self.get(r[0]) for r in self._read("SELECT id FROM sets ORDER BY id")]

    def events(self) -> list[dict]:
        return [json.loads(r[0]) for r in self._read("SELECT body FROM events ORDER BY seq")]

    # -- changes
    def register(self, credential: str, set_id: str, kind: str, tasks: Iterable[str]) -> None:
        ident = self._service(credential, "register", set_id)
        tasks = sorted(tasks)
        if kind not in KINDS:
            raise ValidationError(f"unknown set kind {kind}")
        if kind == "SEALED" and not set_id.startswith("SEALED-"):
            raise ValidationError("sealed set ids are SEALED-<n>")
        if not tasks or len(set(tasks)) != len(tasks):
            raise ValidationError("a set needs distinct tasks")
        with self._tx() as db:
            if db.execute("SELECT 1 FROM sets WHERE id = ?", (set_id,)).fetchone():
                raise Conflict(f"set {set_id} already registered")
            rows = db.execute("SELECT tasks, state FROM sets").fetchall()
            used = {t for ts, st in rows if st != "CONTAMINATED" for t in json.loads(ts)}
            overlap = used & set(tasks)
            if overlap:
                raise Conflict(f"tasks already in another set: {sorted(overlap)}")
            burnt = {t for ts, st in rows if st == "CONTAMINATED" for t in json.loads(ts)} & set(tasks)
            if burnt and kind != "PUBLIC_DEV":
                raise Conflict(f"contaminated tasks may only be registered as PUBLIC_DEV: {sorted(burnt)}")
            db.execute("INSERT INTO sets (id, kind, tasks, state, used_by) VALUES (?, ?, ?, 'AVAILABLE', NULL)",
                       (set_id, kind, json.dumps(tasks)))
            self._event(db, ident, "register", set_id, True, kind)

    def iteration_tasks(self, credential: str, set_ids: Iterable[str]) -> list[str]:
        ident = _who(self.auth, credential)[0] or "unauthenticated"
        out = []
        for sid in set_ids:
            s = self.get(sid)
            if s is None:
                raise ValidationError(f"unknown set {sid}")
            if s.kind not in ITERATION_KINDS:
                self._refuse(ident, "iterate", sid, f"{sid} is {s.kind}: iteration may use "
                             f"{'/'.join(ITERATION_KINDS)} sets only", PolicyDenied)
            out += s.tasks
        return out

    def reserve_final(self, credential: str, set_id: str, comparison_id: str,
                      configurations: list[str]) -> Reservation:
        ident = self._service(credential, "final_use", set_id)
        if not comparison_id or not configurations:
            raise ValidationError("a final use names its comparison and configurations")
        rid = record_digest({"set": set_id, "comparison": comparison_id, "nonce": os.urandom(16).hex()})
        used_by = {"comparison_id": comparison_id, "configurations": sorted(configurations),
                   "reservation_id": rid, "outcome": "IN_PROGRESS"}
        err = None
        with self._tx() as db:
            row = db.execute("SELECT kind, state, used_by, tasks FROM sets WHERE id = ?", (set_id,)).fetchone()
            if row is None or row[0] != "SEALED":
                raise ValidationError(f"{set_id} is not a sealed set")
            cur = db.execute("UPDATE sets SET state = 'RESERVED', used_by = ? WHERE id = ? AND state = 'AVAILABLE'",
                             (json.dumps(used_by, sort_keys=True), set_id))
            if cur.rowcount != 1:
                reason = f"{set_id} is {row[1]}; a sealed set is consumed once"
                self._event(db, ident, "final_use", set_id, False, reason)
                err = Conflict(reason)
            else:
                self._event(db, ident, "final_use", set_id, True, f"reserve {comparison_id} {rid}")
        if err:
            raise err
        return Reservation(set_id, rid, tuple(json.loads(row[3])))

    def complete_final(self, credential: str, reservation: Reservation, report_digest: str) -> None:
        ident = self._service(credential, "final_complete", reservation.set_id)
        with self._tx() as db:
            row = db.execute("SELECT state, used_by FROM sets WHERE id = ?", (reservation.set_id,)).fetchone()
            ub = json.loads(row[1]) if row and row[1] else {}
            if not row or row[0] != "RESERVED" or ub.get("reservation_id") != reservation.reservation_id:
                raise Conflict("no matching reservation to complete")
            ub.update(outcome="COMPLETED", report_digest=report_digest)
            db.execute("UPDATE sets SET state = 'RETIRED', used_by = ? WHERE id = ? AND state = 'RESERVED'",
                       (json.dumps(ub, sort_keys=True), reservation.set_id))
            self._event(db, ident, "final_complete", reservation.set_id, True, report_digest)

    def abort_final(self, credential: str, reservation: Reservation, reason: str) -> None:
        """A final run that failed before completing: RESERVED -> RETIRED with outcome ABORTED (never AVAILABLE)."""
        ident = self._service(credential, "final_abort", reservation.set_id)
        with self._tx() as db:
            row = db.execute("SELECT state, used_by FROM sets WHERE id = ?", (reservation.set_id,)).fetchone()
            ub = json.loads(row[1]) if row and row[1] else {}
            if not row or row[0] != "RESERVED" or ub.get("reservation_id") != reservation.reservation_id:
                raise Conflict("no matching reservation to abort")
            ub.update(outcome="ABORTED", reason=str(reason)[:500])
            db.execute("UPDATE sets SET state = 'RETIRED', used_by = ? WHERE id = ? AND state = 'RESERVED'",
                       (json.dumps(ub, sort_keys=True), reservation.set_id))
            self._event(db, ident, "final_abort", reservation.set_id, True, str(reason)[:200])

    def recover(self, credential: str) -> list[str]:
        """After a crash: every RESERVED set becomes RETIRED with outcome ABORTED (never AVAILABLE again)."""
        ident = self._service(credential, "recover", "*")
        done = []
        with self._tx() as db:
            for sid, ub in db.execute("SELECT id, used_by FROM sets WHERE state = 'RESERVED'").fetchall():
                u = json.loads(ub)
                u["outcome"] = "ABORTED"
                db.execute("UPDATE sets SET state = 'RETIRED', used_by = ? WHERE id = ?",
                           (json.dumps(u, sort_keys=True), sid))
                self._event(db, ident, "final_abort", sid, True, "crash recovery")
                done.append(sid)
        return done

    def mark_contaminated(self, credential: str, set_id: str, reason: str) -> None:
        """IR09: an exposed sealed set is burnt; its tasks may be re-registered only as PUBLIC_DEV."""
        ident = self._service(credential, "contaminate", set_id)
        if not reason:
            raise ValidationError("a contamination record needs a reason")
        with self._tx() as db:
            row = db.execute("SELECT kind, used_by FROM sets WHERE id = ?", (set_id,)).fetchone()
            if row is None or row[0] != "SEALED":
                raise ValidationError(f"{set_id} is not a sealed set")
            ub = json.loads(row[1]) if row[1] else {}
            ub["contamination"] = reason
            db.execute("UPDATE sets SET state = 'CONTAMINATED', used_by = ? WHERE id = ?",
                       (json.dumps(ub, sort_keys=True), set_id))
            self._event(db, ident, "contaminate", set_id, True, reason)

    def audit(self) -> list[str]:
        """Audit chain intact; every sealed set's state agrees with its granted events."""
        evs = self.events()
        p = _verify_chain(evs)
        granted: dict[str, list[str]] = {}
        for e in evs:
            if e["granted"] and e["action"] in ("final_use", "final_complete", "final_abort", "contaminate"):
                granted.setdefault(e["resource"], []).append(e["action"])
        for s in self.all():
            if s.kind != "SEALED":
                continue
            acts = granted.get(s.id, [])
            uses = acts.count("final_use")
            ends = acts.count("final_complete") + acts.count("final_abort")
            if s.state == "CONTAMINATED":
                if "contaminate" not in acts:
                    p.append(f"{s.id}: CONTAMINATED without a contamination record")
                continue
            expect = {"AVAILABLE": (0, 0), "RESERVED": (1, 0), "RETIRED": (1, 1)}.get(s.state)
            if expect != (uses, ends):
                p.append(f"{s.id}: state {s.state} but {uses} granted uses and {ends} completions in the log")
            if "contaminate" in acts:
                p.append(f"{s.id}: contamination record but state {s.state}")
        return p

    def export(self) -> dict:
        return {"sets": [{"id": s.id, "kind": s.kind, "state": s.state, "tasks": list(s.tasks),
                          "used_by": s.used_by} for s in self.all()]}
