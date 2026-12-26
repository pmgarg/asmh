"""Continuous event-log shipping (SEC-07; NFR-PR-07 "default daily full, continuous event-log shipping"; 08 section "Backups").

:class:`EventLogShipper` copies every committed event of one SqliteStateStore, with the outbox items of the event and the stored answers
(idempotency), to an append-only file on the backup volume: ``<root>/<id of the store's first event>.jsonl``, one JSON line per row,
exactly as stored (sealed content stays sealed; no key is ever in the file). The store asks for it after every commit; one background
thread writes and fsyncs, at most one pass per ``COALESCE_S``, so a commit never waits for the backup volume. Loss of the live volume then
loses only what was committed after the last pass; each pass records how long its oldest commit waited (``lag``), which is what the restore
drill reports as RPO. What an ended process left unshipped is shipped by the next process that opens the store, with its real age.

A pass that fails (volume full or gone) is a ``problem`` until a pass succeeds. A shipped log that is not a prefix of the live log (the live
store was cut, rewritten or replaced) is never continued or overwritten: it may be the only full copy.

:func:`replay_shipped` appends the shipped rows a restored (older) copy of the store lacks; the caller then verifies the hash chain and
rebuilds the projections. An outbox item is restored as it was when its event was shipped: an effect performed since then is performed again
(effects are idempotent by contract, LLD C02.4)."""
from __future__ import annotations

import fcntl
import json
import os
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from asmh.core.interfaces import Conflict, ValidationError

EVENT_COLS = ("seq", "id", "project_id", "type", "subject_type", "subject_id", "subject_version", "actor", "causation_id",
              "correlation_id", "idempotency_key", "fencing_token", "transition_id", "payload", "payload_digest", "prev_hash", "hash", "ts")
OUTBOX_COLS = ("event_id", "effect", "args", "args_digest", "attempts", "next_at", "state", "last_error")
ANSWER_COLS = ("scope", "key", "request_digest", "response")
_TABLES = {"e": ("events", EVENT_COLS), "o": ("outbox", OUTBOX_COLS), "a": ("idempotency", ANSWER_COLS)}


def _read_only(path: str | os.PathLike) -> sqlite3.Connection:
    return sqlite3.connect(f"file:{os.fspath(path)}?mode=ro", uri=True, isolation_level=None, check_same_thread=False, timeout=5)


def store_id(path: str | os.PathLike) -> str | None:
    """The name of a state store's shipped log: the id of its first event (None: no event yet, or not a state store)."""
    c = _read_only(path)
    try:
        if not c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='events'").fetchone():
            return None
        row = c.execute("SELECT id FROM events WHERE seq=1").fetchone()
        return row[0] if row else None
    finally:
        c.close()


def _lines(path: Path):
    """The complete lines of a shipped log (a line without its end is an interrupted append)."""
    with open(path, "rb") as f:
        for line in f:
            if line.endswith(b"\n"):
                yield json.loads(line)


class EventLogShipper:
    COALESCE_S = 0.05

    def __init__(self, store_path: str | os.PathLike, root: str | os.PathLike, *, before: Callable[[], Any] | None = None):
        """`before()`: run at the start of every pass (the plane takes the KMS key backup of a newly keyed project there, so no shipped
        event is sealed under a key only the live KMS holds)."""
        self.store_path, self.root, self.before = os.fspath(store_path), Path(root), before
        self.problem: str | None = None
        self._cv = threading.Lock()                          # the request state
        self._pass = threading.Lock()                        # one pass at a time
        self._dirty_since: float | None = None               # monotonic time of the oldest commit not shipped yet
        self._running = False
        self._tail: tuple[int, int, str, int] | None = None  # (file size, last seq, its hash, last answer rowid)

    # ---------------------------------------------------------------------------------------------- after a commit
    def request(self) -> None:
        with self._cv:
            if self._dirty_since is None:
                self._dirty_since = time.monotonic()
            if self._running:
                return
            self._running = True
        try:
            threading.Thread(target=self._run, name="asmh-log-shipper", daemon=True).start()
        except RuntimeError as e:                            # no thread can be started: the next pass is a job's
            with self._cv:
                self._running = False
            self.problem = f"event-log shipping has no thread: {e}"

    def _run(self) -> None:
        while True:
            try:
                self.ship()
            except Exception:  # noqa: BLE001 - recorded in `problem` by ship(); retried at the next commit or job
                pass
            time.sleep(self.COALESCE_S)
            with self._cv:
                if self._dirty_since is None or self.problem is not None:
                    self._running = False
                    return

    # ------------------------------------------------------------------------------------------------------ a pass
    def ship(self) -> int:
        """Copy every committed row not in the file yet; returns the number of events. Raises (and records) what stops it."""
        with self._pass:
            with self._cv:
                since, self._dirty_since = self._dirty_since, None
            try:
                n = self._ship(since)
                self.problem = None
                return n
            except Exception as e:
                with self._cv:
                    self._dirty_since = min(x for x in (since, self._dirty_since, time.monotonic()) if x is not None)
                self.problem = f"event-log shipping failed: {type(e).__name__}: {e}"[:300]
                raise

    @property
    def path(self) -> Path | None:
        sid = store_id(self.store_path)
        return None if sid is None else self.root / f"{sid}.jsonl"

    def _ship(self, since: float | None) -> int:
        path = self.path
        if path is None:
            return 0
        if self.before is not None:
            self.before()
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        new_file = not path.exists()
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)                    # a maintenance process may ship the same store
            seq, last_hash, rowid = self._position(path, fd)
            c = _read_only(self.store_path)
            try:
                c.execute("BEGIN")
                if seq:
                    row = c.execute("SELECT hash FROM events WHERE seq=?", (seq,)).fetchone()
                    if row is None or row[0] != last_hash:
                        raise Conflict(f"the shipped log {path.name} holds event {seq} and the live store does not (or another one): the "
                                       f"live log was cut, rewritten or replaced; the shipped log is kept as it is")
                events = c.execute(f"SELECT {', '.join(EVENT_COLS)} FROM events WHERE seq>? ORDER BY seq", (seq,)).fetchall()
                effects = c.execute(f"SELECT {', '.join('o.' + x for x in OUTBOX_COLS)} FROM outbox o JOIN events e ON e.id=o.event_id "
                                    "WHERE e.seq>? ORDER BY o.ord", (seq,)).fetchall()
                answers = c.execute(f"SELECT rowid, {', '.join(ANSWER_COLS)} FROM idempotency WHERE rowid>? ORDER BY rowid",
                                    (rowid,)).fetchall()
                c.execute("COMMIT")
            finally:
                c.close()
            if not events and not answers:
                return 0
            out = [{"k": "e", "row": r} for r in events] + [{"k": "o", "row": r} for r in effects]
            out += [{"k": "a", "n": r[0], "row": r[1:]} for r in answers]
            os.write(fd, b"".join(json.dumps(x, separators=(",", ":")).encode() + b"\n" for x in out))
            os.fsync(fd)
            if new_file:
                d = os.open(self.root, os.O_RDONLY)
                try:
                    os.fsync(d)
                finally:
                    os.close(d)
            # how long the oldest of these commits had no second copy: measured by this process, or (rows an earlier process left) by the
            # event's own time; the first copy of a store that was never shipped is the start of shipping, not a lag
            lag = 0.0 if new_file else time.monotonic() - since if since is not None else _age(events)
            os.write(fd, json.dumps({"k": "s", "lag": round(max(0.0, lag), 3), "seq": events[-1][0] if events else seq}).encode() + b"\n")
            self._tail = (os.fstat(fd).st_size, events[-1][0] if events else seq, events[-1][16] if events else last_hash,
                          answers[-1][0] if answers else rowid)
            return len(events)
        finally:
            os.close(fd)

    def _position(self, path: Path, fd: int) -> tuple[int, str, int]:
        size = os.fstat(fd).st_size
        if self._tail is not None and self._tail[0] == size:
            return self._tail[1:]
        seq, last_hash, rowid, end = 0, "", 0, 0
        with open(path, "rb") as f:
            for line in f:
                if not line.endswith(b"\n"):
                    os.ftruncate(fd, end)                    # an append this file's writer did not finish
                    break
                end += len(line)
                x = json.loads(line)
                if x["k"] == "e":
                    seq, last_hash = x["row"][0], x["row"][16]
                elif x["k"] == "a":
                    rowid = x["n"]
        return seq, last_hash, rowid

    # -------------------------------------------------------------------------------------------- what the drill reads
    def worst_lag(self, *, restart: bool = False) -> float:
        """The longest any commit waited for its second copy since the last drill (`restart`: this drill ends that period)."""
        path = self.path
        if path is None or not path.exists():
            return 0.0
        worst = 0.0
        for x in _lines(path):
            worst = 0.0 if x["k"] == "d" else max(worst, float(x["lag"])) if x["k"] == "s" else worst
        if restart:
            with self._pass, open(path, "ab") as f:
                f.write(b'{"k":"d"}\n')
                f.flush()
                os.fsync(f.fileno())
        return worst


def _age(events: list) -> float:
    if not events:
        return 0.0
    ts = datetime.strptime(events[0][17], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    return time.time() - ts.timestamp()


def replay_shipped(db: str | os.PathLike, shipped: str | os.PathLike) -> dict[str, int]:
    """Append to the restored state store file `db` (not open anywhere) the shipped rows it lacks; the counts. Refused when the shipped log
    does not continue it."""
    c = sqlite3.connect(os.fspath(db), isolation_level=None)
    n = {"events": 0, "effects": 0, "answers": 0}
    try:
        last = c.execute("SELECT COALESCE(MAX(seq), 0) FROM events").fetchone()[0]
        head = c.execute("SELECT hash FROM events WHERE seq=?", (last,)).fetchone()
        c.execute("BEGIN IMMEDIATE")
        seen, new = False, set()
        for x in _lines(Path(shipped)):
            if x["k"] not in _TABLES:
                continue
            table, cols = _TABLES[x["k"]]
            row = x["row"]
            if x["k"] == "e":
                if row[0] == last and head is not None:
                    seen = row[16] == head[0]
                if row[0] <= last:
                    continue
                if (last and not seen) or row[0] != last + n["events"] + 1:
                    raise ValidationError(f"the shipped log does not continue the restored store at event {last}")
                new.add(row[1])
                n["events"] += 1
            elif x["k"] == "o" and row[0] not in new:
                continue
            done = c.execute(f"INSERT OR IGNORE INTO {table}({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})", row).rowcount
            if x["k"] != "e" and done > 0:
                n["effects" if x["k"] == "o" else "answers"] += 1
        c.execute("COMMIT")
    except BaseException:
        if c.in_transaction:
            c.execute("ROLLBACK")
        raise
    finally:
        c.close()
    return n


__all__ = ["EventLogShipper", "replay_shipped", "store_id"]
