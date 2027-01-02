"""Continuous event-log shipping (NFR-PR-07: "default daily full, continuous event-log shipping"; SEC-07).

`EventShipper` copies every committed event of the plane's state store, the effects waiting on it and the stored answers (table
`idempotency`: what is asked again is answered from it, and it says which tool decisions were released; no event holds that), to
`<backups>/shipped/<store>.sqlite`: a background pass right after each commit (commits that arrive within COALESCE_S share
one), one more when the store closes, and one when it is composed, which catches up what a process that died left behind.
The log is what the state is rebuilt from (LLD C02.3), so a restore is the newest full backup plus the shipped events
after it: what a lost data volume costs is the events not yet shipped, `lag()`.

The rows are copied as they lie in the store: payloads stay sealed under their project's key. `keep_keys` (the KMS custodian copy)
is called before events of a project not seen before are shipped: an event whose key existed only on the lost volume
would be shipped in vain.

Trust: the shipped file is as writable as the backups. It is never read back except by a restore, which checks each event's hash
and link, the place where it joins the restored log, and (`diverged`) that the live log still is the one that was shipped. A failure to
ship never fails a commit: it is kept in `problem`, and the plane's data-protection check and the drill report it."""
from __future__ import annotations

import logging
import os
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path
from typing import Any, Callable, Iterable

from asmh.core.api import ANSWER_COLUMNS, EVENT_COLUMNS, OUTBOX_COLUMNS, SqliteStateStore, state_store_ddl

log = logging.getLogger("asmh.event_shipping")
COALESCE_S = 0.05
SHIPPED_DIR = "shipped"
_EVENTS, _OUTBOX, _ANSWERS = ", ".join(EVENT_COLUMNS), ", ".join(OUTBOX_COLUMNS), ", ".join(ANSWER_COLUMNS)


def _read_only(path: str | os.PathLike) -> sqlite3.Connection:
    c = sqlite3.connect(f"file:{Path(path).resolve()}?mode=ro", uri=True, isolation_level=None, timeout=30)
    c.execute("BEGIN")                                                       # one snapshot of events and effects
    return c


def shipped_path(backups_root: str | os.PathLike, state: str | os.PathLike) -> Path | None:
    """Where this store's events are shipped: named by its first event, so trials that share a backup volume never mix.
    None while the store holds no event."""
    with closing(_read_only(state)) as c:
        row = c.execute("SELECT id FROM events ORDER BY seq LIMIT 1").fetchone()
    return None if row is None else Path(backups_root) / SHIPPED_DIR / f"{row[0]}.sqlite"


def logged_projects(state: str | os.PathLike) -> set[str]:
    """The projects a state store's event log names."""
    with closing(_read_only(state)) as c:
        return {p for (p,) in c.execute("SELECT DISTINCT project_id FROM events")}


class EventShipper:
    def __init__(self, store: SqliteStateStore, backups_root: str | os.PathLike, *,
                 keep_keys: Callable[[Iterable[str]], None] | None = None):
        self.state, self.root, self.keep_keys = os.fspath(store.path), Path(backups_root), keep_keys
        self._now = lambda: store.now().timestamp()      # the clock that stamps the events
        self.problem: str | None = None                  # why the last pass did not ship; None: it did
        self._pass = threading.Lock()
        self._wake, self._stop = threading.Event(), False
        self._thread: threading.Thread | None = None
        store.after_commit.append(self.request)
        store.before_close.append(self.close)
        self.request()

    # ---- the background pass
    def request(self) -> None:
        """A commit happened. Never raises, never waits (called on the committing thread)."""
        self._wake.set()
        if self._thread is None or not self._thread.is_alive():
            try:
                self._thread = threading.Thread(target=self._run, name="asmh-event-shipping", daemon=True)
                self._thread.start()
            except RuntimeError as e:                    # no thread can be started (interpreter end): close() ships
                self.problem = f"no shipping thread: {e}"

    def _run(self) -> None:
        while not self._stop:
            self._wake.wait()
            if self._stop:
                return
            time.sleep(COALESCE_S)
            if self._stop:
                return
            self._wake.clear()
            self.ship()

    def close(self) -> None:
        """The last pass. Afterwards no thread of this shipper touches the store or the backup volume."""
        self._stop = True
        self._wake.set()
        t = self._thread
        if t is not None and t is not threading.current_thread() and t.is_alive():
            t.join()
        self.ship()

    def ship(self) -> int:
        """Ship what is committed and not shipped yet; the number of events. A failure is kept in `problem`."""
        with self._pass:
            try:
                n = self._ship()
                self.problem = None
                return n
            except Exception as e:  # noqa: BLE001 - reported by the check and the drill, never lost, never a commit's error
                self.problem = f"{type(e).__name__}: {e}"[:300]
                log.warning("event-log shipping failed: %s", self.problem)
                return 0

    def _ship(self) -> int:
        target = shipped_path(self.root, self.state)
        if target is None:
            return 0
        if not target.is_file():
            _new_file(target)
        with closing(sqlite3.connect(target, isolation_level=None, timeout=30)) as out:
            out.execute("PRAGMA synchronous=FULL")
            out.execute("BEGIN IMMEDIATE")                                    # one shipper at a time, whatever process
            try:
                with closing(_read_only(self.state)) as src:
                    head = _joined(out, src)
                    rows = src.execute(f"SELECT {_EVENTS} FROM events WHERE seq > ? ORDER BY seq", (head,)).fetchall()
                    waiting = src.execute(f"SELECT {_OUTBOX} FROM outbox WHERE event_id IN (SELECT id FROM events WHERE "
                                          "seq > ?)", (head,)).fetchall()
                    for e, f in out.execute("SELECT event_id, effect FROM outbox WHERE state IN ('PENDING', 'PARKED')").fetchall():
                        waiting += src.execute(f"SELECT {_OUTBOX} FROM outbox WHERE event_id=? AND effect=?",
                                               (e, f)).fetchall()
                    _ship_answers(out, src)
                if rows and self.keep_keys is not None:
                    self.keep_keys(sorted({r[EVENT_COLUMNS.index("project_id")] for r in rows}))
                _insert(out, rows, waiting)
                out.execute("COMMIT")
            except BaseException:
                if out.in_transaction:
                    out.execute("ROLLBACK")
                raise
        return len(rows)

    # ---- what a loss now would cost
    def lag(self) -> tuple[int, float]:
        """(events committed and not shipped, age in seconds of the oldest of them)."""
        from asmh.security.restore import event_ts
        target = shipped_path(self.root, self.state)
        if target is None:
            return 0, 0.0
        head = 0
        if target.is_file():
            with closing(_read_only(target)) as c:
                head = c.execute("SELECT COALESCE(MAX(seq), 0) FROM events").fetchone()[0]
        with closing(_read_only(self.state)) as c:
            n, first = c.execute("SELECT COUNT(*), MIN(ts) FROM events WHERE seq > ?", (head,)).fetchone()
        return n, max(0.0, self._now() - event_ts(first)) if n else 0.0

    def path(self) -> Path | None:
        return shipped_path(self.root, self.state)


def _new_file(target: Path) -> None:
    """An empty copy, complete when it appears under its name (a reader never sees one without its tables)."""
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.{os.getpid()}-{threading.get_ident()}")
    tmp.unlink(missing_ok=True)
    os.close(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    try:
        with closing(sqlite3.connect(tmp, isolation_level=None)) as c:
            c.executescript(state_store_ddl())
        os.link(tmp, target)
    except FileExistsError:                              # another process made it first
        pass
    finally:
        tmp.unlink()


class LogDiverged(RuntimeError):
    """The live event log is not the one that was shipped: it was cut or rewritten after the shipping."""


def _joined(shipped: sqlite3.Connection, log_: sqlite3.Connection) -> int:
    """The shipped head's seq, which `log_` must hold with the same hash (0: nothing shipped yet)."""
    head = shipped.execute("SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
    if head is None:
        return 0
    live = log_.execute("SELECT hash FROM events WHERE seq=?", (head[0],)).fetchone()
    if live is None or live[0] != head[1]:
        raise LogDiverged(f"the event log does not hold the shipped event {head[0]}: it was cut or rewritten after it was "
                          "shipped (the shipped copy is kept as it is)")
    return head[0]


def _insert(db: sqlite3.Connection, events: list[tuple], outbox: list[tuple]) -> None:
    db.executemany(f"INSERT INTO events({_EVENTS}) VALUES ({', '.join('?' * len(EVENT_COLUMNS))})", events)
    db.executemany(f"INSERT INTO outbox({_OUTBOX}) VALUES ({', '.join('?' * len(OUTBOX_COLUMNS))}) ON CONFLICT(event_id, effect) "
                   "DO UPDATE SET args=excluded.args, args_digest=excluded.args_digest, attempts=excluded.attempts, "
                   "next_at=excluded.next_at, state=excluded.state, last_error=excluded.last_error", outbox)


def _put_answers(db: sqlite3.Connection, rows: list[tuple]) -> None:
    db.executemany(f"INSERT OR REPLACE INTO idempotency({_ANSWERS}) VALUES ({', '.join('?' * len(ANSWER_COLUMNS))})", rows)


def _ship_answers(out: sqlite3.Connection, src: sqlite3.Connection) -> None:
    """The stored answers after the last one shipped. They are only ever added, but those of a shredded project are deleted, and the store
    then gives their row numbers again: where the last one shipped is not the live one of its number, all are copied anew."""
    out.execute("DELETE FROM idempotency WHERE rowid > ?", src.execute("SELECT COALESCE(MAX(rowid), 0) FROM idempotency").fetchone())
    last = out.execute("SELECT rowid, scope, key FROM idempotency ORDER BY rowid DESC LIMIT 1").fetchone()
    live = last and src.execute("SELECT rowid, scope, key FROM idempotency WHERE rowid=?", last[:1]).fetchone()
    _put_answers(out, src.execute(f"SELECT {_ANSWERS} FROM idempotency WHERE rowid > ?", (last[0] if last and live == last else 0,)).fetchall())


def stored_answers(store: str | os.PathLike) -> set[tuple[str, str]]:
    """(scope, key) of every stored answer in a state store file or a shipped copy."""
    with closing(_read_only(store)) as c:
        return set(c.execute("SELECT scope, key FROM idempotency"))


def apply_shipped(state: str | os.PathLike, shipped: str | os.PathLike) -> int:
    """Append to the RESTORED state store file `state` every shipped event after its head, with the effects as they last
    were; the number of events. The restored head must be a shipped event with the same hash (LogDiverged otherwise). The
    caller verifies the chain and rebuilds the projections (asmh.core.api.rebuild)."""
    with closing(sqlite3.connect(state, isolation_level=None, timeout=30)) as db, closing(_read_only(shipped)) as src:
        db.execute("BEGIN IMMEDIATE")
        head = db.execute("SELECT seq FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        head = 0 if head is None else head[0]
        last = src.execute("SELECT COALESCE(MAX(seq), 0) FROM events").fetchone()[0]
        if last < head:                                  # the backup is newer than the shipping: nothing to add
            _joined(src, db)
            db.execute("ROLLBACK")
            return 0
        if head:
            _joined_at(src, db, head)
        rows = src.execute(f"SELECT {_EVENTS} FROM events WHERE seq > ? ORDER BY seq", (head,)).fetchall()
        _insert(db, rows, src.execute(f"SELECT {_OUTBOX} FROM outbox").fetchall())
        _put_answers(db, src.execute(f"SELECT {_ANSWERS} FROM idempotency").fetchall())
        db.execute("COMMIT")
    return len(rows)


def shipped_events(shipped: str | os.PathLike | None) -> int:
    if shipped is None or not Path(shipped).is_file():
        return 0
    with closing(_read_only(shipped)) as c:
        return c.execute("SELECT COUNT(*) FROM events").fetchone()[0]


def _joined_at(shipped: sqlite3.Connection, restored: sqlite3.Connection, seq: int) -> None:
    a = shipped.execute("SELECT hash FROM events WHERE seq=?", (seq,)).fetchone()
    b = restored.execute("SELECT hash FROM events WHERE seq=?", (seq,)).fetchone()
    if a is None or a != b:
        raise LogDiverged(f"the shipped log and the backup differ at event {seq}: they are not copies of one log")


__all__ = ["EventShipper", "LogDiverged", "SHIPPED_DIR", "apply_shipped", "logged_projects", "shipped_events", "shipped_path",
           "stored_answers"]
