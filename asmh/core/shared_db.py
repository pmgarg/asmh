"""One SQLite connection used by several threads (phase 2 paid run 51797998111, 2026-12-25).

``check_same_thread=False`` only removes Python's own check. Two threads that run the same statement on one connection
at once share the cached prepared statement: one resets or rebinds it while the other steps it. SQLite then answers
"bad parameter or other API misuse", or the reader sees a row of the other thread's query. The key service was read
without its lock beside another thread's locked read and ended a trial after 107 minutes.

``SharedConnection`` makes the safe use the only one: each statement runs AND its rows are read under one lock, so no
open cursor ever leaves it, and ``transaction`` holds the lock from BEGIN to COMMIT or ROLLBACK, so no other thread's
statement joins or is rolled back with it. It holds its lock for its own statements only (it calls nothing back), so it
adds no lock order to its callers."""
from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from typing import Any, Iterable, Iterator

__all__ = ["Rows", "SharedConnection"]


class Rows:
    """The complete result of one statement, with the reading methods of a cursor."""

    def __init__(self, rows: list[tuple], rowcount: int, lastrowid: int | None):
        self._rows, self._at, self.rowcount, self.lastrowid = rows, 0, rowcount, lastrowid

    def fetchone(self) -> Any:
        if self._at >= len(self._rows):
            return None
        self._at += 1
        return self._rows[self._at - 1]

    def fetchall(self) -> list[Any]:
        out, self._at = self._rows[self._at:], len(self._rows)
        return out

    def __iter__(self) -> Iterator[Any]:
        while self._at < len(self._rows):
            yield self.fetchone()


class SharedConnection:
    def __init__(self, conn: sqlite3.Connection):
        self._conn, self._lock = conn, threading.RLock()

    def execute(self, sql: str, params: Iterable[Any] = ()) -> Rows:
        with self._lock:
            cur = self._conn.execute(sql, params)
            return Rows(cur.fetchall(), cur.rowcount, cur.lastrowid)

    def executemany(self, sql: str, params: Iterable[Iterable[Any]]) -> int:
        rows = list(params)                       # the caller's iterable runs before the lock is taken
        with self._lock:
            return self._conn.executemany(sql, rows).rowcount

    def executescript(self, script: str) -> None:
        with self._lock:
            self._conn.executescript(script)

    @contextmanager
    def transaction(self) -> Iterator["SharedConnection"]:
        """BEGIN IMMEDIATE to COMMIT (ROLLBACK on any error), alone on the connection. Not nested."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self
                self._conn.execute("COMMIT")
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    def backup(self, target: sqlite3.Connection) -> None:
        with self._lock:
            self._conn.backup(target)

    def close(self) -> None:
        with self._lock:
            self._conn.close()
