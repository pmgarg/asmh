"""State store on PostgreSQL (phase 7, S7.1.1; DD-02, FR-CP-10, NFR-MT-02): the same repositories, the same meaning.

`PostgresStateStore` runs the SQL repositories of `asmh.core.store` unchanged (event log, projections, outbox, stored answers and
their sealing); only the connection, the transactions and the few words of SQL that differ are its own. Callers see no difference.

* One database belongs to one installation (one plane, whatever number of organisations it serves): another one's role cannot even
  connect to it. `install_schema` is run once by
  the database's owner; the plane connects with a runtime role that may add events and never change or delete one. A plane whose
  role could alter the log, or whose server lets anybody in unasked, is refused at open.
* One writer at a time (a transaction lock of the database), reads in their own snapshot that wait for nobody.
* One plane leads. `lead` takes a lock bound to the database session and raises the store's leader number; every transaction of a
  plane with an older number is refused, so a plane that was replaced can never write again, also when it wakes up later.
* After a lost connection the store connects again by itself and first compares: the last event it was told was committed must still
  be there with the same hash, and nobody may have taken the lead. Otherwise it goes read-only and says why.
* A commit whose answer was lost is reported as unknown (`Unavailable`, reason "commit outcome unknown"); the same command with the
  same idempotency key finds out, as after any other stop.

What it trusts: the database server and its owner (the owner can alter the log; the signed log anchor shows it, as for a SQLite file).
Backups are the database's own; the plane's backup job works on SQLite files only and refuses this store by name.

Needs PostgreSQL 16 or newer (`system_user`). psycopg is an optional dependency (group `scale`) and is imported only here."""
from __future__ import annotations

import hashlib
import random
import re
import sqlite3
import threading
import time
from contextlib import contextmanager
from functools import lru_cache
from typing import Any, Iterator

from asmh.core.eventlog import Event, EventDraft
from asmh.core.interfaces import Conflict, Unavailable, ValidationError
from asmh.core.store import (_EVENT_COLS, BUSY_RETRIES, SCHEMA_VERSION, SqliteStateStore, StateStore, _row_event, _SqliteUoW)

SCHEMA = "asmh"
REPLACED = "another control plane took the lead"
LOST_EVENTS = "the database no longer holds an event that it had confirmed"

_T = 'TEXT COLLATE "C"'
_DDL = f"""
CREATE SCHEMA {SCHEMA};
CREATE TABLE {SCHEMA}.meta(key {_T} PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE {SCHEMA}.events(
  seq BIGINT PRIMARY KEY, id {_T} NOT NULL UNIQUE, project_id {_T} NOT NULL, type TEXT NOT NULL,
  subject_type {_T} NOT NULL, subject_id {_T} NOT NULL, subject_version BIGINT, actor TEXT NOT NULL,
  causation_id TEXT, correlation_id TEXT, idempotency_key {_T}, fencing_token BIGINT, transition_id TEXT,
  payload TEXT NOT NULL, payload_digest TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL, ts TEXT NOT NULL);
CREATE UNIQUE INDEX events_idempotency ON {SCHEMA}.events(subject_id, idempotency_key) WHERE idempotency_key IS NOT NULL;
CREATE INDEX events_project ON {SCHEMA}.events(project_id, seq);
CREATE INDEX events_subject ON {SCHEMA}.events(subject_type, subject_id, seq);
CREATE FUNCTION {SCHEMA}.refuse_change() RETURNS trigger LANGUAGE plpgsql AS
  $$ BEGIN RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = 'restrict_violation'; END $$;
CREATE TRIGGER events_no_change BEFORE UPDATE OR DELETE OR TRUNCATE ON {SCHEMA}.events
  FOR EACH STATEMENT EXECUTE FUNCTION {SCHEMA}.refuse_change();
CREATE TABLE {SCHEMA}.projections(
  entity_type {_T} NOT NULL, entity_id {_T} NOT NULL, state TEXT NOT NULL, version BIGINT NOT NULL,
  data TEXT NOT NULL, last_seq BIGINT NOT NULL, PRIMARY KEY(entity_type, entity_id));
CREATE TABLE {SCHEMA}.outbox(
  ord BIGINT PRIMARY KEY, event_id {_T} NOT NULL, effect {_T} NOT NULL, args TEXT NOT NULL,
  args_digest TEXT NOT NULL, attempts BIGINT NOT NULL, next_at DOUBLE PRECISION NOT NULL, state {_T} NOT NULL, last_error TEXT,
  UNIQUE(event_id, effect));
CREATE INDEX outbox_due ON {SCHEMA}.outbox(state, next_at, ord);
CREATE FUNCTION {SCHEMA}.next_outbox() RETURNS trigger LANGUAGE plpgsql AS
  $$ BEGIN UPDATE {SCHEMA}.meta SET value = (value::bigint + 1)::text WHERE key = 'outbox_ord' RETURNING value::bigint INTO NEW.ord;
     RETURN NEW; END $$;
CREATE TRIGGER outbox_order BEFORE INSERT ON {SCHEMA}.outbox FOR EACH ROW EXECUTE FUNCTION {SCHEMA}.next_outbox();
CREATE TABLE {SCHEMA}.idempotency(
  scope {_T} NOT NULL, key {_T} NOT NULL, request_digest TEXT NOT NULL, response TEXT NOT NULL, PRIMARY KEY(scope, key));
CREATE TRIGGER idempotency_no_update BEFORE UPDATE ON {SCHEMA}.idempotency
  FOR EACH STATEMENT EXECUTE FUNCTION {SCHEMA}.refuse_change();
INSERT INTO {SCHEMA}.meta(key, value) VALUES ('schema_version', '{SCHEMA_VERSION}'), ('leader', '0'), ('outbox_ord', '0');
"""
_GRANTS = """
REVOKE ALL ON SCHEMA {s} FROM PUBLIC;
GRANT USAGE ON SCHEMA {s} TO {r};
GRANT SELECT, INSERT ON {s}.events TO {r};
GRANT SELECT, INSERT, UPDATE, DELETE ON {s}.projections, {s}.outbox TO {r};
GRANT SELECT, INSERT, DELETE ON {s}.idempotency TO {r};
GRANT SELECT, INSERT, UPDATE ON {s}.meta TO {r};
"""


def _driver() -> Any:
    try:
        import psycopg
    except ImportError:
        raise Unavailable("the PostgreSQL store needs the package psycopg (dependency group `scale`)") from None
    return psycopg


def _key(name: str) -> int:
    return int.from_bytes(hashlib.sha256(f"{SCHEMA}:{name}".encode()).digest()[:8], "big", signed=True)


_WRITER, _LEADER = _key("writer"), _key("leader")


@lru_cache(maxsize=512)
def _sql(text: str) -> str:
    """The repositories' SQL in PostgreSQL's words: the placeholders and the one SQLite function they use."""
    def path(m: re.Match) -> str:
        steps = m[2].split(".")
        return f"({m[1]}::json" + "".join(f"->'{s}'" for s in steps[:-1]) + f"->>'{steps[-1]}')"
    return re.sub(r"json_extract\((\w+), '\$\.([\w.]+)'\)", path, text).replace("?", "%s")


def install_schema(owner_conninfo: str, runtime_role: str) -> None:
    """Create the store in an empty database, as the database's owner; `runtime_role` (an existing role that is not the owner) is what
    the plane connects with. Only this organisation's two roles may connect afterwards. Installing twice is refused (Conflict)."""
    pg = _driver()
    with pg.connect(owner_conninfo) as conn:                # one transaction: the whole schema or nothing
        role = pg.sql.Identifier(runtime_role)
        try:
            conn.execute(_DDL)
            conn.execute(pg.sql.SQL(_GRANTS).format(s=pg.sql.Identifier(SCHEMA), r=role))
            db = pg.sql.Identifier(conn.info.dbname)
            conn.execute(pg.sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(db))
            conn.execute(pg.sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(db, role))
        except pg.errors.DuplicateSchema:
            raise Conflict("this database already holds a state store") from None


class _Integrity(sqlite3.IntegrityError):
    """What the shared repositories expect when a row breaks a rule of its table."""


class PostgresStateStore(StateStore):
    IDLE_READERS = 4
    seals_content = True
    access_checked = True                 # FR-CP-03 for a database: the two refusals of `_check_database` (own role, proved identity)

    def __init__(self, conninfo: str, *, verify_on_open: bool = True, busy_timeout_ms: int = 2000, connect_timeout_s: int = 5,
                 stuck_after_s: int = 120, checkpoints=(), checkpoint_key: bytes | None = None, **kw):
        """`stuck_after_s`: the server ends a transaction that did nothing for so long, so a plane that froze in one frees the writer."""
        super().__init__(**kw)
        self._pg = _driver()
        self._conninfo, self._connect_timeout_s = conninfo, connect_timeout_s
        self._options = (f"-c search_path={SCHEMA} -c lock_timeout={int(busy_timeout_ms)} -c synchronous_commit=on "
                         f"-c idle_in_transaction_session_timeout={int(stuck_after_s * 1000)} -c timezone=UTC")
        self._lock = threading.RLock()
        self._in_txn = False
        self._readers: list[Any] = []
        self._readers_lock = threading.Lock()
        self._closed = False
        self._reading = threading.local()
        self._leader: int | None = None                       # this plane's leader number; None: it does not lead
        self._confirmed: tuple[int, str] | None = None        # the newest event whose commit the database confirmed to this handle
        self._newest: tuple[int, str] | None = None           # the newest event of the open transaction
        self._conn = self._connect()
        try:
            self._check_database()
            row = self._conn.execute("SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
            self._confirmed = None if row is None else (row[0], row[1])
        except BaseException:
            self._conn.close()
            raise
        if verify_on_open:
            self.verify_or_read_only(checkpoints=checkpoints, checkpoint_key=checkpoint_key)

    # -- connections -----------------------------------------------------------------------------------------------
    def _connect(self) -> Any:
        try:
            return self._pg.connect(self._conninfo, autocommit=True, connect_timeout=self._connect_timeout_s, options=self._options,
                                    application_name="asmh-control-plane")
        except self._pg.OperationalError as exc:
            raise Unavailable(f"the state database cannot be reached: {str(exc).strip()[:300]}", reason="unreachable") from None

    def _check_database(self) -> None:
        pg = self._pg
        try:
            row = self._conn.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
        except (pg.errors.UndefinedTable, pg.errors.InsufficientPrivilege):
            row = None
        if row is None or row[0] != SCHEMA_VERSION:
            raise Unavailable(f"this database holds no state store of schema {SCHEMA_VERSION} for this role (install_schema)")
        may, top = self._conn.execute(
            "SELECT has_table_privilege('events', 'UPDATE, DELETE, TRUNCATE') OR pg_has_role(c.relowner, 'MEMBER'), r.rolsuper "
            "FROM pg_class c, pg_roles r WHERE c.oid = 'events'::regclass AND r.rolname = current_user").fetchone()
        if may or top:
            raise Unavailable("the control plane's database role could alter the event log: connect with the runtime role")
        if not self._conn.execute("SELECT system_user").fetchone()[0]:                        # null: the server asked nobody who they are
            raise Unavailable("the state database lets this role in without a check of who connects (method trust): any program that "
                              "reaches the server could write")
        for name in ("fsync", "full_page_writes"):
            if self._conn.execute("SELECT current_setting(%s)", (name,)).fetchone()[0] != "on":
                raise Unavailable(f"the state database runs with {name} off: a confirmed commit could be lost")

    def _again(self) -> None:
        """Under the lock, outside a transaction: a new main connection after the old one was lost."""
        if self._closed:
            raise Unavailable("the state store is closed")
        conn = self._connect()
        old, self._conn = self._conn, conn
        try:
            old.close()
            self._check_database()
            if self._confirmed is not None:
                row = conn.execute("SELECT hash FROM events WHERE seq=%s", (self._confirmed[0],)).fetchone()
                if row is None or row[0] != self._confirmed[1]:
                    self.enter_read_only(f"{LOST_EVENTS} (seq {self._confirmed[0]}): restore it before going on")
                    self._check_writable()
            if self._leader is not None and not conn.execute("SELECT pg_try_advisory_lock(%s)", (_LEADER,)).fetchone()[0]:
                self._refuse_if_replaced(self._leader_number())
                raise Unavailable("the lead is still held by the lost connection; try again", reason="busy")
        except BaseException as exc:
            conn.close()                                       # the next use starts again from nothing
            mapped = self._map_error(exc) if isinstance(exc, self._pg.Error) else None
            if mapped is not None:
                raise mapped from None
            raise

    # -- leadership ------------------------------------------------------------------------------------------------
    def _leader_number(self) -> int:
        return int(self._conn.execute("SELECT value FROM meta WHERE key='leader'").fetchone()[0])

    def _refuse_if_replaced(self, number: int) -> None:
        if number != (self._leader or 0):
            if self._leader is None:
                raise Unavailable("a leading control plane writes to this store: only it may", reason="not leading")
            self.enter_read_only(f"{REPLACED} (number {number}, this one had {self._leader})")
            self._check_writable()

    def lead(self, wait_s: float = 0.0) -> int:
        """Become the one plane that writes; wait up to `wait_s` for the plane that leads now to end. Returns the leader number. A plane
        that leads verifies the chain again and starts its recovery AFTER this call: what it read before may be old."""
        end = time.monotonic() + wait_s
        while True:
            with self._lock:
                if self._in_txn:
                    raise Conflict("the lead is taken outside a transaction")
                self._check_writable()
                if self._leader is not None:
                    return self._leader
                try:
                    if self._conn.closed or self._conn.broken:
                        self._again()
                    if self._conn.execute("SELECT pg_try_advisory_lock(%s)", (_LEADER,)).fetchone()[0]:
                        with self._conn.transaction():
                            self._conn.execute("SELECT pg_advisory_xact_lock(%s)", (_WRITER,))
                            number = self._leader_number() + 1
                            self._conn.execute("UPDATE meta SET value=%s WHERE key='leader'", (str(number),))
                        self._leader = number
                        return number
                except self._pg.Error as exc:
                    if not self._conn.closed:
                        self._conn.close()                     # gives the lock back, whatever was reached
                    if time.monotonic() >= end:
                        raise (self._map_error(exc) or exc) from None
                except Unavailable:
                    if self.read_only or time.monotonic() >= end:
                        raise
            if time.monotonic() >= end:
                raise Unavailable("another control plane leads this store", reason="busy")
            time.sleep(min(0.1, max(0.0, end - time.monotonic())))

    @property
    def leading(self) -> int | None:
        return self._leader

    # -- statements ------------------------------------------------------------------------------------------------
    def _map_error(self, exc: BaseException) -> Exception | None:
        pg, state = self._pg, getattr(exc, "sqlstate", None) or ""
        if state in ("55P03", "40P01", "40001"):
            return Unavailable("state store busy; retry with the same idempotency key", reason="busy")
        if state == "53100":
            self.enter_read_only("disk full")
            return Unavailable("disk full: state store stopped accepting commands", reason="disk full")
        if state == "23001":
            return Conflict(str(exc).splitlines()[0])
        if state == "25P02":
            return Conflict("an earlier statement of this unit of work failed: nothing of it can be committed")
        if isinstance(exc, pg.DataError):
            return ValidationError(f"the state database cannot hold this value: {str(exc).splitlines()[0]}")
        if isinstance(exc, (pg.OperationalError, pg.InterfaceError)) or state == "25P03":      # 25P03: `stuck_after_s` ended the transaction
            return Unavailable(f"the state database stopped answering: {str(exc).strip()[:200]}", reason="unreachable")
        return None

    def _exec(self, sql: str, params: Any = (), *, conn: Any = None) -> Any:
        try:
            return (conn or self._conn).execute(_sql(sql), tuple(params) or None)
        except self._pg.IntegrityError as exc:
            if exc.sqlstate == "23001":
                raise self._map_error(exc) from None
            raise _Integrity(str(exc).splitlines()[0]) from None
        except self._pg.Error as exc:
            mapped = self._map_error(exc)
            if mapped is not None:
                raise mapped from None
            raise

    def _build(self, draft: EventDraft, seq: int, prev: str | None, current: Any = None) -> Event:
        ev = super()._build(draft, seq, prev, current)
        self._newest = (ev.seq, ev.envelope["hash"])
        return ev

    # -- transactions ----------------------------------------------------------------------------------------------
    def _begin(self) -> None:
        """Open the writing transaction: connected, alone, and still the plane that may write."""
        for attempt in range(BUSY_RETRIES + 1):
            try:
                if self._conn.closed or self._conn.broken:
                    self._again()
                # each statement of this one message reads what was committed before IT started, so the number is read under the lock
                cur = self._conn.execute(f"BEGIN ISOLATION LEVEL READ COMMITTED; SELECT pg_advisory_xact_lock({_WRITER}); "
                                         "SELECT value FROM meta WHERE key='leader'")
                while cur.nextset():
                    pass
                self._refuse_if_replaced(int(cur.fetchone()[0]))
                return
            except BaseException as exc:
                lost = self._conn.closed or self._conn.broken
                self._rollback()
                if isinstance(exc, self._pg.Error):
                    mapped = self._map_error(exc)
                    if mapped is None:
                        raise
                elif isinstance(exc, Unavailable) and exc.extensions.get("reason") == "busy":
                    mapped = exc
                else:
                    raise
                # nothing was written yet: a busy writer and a connection that turned out to be dead are tried again
                if attempt == BUSY_RETRIES or not (lost or mapped.extensions.get("reason") == "busy"):
                    raise mapped from None
                time.sleep(random.uniform(0.01, 0.05) * (attempt + 1))

    def _rollback(self) -> None:
        try:
            if not self._conn.closed:
                self._conn.execute("ROLLBACK")
        except self._pg.Error:
            self._conn.close()

    def _commit(self) -> None:
        if self._conn.info.transaction_status == self._pg.pq.TransactionStatus.INERROR:      # its COMMIT would be a silent ROLLBACK
            self._rollback()
            raise Conflict("a statement of this unit of work failed: nothing of it was committed")
        try:
            self._conn.execute("COMMIT")
        except self._pg.Error as exc:
            lost = self._conn.closed or self._conn.broken
            self._rollback()
            if lost:
                raise Unavailable("the connection was lost during the commit: retry with the same idempotency key",
                                  reason="commit outcome unknown") from None
            raise (self._map_error(exc) or exc) from None
        if self._newest is not None:
            self._confirmed = self._newest

    @contextmanager
    def transaction(self) -> Iterator[_SqliteUoW]:
        self._check_writable()
        if self.reading_here():
            raise Conflict("nested transactions are not supported")
        with self._lock:
            if self._in_txn:
                raise Conflict("nested transactions are not supported")
            self._newest = None
            self._begin()
            self._in_txn = True
            uow = _SqliteUoW(self, writable=True)
            try:
                yield uow
            except BaseException:
                self._rollback()
                raise
            else:
                self._commit()
            finally:
                uow._open = False
                self._in_txn = False
        for hook in self.after_commit:
            hook()

    @contextmanager
    def read(self) -> Iterator[_SqliteUoW]:
        """A consistent read, as `SqliteStateStore.read`: its own snapshot on its own connection; inside this thread's transaction it sees
        what the transaction wrote; nested in this thread's read it keeps the snapshot."""
        conn = getattr(self._reading, "conn", None)
        if conn is not None or self._lock_held_here() and self._in_txn:
            uow = _SqliteUoW(self, writable=False, conn=conn)
            try:
                yield uow
            finally:
                uow._open = False
            return
        order_check = getattr(self._lock, "order_check", None)
        if callable(order_check):
            order_check()
        conn = self._snapshot()
        self._reading.conn = conn
        uow = _SqliteUoW(self, writable=False, conn=conn)
        try:
            yield uow
        finally:
            uow._open = False
            self._reading.conn = None
            try:
                conn.execute("ROLLBACK")
            except self._pg.Error:
                conn.close()
            self._release_reader(conn)

    def _snapshot(self) -> Any:
        """A connection with a read-only snapshot taken now. Idle ones may have died with a server that is back: then a new one."""
        while True:
            with self._readers_lock:
                if self._closed:
                    raise Unavailable("the state store is closed")
                conn = self._readers.pop() if self._readers else None
            idle = conn is not None
            conn = conn if idle else self._connect()
            try:
                conn.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SELECT 1")      # the first query takes the snapshot
                return conn
            except self._pg.Error as exc:
                conn.close()
                if not idle:
                    raise (self._map_error(exc) or exc) from None

    def _release_reader(self, conn: Any) -> None:
        with self._readers_lock:
            if not self._closed and not conn.closed and len(self._readers) < self.IDLE_READERS:
                self._readers.append(conn)
                return
        conn.close()

    _lock_held_here = SqliteStateStore._lock_held_here
    reading_here = SqliteStateStore.reading_here

    def iter_events(self) -> Iterator[Event]:
        with self.read() as u:
            rows = u._x(f"SELECT {', '.join(_EVENT_COLS)} FROM events ORDER BY seq").fetchall()
        return (self._opened(_row_event(r)) for r in rows)

    # -- where sealing began, and the log anchor's mark ------------------------------------------------------------
    _cipher_installed = SqliteStateStore._cipher_installed
    protected_from = SqliteStateStore.protected_from

    def anchor_mark(self) -> str | None:
        with self.read() as u:
            row = u._x("SELECT value FROM meta WHERE key='log_anchor_mark'").fetchone()
        return row[0] if row else None

    def set_anchor_mark(self, text: str) -> None:
        with self._lock:
            if self._in_txn:
                raise Conflict("the log anchor mark is written outside a transaction")
            with self.transaction() as u:
                u._x("INSERT INTO meta(key, value) VALUES ('log_anchor_mark', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                     (str(text),), write=True)

    def close(self) -> None:
        hooks, self.before_close = self.before_close, []
        for hook in hooks:
            hook()
        with self._readers_lock:
            self._closed = True
            idle, self._readers = self._readers, []
        for c in idle:
            c.close()
        with self._lock:
            self._conn.close()


__all__ = ["LOST_EVENTS", "REPLACED", "SCHEMA", "PostgresStateStore", "install_schema"]
