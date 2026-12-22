"""Checkpoint 28 (NFR-PF-01, P1 for real runs): a tool call's permission decision waited for unrelated store READS.

Measured on the composed Pi runtime path (tests/dev/test_cp19_durable_human_wait.py[pi-runtime], unloaded host, per
decision with perf_counter around every phase): the decision's own work (authentication, run view, idempotency read,
limit check, data admission, context, history read, OPA query, log transaction, reply) is about 20-30 ms, but 2-7 of
~17 decisions per run were answered DENY ["fail_closed", "endpoint_timeout"] (or 503 / decision_deadline) because the
request thread or the decision thread waited 80-985 ms for the SQLite state store's one lock, held by a conductor
turn's long READ (the trace maintainer's plan up to 3.2 s, the trigger router's candidates up to 1.6 s, completion
snapshots and trace status reads of 100-400 ms). SqliteStateStore ran every read on its single connection under its
one process-wide lock, so a read waited for every other read as well as for every write, although SQLite's WAL mode
gives a reader its own snapshot without any lock.

Fix (asmh/core/store.py, SqliteStateStore.read): a read opened by a thread that holds no transaction or read of its own
runs on a pooled READ-ONLY connection to the same file, in its own WAL snapshot (BEGIN DEFERRED ... ROLLBACK), without
the store's lock. Writes are unchanged (one writer at a time on the main connection under the lock); a read nested in
the thread's own transaction or read stays on that connection (it sees the transaction's own writes / the same
snapshot); a transaction inside an open read is refused as before. Nothing is cached: every read sees the database as
committed when its snapshot starts, exactly as a read that had waited for the lock would see it then.

Trust anchor (the reader connections): the store FILE this handle opened (device + inode taken right after the main
connection opened it; owner-only files and placement checked as before, FR-CP-03). A read connection is opened read
only (`mode=ro`: it never creates a file) and only when the path names that same file before AND after the open;
otherwise this handle stops opening read connections, says why (`reader_problem`) and reads on its main connection as
before (never on the other file). Probes: ABSENT, EMPTY, OLDER COPY, ALTERED TOGETHER WITH ITS OWN METADATA (a valid
longer chain), ALTERNATE PATH (a symlink retargeted).
"""
from __future__ import annotations

import os
import shutil
import sqlite3
import threading
import time

import pytest

from asmh.adapters.sdk import PERMISSION_DECISION_WINDOW_S
from asmh.core.api import Conflict, EventDraft, SqliteStateStore, new_id
from tests.dev.test_cp26_pol08_suspension import ALLOWED
from tests.dev.test_cp27_run_admission import Run
from tests.dev.test_cp28_cold_review_fixes import _body, _decided

PRJ = "prj_01J00000000000000000000000"
HOLD_S = 3.0                      # a conductor turn's long read, as measured (trace maintainer plan: up to 3.2 s)


def _append(u, n: int) -> None:
    u.events.append(EventDraft(project_id=PRJ, type="policy.decided", subject_type="policy_decision",
                               subject_id=f"pol_{n:026d}", actor={"id": "t", "kind": "service"}, payload={"n": n}))


def _commit(store, n: int) -> None:
    with store.transaction() as u:
        _append(u, n)


class Holder:
    """Another thread inside one store context (`read` or `transaction`) until released (at most HOLD_S + 7 s)."""

    def __init__(self, store, kind: str = "read", body=None):
        self.store, self.kind, self.body = store, kind, body
        self.inside, self.release, self.left = threading.Event(), threading.Event(), threading.Event()
        self.t = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        try:
            with getattr(self.store, self.kind)() as u:
                if self.body is not None:
                    self.body(u)
                self.inside.set()
                self.release.wait(HOLD_S + 7)
        finally:
            self.left.set()

    def __enter__(self):
        self.t.start()
        assert self.inside.wait(10)
        return self

    def __exit__(self, *exc):
        self.release.set()
        self.t.join(15)


def _in_thread(fn, timeout: float):
    """Run fn on a fresh thread; (finished in time, its result or exception)."""
    out: dict = {}

    def run():
        try:
            out["v"] = fn()
        except BaseException as e:  # noqa: BLE001 - reported to the test
            out["e"] = e
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(timeout)
    return (not t.is_alive()), out


def _ask(w, body):
    return w.b2.handle("permission", w.run, token=w.bearer, idempotency_key=body["idempotency_key"], body=body)


# ======================================================================= composed B2 path (the measured failure)
def test_tool_calls_are_decided_inside_their_window_while_a_conductor_turn_holds_a_long_store_read(tmp_path,
                                                                                                  base_registry):
    """The production composition (durable SQLite plane, ControlPlane.run_permissions: data admission, context, the
    policy engine and its decision log; SerializedRunEndpoints) answers each tool call with its logged ALLOW inside the
    server's window while another thread holds a store read for seconds. Pre-fix: the request waited for that read
    (store lock) and was answered DENY fail_closed endpoint_timeout (or no decision)."""
    w = Run(tmp_path, base_registry)
    bodies = [_body(w, "k-" + new_id("evt"), (ALLOWED[0], {"path": f"README{i}.md"})) for i in range(5)]
    answers = []
    with Holder(w.p.store) as h:
        for b in bodies:
            t0 = time.perf_counter()
            r = _ask(w, b)
            answers.append((r, time.perf_counter() - t0, h.left.is_set()))
    for r, took, read_ended in answers:
        assert r.status == 200 and r.body["decision"] == "ALLOW", (r, took)  # AT-NFR-PF-01: NEGATIVE decision-waits-for-store-read
        assert took < PERMISSION_DECISION_WINDOW_S and not read_ended, (took, read_ended)   # answered meanwhile
        assert len(_decided(w, r.body["decision_id"])) == 1                  # the answer is the one logged decision
    timeouts = [e for e in _decided(w) if "endpoint_timeout" in (e.payload.get("reasons") or [])]
    assert timeouts == []


def test_a_long_write_still_ends_in_a_logged_fail_closed_deny_never_a_late_allow(tmp_path, base_registry):
    """Unchanged guarantee: the decision log is one writer at a time. A tool call whose log write cannot happen
    inside its window (another thread holds a write transaction) is a fail-closed answer (a logged DENY or no
    decision), never an ALLOW."""
    w = Run(tmp_path, base_registry)
    b = _body(w, "k-" + new_id("evt"), ALLOWED)
    with Holder(w.p.store, "transaction"):
        r = _ask(w, b)
    assert not (r.status == 200 and r.body.get("decision") != "DENY"), r


# ============================================================================================= the store itself
def test_a_read_is_not_serialized_behind_another_threads_long_read(tmp_path):
    store = SqliteStateStore(str(tmp_path / "s.db"))
    try:
        _commit(store, 1)
        with Holder(store) as h:
            done, out = _in_thread(lambda: _last(store), 1.0)
            assert done and out.get("v") == 1, out          # pre-fix: blocked until the other read ended
            assert not h.left.is_set()
    finally:
        store.close()


def _last(store) -> int:
    with store.read() as u:
        return u.events.last_seq()


def test_a_read_during_another_threads_open_write_sees_exactly_the_committed_state(tmp_path):
    store = SqliteStateStore(str(tmp_path / "s.db"))
    try:
        _commit(store, 1)
        with Holder(store, "transaction", body=lambda u: _append(u, 2)) as h:
            done, out = _in_thread(lambda: _last(store), 1.0)
            assert done and out.get("v") == 1, out          # the uncommitted event is not seen; pre-fix: blocked
            assert not h.left.is_set()
        assert _last(store) == 2                            # committed: every later read sees it
        assert store.verify_chain().ok
    finally:
        store.close()


def test_read_semantics_inside_the_thread_are_kept(tmp_path):
    """POSITIVE: a read nested in the thread's own read keeps its snapshot; a read inside the thread's own
    transaction sees that transaction's writes; a transaction inside a read is refused (as before); a read unit of
    work refuses writes; a read after another thread's commit sees it."""
    store = SqliteStateStore(str(tmp_path / "s.db"))
    try:
        _commit(store, 1)
        with store.read() as outer:
            assert outer.events.last_seq() == 1
            done, _ = _in_thread(lambda: _commit(store, 2), 5.0)   # a writer is not blocked by this read
            assert done
            with store.read() as inner:
                assert inner.events.last_seq() == 1         # the same snapshot
            assert outer.events.last_seq() == 1
            with pytest.raises(Conflict):
                with store.transaction():
                    pass
            with pytest.raises(Conflict):
                _append(outer, 9)
        assert _last(store) == 2
        with store.transaction() as u:
            _append(u, 3)
            with store.read() as r:
                assert r.events.last_seq() == 3             # its own uncommitted write
        assert _last(store) == 3 and len(list(store.iter_events())) == 3
    finally:
        store.close()


# ============================================================================== trust anchor: the reader's file
def _foreign(case: str, db: str, tmp_path) -> None:
    """Make the store's path name something other than the file the handle opened."""
    moved = str(tmp_path / "moved.db")
    if case == "ABSENT":
        os.rename(db, moved)
    elif case == "EMPTY":
        os.rename(db, moved)
        open(db, "wb").close()
    elif case in ("OLDER_COPY", "ALTERED_WITH_OWN_METADATA"):
        copy = str(tmp_path / "copy.db")
        a, b = sqlite3.connect(db), sqlite3.connect(copy)
        a.backup(b)
        a.close()
        b.close()
        if case == "ALTERED_WITH_OWN_METADATA":     # a valid, longer chain written through the store's own code
            other = SqliteStateStore(copy)
            for n in range(10, 15):
                _commit(other, n)
            other.close()
        os.rename(db, moved)
        os.rename(copy, db)
    elif case == "ALTERNATE_PATH":
        os.rename(db, moved)
        other = SqliteStateStore(str(tmp_path / "other.db"))
        for n in range(20, 30):
            _commit(other, n)
        other.close()
        os.symlink(str(tmp_path / "other.db"), db)


@pytest.mark.parametrize("case", ["ABSENT", "EMPTY", "OLDER_COPY", "ALTERED_WITH_OWN_METADATA", "ALTERNATE_PATH"])
def test_trust_anchor_a_read_connection_opens_only_the_file_this_handle_opened(tmp_path, case):
    db = str(tmp_path / "s.db")
    store = SqliteStateStore(db)
    try:
        for n in range(3):
            _commit(store, n)
        _foreign(case, db, tmp_path)
        before = open(db, "rb").read() if os.path.exists(db) else None
        with Holder(store):                               # the idle read connection is in use: a new one is needed
            assert _last(store) == 3                        # the file this handle opened, never the other one
        assert store.reader_problem and "no longer names" in store.reader_problem, store.reader_problem
        _commit(store, 3)
        assert _last(store) == 4 and len(list(store.iter_events())) == 4 and store.verify_chain().ok
        after = open(db, "rb").read() if os.path.exists(db) else None
        assert after == before                              # the other file (or the empty path) is left untouched
    finally:
        store.close()
