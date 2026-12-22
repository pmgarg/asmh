"""Checkpoint 27 (NFR-PF-01 latency margin; CI push run 50721968368: p95 52.85 ms / p99 185 ms on a GitHub-hosted
runner). Root cause and fixes are in asmh/core/store.py (_WalCheckpointer) and asmh/policy/pdp.py (absolute query
deadline); the load test itself is tests/dev/test_at_policy_runtime.py::test_at_nfr_pf_01_...

1. SQLite's automatic WAL checkpoint ran INSIDE the decision-log COMMIT that crossed 1000 WAL frames (about every 180
   decisions): it copied every changed page into the database file and fsynced it while the store's connection lock
   and the engine's log lock were held, so every concurrent decision waited behind it. The bulk copy now runs on a
   background connection (PASSIVE checkpoint) before that threshold is reached.
2. "Slower decisions time out to deny": the decision point's 250 ms timeout was applied per socket operation, so a
   decision point that answers a byte at a time held a decision for seconds. The deadline is now absolute per query.

Trust anchor of the background checkpoint: the store FILE this handle opened (device + inode, taken right after the
main connection opened it). The checkpoint connection is opened only on that same file; the path is writable only by
the store's owner (owner-only files, FR-CP-03). It is NOT a check or a cache: it changes no state a decision reads, and
a commit is durable on its WAL fsync exactly as before. Probes: ABSENT, EMPTY, OLDER COPY, ALTERED TOGETHER WITH ITS
METADATA, ALTERNATE PATH (a symlink retargeted) - each time the foreign file (or the empty path) is left untouched
and the background pass stops for this handle and says why (the automatic checkpoint still bounds the WAL).
"""
from __future__ import annotations

import os
import shutil
import socket
import sqlite3
import struct
import threading
import time
from pathlib import Path

import pytest

from asmh.core.api import EventDraft, SqliteStateStore
from asmh.policy.api import PolicyEngine

PRJ = "prj_01J00000000000000000000000"
BOUND = SqliteStateStore.WAL_BOUND_FRAMES    # the automatic checkpoint while the background pass runs


def _wal_index(db: Path) -> tuple[int, int]:
    """(mxFrame, nBackfill) from the WAL-index (-shm) file, read without touching the database: mxFrame is the last
    valid frame of the WAL (WalIndexHdr offset 16), nBackfill the frames already copied into the database file
    (WalCkptInfo, offset 96). Native byte order (https://www.sqlite.org/walformat.html)."""
    raw = (db.parent / (db.name + "-shm")).read_bytes()[:100]
    return struct.unpack_from("=I", raw, 16)[0], struct.unpack_from("=I", raw, 96)[0]


def _commit(store: SqliteStateStore, n: int, size: int = 2000) -> None:
    with store.transaction() as u:
        u.events.append(EventDraft(project_id=PRJ, type="policy.decided", subject_type="policy_decision",
                                   subject_id=f"pol_{n:026d}", actor={"id": "t", "kind": "service"},
                                   payload={"n": n, "pad": "x" * size}))


def _until(cond, timeout: float = 5.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.02)
    return cond()


# --------------------------------------------------------------------------------------------- 1. checkpoint path
def test_committed_frames_are_copied_off_the_commit_path_before_the_automatic_checkpoint(tmp_path):
    """Pre-fix: below the automatic-checkpoint threshold nothing ever copied committed WAL frames, so the commit that
    crossed it copied them all (and fsynced the database) itself, inside the decision log's locks (WAL 214 frames,
    0 copied). Now a background pass has copied committed frames while the WAL is still below the threshold."""
    db = tmp_path / "s.db"
    store = SqliteStateStore(str(db))
    try:
        for n in range(40):
            _commit(store, n)
        frames, copied = _wal_index(db)
        assert 0 < frames < 1000                    # below even SQLite's default automatic-checkpoint threshold
        assert _until(lambda: _wal_index(db)[1] > 0), _wal_index(db)  # copied in the background (NFR-PF-01)
        assert store.checkpoint_problem is None
        # still all there and verifiable (the copy changed nothing a reader sees)
        assert store.verify_chain().ok and len(list(store.iter_events())) == 40
    finally:
        store.close()


def test_the_wal_stays_bounded_under_sustained_commits(tmp_path):
    """The automatic checkpoint is still the bound: under commits with no pause (more frames than the bound) the WAL
    is reset and reused instead of growing; with the background pass stopped, SQLite's default bound is back."""
    db = tmp_path / "s.db"
    store = SqliteStateStore(str(db))
    try:
        with store.read():
            assert store._conn.execute("PRAGMA wal_autocheckpoint").fetchone()[0] == BOUND
        most = 0
        for n in range(2600):                      # about 2 frames each: well past the bound
            _commit(store, n, size=3000)
            most = max(most, _wal_index(db)[0])
        assert most > BOUND // 2 and most <= BOUND + 50, most
        assert os.path.getsize(str(db) + "-wal") <= (BOUND + 50) * (4096 + 24) + 32
        store.checkpoint_problem = "stopped (test)"
        _commit(store, 99999)
        assert store._conn.execute("PRAGMA wal_autocheckpoint").fetchone()[0] == 1000
    finally:
        store.close()


def test_close_releases_the_checkpoint_connection_and_later_requests_do_nothing(tmp_path):
    db = tmp_path / "s.db"
    store = SqliteStateStore(str(db))
    for n in range(16):
        _commit(store, n)
    assert _until(lambda: store._ckpt_conn is not None)
    store.close()
    assert store._ckpt_conn is None
    store._checkpoint_passive()                     # a request queued before close is ignored after it
    assert store._ckpt_conn is None


# ----------------------------------------------------------------------- trust-anchor probes of the checkpoint pass
def _replace_absent(db: Path, tmp: Path) -> None:
    db.rename(tmp / "moved.db")


def _replace_empty(db: Path, tmp: Path) -> None:
    db.rename(tmp / "moved.db")
    db.write_bytes(b"")


def _replace_older_copy(db: Path, tmp: Path) -> None:
    shutil.copy2(tmp / "older.db", tmp / "older-in-place.db")
    db.rename(tmp / "moved.db")
    (tmp / "older-in-place.db").rename(db)


def _replace_altered_with_metadata(db: Path, tmp: Path) -> None:
    st = db.stat()
    other = tmp / "forged.db"
    shutil.copy2(db, other)                        # same bytes, then the same size, mode and times as the original
    os.chmod(other, st.st_mode & 0o777)
    os.utime(other, ns=(st.st_atime_ns, st.st_mtime_ns))
    db.rename(tmp / "moved.db")
    other.rename(db)


@pytest.mark.parametrize("probe", ["ABSENT", "EMPTY", "OLDER_COPY", "ALTERED_WITH_METADATA", "ALTERNATE_PATH"])
def test_the_background_pass_only_ever_touches_the_file_this_handle_opened(probe, tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    db = real / "s.db"
    path = db
    if probe == "ALTERNATE_PATH":                  # the handle opened the store through a symlink
        path = tmp_path / "link.db"
        path.symlink_to(db)
    store = SqliteStateStore(str(path))
    try:
        _commit(store, 0)
        if probe == "OLDER_COPY":
            c = sqlite3.connect(db)
            c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            c.close()
            shutil.copy2(db, tmp_path / "older.db")
        if probe == "ALTERNATE_PATH":              # the symlink now names another store file
            other = SqliteStateStore(str(tmp_path / "other.db"))
            other.close()
            path.unlink()
            path.symlink_to(tmp_path / "other.db")
        else:
            {"ABSENT": _replace_absent, "EMPTY": _replace_empty, "OLDER_COPY": _replace_older_copy,
             "ALTERED_WITH_METADATA": _replace_altered_with_metadata}[probe](db, tmp_path)
        foreign = Path(os.path.realpath(path))
        before = foreign.read_bytes() if foreign.exists() else None
        foreign_wal = Path(str(foreign) + "-wal")
        wal_before = foreign_wal.read_bytes() if foreign_wal.exists() else None
        assert store._ckpt_conn is None            # (fewer commits than CHECKPOINT_EVERY: no pass has run yet)
        store._checkpoint_passive()                # the background pass, run deterministically here
        problem = store.checkpoint_problem or ""
        assert "no longer names the file" in problem or (probe == "ABSENT" and "No such file" in problem), problem
        assert store._ckpt_conn is None
        assert (foreign.read_bytes() if foreign.exists() else None) == before   # the foreign file is untouched
        assert (foreign_wal.read_bytes() if foreign_wal.exists() else None) == wal_before
        if probe == "ABSENT":
            assert not foreign.exists()            # nothing was created at the path
        store._committed()                         # later commits no longer request passes for this handle
        assert store.checkpoint_problem == problem
    finally:
        store.close()


# ------------------------------------------------------------------------------- 2. slower decisions time out to deny
class _Dribbler:
    """A decision point that accepts, reads the request and answers one byte every `gap` seconds (a slow or hostile
    PDP that never lets any single socket read wait the full timeout)."""
    REPLY = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 64\r\n\r\n" + b" " * 64

    def __init__(self, gap: float = 0.05, header_fast: bool = False):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.gap, self.header_fast, self.stop = gap, header_fast, threading.Event()
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while not self.stop.is_set():
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c):
        try:
            c.recv(65536)
            reply = self.REPLY
            if self.header_fast:
                head, _, body = reply.partition(b"\r\n\r\n")
                c.sendall(head + b"\r\n\r\n")
                reply = body
            for b in reply:
                if self.stop.is_set():
                    break
                c.sendall(bytes([b]))
                time.sleep(self.gap)
        except OSError:
            pass
        finally:
            c.close()

    def close(self):
        self.stop.set()
        self.sock.close()


@pytest.mark.parametrize("header_fast", [False, True], ids=["slow-headers", "slow-body"])
def test_a_decision_point_answering_byte_by_byte_times_out_to_deny_within_the_deadline(base_registry, tmp_path,
                                                                                      header_fast):
    """AT-NFR-PF-01 NEGATIVE (pre-fix: DENY only after ~4 s, 16 times the 250 ms bound): "slower decisions time out to
    deny" holds for a decision point that keeps every single read under the timeout. The decision is DENY fail_closed,
    returned within the deadline (plus the log write), and the logged latency is within it too."""
    from tests.dev.test_at_policy_runtime import _input
    server = base_registry.active()[1]
    deadline = server.timeout_s
    slow = _Dribbler(header_fast=header_fast)
    store = SqliteStateStore(str(tmp_path / "slow.db"))
    try:
        server.port, server._local.conn = slow.port, None
        t = time.monotonic()
        d = PolicyEngine(base_registry, store).decide(_input("tool.call"))
        took = time.monotonic() - t
        assert d["decision"] == "DENY" and d["reasons"][0] == "fail_closed"
        assert took < deadline + 0.25, took  # AT-NFR-PF-01: NEGATIVE byte-by-byte-pdp-times-out-to-deny
        with store.read() as u:
            logged = [e.payload for e in u.events.since(0) if e.type == "policy.decided"]
        assert len(logged) == 1 and logged[0]["latency_ms"] < (deadline + 0.05) * 1000
    finally:
        slow.close()
        store.close()


def test_a_healthy_decision_point_still_answers_on_its_persistent_connection(base_registry, tmp_path):
    """The absolute deadline is per query: consecutive queries on one kept-alive connection each get the full budget
    (a later query is not refused because an earlier one's deadline has passed)."""
    from tests.dev.test_at_policy_runtime import _input
    store = SqliteStateStore(str(tmp_path / "ok.db"))
    try:
        eng = PolicyEngine(base_registry, store)
        first = eng.decide(_input("tool.call", 1))
        conn = base_registry.active()[1]._local.conn
        time.sleep(base_registry.active()[1].timeout_s + 0.05)       # longer than one deadline
        second = eng.decide(_input("tool.call", 2))
        assert base_registry.active()[1]._local.conn is conn       # same kept-alive connection
        assert "fail_closed" not in first["reasons"] and "fail_closed" not in second["reasons"]
    finally:
        store.close()


# --------------------------------------------------- 3. the deadline covers the whole decision, not only the PDP query
def test_a_decision_slowed_by_its_risk_classifier_times_out_to_deny(base_registry, tmp_path):
    """AT-NFR-PF-01 NEGATIVE (pre-fix: ALLOW after 0.4 s): the engine bounded only the decision point's query; a
    slow optional risk classifier (or anything else in the pipeline) returned the decision point's ALLOW however late.
    A decision slower than the deadline is DENY fail_closed, logged as such."""
    from tests.dev.test_at_policy_runtime import _input

    def slow_hint(inp):
        time.sleep(0.4)
        return None                                  # "no opinion": the decision point's answer would stand
    store = SqliteStateStore(str(tmp_path / "hint.db"))
    try:
        inp = _input("tool.call", 3)
        assert PolicyEngine(base_registry, store).decide(inp)["decision"] == "ALLOW"     # fast: allowed
        d = PolicyEngine(base_registry, store, risk_hint=slow_hint).decide(_input("tool.call", 4))
        assert d["decision"] == "DENY" and d["reasons"] == ["fail_closed", "decision_deadline"], d  # AT-NFR-PF-01: NEGATIVE slow-pipeline-times-out-to-deny
        with store.read() as u:
            last = [e.payload for e in u.events.since(0) if e.type == "policy.decided"][-1]
        assert last["decision"] == "DENY" and list(last["reasons"]) == ["fail_closed", "decision_deadline"]
        assert last["enforcement"]["pdp"] is False   # the logged record does not claim a decision-point answer
    finally:
        store.close()


def test_a_decision_that_waited_past_the_deadline_for_the_log_is_denied(base_registry, tmp_path):
    """AT-NFR-PF-01 NEGATIVE (pre-fix: ALLOW after the 0.4 s wait): a decision whose history read waited behind
    another writer's long transaction is not answered late with ALLOW; it times out to DENY (still logged, after the
    writer)."""
    from tests.dev.test_at_policy_runtime import _input
    store = SqliteStateStore(str(tmp_path / "wait.db"))
    try:
        eng = PolicyEngine(base_registry, store)
        held, release = threading.Event(), threading.Event()

        def long_writer():
            with store.transaction():
                held.set()
                release.wait(5)
        w = threading.Thread(target=long_writer)
        w.start()
        assert held.wait(5)
        threading.Timer(0.4, release.set).start()
        t = time.monotonic()
        d = eng.decide(_input("tool.call", 5))
        w.join()
        assert time.monotonic() - t >= 0.4
        assert d["decision"] == "DENY" and d["reasons"] == ["fail_closed", "decision_deadline"], d  # AT-NFR-PF-01: NEGATIVE history-wait-times-out-to-deny
    finally:
        store.close()


def test_recheck_has_the_same_deadline(base_registry, tmp_path):
    """Equivalent entry point: the guard re-decision (recheck, INV-16) is bounded the same way."""
    from tests.dev.test_at_policy_runtime import _input

    def slow_hint(inp):
        time.sleep(0.4)
        return None
    store = SqliteStateStore(str(tmp_path / "re.db"))
    try:
        d = PolicyEngine(base_registry, store, risk_hint=slow_hint).recheck(_input("tool.call", 6))
        assert d["decision"] == "DENY" and d["reasons"] == ["fail_closed", "decision_deadline"], d
    finally:
        store.close()


@pytest.mark.parametrize("configured,expected", [("absent", 0.25), (None, 0.25), (0, 0.25), (-1.0, 0.25), (True, 0.25),
                                                 ("0.5", 0.25), (0.1, 0.1)])
def test_the_decision_deadline_comes_from_configuration_never_from_the_input(configured, expected, tmp_path):
    """Trust anchor of the deadline: the engine's or registry's configured timeout (composition root), else 250 ms.
    ABSENT / EMPTY / malformed configuration falls back to 250 ms (never "no deadline"); the K6 input has no field
    that reaches it."""
    from types import SimpleNamespace as NS
    reg = NS(active=lambda: None)
    if configured != "absent":
        reg.query_timeout_s = configured
    store = SqliteStateStore(str(tmp_path / "d.db"))
    try:
        eng = PolicyEngine(reg, store)
        assert eng.deadline_s() == expected
        assert PolicyEngine(reg, store, query_timeout_s=0.05).deadline_s() == 0.05
    finally:
        store.close()
