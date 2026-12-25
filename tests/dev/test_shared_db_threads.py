"""Connections shared by threads (phase 2 paid run 51797998111: the plane ended after 107 minutes with "bad parameter or
other API misuse", because the key service was read without its lock beside another thread's locked read)."""
import re
import sqlite3
import threading
import time
from pathlib import Path

import pytest

from asmh.core.api import SharedConnection
from asmh.security.privacy import Kms, ProtectedStore

ROOT = Path(__file__).resolve().parents[2]


def _hammer(work, *, threads=6, seconds=3.0):
    stop, bad = time.monotonic() + seconds, []

    def run():
        while time.monotonic() < stop and not bad:
            try:
                work()
            except BaseException as exc:  # noqa: BLE001 - whatever a thread meets is the finding
                bad.append(repr(exc))
    ts = [threading.Thread(target=run) for _ in range(threads)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert bad == []


def test_the_key_service_answers_every_thread_with_its_own_projects_row(tmp_path):
    kms = Kms(tmp_path / "kms.db")
    ids = [f"prj_{i}" for i in range(4)]
    for p in ids:
        kms.project_content_key(p, create=True)
    keys = {p: kms.project_content_key(p, create=False) for p in ids[:3]}
    kms.revoke_project(ids[3], reason="test")

    def work():
        for p in ids[:3]:
            assert kms.project_status(p) == "ACTIVE"
            assert kms.project_content_key(p, create=False) == keys[p]
        assert kms.project_status(ids[3]) == "REVOKED" and kms.project_status("prj_none") is None
        assert kms.key_losses() == [] and kms.project_keys_distinct()
    _hammer(work)


def test_the_protected_store_reads_and_writes_from_several_threads(tmp_path):
    store = ProtectedStore(tmp_path / "data.db", Kms(tmp_path / "kms.db"))

    def work():
        body = f"{threading.get_ident()} {time.monotonic_ns()}".encode()
        rid = store.write("prj_a", "SPEC", body)
        assert store.read("prj_a", rid) == body and store.get(rid).record_id == rid
    _hammer(work, seconds=2.0)


def test_a_transaction_is_alone_on_the_connection_and_rolls_back_only_itself(tmp_path):
    c = SharedConnection(sqlite3.connect(tmp_path / "x.db", isolation_level=None, check_same_thread=False))
    c.execute("CREATE TABLE t (v INTEGER)")
    inside, other = threading.Event(), []

    def outsider():
        inside.wait(5)
        c.execute("INSERT INTO t VALUES (2)")
        other.append(True)
    t = threading.Thread(target=outsider)
    t.start()
    with pytest.raises(RuntimeError):
        with c.transaction():
            c.execute("INSERT INTO t VALUES (1)")
            inside.set()
            time.sleep(0.2)
            assert other == []                                   # it waits for the transaction to end
            raise RuntimeError("the work fails")
    t.join()
    assert c.execute("SELECT v FROM t").fetchall() == [(2,)]     # the other thread's row was not rolled back


def test_rows_read_like_a_cursor():
    c = SharedConnection(sqlite3.connect(":memory:", isolation_level=None))
    c.executescript("CREATE TABLE t (v INTEGER);")
    assert c.executemany("INSERT INTO t VALUES (?)", [(1,), (2,), (3,)]) == 3
    r = c.execute("SELECT v FROM t ORDER BY v")
    assert r.fetchone() == (1,) and [v for (v,) in r] == [2, 3] and r.fetchone() is None and r.fetchall() == []
    assert c.execute("UPDATE t SET v=9 WHERE v>?", (1,)).rowcount == 2


def test_every_connection_opened_for_several_threads_is_guarded():
    """asmh/core/store.py holds its own: the main connection is used under the store lock, a read connection by the one
    thread that took it. Everywhere else such a connection is a SharedConnection."""
    for f in sorted((ROOT / "asmh").rglob("*.py")):
        if f.relative_to(ROOT).as_posix() in ("asmh/core/store.py", "asmh/core/shared_db.py"):
            continue
        for line in f.read_text(encoding="utf-8").splitlines():
            if re.search(r"check_same_thread\s*=\s*False", line):
                assert "SharedConnection(sqlite3.connect(" in line, f"{f}: {line.strip()}"
