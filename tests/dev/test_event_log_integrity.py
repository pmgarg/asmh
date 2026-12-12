"""S1.1.1 tamper, truncation, crash and concurrency tests for the hash-chained event log (FR-CP-02, NFR-AU-01;
LLD C02.1, C02.7 step 1, C02.8)."""
from __future__ import annotations

import multiprocessing as mp
import os
import signal
import sqlite3
import subprocess
import sys
import textwrap
import time

import pytest

from asmh.core.eventlog import (EventDraft, build_event, checkpoint, event_hash, genesis_hash, sign_checkpoint,
                                verify_chain)
from asmh.core.frozen import freeze
from asmh.core.interfaces import Conflict, Unavailable, new_id
from asmh.core.store import InMemoryStateStore, SqliteStateStore

ACTOR = {"id": "control-plane", "kind": "service"}
KEY = b"k" * 32
PRJ = new_id("prj")


def d(subject=None, payload=None, project=PRJ):
    return EventDraft(project, "evidence.recorded", "artifact", subject or new_id("art"), ACTOR,
                      payload if payload is not None else {"verdict": "PASS"})


def fill(store, n=6, project=PRJ):
    with store.transaction() as u:
        return [u.events.append(d(payload={"i": i}, project=project)) for i in range(n)]


def envelopes(store):
    return [e.as_dict() for e in store.iter_events()]


def rehash_from(evs, start):
    """Attacker who can rewrite the store recomputes every hash from `start` so the chain links again."""
    prev = evs[start - 1]["hash"] if start else genesis_hash(evs[0]["project_id"])
    for e in evs[start:]:
        e["prev_hash"] = prev
        e["hash"] = event_hash(e)
        prev = e["hash"]
    return evs


# ------------------------------------------------------------------------------------------------- tampering

@pytest.mark.parametrize("attack", ["payload", "payload_and_digest", "hash", "delete_middle", "swap", "insert",
                                    "seq", "project", "transition", "actor"])
def test_every_single_edit_breaks_the_chain(attack):
    s = InMemoryStateStore()
    fill(s)
    evs = envelopes(s)
    if attack == "payload":
        evs[2]["payload"] = {"i": 99}
    elif attack == "payload_and_digest":
        from asmh.core.interfaces import record_digest
        evs[2]["payload"] = {"i": 99}
        evs[2]["payload_digest"] = record_digest({"i": 99})
    elif attack == "hash":
        evs[2]["hash"] = "sha256:" + "0" * 64
    elif attack == "delete_middle":
        del evs[2]
    elif attack == "swap":
        evs[2], evs[3] = evs[3], evs[2]
    elif attack == "insert":
        forged = build_event(d(), seq=3, prev_hash=evs[1]["hash"]).as_dict()
        evs.insert(2, forged)
    elif attack == "seq":
        evs[2]["seq"] = 40
    elif attack == "project":
        evs[2]["project_id"] = new_id("prj")
    elif attack == "transition":
        evs[2]["type"] = "approval.decided"
        evs[2]["transition_id"] = "A02"
    elif attack == "actor":
        evs[2]["actor"] = {"id": "attacker", "kind": "human"}
    report = verify_chain(evs)
    assert not report.ok and report.problems, attack


def test_end_to_end_rewrite_and_truncation_are_caught_only_by_signed_checkpoints():
    s = InMemoryStateStore()
    evs_obj = fill(s)
    evs = envelopes(s)
    cp = sign_checkpoint(checkpoint(PRJ, evs_obj[-1].seq, evs_obj[-1].hash), KEY)
    assert verify_chain(evs, checkpoints=[cp], checkpoint_key=KEY).ok

    rewritten = [dict(e) for e in evs]
    rewritten[1]["payload"] = {"i": "forged"}
    from asmh.core.interfaces import record_digest
    rewritten[1]["payload_digest"] = record_digest({"i": "forged"})
    rewritten = rehash_from(rewritten, 1)
    assert verify_chain(rewritten).ok                                    # links again without an anchor ...
    assert not verify_chain(rewritten, checkpoints=[cp], checkpoint_key=KEY).ok   # ... but not against the checkpoint

    truncated = evs[:-2]
    assert verify_chain(truncated).ok
    r = verify_chain(truncated, checkpoints=[cp], checkpoint_key=KEY)
    assert not r.ok and "truncated" in r.problems[0].reason

    forged_cp = dict(cp, seq=4, hash=evs[3]["hash"])                    # attacker moves the anchor back
    assert not verify_chain(truncated, checkpoints=[forged_cp], checkpoint_key=KEY).ok
    assert not verify_chain(evs, checkpoints=[sign_checkpoint(cp, b"x" * 32)], checkpoint_key=KEY).ok


def test_sqlite_event_table_is_append_only_at_the_database_level(tmp_path):
    s = SqliteStateStore(tmp_path / "s.db")
    fill(s)
    with s.transaction() as u:
        u.idempotency.put("cmd", "k", "sha256:" + "1" * 64, {"ok": True})
    raw = sqlite3.connect(tmp_path / "s.db")
    for sql in ("UPDATE events SET payload='{}' WHERE seq=2", "DELETE FROM events WHERE seq=6",
                "UPDATE idempotency SET response='{}'"):
        with pytest.raises(sqlite3.DatabaseError):
            raw.execute(sql)
            raw.commit()
    raw.rollback()
    raw.close()
    assert s.verify_chain().ok


@pytest.mark.parametrize("attack", [
    "DROP TRIGGER events_no_update; UPDATE events SET payload='{\"i\":99}' WHERE seq=3;",
    "DROP TRIGGER events_no_delete; DELETE FROM events WHERE seq=3;",
    "DROP TRIGGER events_no_update; UPDATE events SET actor='{\"id\":\"x\",\"kind\":\"human\"}' WHERE seq=2;",
])
def test_tampered_sqlite_store_is_detected_at_open_and_becomes_read_only(tmp_path, attack):
    path = tmp_path / "s.db"
    s = SqliteStateStore(path)
    fill(s)
    s.close()
    raw = sqlite3.connect(path)
    raw.executescript(attack)
    raw.close()
    s2 = SqliteStateStore(path)
    assert s2.read_only and "verification failed" in s2.read_only_reason
    with pytest.raises(Unavailable) as exc:
        with s2.transaction():
            pass
    assert exc.value.status == 503
    with s2.read() as u:                                                # reads still work (read-only mode)
        assert u.events.last_seq() >= 5


def test_tail_truncation_of_sqlite_store_is_detected_with_the_signed_checkpoint(tmp_path):
    path = tmp_path / "s.db"
    s = SqliteStateStore(path)
    evs = fill(s)
    cp = sign_checkpoint(checkpoint(PRJ, evs[-1].seq, evs[-1].hash), KEY)
    s.close()
    raw = sqlite3.connect(path)
    raw.executescript("DROP TRIGGER events_no_delete; DELETE FROM events WHERE seq >= 5;")
    raw.close()
    assert not SqliteStateStore(path).read_only                          # links fine without an anchor
    s3 = SqliteStateStore(path, checkpoints=[cp], checkpoint_key=KEY)
    assert s3.read_only


# ---------------------------------------------------------------------------------------------------- crashes

CHILD = textwrap.dedent("""
    import os, sys
    sys.path.insert(0, {root!r})
    from asmh.core.eventlog import EventDraft
    from asmh.core.store import SqliteStateStore
    project, mode, path = sys.argv[1], sys.argv[2], sys.argv[3]
    s = SqliteStateStore(path)
    actor = {{"id": "cp", "kind": "service"}}
    def ev(i):
        from asmh.core.interfaces import new_id
        return EventDraft(project, "evidence.recorded", "artifact", new_id("art"), actor, {{"i": i}})
    if mode == "crash_in_txn":
        with s.transaction() as u:
            for i in range(3):
                u.events.append(ev(i))
                u.outbox.add(u.events.head(project) and u.events.since(0)[-1].id, "e", {{}})
            os._exit(9)                       # process dies before COMMIT
    elif mode == "crash_after_commit":
        with s.transaction() as u:
            u.events.append(ev(0))
        os._exit(9)
    elif mode == "loop":
        i = 0
        while True:
            with s.transaction() as u:
                u.events.append(ev(i))
                u.outbox.add(u.events.since(u.events.last_seq() - 1)[0].id, "e", {{"i": i}})
            i += 1
""")


def _child(tmp_path, mode, path):
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    script = tmp_path / "child.py"
    script.write_text(CHILD.format(root=root))
    return subprocess.Popen([sys.executable, str(script), PRJ, mode, str(path)])


def test_crash_before_commit_leaves_no_partial_transaction(tmp_path):
    path = tmp_path / "s.db"
    fill(SqliteStateStore(path), n=2)
    assert _child(tmp_path, "crash_in_txn", path).wait(60) == 9
    s = SqliteStateStore(path)
    assert not s.read_only and s.verify_chain().events == 2
    with s.read() as u:
        assert u.outbox.items() == []
    with s.transaction() as u:
        assert u.events.append(d()).seq == 3


def test_committed_event_survives_a_crash(tmp_path):
    path = tmp_path / "s.db"
    assert _child(tmp_path, "crash_after_commit", path).wait(60) == 9
    s = SqliteStateStore(path)
    assert s.verify_chain().ok and s.verify_chain().events == 1


def _count(path):
    raw = sqlite3.connect(path, timeout=5)
    try:
        return raw.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    finally:
        raw.close()


def test_sigkill_during_continuous_appends_never_corrupts_the_chain(tmp_path):
    path = tmp_path / "s.db"
    SqliteStateStore(path).close()
    for round_ in range(3):
        p = _child(tmp_path, "loop", path)
        deadline = time.time() + 60
        while time.time() < deadline and _count(path) < 5 * (round_ + 1):
            time.sleep(0.05)
        time.sleep(0.2)
        p.send_signal(signal.SIGKILL)
        p.wait(30)
    s = SqliteStateStore(path)
    report = s.verify_chain()
    assert report.ok and report.events >= 15, report.as_dict()
    with s.read() as u:                       # every committed event has its outbox row and nothing else
        assert len(u.outbox.items()) == report.events


# ------------------------------------------------------------------------------------------------ concurrency

def _writer(path, project, n, q):
    try:
        s = SqliteStateStore(path, verify_on_open=False)
        for i in range(n):
            with s.transaction() as u:
                u.events.append(EventDraft(project, "evidence.recorded", "artifact", new_id("art"), ACTOR, {"i": i}))
        q.put("ok")
    except Exception as exc:  # pragma: no cover - reported to the parent
        import traceback
        q.put(repr(exc) + traceback.format_exc())


def test_concurrent_writers_in_separate_processes_keep_one_valid_chain(tmp_path):
    path = tmp_path / "s.db"
    SqliteStateStore(path).close()
    other = new_id("prj")
    ctx = mp.get_context("spawn")
    q = ctx.Queue()
    procs = [ctx.Process(target=_writer, args=(path, proj, 40, q)) for proj in (PRJ, PRJ, other, other)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(120)
    assert sorted(q.get(timeout=5) for _ in procs) == ["ok"] * 4
    report = SqliteStateStore(path).verify_chain()
    assert report.ok and report.events == 160 and set(report.heads) == {PRJ, other}


def test_disk_full_fails_closed(tmp_path):
    s = SqliteStateStore(tmp_path / "s.db")
    s._exec("PRAGMA max_page_count=1")                          # simulate a full disk for this connection
    page_count = s._exec("PRAGMA page_count").fetchone()[0]
    s._exec(f"PRAGMA max_page_count={page_count}")
    with pytest.raises(Unavailable):
        with s.transaction() as u:
            for i in range(200):
                u.events.append(d(payload={"blob": "x" * 2000, "i": i}))
    assert s.read_only and s.read_only_reason == "disk full"
    with pytest.raises(Unavailable):
        with s.transaction():
            pass


def test_event_objects_cannot_be_rebound():
    e = build_event(d(), seq=1, prev_hash=genesis_hash(PRJ))
    with pytest.raises(Exception):
        e.envelope = freeze({})
    with pytest.raises(Conflict):
        s = InMemoryStateStore()
        with s.transaction():
            with s.transaction():
                pass
