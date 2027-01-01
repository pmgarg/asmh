"""S7.1.1, the store on PostgreSQL (NFR-MT-02; the contract of FR-CP-10, AT-FR-CP-10 pattern: the same suite on every implementation).

The contract suite of phase 1 runs here unchanged, on a real PostgreSQL server. What only this store has follows: who may alter the log, the lead
of one plane, lost connections, unknown commits, and the takeover by a second database server on the SAME machine. That last one shows the
mechanism; it is no proof of failover between two machines (OI-7.2), which stays open."""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

pytest.importorskip("psycopg")
import psycopg  # noqa: E402

from asmh.core.interfaces import Conflict, Unavailable, ValidationError, new_id  # noqa: E402
from asmh.core.pg_store import LOST_EVENTS, REPLACED, PostgresStateStore, _sql, install_schema  # noqa: E402
from asmh.core.store import InMemoryStateStore, projection  # noqa: E402
from tests.dev import test_state_store as contract  # noqa: E402
from tests.dev.pg_support import OWNER, RUNTIME, Server, new_database, server, store_at_path  # noqa: E402
from tests.dev.test_state_store import PRJ, TSK, deterministic, draft  # noqa: E402

# ------------------------------------------------------------------------- the contract suite of phase 1, unchanged
for _name, _test in vars(contract).items():
    if _name.startswith("test_") and "sqlite" not in _name and "implementation_independent" not in _name:
        globals()[_name] = _test


@pytest.fixture
def make_store(tmp_path):
    made, kind = [], store_at_path()

    def make(name="state.db", **kw):
        made.append(kind(tmp_path / name, **kw))
        return made[-1]
    yield make
    for s in made:
        s.close()


@pytest.fixture
def info():
    return new_database()


def open_(info, **kw):
    return PostgresStateStore(info, **kw)


def add(s, n=1, project=PRJ):
    with s.transaction() as u:
        return [u.events.append(draft(project, TSK)) for _ in range(n)]


def count(s):
    with s.read() as u:
        return u.events.last_seq()


def backend(s):
    return s._conn.info.backend_pid


def cut(s):
    """The server ends the store's main connection."""
    server().sql(f"SELECT pg_terminate_backend({backend(s)})")
    time.sleep(0.05)


def test_the_same_operations_give_the_same_bytes_as_the_reference_store(info):
    def fill(s):
        for i, text in enumerate(["plain", "Ünï ☃ 𝄞", "quote ' \" \\ % ? :x $1", "\u0000\u001f"]):
            with s.transaction() as u:
                e = u.events.append(draft(PRJ, TSK, key=f"k{i}%?", payload={"to": text, "n": [1, 1.5, True, None, 2 ** 53 - 1]}))
                u.projections.put(projection("task", f"{'aBc_-Z'[i]}{i}", "READY", 1, {"text": text}, e.seq))
                u.outbox.add(e.id, "effect", {"text": text})
                u.idempotency.put("transition", f"{i}?", "sha256:" + "0" * 64, {"text": text})
        with s.read() as u:
            return ([e.as_dict() for e in u.events.since()], [p.as_dict() for p in u.projections.list()], u.projections.digest(),
                    u.outbox.items(), [u.idempotency.get("transition", f"{i}?") for i in range(4)])
    assert fill(open_(info, **deterministic())) == fill(InMemoryStateStore(**deterministic()))


def test_the_dialect_changes_only_what_it_knows():
    assert _sql("SELECT json_extract(payload, '$.data_class') FROM events WHERE seq=?") == \
        "SELECT (payload::json->>'data_class') FROM events WHERE seq=%s"
    assert "(payload::json->'sealed'->>'asmh_sealed') = 'v1'" in _sql("json_extract(payload, '$.sealed.asmh_sealed') = 'v1'")


# ------------------------------------------------------------------------------------------------ who may do what
def test_the_plane_cannot_alter_the_log_and_neither_can_its_owner_unnoticed(info):
    s = open_(info)
    add(s, 3)
    for sql in ("UPDATE events SET payload='{}'", "DELETE FROM events", "TRUNCATE events", "DROP TRIGGER events_no_change ON events",
                "ALTER TABLE events DISABLE TRIGGER ALL", "UPDATE idempotency SET response='{}'"):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            s._exec(sql)
    with psycopg.connect(info.replace(RUNTIME, OWNER), autocommit=True) as owner:
        with pytest.raises(psycopg.errors.RestrictViolation):
            owner.execute("DELETE FROM asmh.events WHERE seq=2")
        owner.execute("ALTER TABLE asmh.events DISABLE TRIGGER ALL")
        owner.execute("UPDATE asmh.events SET payload='{\"to\":\"DONE\"}' WHERE seq=2")
    assert not s.verify_chain().ok
    s2 = open_(info)
    assert s2.read_only
    with pytest.raises(Unavailable):
        add(s2)


def test_a_role_that_could_alter_the_log_is_refused(info):
    for role in (OWNER, "postgres"):
        with pytest.raises(Unavailable, match="could alter the event log"):
            open_(info.replace(RUNTIME, role))
    name = psycopg.conninfo.conninfo_to_dict(info)["dbname"]
    for grant in ("GRANT UPDATE ON asmh.events TO {r}", f'GRANT "{OWNER}" TO {{r}}'):
        r = f"more{abs(hash(grant)) % 10 ** 6}"
        server().roles(r)
        server().sql(f'GRANT "{RUNTIME}" TO {r}; GRANT CONNECT ON DATABASE "{name}" TO {r}')
        open_(info.replace(RUNTIME, r)).close()
        server().sql(grant.format(r=r), db=name)
        with pytest.raises(Unavailable, match="could alter the event log"):
            open_(info.replace(RUNTIME, r))


def test_another_organisations_role_cannot_even_connect():
    s = server()
    s.roles("north_owner", "north_plane", "south_owner", "south_plane")
    north, south = s.store_database("north", "north_owner", "north_plane"), s.store_database("south", "south_owner", "south_plane")
    a, b = open_(north), open_(south)
    add(a, 2), add(b, 1)
    assert (count(a), count(b)) == (2, 1)
    for role in ("south_plane", "south_owner"):
        with pytest.raises(Unavailable, match="permission denied for database"):
            open_(s.info("north", role))


def test_a_server_that_asks_nobody_who_they_are_is_refused():
    s = Server()
    s.roles(OWNER, RUNTIME)
    info = s.store_database("x")
    open_(info).close()
    (s.data / "pg_hba.conf").write_text("local all all trust\n")
    s.sql("SELECT pg_reload_conf()")
    time.sleep(0.3)
    with pytest.raises(Unavailable, match="method trust"):
        open_(info)


def test_an_empty_or_twice_installed_database_is_refused():
    s = server()
    s.sql(f'CREATE DATABASE bare OWNER "{OWNER}"')
    with pytest.raises(Unavailable, match="no state store"):
        open_(s.info("bare", RUNTIME))
    install_schema(s.info("bare", OWNER), RUNTIME)
    add(open_(s.info("bare", RUNTIME)))
    with pytest.raises(Conflict):
        install_schema(s.info("bare", OWNER), RUNTIME)
    assert count(open_(s.info("bare", RUNTIME))) == 1


# --------------------------------------------------------------------------------------------------- transactions
def test_a_failed_statement_commits_nothing_even_when_the_caller_goes_on(info):
    """PostgreSQL answers the COMMIT of a failed transaction with a quiet ROLLBACK; the caller must hear of it."""
    s = open_(info, ids=lambda same=new_id("evt"): same)
    with pytest.raises(Conflict, match="nothing of it was committed"):
        with s.transaction() as u:
            u.events.append(draft(PRJ, TSK))
            with pytest.raises(Conflict):
                u.events.append(draft(PRJ, TSK))
    assert count(s) == 0
    with s.transaction() as u:
        u.events.append(draft(PRJ, TSK))
    assert count(s) == 1


def test_a_value_the_database_cannot_hold_is_refused_and_the_store_goes_on(info):
    s = open_(info)
    with pytest.raises(ValidationError):
        with s.transaction() as u:
            u.idempotency.put("s\x00", "k", "sha256:" + "0" * 64, {})
    add(s)
    assert count(s) == 1


def test_a_full_disk_stops_the_store(info):
    s = open_(info)
    add(s)
    with psycopg.connect(info.replace(RUNTIME, OWNER), autocommit=True) as owner:      # the server's own error, raised where a full disk raises it
        owner.execute("CREATE FUNCTION asmh.full() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'could not extend file' "
                      "USING ERRCODE = 'disk_full'; END $$")
        owner.execute("CREATE TRIGGER f BEFORE INSERT ON asmh.events FOR EACH ROW EXECUTE FUNCTION asmh.full()")
    with pytest.raises(Unavailable, match="disk full"):
        add(s)
    assert s.read_only_reason == "disk full" and count(s) == 1


def test_reads_wait_for_no_writer_and_keep_their_snapshot(info):
    s = open_(info)
    add(s)
    with s.transaction() as u:
        u.events.append(draft(PRJ, TSK))
        seen = []
        t = threading.Thread(target=lambda: seen.append(count(s)))
        t.start()
        t.join(5)
        assert seen == [1]
        assert count(s) == 2                                  # this thread's read sees its own transaction
    with s.read() as r:
        t = threading.Thread(target=add, args=(s,))
        t.start()
        t.join(5)
        assert not t.is_alive() and r.events.last_seq() == 2
    assert count(s) == 3


def test_many_writers_make_one_chain(info):
    stores = [open_(info, busy_timeout_ms=20000) for _ in range(4)]
    errors = []

    def work(s, project):
        try:
            for _ in range(15):
                add(s, project=project)
        except Exception as e:  # noqa: BLE001
            errors.append(e)
    ts = [threading.Thread(target=work, args=(s, new_id("prj"))) for s in stores for _ in range(2)]
    [t.start() for t in ts], [t.join(60) for t in ts]
    rep = stores[0].verify_chain()
    assert not errors and rep.ok and rep.events == 120 and len(rep.heads) == 8


WRITER = """
import sys
sys.path.insert(0, sys.argv[2])
from asmh.core.pg_store import PostgresStateStore
from asmh.core.store import projection
from tests.dev.test_state_store import draft
s = PostgresStateStore(sys.argv[1], busy_timeout_ms=20000)
TSK = sys.argv[5]
print("ready", flush=True)
sys.stdin.readline()
for _ in range(int(sys.argv[3])):
    with s.transaction() as u:
        cur = u.projections.get("task", TSK)
        n, v = (0, 0) if cur is None else (cur.data["n"], cur.version)
        e = u.events.append(draft(sys.argv[4], TSK))
        u.projections.put(projection("task", TSK, "READY", v + 1, {"n": n + 1}, e.seq), expected_version=v)
    print(e.seq, flush=True)
"""


def test_several_processes_write_at_once_and_none_loses_or_doubles_a_number(info):
    """The next number of an event is last_seq() + 1. That is safe only because the writer's lock is taken before the number is read: shown
    with processes of their own, which share nothing but the database. Each also raises one counter that all of them read first. One of
    them is killed while it writes."""
    processes, each = 6, 40
    run = [subprocess.Popen([sys.executable, "-c", WRITER, info, str(Path(__file__).resolve().parents[2]), str(10**9 if i == 0 else each), new_id("prj"), TSK],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) for i in range(processes)]
    assert [c.stdout.readline() for c in run] == ["ready\n"] * processes
    for c in run:
        c.stdin.write("go\n"), c.stdin.flush()
    killed = [int(run[0].stdout.readline()) for _ in range(each // 2)]
    run[0].send_signal(signal.SIGKILL)
    told = [[int(x) for x in c.communicate(timeout=60)[0].split()] for c in run]
    told[0] = killed + told[0]
    assert [c.returncode for c in run[1:]] == [0] * (processes - 1) and [len(t) for t in told[1:]] == [each] * (processes - 1)
    numbers = sorted(x for t in told for x in t)
    s = open_(info)
    rep = s.verify_chain()
    with s.read() as u:
        written, counted = [e.seq for e in u.events.since(0)], u.projections.get("task", TSK).data["n"]
    assert rep.ok and written == list(range(1, len(written) + 1)) and counted == len(written)        # no gap, no double, no lost update
    assert len(set(numbers)) == len(numbers) and len(written) - len(numbers) in (0, 1)               # at most the killed one's last, unsaid
    assert len({min(t) for t in told}) == processes and any(min(b) < max(a) for a in told for b in told if a is not b)   # they did overlap


def test_a_busy_writer_is_told_and_nothing_hangs(info):
    a, b = open_(info), open_(info, busy_timeout_ms=50)
    with a.transaction() as u:
        u.events.append(draft(PRJ, TSK))
        with pytest.raises(Unavailable, match="busy"):
            add(b)
    add(b)
    assert count(a) == 2


def test_a_plane_that_froze_in_a_transaction_frees_the_writer(info):
    a, b = open_(info, stuck_after_s=1), open_(info, busy_timeout_ms=4000)
    with pytest.raises(Unavailable):
        with a.transaction() as u:
            u.events.append(draft(PRJ, TSK))
            add(b)                                            # waits until the server ends a's transaction
            u.events.append(draft(PRJ, TSK))
    add(a)
    assert count(b) == 2 and b.verify_chain().ok


# ------------------------------------------------------------------------------------------- lost connections
def test_a_cut_connection_is_made_again_and_nothing_is_written_twice(info):
    s = open_(info)
    s.lead()
    add(s, 2)
    cut(s)
    add(s)                                                    # before the first statement: simply again
    with pytest.raises(Unavailable):
        with s.transaction() as u:
            u.events.append(draft(PRJ, TSK))
            cut(s)
            u.events.append(draft(PRJ, TSK))
    add(s)
    assert count(s) == 4 and s.verify_chain().ok and not s.read_only


def test_a_commit_without_an_answer_is_called_unknown(info, monkeypatch):
    s = open_(info)
    real = s._conn.execute

    class Lossy:
        def __init__(self, conn):
            self._c = conn

        def __getattr__(self, n):
            return getattr(self._c, n)

        def execute(self, sql, *a):
            if sql == "COMMIT":
                real(sql)
                cut(s)
            return real(sql, *a) if sql != "COMMIT" else self._c.execute("SELECT 1")
    s._conn = Lossy(s._conn)
    with pytest.raises(Unavailable) as e:
        with s.transaction() as u:
            u.events.append(draft(PRJ, TSK, key="once"))
    assert e.value.extensions["reason"] == "commit outcome unknown"
    with s.read() as u:
        assert u.events.find(TSK, "once") is not None         # it was committed: the same command with its key finds it
    add(s)
    assert s.verify_chain().events == 2


def test_a_store_that_lost_confirmed_events_stops(info):
    """A server put back to an older state (a restore, a replica that was behind) must not get a second history."""
    s = open_(info)
    add(s, 3)
    with psycopg.connect(info.replace(RUNTIME, OWNER), autocommit=True) as owner:
        owner.execute("ALTER TABLE asmh.events DISABLE TRIGGER ALL")
        owner.execute("DELETE FROM asmh.events WHERE seq=3")
        owner.execute("ALTER TABLE asmh.events ENABLE TRIGGER ALL")
    cut(s)
    with pytest.raises(Unavailable, match=LOST_EVENTS):
        add(s)
    assert s.read_only and count(s) == 2


# ------------------------------------------------------------------------------------------------------ the lead
def test_one_plane_leads_and_a_replaced_one_never_writes_again(info):
    a, b = open_(info), open_(info)
    assert a.lead() == 1 == a.lead()
    add(a)
    with pytest.raises(Unavailable, match="only it may"):
        add(b)
    with pytest.raises(Unavailable, match="another control plane leads"):
        b.lead(wait_s=0.3)
    cut(a)                                                    # a's session dies, a itself lives on
    assert b.lead(wait_s=5) == 2
    add(b)
    with pytest.raises(Unavailable, match=REPLACED):
        add(a)
    assert a.read_only and count(a) == 2                      # it may still read
    with pytest.raises(Unavailable):
        a.lead()
    assert b.verify_chain().events == 2


CHILD = """
import sys, time
sys.path.insert(0, sys.argv[2])
from asmh.core.pg_store import PostgresStateStore
from tests.dev.test_state_store import PRJ, TSK, draft
s = PostgresStateStore(sys.argv[1]); s.lead()
while True:
    with s.transaction() as u:
        e = u.events.append(draft(PRJ, TSK)); u.outbox.add(e.id, "x", {})
    print(e.seq, flush=True)
"""


def test_a_second_plane_takes_over_from_a_killed_one(info):
    child = subprocess.Popen([sys.executable, "-c", CHILD, info, str(Path(__file__).resolve().parents[2])], stdout=subprocess.PIPE, text=True)
    standby = open_(info)
    told = [int(child.stdout.readline()) for _ in range(20)]
    with pytest.raises(Unavailable):
        standby.lead()
    child.send_signal(signal.SIGKILL)
    told += [int(x) for x in child.stdout.read().split()]
    began = time.monotonic()
    assert standby.lead(wait_s=10) == 2
    assert time.monotonic() - began < 5
    rep = standby.verify_chain()
    assert rep.ok and rep.events >= told[-1]                  # everything that was confirmed is there
    with standby.read() as u:
        assert len(u.outbox.items()) == rep.events            # and no half transaction
    add(standby)


# ------------------------------------------------------------- a second database server, on the same machine
def test_the_replica_takes_over_when_the_database_server_dies_and_no_confirmed_event_is_lost():
    first = Server(name="a")
    first.roles(OWNER, RUNTIME)
    info = first.store_database("s")
    second = Server(standby_of=first, name="b")
    with psycopg.connect(first.info(), autocommit=True) as c:
        c.execute("ALTER SYSTEM SET synchronous_standby_names = 'b'")
        c.execute("SELECT pg_reload_conf()")
    until = time.monotonic() + 20
    while first.sql("SELECT sync_state FROM pg_stat_replication") != [("sync",)]:
        assert time.monotonic() < until
        time.sleep(0.05)
    both = info.replace(f"host={first.root}", f"host={first.root},{second.root}") + " target_session_attrs=read-write"
    s = open_(both)
    s.lead()
    confirmed = 0
    stop, errors = threading.Event(), []

    def write():
        nonlocal confirmed
        while not stop.is_set():
            try:
                confirmed = max(confirmed, add(s)[0].seq)
            except Unavailable as e:
                errors.append(e.extensions.get("reason"))
                time.sleep(0.05)
    t = threading.Thread(target=write)
    t.start()
    time.sleep(1)
    first.kill()
    before = confirmed
    second.promote()
    until = time.monotonic() + 15
    while confirmed <= before + 20 and time.monotonic() < until:
        time.sleep(0.05)
    stop.set()
    t.join(20)
    assert not t.is_alive()
    rep = s.verify_chain()
    assert before > 20 and confirmed > before + 20, (before, confirmed, errors[-3:])
    assert rep.ok and rep.events >= confirmed and not s.read_only and s.leading == 1
    # the old server comes back with its own copy: a plane that still asked it would wait for the replica's yes and confirm nothing
    os.unlink(first.data / "postmaster.pid")
    first.start()
    old = open_(info, verify_on_open=False)
    done = []

    def ask_the_old_one():
        try:
            old.lead()
            done.append(add(old))
        except (Unavailable, psycopg.Error):
            pass                                              # the server is stopped at the end of the test
    w = threading.Thread(target=ask_the_old_one, daemon=True)
    w.start()
    w.join(1.5)
    assert w.is_alive() and not done


def test_a_replica_that_was_behind_is_noticed_by_the_plane():
    """Without a synchronous replica a takeover can lose confirmed events. The plane sees it and stops, and does not write a second history."""
    first = Server(name="a")
    first.roles(OWNER, RUNTIME)
    info = first.store_database("s")
    second = Server(standby_of=first, name="b")
    s = open_(info.replace(f"host={first.root}", f"host={first.root},{second.root}") + " target_session_attrs=read-write")
    add(s, 2)
    until = time.monotonic() + 20
    while second.sql("SELECT count(*) FROM asmh.events", db="s") != [(2,)]:
        assert time.monotonic() < until
        time.sleep(0.05)
    second.sql("ALTER SYSTEM SET primary_conninfo = ''")
    second.sql("SELECT pg_reload_conf()")
    while second.sql("SELECT pid FROM pg_stat_wal_receiver"):
        time.sleep(0.05)
    add(s, 2)
    first.kill()
    second.promote()
    with pytest.raises(Unavailable, match=LOST_EVENTS):
        add(s)
    assert s.read_only
