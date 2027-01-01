"""A real PostgreSQL server for the tests of phase 7: one cluster per test process, on this machine's own binaries, in memory-backed storage
with every safety setting of the server left on. A database per store.

`ASMH_TEST_STORE=postgres` runs any test module that opens a `SqliteStateStore` on PostgreSQL instead (tests/dev/conftest.py), so the contract
suites of the earlier phases run unchanged against the new store."""
from __future__ import annotations

import atexit
import glob
import itertools
import os
import re
import shutil
import signal
import sqlite3
import subprocess
import tempfile
from pathlib import Path

import pytest

OWNER, RUNTIME = "asmh_owner", "asmh_plane"


def binaries() -> Path | None:
    found = sorted(glob.glob("/usr/lib/postgresql/*/bin/initdb"), key=lambda p: int(p.split("/")[4]))
    found += [p for p in [shutil.which("initdb")] if p]
    return Path(found[-1]).parent if found else None


class Server:
    """One PostgreSQL server of our own. `standby_of`: a streaming replica of another one."""

    def __init__(self, *, standby_of: "Server | None" = None, name: str = "a", settings: dict[str, str] | None = None):
        self.bin = binaries()
        if self.bin is None:
            pytest.skip("no PostgreSQL server programs on this machine")
        self.name = name
        self.root = Path(tempfile.mkdtemp(prefix="apg", dir="/dev/shm" if os.access("/dev/shm", os.W_OK) else None))
        self.data = self.root / "d"
        self.user = "postgres" if os.geteuid() == 0 else None
        if self.user:
            shutil.chown(self.root, self.user)
        atexit.register(self.destroy)
        if standby_of is None:
            self._run("initdb", "-D", self.data, "-A", "peer", "-U", "postgres", "-E", "UTF8", "--locale=C.UTF-8", "-N")
        else:
            self._run("pg_basebackup", "-D", self.data, "-R", "-X", "stream", "-c", "fast", "-d",
                      f"host={standby_of.root} user=postgres application_name={name}")
        # who connects is proved by the system (peer); this test's own account may use every role
        (self.data / "pg_hba.conf").write_text("local all all peer map=t\nlocal replication all peer map=t\n")
        (self.data / "pg_ident.conf").write_text("t /^.*$ all\n")
        with open(self.data / "postgresql.conf", "a") as f:
            f.write(f"\nlisten_addresses=''\nunix_socket_directories='{self.root}'\nmax_connections=200\nshared_buffers='64MB'\n")
            f.writelines(f"{k}='{v}'\n" for k, v in (settings or {}).items())
        self.start()

    def _run(self, program: str, *args, check: bool = True) -> subprocess.CompletedProcess:
        return subprocess.run([str(self.bin / program), *map(str, args)], check=check, user=self.user, cwd="/", stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=120, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"})

    def start(self) -> None:
        self._run("pg_ctl", "-D", self.data, "-l", self.root / "log", "-w", "start")

    def stop(self) -> None:
        self._run("pg_ctl", "-D", self.data, "-m", "fast", "-w", "stop")

    def kill(self) -> None:
        """The server dies at once, as with its machine: the postmaster and every process of it get SIGKILL."""
        pid = int((self.data / "postmaster.pid").read_text().split()[0])
        kids = subprocess.run(["pgrep", "-P", str(pid)], capture_output=True, text=True).stdout.split()
        for p in (pid, *map(int, kids)):
            try:
                os.kill(p, signal.SIGKILL)
            except ProcessLookupError:
                pass
        while subprocess.run(["pgrep", "-g", str(pid)], capture_output=True).returncode == 0:
            pass

    def promote(self) -> None:
        self._run("pg_ctl", "-D", self.data, "-w", "promote")

    def destroy(self) -> None:
        if self.root.exists():
            self._run("pg_ctl", "-D", self.data, "-m", "immediate", "-w", "stop", check=False)
            shutil.rmtree(self.root, ignore_errors=True)

    def info(self, db: str = "postgres", user: str = "postgres") -> str:
        return f"host={self.root} dbname={db} user={user}"

    def sql(self, statement: str, db: str = "postgres", user: str = "postgres") -> list:
        import psycopg
        with psycopg.connect(self.info(db, user), autocommit=True) as c:
            cur = c.execute(statement)
            return cur.fetchall() if cur.description else []

    def roles(self, *names: str) -> None:
        for n in names:
            self.sql(f'CREATE ROLE "{n}" LOGIN')

    def store_database(self, name: str, owner: str = OWNER, runtime: str = RUNTIME) -> str:
        """A new database with the store installed; the conninfo of the plane's role."""
        from asmh.core.pg_store import install_schema
        self.sql(f'CREATE DATABASE "{name}" OWNER "{owner}"')
        install_schema(self.info(name, owner), runtime)
        return self.info(name, runtime)


_shared: list[Server] = []
_names = itertools.count(1)


class Attached(Server):
    """The server that the parent process of this one started."""

    def __init__(self, root: str):
        self.root = Path(root)


def server() -> Server:
    if not _shared:
        if os.environ.get("ASMH_TEST_PG"):
            _shared.append(Attached(os.environ["ASMH_TEST_PG"]))
            return _shared[0]
        s = Server()
        s.roles(OWNER, RUNTIME)
        s.sql(f'CREATE DATABASE store_template OWNER "{OWNER}"')
        from asmh.core.pg_store import install_schema
        install_schema(s.info("store_template", OWNER), RUNTIME)
        _shared.append(s)
    return _shared[0]


def new_database() -> str:
    s, name = server(), f"t{os.getpid()}_{next(_names)}"
    s.sql(f'CREATE DATABASE "{name}" OWNER "{OWNER}" TEMPLATE store_template')
    s.sql(f'REVOKE ALL ON DATABASE "{name}" FROM PUBLIC; GRANT CONNECT ON DATABASE "{name}" TO "{RUNTIME}"')
    return s.info(name, RUNTIME)


def store_at_path():
    """A stand-in for the class `SqliteStateStore` whose 'file' is a database of its own: the same path is the same store."""
    from asmh.core.pg_store import PostgresStateStore

    class StoreAtPath(PostgresStateStore):
        def __init__(self, path, **kw):
            for sqlite_only in ("sandbox_roots", "sandbox_uids", "sandbox_gids"):
                kw.pop(sqlite_only, None)
            note = Path(os.path.abspath(os.fspath(path)) + ".postgres")       # child processes find the same database by it
            if not note.exists():
                note.write_text(new_database())
            super().__init__(note.read_text(), **kw)
            self.path = os.fspath(path)
    return StoreAtPath


class RawConnection:
    """What a test gets that opens the store's 'file' itself to read or to alter it behind the plane's back: the same database, as its
    owner, with the words of SQLite that such tests use."""

    def __init__(self, runtime: str):
        import psycopg
        self._errors = psycopg.Error
        self._c = psycopg.connect(runtime.replace(f"user={RUNTIME}", "user=postgres"), autocommit=True, options="-c search_path=asmh")

    def execute(self, sql, params=()):
        sql = re.sub(r"DROP TRIGGER (?:IF EXISTS )?(events|idempotency)_no_\w+", r"ALTER TABLE \1 DISABLE TRIGGER ALL", sql)
        try:
            return self._c.execute(sql.replace("%", "%%").replace("?", "%s") if params else sql, tuple(params) or None)
        except self._errors as e:
            raise sqlite3.DatabaseError(str(e)) from None

    def executescript(self, script):
        for statement in filter(str.strip, script.split(";")):
            self.execute(statement)

    def commit(self):
        pass

    rollback = commit

    def close(self):
        self._c.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass


def use_everywhere() -> None:
    real = sqlite3.connect

    def connect(path, *a, **kw):
        note = None if isinstance(path, bytes) or str(path).startswith(("file:", ":")) else Path(os.path.abspath(os.fspath(path)) + ".postgres")
        return RawConnection(note.read_text()) if note is not None and note.exists() else real(path, *a, **kw)
    sqlite3.connect = connect
    import asmh.core.api
    import asmh.core.store
    asmh.core.store.SqliteStateStore = asmh.core.api.SqliteStateStore = store_at_path()
    os.environ["ASMH_TEST_PG"] = str(server().root)
    here = str(Path(__file__).with_name("pg_site"))
    if here not in os.environ.get("PYTHONPATH", "").split(os.pathsep):
        os.environ["PYTHONPATH"] = os.pathsep.join(filter(None, [here, os.environ.get("PYTHONPATH")]))
