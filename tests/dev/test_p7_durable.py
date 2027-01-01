"""Phase 7, S7.1.1 (FR-CP-10, DD-02), first step with Temporal: a real Temporal server (the development server, on this machine, asking nobody who
they are) keeps the fleet's rounds coming while workers and the server itself are killed. Not shown: a Temporal cluster, two machines."""
from __future__ import annotations

import asyncio
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

import pytest

from asmh.core.api import SqliteStateStore, ValidationError

pytest.importorskip("temporalio")
from asmh.sched import durable  # noqa: E402
from asmh.sched.fleet import FleetRound  # noqa: E402
from tests.dev.test_p7_fleet import Many  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
CLI = os.environ.get("ASMH_TEMPORAL_CLI") or shutil.which("temporal")
pytestmark = pytest.mark.skipif(not CLI, reason="no Temporal program (ASMH_TEMPORAL_CLI): github.com/temporalio/cli releases")


class Server:
    def __init__(self, tmp):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.address, self.tmp = f"127.0.0.1:{self.port}", tmp
        self.start()

    def start(self):
        self.p = subprocess.Popen([CLI, "server", "start-dev", "--headless", "--port", str(self.port), "--db-filename", str(self.tmp / "t.db"),
                                   "--log-level", "error"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env={"HOME": str(self.tmp), "PATH": "/usr/bin:/bin"})
        end = time.monotonic() + 30
        while time.monotonic() < end:
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", self.port)) == 0:
                    return
            time.sleep(.1)
        raise AssertionError("the Temporal server did not start")

    def kill(self):
        self.p.kill()
        self.p.wait()


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    s = Server(tmp_path_factory.mktemp("t"))
    yield s
    s.kill()


async def until(ok, seconds=40):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            if got := await ok():
                return got
        except Exception:  # noqa: BLE001 - the server is away in one test
            pass
        await asyncio.sleep(.1)
    raise AssertionError("it did not come")


def states(path):
    s = SqliteStateStore(path)
    try:
        with s.read() as u:
            leased = Counter(e.envelope["subject"]["id"] for e in u.events.since() if e.envelope.get("transition_id") == "T03")
            return {t.entity_id: t.state for t in u.projections.list("task")}, leased
    finally:
        s.close()


def test_a_killed_worker_s_round_is_done_by_the_next_and_no_task_runs_twice(server, tmp_path):
    """FR-CP-10: the log is the truth, so a round that was cut off is done again without doing anything twice."""
    store = SqliteStateStore(tmp_path / "s.db")
    w = Many(store, 2, 3)
    for p in w.projects:
        w.work(p, 2)
    store.close()
    workers = []

    def begin(hang):
        workers.append(subprocess.Popen([sys.executable, "-m", "tests.dev.p7_durable_worker", server.address, str(tmp_path / "s.db"), str(hang)], cwd=ROOT,
                                        stdout=subprocess.PIPE, text=True))
        return workers[-1]

    async def go():
        client = await until(lambda: durable.connect(server.address))
        h = await durable.start(client, "t", interval_s=.1, silence_s=1)
        assert (await durable.start(client, "t")).id == h.id                    # the same rounds, not a second row of them
        first = begin(2)
        assert [await asyncio.to_thread(first.stdout.readline) for _ in range(2)] == ["READY\n", "HANGING\n"]
        first.send_signal(signal.SIGKILL)
        first.wait()
        second = begin(0)
        assert await asyncio.to_thread(second.stdout.readline) == "READY\n"

        async def done():
            return (await h.query(durable.FleetRounds.state))["rounds"] >= 8
        await until(done)
        await h.signal(durable.FleetRounds.stop)
        assert await asyncio.wait_for(h.result(), 20) >= 8
    try:
        asyncio.run(go())
    finally:
        for x in workers:
            x.kill()
            x.wait()
    got, leased = states(tmp_path / "s.db")
    assert len(got) == 6 and set(got.values()) == {"SUCCEEDED"}
    assert leased == dict.fromkeys(got, 1)


def test_nothing_of_a_project_or_an_error_goes_to_temporal_and_a_failed_round_is_tried_again(server):
    calls = []

    def do_round():
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("SECRET prj_1")
        return FleetRound(served=["prj_1"], failed={"prj_2": "SECRET"}, left_out={}, waiting=[])

    async def go():
        client = await until(lambda: durable.connect(server.address))
        async with durable.worker(client, "quiet", do_round):
            h = await durable.start(client, "quiet", interval_s=.1)

            async def twice():
                return (s := await h.query(durable.FleetRounds.state))["rounds"] >= 2 and s
            assert (await until(twice))["last"] == {"served": 1, "failed": 1, "left_out": 0, "waiting": 0}
            await h.signal(durable.FleetRounds.stop)
            await asyncio.wait_for(h.result(), 20)
            history = (await h.fetch_history()).to_json()
        for word in ("SECRET", "prj_", "do_round"):
            assert word not in history
    asyncio.run(go())


def test_the_rounds_go_on_after_the_temporal_server_itself_was_killed(tmp_path):
    server = Server(tmp_path)

    async def go():
        client = await until(lambda: durable.connect(server.address))
        async with durable.worker(client, "on", FleetRound):
            h = await durable.start(client, "on", interval_s=.1)

            async def rounds(n):
                return (s := (await h.query(durable.FleetRounds.state))["rounds"]) >= n and s
            await until(lambda: rounds(2))
            server.kill()
            await asyncio.sleep(.5)
            server.start()
            await until(lambda: rounds(6))
            await h.signal(durable.FleetRounds.stop)
            assert await asyncio.wait_for(h.result(), 20) >= 6
    try:
        asyncio.run(go())
    finally:
        server.kill()


def test_stop_works_while_no_worker_is_there(server):
    async def go():
        h = await durable.start(await until(lambda: durable.connect(server.address)), "alone", interval_s=.1)
        await h.signal(durable.FleetRounds.stop)
        client = await durable.connect(server.address)
        async with durable.worker(client, "alone", FleetRound):
            assert await asyncio.wait_for(h.result(), 20) == 0
    asyncio.run(go())


@pytest.mark.parametrize("kw", [{}, {"tls": True}, {"api_key": "k"}])
def test_a_server_elsewhere_needs_tls_and_proof_of_who_we_are(kw):
    with pytest.raises(ValidationError, match="not on this machine"):
        asyncio.run(durable.connect("temporal.internal:7233", **kw))
    with pytest.raises(ValidationError, match="not on this machine"):
        asyncio.run(durable.connect("localhost.evil.example:7233", **kw))


@pytest.mark.parametrize("kw", [{"interval_s": 0}, {"silence_s": .1}, {"interval_s": 1e9}])
def test_settings_that_cannot_work_are_refused(kw):
    with pytest.raises(ValidationError):
        asyncio.run(durable.start(None, "p", **kw))
    with pytest.raises(ValidationError):
        asyncio.run(durable.start(None, "two words"))
