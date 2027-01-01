"""One process of test_p7_durable.py that carries a whole composed control plane on PostgreSQL: <address> <database> <hours its clock is ahead>
<hang: 0 or 1>. Its agents are scripts. With `hang` it stops in the middle of the first project's run: leased, started, a call reserved."""
import asyncio
import sys
import time

from asmh.core.api import thaw
from asmh.core.pg_store import PostgresStateStore
from asmh.core.transitions import Command
from asmh.sched.durable import PlaneRounds, connect, serve
from asmh.sched.fleet import Fleet
from tests.dev import test_integration_flow as IF
from tests.dev.k5_fixtures import k5_entity
from tests.dev.test_at_project_memory_context import _Plane


def say(*words):
    print(*words, flush=True)


def finish(p, t):
    """The scripted agent is done."""
    with p.store.transaction() as u:
        cur = u.projections.get("task", t.entity_id)
        p.eng._write_entity(u, Command("task", t.entity_id, "", 0, IF.SVC, "", t.data["project_id"]), "task", t.entity_id, "SUCCEEDED", k5_entity(
            "task", {k: v for k, v in thaw(cur.data).items() if not k.startswith("lease")}, "SUCCEEDED"), cur.version, causation_id=None, note="fixture")


def rounds_of(info, hours, hang):
    def open_plane():
        store = PostgresStateStore(info)
        try:
            store.lead(wait_s=0.5)
        except BaseException:
            store.close()
            raise
        clock = IF.Clock()
        clock.advance(hours=hours)
        p = _Plane(store, clock)
        p.cp.platform = p
        p.cp.fleet = Fleet(store, 2)
        say("LEADS")
        return p.cp

    def step(cp, project):
        p = cp.platform
        p.prj = project
        cp.scheduler(project).tick()
        with p.store.read() as u:
            mine = [t for t in u.projections.list("task") if t.data["project_id"] == project and t.state == "LEASED"]
        for t in mine:
            if hang and t.data["kind"] == "IMPLEMENTATION":
                IF.run_task(p, t.entity_id)
                cp.budget.ledger.reserve(p.proj("task", t.entity_id).data["current_run_id"], {"tokens": 10}, purpose="model", idempotency_key="1")
                say("HANGING", t.entity_id)
                time.sleep(600)
            finish(p, t)
    return PlaneRounds(open_plane, step)


async def main(address, info, hours, hang):
    client = await connect(address)
    say("READY")
    say("OVER", await serve(client, "pg", rounds_of(info, hours, hang), silence_s=1))


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4] == "1"))
