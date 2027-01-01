"""One worker process of test_p7_durable.py: <address> <store> <hang in round n, 0 never>. Its agents are scripts that are done at once."""
import asyncio
import sys
import time

from asmh.core.api import SqliteStateStore
from asmh.sched.durable import connect, worker
from asmh.sched.scheduler import Scheduler
from tests.dev.test_p7_fleet import Many


async def main(address, path, hang):
    store = SqliteStateStore(path)
    w = Many(store, 2)
    with store.read() as u:
        for p in u.projections.list("project"):
            w.scheds[p.entity_id] = Scheduler(w.eng, p.entity_id, hold=lambda p=p.entity_id: w.fleet.hold(p))
    rounds = 0

    def step(project):
        w.finish(project)                                   # also what a dead worker left
        w.step(project)
        if rounds == hang:
            print("HANGING", flush=True)
            time.sleep(600)

    def do_round():
        nonlocal rounds
        rounds += 1
        return w.fleet.round(step)
    async with worker(await connect(address), "t", do_round, silence_s=1):
        print("READY", flush=True)
        await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1], sys.argv[2], int(sys.argv[3])))
