"""The fleet's rounds and a plane's recovery driven by Temporal (phase 7, S7.1.1; FR-CP-10, DD-02). PARTIAL: shown on one machine only.

Temporal keeps one thing: that the next round comes, whichever process dies. What a round does is decided, as before, from the event log alone:
a round that was cut off is done again and finds in the log what the first one did. So the log stays the one truth, no caller changes, and a plane
without Temporal calls `Fleet.round` in a loop.

`PlaneRounds` lets a round carry a whole control plane. The process that gets its first turn takes the store over and runs the plane's own
recovery (C02.7: the chain is checked, leases that ran out end, waiting effects go out again, calls of unknown end are looked at, orphaned
reservations are settled) before any new work; every round then does the plane's due jobs and effects and one turn for every project. So
Temporal decides WHEN and IN WHICH PROCESS recovery happens; what it finds and does comes from the log. Leases, budgets, approvals and timers
have no second copy in Temporal. A process whose store another one took over ends itself (`serve`).

What Temporal sees is numbers: of a project, its content, or an error's text nothing goes there (the log of a Temporal server is not sealed
per project). Who reaches the Temporal server can make rounds come or stop; no approval, limit or check is behind it.

    client = await connect("temporal.internal:7233", namespace="asmh", tls=True, api_key=...)
    handle = await start(client, "plane-1", interval_s=5)
    await serve(client, "plane-1", PlaneRounds(open_plane, step))                 # in as many processes as wanted

Needs the optional packages of `asmh[scale]`; nothing else imports this module."""
from __future__ import annotations

import asyncio
import logging
import threading
from datetime import timedelta
from typing import Any, Callable

from temporalio import activity, workflow
from temporalio.client import Client, WorkflowHandle
from temporalio.common import RetryPolicy, WorkflowIDConflictPolicy
from temporalio.exceptions import ApplicationError
from temporalio.worker import Worker

from asmh.core.interfaces import Unavailable, ValidationError

_LOG = logging.getLogger(__name__)
LOCAL = ("localhost", "127.0.0.1", "[::1]")
SILENCE_S = 15.0                    # a worker that says nothing for so long is taken for dead, and another one does the round
ROUND_LIMIT_S = 3600.0
ROUNDS_PER_HISTORY = 500            # then the workflow goes on with an empty history


@workflow.defn(name="asmh-fleet")
class FleetRounds:
    """One round after the other, never two at once, until `stop`."""

    def __init__(self) -> None:
        self._stop, self._rounds, self._last = False, 0, {}

    @workflow.run
    async def run(self, interval_s: float, silence_s: float, rounds: int = 0) -> int:
        self._rounds = rounds
        here = 0
        while not self._stop:
            if here >= ROUNDS_PER_HISTORY or workflow.info().is_continue_as_new_suggested():
                workflow.continue_as_new(args=[interval_s, silence_s, self._rounds])
            turn = workflow.start_activity(
                "asmh-fleet-round", start_to_close_timeout=timedelta(seconds=ROUND_LIMIT_S), heartbeat_timeout=timedelta(seconds=silence_s),
                retry_policy=RetryPolicy(initial_interval=timedelta(seconds=1), maximum_interval=timedelta(seconds=60)))
            await workflow.wait_condition(lambda: self._stop or turn.done())
            if not turn.done():
                turn.cancel()                       # a round that is under way ends by itself; no further one is ordered
                break
            self._last = await turn
            self._rounds += 1
            here += 1
            try:
                await workflow.wait_condition(lambda: self._stop, timeout=timedelta(seconds=interval_s))
            except asyncio.TimeoutError:
                pass
        return self._rounds

    @workflow.signal
    def stop(self) -> None:
        self._stop = True

    @workflow.query
    def state(self) -> dict[str, Any]:
        return {"rounds": self._rounds, "last": self._last}


class PlaneRounds:
    """`do_round` of a process that carries a control plane. `open_plane()` opens the store, becomes its one leader and composes the plane (with
    its `fleet`); it raises while another process leads, and is asked again at the next turn. `step(plane, project_id)` is a project's turn."""

    def __init__(self, open_plane: Callable[[], Any], step: Callable[[Any, str], Any]):
        self._open, self._step = open_plane, step
        self.plane: Any = None
        self._jobs: dict[str, Any] = {}
        self.over: str | None = None                # why this process can never do a round again

    def __call__(self) -> Any:
        if self.over:
            raise Unavailable(self.over)
        try:
            if self.plane is None:
                plane = self._open()
                plane.start()                       # recovery, before anything new; it raises when the chain does not hold
                if plane.fleet is None:
                    raise ValidationError("the plane was composed without a fleet capacity: nothing says whose turn it is")
                self.plane = plane
            self.plane.dispatcher.drain()
            return self.plane.fleet.round(self._turn)
        finally:
            store = getattr(self.plane, "store", None)
            if getattr(store, "read_only", False):
                self.over = f"this process may not write any more: {getattr(store, 'read_only_reason', None) or 'the store is read-only'}"

    def _turn(self, project_id: str) -> None:
        if project_id not in self._jobs:
            self._jobs[project_id] = self.plane.maintenance(project_id)
        self._jobs[project_id].run_due()
        self._step(self.plane, project_id)
        self.plane.dispatcher.drain()


def _round_activity(do_round: Callable[[], Any], silence_s: float) -> Callable[..., Any]:
    one = threading.Lock()                          # a round this process was told to give up may still be running

    def work() -> dict[str, int]:
        with one:
            r = do_round()
        return {k: len(getattr(r, k)) for k in ("served", "failed", "left_out", "waiting")}

    @activity.defn(name="asmh-fleet-round")
    async def fleet_round() -> dict[str, int]:
        turn = asyncio.ensure_future(asyncio.to_thread(work))
        while not (await asyncio.wait({turn}, timeout=silence_s / 4))[0]:
            activity.heartbeat()
        try:
            return turn.result()
        except Exception as e:
            _LOG.exception("a round of the fleet failed")
            raise ApplicationError("the round failed; the plane's own log says why", type=type(e).__name__) from None
    return fleet_round


async def connect(address: str, *, namespace: str = "default", tls: Any = False, api_key: str | None = None) -> Client:
    """A Temporal server on another machine is spoken to over TLS and with a proof of who we are: an API key, or a client certificate in `tls`."""
    if address.rpartition(":")[0] not in LOCAL:
        known = api_key or getattr(tls, "client_cert", None)
        if not tls or not known:
            raise ValidationError(f"the Temporal server {address} is not on this machine: connect with tls= and an api_key= (or a client certificate)")
    return await Client.connect(address, namespace=namespace, tls=tls, api_key=api_key)


def _ids(plane: str) -> tuple[str, str]:
    if not plane or not plane.replace("-", "").isalnum():
        raise ValidationError("the plane's name is letters, digits and hyphens")
    return f"asmh-fleet-{plane}", f"asmh-fleet-{plane}"


async def start(client: Client, plane: str, *, interval_s: float = 5.0, silence_s: float = SILENCE_S) -> WorkflowHandle:
    """The rounds of this plane. Starting them a second time finds the ones that run."""
    if not 0 < interval_s <= 3600 or not 1 <= silence_s <= 600:
        raise ValidationError("interval_s is above 0 and at most 3600, silence_s from 1 to 600")
    wid, queue = _ids(plane)
    return await client.start_workflow(FleetRounds.run, args=[float(interval_s), float(silence_s)], id=wid, task_queue=queue,
                                       id_conflict_policy=WorkflowIDConflictPolicy.USE_EXISTING)


def worker(client: Client, plane: str, do_round: Callable[[], Any], *, silence_s: float = SILENCE_S) -> Worker:
    """A process that does this plane's rounds: `do_round()` is `fleet.round(step)`. A second process waits for its turn."""
    return Worker(client, task_queue=_ids(plane)[1], workflows=[FleetRounds], activities=[_round_activity(do_round, silence_s)],
                  max_concurrent_activities=1)


async def serve(client: Client, plane: str, rounds: PlaneRounds, *, silence_s: float = SILENCE_S) -> str:
    """This process's share of the rounds, until it can do none any more; why. Whoever started the process starts a new one."""
    async with worker(client, plane, rounds, silence_s=silence_s):
        while not rounds.over:
            await asyncio.sleep(silence_s / 4)
    return rounds.over


__all__ = ["FleetRounds", "PlaneRounds", "SILENCE_S", "connect", "serve", "start", "worker"]
