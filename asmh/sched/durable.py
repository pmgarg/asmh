"""The fleet's rounds driven by Temporal (phase 7, S7.1.1; FR-CP-10, DD-02): the first step, and only this one.

Temporal keeps one thing: that the next round comes, whichever process dies. What a round does is decided, as before, from the event log alone:
a round that was cut off is done again and finds in the log what the first one did. So the log stays the one truth, no caller changes, and a plane
without Temporal calls `Fleet.round` in a loop. Leases, budgets, approvals and recovery of runs are NOT moved to Temporal.

What Temporal sees is numbers: of a project, its content, or an error's text nothing goes there (the log of a Temporal server is not sealed
per project). Who reaches the Temporal server can make rounds come or stop; no approval, limit or check is behind it.

    client = await connect("temporal.internal:7233", namespace="asmh", tls=True, api_key=...)
    handle = await start(client, "plane-1", interval_s=5)
    async with worker(client, "plane-1", lambda: fleet.round(step)): ...          # in as many processes as wanted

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

from asmh.core.interfaces import ValidationError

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


__all__ = ["FleetRounds", "SILENCE_S", "connect", "start", "worker"]
