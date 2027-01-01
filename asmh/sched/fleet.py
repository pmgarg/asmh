"""Several projects on one control plane (phase 7, S7.1.1; NFR-MT-02: multi-project scheduling): who may start the next agent run, and the
round over all projects.

The plane has `capacity` places for agent runs. A run that lives is never ended for another project. Each free place goes to the organisation
with the fewest places that has work waiting, in it to the project with the fewest, and among equals to the one whose latest run is the
oldest: over time every project that has work gets a run, whatever the others have. Projects of no organisation count as one.

Who has work is what is READY; for a project whose turn in the round is still to come, also what may be READY after it.

The places are worked out anew from committed state each time, so a restarted or a second plane comes to the same answer. The project's
own scheduler asks (`hold`, its port of that name) after its guards have passed and before it leases; budget, quota, one-writer rule and the
project's own limit decide as before. Places are not a limit that money depends on: that is the quota, decided inside the leasing transaction.

`round(step)` gives every project its turn. One that fails or does not return keeps nobody waiting: it is reported, left out for a growing
number of rounds (or until its step returns), and the place kept for it goes to another."""
from __future__ import annotations

import logging
import threading
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Callable

from asmh.core.api import ReadView, ValidationError, quotas

_LOG = logging.getLogger(__name__)
MAYBE = ("PENDING", "BLOCKED", "FAILED_RETRYABLE")      # the project's scheduler may make it READY at its turn
MAX_PAUSE = 32                       # rounds a project that fails every time is left out at most


@dataclass
class FleetRound:
    """What one round did: the projects in the order of their turns, and why some had none."""
    served: list[str] = field(default_factory=list)
    failed: dict[str, str] = field(default_factory=dict)
    left_out: dict[str, str] = field(default_factory=dict)
    waiting: list[str] = field(default_factory=list)            # had a leasable task and got no place


class Fleet:
    def __init__(self, store: Any, capacity: int, *, patience_s: float = 300.0):
        """`patience_s`: how long a round waits for one project's step before it goes on without it."""
        if type(capacity) is not int or capacity < 1:
            raise ValidationError("the capacity of a fleet is a whole number of agent runs, 1 or more")
        self.store, self.capacity, self.patience_s = store, capacity, patience_s
        self._passed: set[str] = set()              # had a place in this round and did not take it
        self._to_come: set[str] = set()             # its turn in this round is still to come: what may become ready counts as work
        self._held: set[str] = set()
        self._busy: dict[str, threading.Thread] = {}
        self._errors: Counter[str] = Counter()
        self._pause: dict[str, int] = {}

    # ------------------------------------------------------------------ places
    def _state(self) -> tuple[Counter[str], Counter[str], dict[str, str], dict[str, str]]:
        """(live runs, waiting tasks, latest run, organisation) of every project that may run."""
        with self.store.read() as u:
            view = ReadView(u)
            org = {p.entity_id: quotas.organisation_of(view, p.entity_id) or "" for p in view.projections("project")
                   if p.state != "RETIRED"}
            away = {p.entity_id for p in view.projections("project") if p.data.get("on_hold")}
            live, ready, latest = Counter(), Counter(), dict.fromkeys(org, "")
            for t in view.projections("task"):
                pid = t.data.get("project_id")
                if t.state in quotas.LIVE:
                    live[pid] += 1                  # also of a project that is on hold: its run has the place
                elif (t.state == "READY" or pid in self._to_come and t.state in MAYBE) and pid not in away and not t.data.get("cancel_requested"):
                    ready[pid] += 1
                latest[pid] = max(latest.get(pid, ""), str(t.data.get("current_run_id") or ""))     # ids begin with their time
        return live, ready, latest, org

    def places(self) -> tuple[dict[str, int], Counter[str]]:
        """(project -> how many runs it may have now, the live ones included; project -> how many live)."""
        live, ready, latest, org = self._state()
        have = {p: live[p] for p in org}
        group = Counter()
        for p, n in live.items():
            group[org.get(p, "")] += n
        want = {p: 0 if p in self._passed else ready[p] for p in org}
        for _ in range(self.capacity - sum(live.values())):
            waits = [p for p in org if want[p]]
            if not waits:
                break
            p = min(waits, key=lambda p: (group[org[p]], have[p], latest[p], p))
            have[p] += 1
            want[p] -= 1
            group[org[p]] += 1
        return have, live

    def hold(self, project_id: str) -> list[str]:
        """The scheduler's port: why the project starts no run now although a task of it could (empty: it may)."""
        places, live = self.places()
        if places.get(project_id, 0) > live[project_id]:
            return []
        self._held.add(project_id)
        return [f"{sum(live.values())} of {self.capacity} places are taken, and the next free one is not this project's"]

    # ------------------------------------------------------------------ the round
    def round(self, step: Callable[[str], Any]) -> FleetRound:
        """One turn for every project: `step(project_id)` does its next work (its scheduler's tick, or a whole conductor round)."""
        out = FleetRound()
        self._passed.clear()
        self._held.clear()
        live, _, latest, org = self._state()
        self._to_come = set(org)
        for p in sorted(org, key=lambda p: (live[p], latest[p], p)):
            if p in self._busy and self._busy[p].is_alive():
                out.left_out[p] = "its last step has not returned yet"
            elif self._pause.get(p, 0) > 0:
                self._pause[p] -= 1
                out.left_out[p] = f"its step failed {self._errors[p]} times in a row; tried again in {self._pause[p] + 1} rounds"
            else:
                self._turn(p, step, out)
                if p in out.failed or self._free(p):
                    self._passed.add(p)
                continue
            self._to_come.discard(p)
            self._passed.add(p)
        self._to_come.clear()
        for p in [p for p in out.served if p in self._held]:            # the places nobody took go round once more
            if self._free(p):
                self._held.discard(p)
                self._turn(p, step, out)
        out.served, out.waiting = list(dict.fromkeys(out.served)), sorted(self._held)
        return out

    def _free(self, project_id: str) -> bool:
        places, live = self.places()
        return places.get(project_id, 0) > live[project_id]

    def _turn(self, p: str, step: Callable[[str], Any], out: FleetRound) -> None:
        self._to_come.discard(p)
        raised: list[BaseException] = []

        def work() -> None:
            try:
                step(p)
            except BaseException as e:  # noqa: BLE001 - another project's round must not end with this one
                raised.append(e)
        t = self._busy[p] = threading.Thread(target=work, name=f"fleet-{p}", daemon=True)
        t.start()
        t.join(self.patience_s)
        if t.is_alive():
            out.failed[p] = f"its step did not return within {self.patience_s:g} s"
            return
        del self._busy[p]
        if raised and not isinstance(raised[0], Exception):
            raise raised[0]                         # the process is asked to end
        if raised:
            self._errors[p] += 1
            self._pause[p] = min(MAX_PAUSE, 2 ** (self._errors[p] - 1)) - 1
            out.failed[p] = f"{type(raised[0]).__name__}: {raised[0]}"[:500]
            _LOG.warning("project %s failed its turn: %s", p, out.failed[p])
            return
        self._errors.pop(p, None)
        out.served.append(p)


__all__ = ["Fleet", "FleetRound", "MAX_PAUSE"]
