"""The conductor's turn rule for workers that run sandboxes (CP19-01 pi-runtime drill, checkpoint 21).

The conductor gives each actor its turn under the plane's mutation lock (asmh.sched.composition.PlaneLock), the lock a
live run's channel request threads take for every state-changing request. A worker that runs sandboxes inside its turn
(candidate verification, system verification, the integration worker's checks) would hold those channels for the
length of a container run, so the runtime's requests time out (K1: 5 s per delivery, a permission in 250 ms) and its
lease renewals fail. Such a worker is marked here and takes its turn without the lock; it changes committed state only
through single guarded transitions on state it reads again (optimistic versions), as before."""
from __future__ import annotations

from typing import Any, Callable

SANDBOX_WORKER = "asmh_runs_sandboxes"          # the attribute the conductor reads (asmh.evals.conductor)


def sandbox_worker(fn: Callable[[str], Any]) -> Callable[[str], Any]:
    """Mark a conductor worker that runs sandboxes inside its turn (see the module doc); returns `fn`."""
    setattr(fn, SANDBOX_WORKER, True)
    return fn


__all__ = ["SANDBOX_WORKER", "sandbox_worker"]
