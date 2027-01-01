"""The conductor's turn rule for workers that run sandboxes (CP19-01 pi-runtime drill, checkpoint 21).

The conductor gives each actor its turn under the plane's mutation lock (asmh.sched.composition.PlaneLock), the lock a
live run's channel request threads take for every state-changing request. A worker that runs sandboxes inside its turn
(candidate verification, system verification, the integration worker's checks) would hold those channels for the
length of a container run, so the runtime's requests time out (K1: 5 s per delivery, a permission in 250 ms) and its
lease renewals fail. Such a worker is marked here and takes its turn without the lock; it changes committed state only
through single guarded transitions on state it reads again (optimistic versions), as before."""
from __future__ import annotations

from contextlib import nullcontext
from typing import Any, Callable, ContextManager, Mapping

from asmh.core.api import ValidationError


class LockOrderViolation(RuntimeError):
    """A thread took a lock out of the plane's lock order (asmh.sched.composition.LOCK_ORDER); raised by the debug
    checker only. A defect of the plane: no actor's turn contains it (asmh.evals.conductor)."""


SANDBOX_WORKER = "asmh_runs_sandboxes"          # the attribute the conductor reads (asmh.evals.conductor)


def sandbox_worker(fn: Callable[[str], Any]) -> Callable[[str], Any]:
    """Mark a conductor worker that runs sandboxes inside its turn (see the module doc); returns `fn`."""
    setattr(fn, SANDBOX_WORKER, True)
    return fn


def vacuity_run(store: Any, controller: Mapping, handle: str, executor: Any, *, port: int,
                released: Callable[[], ContextManager[Any]] | None = None) -> dict:
    """D's null-candidate vacuity run of ONE stored protected test, the plane's only way to run it (cold review 4
    N4-01: the composition's TEST_REVIEW analysis and the qualification packet build both call this; before, the packet
    build ran D's unsplit `vacuity_check`, so the protected store was held for the whole sandbox run and a run's
    protected_test.submit, waiting on it under the plane lock, held every other run's heartbeat).

    Three steps on D's split API: `store.vacuity_job(controller, handle)` (the access, one store call) ->
    `job.run(executor, port=port)` with NO store call open and, inside `released()` (the plane's
    PlaneLock.released), without the plane lock where this thread holds it once -> `store.record_vacuity(controller,
    job)` (one store call; D refuses a result of another body). A store without the split API is refused (nothing is
    run, the vacuity stays as it was: fail closed), never run inside one store call. Returns the recorded result."""
    job_of, record = getattr(store, "vacuity_job", None), getattr(store, "record_vacuity", None)
    if not callable(job_of) or not callable(record):
        raise ValidationError("the protected store has no split vacuity API (vacuity_job / record_vacuity): the null "
                              "candidates are never run inside one store call (N4-01)")
    job = job_of(controller, handle)
    with released() if released is not None else nullcontext():
        job.run(executor, port=port)
    return record(controller, job)


__all__ = ["SANDBOX_WORKER", "LockOrderViolation", "sandbox_worker", "vacuity_run"]
