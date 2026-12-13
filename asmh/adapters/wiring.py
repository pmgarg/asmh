"""Binding of the adapter manager to the core outbox dispatcher and transition engine (S1.6.1; LLD C11.1, C02.8).

* `register_runtime_effects` registers the manager as the owner (`C11.adapter_manager`) of the four K2 outbox effects
  runtime.negotiate, runtime.start, runtime.resume and runtime.cancel. The fencing token handed to the manager is the
  token in the run's after-state of the event that queued the effect, so a dispatch queued under an old lease is
  dropped (STALE_DROP) once a newer lease exists, however late it is delivered.
* `EngineRuns` implements the recording half of `ManagedRuns` on the core `TransitionEngine`: each K1 outcome
  trigger is applied as the K2 run transition that names it (looked up in the K2 model, never hard-coded), with the
  fencing token checked by the engine and an idempotency key `trigger:token`, so an at-least-once dispatch records
  each outcome once. An outcome for a run that already moved on (for example cancelled while starting) is refused by
  the engine and logged there as request.rejected; the manager does not retry it.

Building K1 requests from committed task and run state belongs to the scheduler (C03.2), which supplies
`request_builder`.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping

from asmh.core.api import Command, Conflict, OutboxDispatcher, OutboxItem, StateStore, TransitionEngine
from asmh.adapters.manager import EFFECTS, AdapterManager
from asmh.adapters.sdk import same_token

OWNER = "C11.adapter_manager"
ACTOR = {"id": "asmh-adapter-manager", "kind": "service"}
OUTCOME_TRIGGERS = ("negotiation.pass", "negotiation.fail", "runtime.start_ack", "runtime.resume_ok",
                    "runtime.resume_impossible", "runtime.cancel_ack", "cancel.timeout", "runtime.error")

RequestBuilder = Callable[[str, str, "str | None"], dict[str, Any]]


def trigger_transitions(engine: TransitionEngine) -> dict[str, str]:
    """K1 outcome trigger -> the unique execution_run transition whose K2 trigger names it."""
    out: dict[str, str] = {}
    for t in engine.k2.transitions.values():
        if t.machine != "execution_run":
            continue
        for alt in (a.strip() for a in t.trigger.split("|")):
            if alt in OUTCOME_TRIGGERS:
                if alt in out and out[alt] != t.id:
                    raise Conflict(f"trigger {alt} names both {out[alt]} and {t.id}")
                out[alt] = t.id
    missing = set(OUTCOME_TRIGGERS) - set(out)
    if missing:
        raise Conflict(f"K2 has no execution_run transition for {sorted(missing)}")
    return out


class EngineRuns:
    """`ManagedRuns` over the core store and transition engine."""

    def __init__(self, *, store: StateStore, engine: TransitionEngine, request_builder: RequestBuilder):
        self._store, self._engine, self._build = store, engine, request_builder
        self._tids = trigger_transitions(engine)

    def _run(self, run_id: str):
        with self._store.read() as u:
            p = u.projections.get("execution_run", run_id)
            ev = u.events.since(p.last_seq - 1, limit=1)[0] if p is not None else None
        return p, ev

    def fencing_token(self, run_id: str) -> int | None:
        """The run's fencing token while the run can still act, or None: an unknown run, or a run in a K2 terminal
        state (EXPIRED, FAILED, COMPLETED, CANCELLED, REJECTED, SUPERSEDED). An effect queued for an ended run (for
        example runtime.start left in the outbox by a crash, then the lease expired) is then STALE_DROPped instead of
        being retried until it parks. A CANCELLING run keeps its token so runtime.cancel is still delivered."""
        p, _ = self._run(run_id)
        if p is None or p.state in self._engine.k2.machine("execution_run").terminal:
            return None
        return p.data.get("fencing_token")

    def adapter_id(self, run_id: str) -> str:
        p, _ = self._run(run_id)
        runtime = (p.data.get("runtime") or {}) if p is not None else {}
        return runtime.get("adapter_digest", "")

    def build_request(self, run_id: str, op: str, *, idempotency_key: str | None) -> dict[str, Any]:
        return self._build(run_id, op, idempotency_key)

    def record(self, run_id: str, trigger: str, payload: Mapping[str, Any], *, fencing_token: int) -> None:
        tid = self._tids[trigger]
        key = f"{trigger}:{fencing_token}"
        with self._store.read() as u:
            if u.events.find(run_id, key) is not None:
                return                                         # already recorded by an earlier delivery
        p, ev = self._run(run_id)
        if p is None or ev is None:
            raise Conflict(f"no execution_run {run_id}")
        if p.state not in self._engine.k2.transition(tid).from_states:
            return                                             # the run moved on; nothing to record
        try:
            self._engine.transition(Command("execution_run", run_id, tid, p.version, ACTOR, key, ev.project_id,
                                            payload={"trigger": trigger, "outcome": dict(payload)},
                                            fencing_token=fencing_token))
        except Conflict:
            with self._store.read() as u:
                if u.events.find(run_id, key) is not None:     # a concurrent delivery won the race
                    return
            p2, _ = self._run(run_id)
            if p2 is not None and (not same_token(p2.data.get("fencing_token"), fencing_token)
                                   or p2.state not in self._engine.k2.transition(tid).from_states):
                return                                         # stale or moved on: logged by the engine
            raise


def _token_at_event(store: StateStore, item: OutboxItem) -> int | None:
    with store.read() as u:
        ev = u.events.get(item.event_id)
    if ev is None:
        return None
    proj = ev.payload.get("projection") or {}
    return (proj.get("data") or {}).get("fencing_token")


def register_runtime_effects(dispatcher: OutboxDispatcher, manager: AdapterManager, store: StateStore) -> None:
    for effect in EFFECTS:
        def handler(item: OutboxItem, _effect: str = effect) -> None:
            run_id = item.args["entity_id"]
            token = _token_at_event(store, item)
            if token is None:
                return                  # queued without a lease: nothing can be authorised; the event log shows it
            manager.handle(_effect, run_id, token)
        dispatcher.register(effect, OWNER, handler)
