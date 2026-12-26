"""Single outbox dispatcher with effect ownership (S1.1.5; LLD C02.8; FR-CP-11, INV-10).

Each post-commit (`outbox`) effect of the K2 effect registry has exactly one owning module. An owner registers its
handler with `register(effect, owner, handler)`; the owner name must be the registry's owner, a second registration
for the same effect is refused, and in-transaction effects cannot be registered here. The dispatcher is the only
component that calls these handlers.

Delivery is at least once: a handler may run again after a crash or when several dispatcher processes see the same
row, so every handler is idempotent by `(event_id, effect)` or by its own key (the side-effect executor by intent
state, LLD C02.6). Failures are retried with capped exponential backoff and jitter; after the store's maximum attempts
the row is parked and an alert is raised; a row is never dropped.
"""
from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from asmh.core.enablement import RUNTIME_PHASE, subject_refusal
from asmh.core.frozen import thaw
from asmh.core.interfaces import Conflict, PolicyDenied, ValidationError
from asmh.core.statemachines import K2Model, k2
from asmh.core.store import OUTBOX_PARKED, OutboxItem, StateStore

Handler = Callable[[OutboxItem], None]


@dataclass(frozen=True)
class DispatchReport:
    done: int
    failed: int
    parked: int
    unowned: int


class OutboxDispatcher:
    def __init__(self, store: StateStore, *, model: K2Model | None = None,
                 clock: Callable[[], float] | None = None, base_delay: float = 1.0, max_delay: float = 300.0,
                 alert: Callable[[OutboxItem], None] | None = None, rng: random.Random | None = None,
                 enabled_phase: int = RUNTIME_PHASE):
        self.store, self.k2 = store, model or k2()
        self.enabled_phase = enabled_phase
        self._handlers: dict[str, tuple[str, Handler]] = {}
        self._clock = clock or (lambda: store._clock().timestamp())
        self.base_delay, self.max_delay = base_delay, max_delay
        self._alert = alert or (lambda item: None)
        self._rng = rng or random.Random()

    def register(self, effect: str, owner: str, handler: Handler) -> None:
        reg = self.k2.effect_registry.get(effect)
        if reg is None:
            raise ValidationError(f"{effect} is not in the K2 effect registry")
        if reg.get("timing") != "outbox":
            raise ValidationError(f"{effect} runs inside the transaction; the dispatcher never performs it")
        if reg.get("owner") != owner:
            raise ValidationError(f"{effect} is owned by {reg.get('owner')}, not {owner} (FR-CP-11)")
        if effect in self._handlers:
            raise Conflict(f"{effect} already has a handler (one owner per effect, FR-CP-11)")
        self._handlers[effect] = (owner, handler)

    def owners(self) -> Mapping[str, str]:
        return {e: o for e, (o, _) in self._handlers.items()}

    def _delay(self, attempts: int) -> float:
        d = min(self.max_delay, self.base_delay * (2 ** max(0, attempts - 1)))
        return d * self._rng.uniform(0.5, 1.0)

    def _owned(self, item: OutboxItem) -> bool:
        return item.effect.split("(", 1)[0].strip() in self._handlers

    def dispatch_once(self, limit: int = 100) -> DispatchReport:
        now = self._clock()
        with self.store.read() as u:
            # `limit` counts rows this process owns: rows of another owner stay due at the head of the queue, and once `limit`
            # of them had gathered no later row was ever dispatched (a trial with 34 test jobs stopped, all its work queued)
            seen = limit
            while True:
                rows = u.outbox.due(now, seen)
                due = [r for r in rows if self._owned(r)][:limit]
                if len(due) >= limit or len(rows) < seen:
                    break
                seen *= 4
            due += [r for r in rows if not self._owned(r)]
        done = failed = parked = unowned = 0
        for item in due:
            effect = item.effect.split("(", 1)[0].strip()
            entry = self._handlers.get(effect)
            if entry is None:
                # No owner in this process: leave the row for the process that owns it; never drop it.
                unowned += 1
                continue
            try:
                why = self._refused(item)
                if why:                       # review A07: re-checked at dispatch, never performed while refused
                    raise PolicyDenied(f"{effect}: {why}")
                entry[1](item)
            except Exception as exc:  # noqa: BLE001 - any handler failure is retried, then parked
                with self.store.transaction() as u:
                    cur = u.outbox.get(item.event_id, item.effect)
                    if cur is None or cur.state != "PENDING":
                        continue
                    new = u.outbox.record_failure(item.event_id, item.effect, f"{type(exc).__name__}: {exc}",
                                                  now + self._delay(cur.attempts + 1))
                failed += 1
                if new.state == OUTBOX_PARKED:
                    parked += 1
                    self._alert(new)
                continue
            with self.store.transaction() as u:
                cur = u.outbox.get(item.event_id, item.effect)
                if cur is not None and cur.state == "PENDING":
                    u.outbox.mark_done(item.event_id, item.effect)
            done += 1
        return DispatchReport(done, failed, parked, unowned)

    def _refused(self, item: OutboxItem) -> str | None:
        """Runtime enablement of the item's subject as it is NOW: the entity named in the args (machine/entity_id,
        or intent_id for intent.execute), else the subject of the event that recorded the item. Checkpoint 28 cold
        review D1: an effect that starts an execution environment is refused while the phase profile is unusable
        (effect_refusal); the subject's own data classes no longer refuse cleanup effects (a run must stay stoppable)."""
        from asmh.core.data_admission import effect_refusal
        why = effect_refusal(item.effect.split("(", 1)[0].strip())
        if why:
            return why
        args = thaw(item.args) or {}
        with self.store.read() as u:
            if isinstance(args.get("machine"), str) and isinstance(args.get("entity_id"), str):
                machine, eid = args["machine"], args["entity_id"]
            elif isinstance(args.get("intent_id"), str):
                machine, eid = "side_effect_intent", args["intent_id"]
            else:
                ev = u.events.get(item.event_id)
                machine, eid = (ev.envelope["subject"]["type"], ev.subject_id) if ev is not None else (None, None)
            entity = u.projections.get(machine, eid) if machine and eid else None
        return subject_refusal(machine, entity, self.enabled_phase)

    def drain(self, max_rounds: int = 100) -> int:
        """Dispatch until nothing due is handled (tests and recovery step 6). Returns the rows completed."""
        total = 0
        for _ in range(max_rounds):
            r = self.dispatch_once()
            total += r.done
            if r.done == 0 and r.failed == 0:
                break
        return total


def item_args(item: OutboxItem) -> dict[str, Any]:
    return thaw(item.args)
