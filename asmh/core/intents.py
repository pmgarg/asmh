"""Side-effect intents, executor and reconciler (S1.1.5 with S1.1.2; LLD C02.6, C02.7 step 7; FR-CP-06, FR-CP-11,
INV-10, INV-13).

Ownership (LLD C02.6 table):

| Step | Owner | Here |
|---|---|---|
| Record the intent | the transition that needs it, through effect `intent.create(kind)` | `IntentOwner.effect` (in transaction) |
| Dispatch | outbox dispatcher | `OutboxDispatcher` (asmh/core/outbox.py) |
| Perform | side-effect executor, the only holder of target credentials | `SideEffectExecutor.handle` |
| Confirm unknown outcomes | reconciler, observes only | `Reconciler.handle` |
| Resolve mismatch | human | I07 through the API (not here) |

The executor claims the intent with I01 and commits that BEFORE the external call; it refuses any intent that is not
INTENDED. A duplicated or concurrent dispatch therefore performs the operation at most once per intent. A crash after
the call leaves the intent EXECUTING; recovery moves it to UNKNOWN (I03) and the reconciler decides from real state.
"""
from __future__ import annotations

from typing import Any, Mapping, Protocol

from asmh.core.frozen import thaw
from asmh.core.interfaces import Conflict, PreconditionFailed, ValidationError, new_id, record_digest
from asmh.core.store import OutboxItem
from asmh.core.transitions import Command, EffectContext, GuardContext, TransitionEngine

MACHINE = "side_effect_intent"
KINDS = ("MERGE", "DEPLOY_STAGING", "DEPLOY_CANARY", "DEPLOY_FULL", "ROLLBACK", "TICKET", "PUBLISH", "MESSAGE")
OBSERVATIONS = ("PRESENT", "ABSENT", "DIFFERENT", "INDETERMINATE")
LIVE = ("INTENDED", "EXECUTING", "UNKNOWN", "MISMATCH")
EXECUTOR = {"id": "side-effect-executor", "kind": "service"}
RECONCILER = {"id": "reconciler", "kind": "service"}
RECOVERY = {"id": "recovery-manager", "kind": "service"}


class OutcomeUnknown(Exception):
    """Timeout or lost connection: the call may or may not have taken effect."""


class TargetAdapter(Protocol):
    def perform(self, intent: Mapping[str, Any], *, idempotency_key: str) -> Mapping[str, Any]: ...
    def observe(self, intent: Mapping[str, Any]) -> tuple[str, Mapping[str, Any]]: ...


def fingerprint(kind: str, target: str, params: Mapping[str, Any]) -> str:
    return record_digest({"kind": kind, "target": target, "params_digest": record_digest(thaw(params))})


# ------------------------------------------------------------------------------------------------- record

class IntentOwner:
    """Owner of `intent.create` (C02.intents). The target and parameters come from the transitioning entity's data
    (`intent_requests[kind]`), which the controller wrote, never from the caller of the command."""

    owner = "C02.intents"

    def effect(self, ctx: EffectContext) -> None:
        kind = ctx.arg
        entity = ctx.view.projection(ctx.machine, ctx.entity_id)
        req = (thaw(entity.data).get("intent_requests") or {}).get(kind) if entity else None
        if not req:
            raise PreconditionFailed(f"intent.create({kind}): no controller-recorded target for {ctx.machine} "
                                     f"{ctx.entity_id}")
        create_in(ctx, kind, req["target"], req.get("params") or {}, origin=f"{ctx.machine}:{ctx.entity_id}")


def create_in(ctx: EffectContext, kind: str, target: str, params: Mapping[str, Any], *, origin: str) -> str:
    """Create an INTENDED intent and its `intent.execute` outbox item inside the current transaction."""
    return _create(ctx._e, ctx._u, ctx.command, kind, target, params, origin=origin, origin_event=ctx.event_id)


def submit_intent(engine: TransitionEngine, kind: str, target: str, params: Mapping[str, Any], *, project_id: str,
                  actor: Mapping[str, str], origin: str, idempotency_key: str) -> str:
    """Record an intent outside a K2 transition (the integration controller's MERGE, S1.17.1), in its own
    transaction. Replaying the same key returns the same intent."""
    scope_key = f"{origin}:{idempotency_key}"
    req = record_digest({"kind": kind, "target": target, "params": thaw(params), "origin": origin})
    with engine.store.transaction() as u:
        prior = u.idempotency.get("intent.submit", scope_key)
        if prior is not None:
            if prior.request_digest != req:
                raise Conflict("idempotency key already used for a different intent")
            return prior.response["intent_id"]
        cmd = Command(MACHINE, "", "", 0, actor, idempotency_key, project_id)
        intent_id = _create(engine, u, cmd, kind, target, params, origin=origin, origin_event=None)
        u.idempotency.put("intent.submit", scope_key, req, {"intent_id": intent_id})
    return intent_id


def _create(engine: TransitionEngine, u, cmd: Command, kind: str, target: str, params: Mapping[str, Any], *,
            origin: str, origin_event: str | None) -> str:
    if kind not in KINDS:
        raise ValidationError(f"unknown intent kind {kind!r}")
    if not isinstance(target, str) or not target:
        raise ValidationError("intent target is required")
    fp = fingerprint(kind, target, params)
    for other in u.projections.list(MACHINE):
        if other.data.get("fingerprint") == fp and other.state != "ABORTED":
            raise Conflict(f"an intent for this operation already exists ({other.entity_id}, {other.state}); a "
                           "successor needs the earlier one ABORTED (INV-13)", intent_id=other.entity_id)
    intent_id = new_id("int")
    _, ev_id = engine._write_entity(u, cmd, MACHINE, intent_id, "INTENDED", {
        "kind": kind, "target": target, "params": thaw(params), "params_digest": record_digest(thaw(params)),
        "fingerprint": fp, "idempotency_key": intent_id, "origin": origin, "origin_event": origin_event,
        "project_id": cmd.project_id, "receipts": []}, 0, causation_id=origin_event, note="intent recorded")
    u.outbox.add(ev_id, "intent.execute", {"intent_id": intent_id})
    return intent_id


# ---------------------------------------------------------------------------------------------- predicates

def _intent(ctx: GuardContext):
    return thaw(ctx.entity.data)


def _last(ctx: GuardContext, kind: str):
    rs = [r for r in _intent(ctx).get("receipts", []) if r.get("kind") == kind]
    return rs[-1] if rs else None


def no_conflicting_intent(ctx: GuardContext):
    me = _intent(ctx)
    for other in ctx.view.projections(MACHINE):
        if other.entity_id != ctx.entity.entity_id and other.data.get("target") == me.get("target") \
                and other.state == "EXECUTING":
            return False, f"intent {other.entity_id} executing on the same target"
    return True


def executor_response_recorded(ctx: GuardContext):
    r = _last(ctx, "RESPONSE")
    return (r is not None and r.get("attempt") == _intent(ctx).get("attempt")), "no executor receipt for this call"


def _observed(value: str):
    def pred(ctx: GuardContext):
        r = _last(ctx, "OBSERVATION")
        return (r is not None and r.get("observed") == value), f"reconciler receipt does not record {value}"
    pred.__name__ = f"observed_{value.lower()}"
    return pred


INTENT_GUARDS = {
    "no_conflicting_intent": no_conflicting_intent,
    "executor_response_recorded": executor_response_recorded,
    "observed_present": _observed("PRESENT"),
    "confirmed_absent": _observed("ABSENT"),
    "observed_different": _observed("DIFFERENT"),
    "reconcile_indeterminate": _observed("INDETERMINATE"),
}


# ------------------------------------------------------------------------------------------------ perform

class SideEffectExecutor:
    """Owner of `intent.execute` (C02.side_effect_executor): the only caller of external targets."""

    owner = "C02.side_effect_executor"

    def __init__(self, engine: TransitionEngine, adapters: Mapping[str, TargetAdapter]):
        self.engine, self.adapters = engine, dict(adapters)

    def _get(self, intent_id: str):
        with self.engine.store.read() as u:
            return u.projections.get(MACHINE, intent_id)

    def _fire(self, it, tid: str, key: str, actor=EXECUTOR):
        d = thaw(it.data)
        return self.engine.transition(Command(MACHINE, it.entity_id, tid, it.version, actor, key, d["project_id"]))

    def handle(self, item: OutboxItem) -> None:
        intent_id = thaw(item.args)["intent_id"]
        it = self._get(intent_id)
        if it is None or it.state != "INTENDED":
            return                                    # duplicate dispatch: already claimed, done or aborted
        adapter = self.adapters.get(it.data["kind"])
        try:
            claim = self._fire(it, "I01", f"claim:{intent_id}")   # committed BEFORE the external call
        except Conflict:
            return                                    # another dispatcher claimed it first
        except PreconditionFailed:
            it = self._get(intent_id)
            if it.state == "INTENDED":
                self._fire(it, "I08", f"deny:{intent_id}")        # policy or authorisation no longer current
            return
        if claim.replayed:
            return                                    # the claim was already committed by another dispatch
        it = self._get(intent_id)
        attempt = int(it.data.get("attempt", 0)) + 1
        it = self.engine.record_data(MACHINE, intent_id, {"attempt": attempt}, expected_version=it.version,
                                     project_id=it.data["project_id"], actor=EXECUTOR, note="attempt")
        try:
            if adapter is None:
                raise OutcomeUnknown(f"no target adapter for {it.data['kind']}")
            result = adapter.perform(thaw(it.data), idempotency_key=it.data["idempotency_key"])
        except Exception as exc:  # noqa: BLE001 - outcome unknown: the reconciler decides from real state
            it = self._receipt(it, {"kind": "RESPONSE_UNKNOWN", "attempt": attempt, "error": type(exc).__name__})
            self._fire(it, "I03", f"timeout:{intent_id}:{attempt}")
            return
        it = self._receipt(it, {"kind": "RESPONSE", "attempt": attempt, "result": thaw(result)})
        self._fire(it, "I02", f"confirm:{intent_id}:{attempt}")

    def _receipt(self, it, receipt: Mapping[str, Any]):
        receipts = list(thaw(it.data).get("receipts", [])) + [dict(receipt)]
        return self.engine.record_data(MACHINE, it.entity_id, {"receipts": receipts}, expected_version=it.version,
                                       project_id=it.data["project_id"], actor=EXECUTOR, note=receipt["kind"])


class Reconciler:
    """Owner of `reconciler.enqueue` (C02.reconciler): observes the target, never performs."""

    owner = "C02.reconciler"
    NEXT = {"PRESENT": "I04", "ABSENT": "I05", "DIFFERENT": "I06", "INDETERMINATE": "I09"}

    def __init__(self, engine: TransitionEngine, adapters: Mapping[str, TargetAdapter]):
        self.engine, self.adapters = engine, dict(adapters)

    def handle(self, item: OutboxItem) -> None:
        args = thaw(item.args)
        intent_id = args.get("intent_id") or args.get("entity_id")
        with self.engine.store.read() as u:
            it = u.projections.get(MACHINE, intent_id)
        if it is None or it.state != "UNKNOWN":
            return
        adapter = self.adapters.get(it.data["kind"])
        try:
            observed, detail = adapter.observe(thaw(it.data)) if adapter else ("INDETERMINATE", {"reason": "no adapter"})
        except Exception as exc:  # noqa: BLE001 - observation failed: indeterminate, escalated by I09
            observed, detail = "INDETERMINATE", {"error": type(exc).__name__}
        if observed not in OBSERVATIONS:
            observed, detail = "INDETERMINATE", {"reason": f"unknown observation {observed!r}"}
        receipts = list(thaw(it.data).get("receipts", [])) + [{"kind": "OBSERVATION", "observed": observed,
                                                               "detail": thaw(detail)}]
        it = self.engine.record_data(MACHINE, intent_id, {"receipts": receipts}, expected_version=it.version,
                                     project_id=it.data["project_id"], actor=RECONCILER, note="observation")
        n = len(receipts)
        self.engine.transition(Command(MACHINE, intent_id, self.NEXT[observed], it.version, RECONCILER,
                                       f"reconcile:{intent_id}:{n}", it.data["project_id"]))


def recover_intents(engine: TransitionEngine) -> list[str]:
    """LLD C02.7 step 7: every EXECUTING intent (crash after the claim) moves to UNKNOWN through I03, which enqueues
    the reconciler. Returns the intents moved."""
    with engine.store.read() as u:
        executing = [p for p in u.projections.list(MACHINE) if p.state == "EXECUTING"]
    moved = []
    for it in executing:
        engine.transition(Command(MACHINE, it.entity_id, "I03", it.version, RECOVERY,
                                  f"crash_recovered:{it.entity_id}:{it.version}", it.data["project_id"]))
        moved.append(it.entity_id)
    return moved
