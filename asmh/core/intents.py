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

import time
from functools import lru_cache
from importlib import resources
from typing import Any, Callable, Mapping, Protocol

import yaml

from asmh.core import quotas
from asmh.core.frozen import thaw
from asmh.core.interfaces import Conflict, Outage, PreconditionFailed, ValidationError, new_id, record_digest
from asmh.core.store import OutboxItem
from asmh.core.transitions import Command, EffectContext, GuardContext, TransitionEngine

MACHINE = "side_effect_intent"
KINDS = ("MERGE", "DEPLOY_STAGING", "DEPLOY_CANARY", "DEPLOY_FULL", "ROLLBACK", "TICKET", "PUBLISH", "MESSAGE")
OBSERVATIONS = ("PRESENT", "ABSENT", "DIFFERENT", "INDETERMINATE")
LIVE = ("INTENDED", "EXECUTING", "UNKNOWN", "MISMATCH")
EXECUTOR = {"id": "side-effect-executor", "kind": "service"}
RECONCILER = {"id": "reconciler", "kind": "service"}
RECOVERY = {"id": "recovery-manager", "kind": "service"}
OUTAGE_PATIENCE_S = 86400.0                  # then a person decides (I09)
CONFIRMABLE = ("NATIVE", "KEY_LOOKUP")       # external-operations.yaml: absence can be confirmed after settle_seconds
RELEASE_FENCE = {"DEPLOY_STAGING": ("DEPLOYING_STAGING",), "DEPLOY_CANARY": ("CANARY",), "DEPLOY_FULL": ("PROMOTING",),
                 "ROLLBACK": ("ROLLING_BACK",)}


@lru_cache(maxsize=1)
def operations() -> dict[str, dict[str, Any]]:
    """The normative external-operation contracts (packaged byte copy of 05-contracts/external-operations.yaml):
    idempotency class, settle window and attempt limit per intent kind (S1.16.2, FR-CP-14, G20)."""
    text = resources.files("asmh.core").joinpath("contracts", "external-operations.yaml").read_text(encoding="utf-8")
    return {op["intent_kind"]: op for op in yaml.safe_load(text)["operations"]}


def operation(kind: str) -> dict[str, Any]:
    op = operations().get(kind)
    if op is None:
        raise ValidationError(f"no external-operation contract for intent kind {kind!r}")
    return op


class OutcomeUnknown(Exception):
    """Timeout or lost connection: the call may or may not have taken effect."""


class TargetAdapter(Protocol):
    def perform(self, intent: Mapping[str, Any], *, idempotency_key: str) -> Mapping[str, Any]: ...
    def observe(self, intent: Mapping[str, Any]) -> tuple[str, Mapping[str, Any]]: ...


def fingerprint(kind: str, target: str, params: Mapping[str, Any]) -> str:
    return record_digest({"kind": kind, "target": target, "params_digest": record_digest(thaw(params))})


# ------------------------------------------------------------------------------------------------- record

class IntentOwner:
    """`intent.create` of a machine without rules of its own (C02.intents; the release machine's are in asmh.sched.release_machine). The target and parameters come from the transitioning entity's data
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


def _observations(data: Mapping[str, Any]) -> list[dict]:
    return [r for r in data.get("receipts", []) if r.get("kind") == "OBSERVATION"]


def _last(ctx: GuardContext, kind: str):
    rs = [r for r in _intent(ctx).get("receipts", []) if r.get("kind") == kind]
    return rs[-1] if rs else None


def no_conflicting_intent(ctx: GuardContext):
    """I01 (K2): no other intent on the same target is EXECUTING or UNKNOWN (an unknown outcome may still land)."""
    me = _intent(ctx)
    for other in ctx.view.projections(MACHINE):
        if other.entity_id != ctx.entity.entity_id and other.data.get("target") == me.get("target") \
                and other.state in ("EXECUTING", "UNKNOWN"):
            return False, f"intent {other.entity_id} is {other.state} on the same target"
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


def absence_confirmed(data: Mapping[str, Any], now: float) -> tuple[bool, str]:
    """I05 (K2, external-operations.yaml): CONFIRMED absence only. The target supports authoritative lookup (NATIVE
    or KEY_LOOKUP), the settle window since the last call has elapsed, and the last two observations, both made
    after the window, agree on ABSENT."""
    op = operation(data.get("kind", ""))
    if op["idempotency"] not in CONFIRMABLE:
        return False, f"{data.get('kind')} has idempotency {op['idempotency']}: absence cannot be confirmed"
    called = data.get("executed_at")
    if not isinstance(called, (int, float)):
        return False, "no recorded time of the external call: the settle window cannot be measured"
    settled = called + float(op["settle_seconds"])
    if now < settled:
        return False, f"settle window of {op['settle_seconds']} s has not elapsed"
    obs = _observations(data)[-2:]
    if len(obs) < 2 or any(o.get("observed") != "ABSENT" or not isinstance(o.get("at"), (int, float))
                           or o["at"] < settled for o in obs):
        return False, "absence needs two consecutive ABSENT observations after the settle window"
    return True, ""


def intent_binds(view, intent_id: str) -> dict[str, Any] | None:
    """Binds provider for approvals whose subject is an intent (the I06/I09 ESCALATION and its I07 resolution): the
    operation and everything observed so far. A new observation makes an earlier grant stale."""
    p = view.projection(MACHINE, intent_id)
    if p is None:
        return None
    d = thaw(p.data)
    # B's canonical_binds accepts only its BIND_KEYS: the intent's operation and observations go in as one digest
    return {"artifact_digests": [record_digest({"intent": intent_id, "fingerprint": d.get("fingerprint"),
                                                "state": p.state, "receipts": d.get("receipts", [])})]}


def intent_guards(*, clock: Callable[[], float] = time.time,
                  approval_ok: Callable[[GuardContext, str], Any] | None = None, directory: Any = None,
                  release_digest: Callable[[Any, str, str], str | None] | None = None,
                  project_end: Callable[[Any, Mapping[str, Any]], str | None] | None = None) -> dict[str, Callable]:
    """Every guard predicate of the side_effect_intent machine (I01-I09) except the policy and authorisation ones (B:
    policy_allow_current, intent_authorization_current). Ports absent = the predicate refuses (fail closed)."""

    def confirmed_absent(ctx: GuardContext):
        return absence_confirmed(_intent(ctx), clock())

    def fencing_current(ctx: GuardContext):
        """I01: an intent that moves a release (origin release:<id>) still matches that release: the release is in
        the state its kind requires and the digest of what it is now (`release_digest(view, release id, kind)`) equals the
        intent's params digest. A kind that moves a release comes from a release and nothing else. Other intents were recorded
        inside their origin's own fenced transaction (or by the integration controller), so nothing else to fence."""
        d = _intent(ctx)
        origin = str(d.get("origin") or "")
        if origin.startswith("project:") and d.get("kind") == "ROLLBACK" and project_end is not None:            # CR-0134
            why = project_end(ctx.view, d)
            return why is None, why or ""
        if not origin.startswith("release:"):
            return (False, "a release intent comes only from a release transition") if d.get("kind") in RELEASE_FENCE else (True, "")
        rid = origin.split(":", 1)[1]
        rel = ctx.view.projection("release", rid)
        if rel is None or d.get("kind") not in RELEASE_FENCE:
            return False, f"intent {d.get('kind')} names release {rid} that does not exist or cannot be fenced"
        if rel.state not in RELEASE_FENCE[d["kind"]]:
            return False, f"release is {rel.state}"
        if release_digest is None:
            return False, "no release digest composed (fail closed)"
        return (release_digest(ctx.view, rid, d["kind"]) == d.get("params_digest")), "the release manifest changed"

    def mismatch_resolution_recorded(ctx: GuardContext):
        """I07: an owner resolved the mismatch through an ESCALATION approval bound to the intent, and the
        resolution records the observed external state (PRESENT or ABSENT) with an observation reference."""
        r = _intent(ctx).get("resolution") or {}
        if r.get("observed") not in ("PRESENT", "ABSENT") or not r.get("observation_ref"):
            return False, "no resolution recording the observed external state and an observation reference"
        by = r.get("by")
        actor = ctx.command.actor or {}
        if directory is None or not directory.is_human(by) or "owner" not in quotas.roles_there(
                ctx.view, _intent(ctx).get("project_id") or ctx.command.project_id, by, directory.human_roles(by)):
            return False, "the resolution was not made by a registered owner"
        if actor.get("kind") != "human" or actor.get("id") != by or not (ctx.command.guard_inputs or {}).get("session"):
            return False, "the resolver is not the authenticated human of this command"
        if approval_ok is None:
            return False, "no approval check composed (fail closed)"
        res = approval_ok(ctx, "ESCALATION")
        ok, why = (res, "") if isinstance(res, bool) else (res[0] is True, str(res[1]))
        return ok, why or "no GRANTED ESCALATION approval bound to the intent"

    return {"no_conflicting_intent": no_conflicting_intent,
            "executor_response_recorded": executor_response_recorded,
            "observed_present": _observed("PRESENT"),
            "confirmed_absent": confirmed_absent,
            "observed_different": _observed("DIFFERENT"),
            "reconcile_indeterminate": _observed("INDETERMINATE"),
            "fencing_current": fencing_current,
            "mismatch_resolution_recorded": mismatch_resolution_recorded}


INTENT_GUARDS = intent_guards()        # wall clock, no approvals: I07 refuses (compose intent_guards for production)


def resolve_mismatch(engine: TransitionEngine, intent_id: str, *, observed: str, observation_ref: str,
                     by: Mapping[str, str]) -> Any:
    """K4 human.resolve for a MISMATCH intent: record the owner's resolution (the external state they observed and
    where), then I07 as that authenticated human. The guard decides whether it counts."""
    with engine.store.read() as u:
        it = u.projections.get(MACHINE, intent_id)
    if it is None or it.state != "MISMATCH":
        raise Conflict(f"intent {intent_id} is {None if it is None else it.state}, not MISMATCH")
    if observed not in ("PRESENT", "ABSENT"):
        raise ValidationError("observed must be PRESENT or ABSENT")
    it = engine.record_data(MACHINE, intent_id, {"resolution": {"observed": observed, "observation_ref": observation_ref,
                                                                "by": by.get("id")}},
                            expected_version=it.version, project_id=it.data["project_id"], actor=dict(by),
                            note="mismatch resolution")
    return engine.transition(Command(MACHINE, intent_id, "I07", it.version, dict(by), f"resolve:{intent_id}",
                                     it.data["project_id"], guard_inputs={"session": True}))


# ------------------------------------------------------------------------------------------------ perform

class SideEffectExecutor:
    """Owner of `intent.execute` (C02.side_effect_executor): the only caller of external targets."""

    owner = "C02.side_effect_executor"

    def __init__(self, engine: TransitionEngine, adapters: Mapping[str, TargetAdapter], *,
                 clock: Callable[[], float] = time.time):
        self.engine, self.adapters, self.clock = engine, dict(adapters), clock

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
        it = self.engine.record_data(MACHINE, intent_id, {"attempt": attempt, "executed_at": self.clock()},
                                     expected_version=it.version, project_id=it.data["project_id"], actor=EXECUTOR,
                                     note="attempt")     # the settle window of an unknown outcome starts here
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
    """Owner of `reconciler.enqueue` (C02.reconciler): observes the target, never performs.

    Per external-operations.yaml: PRESENT -> I04; DIFFERENT -> I06; INDETERMINATE -> I09. ABSENT on a target whose
    idempotency is NONE -> I09 (absence cannot be confirmed; a human decides, never an automatic retry). ABSENT on a
    NATIVE or KEY_LOOKUP target -> I05 only once absence is confirmed (settle window elapsed and two consecutive ABSENT
    observations after it); until then the intent stays UNKNOWN and `reconcile_pending` observes it again. More
    observations than `max_attempts` + 1 without a decision -> I09 (max reconcile attempts reached)."""

    owner = "C02.reconciler"
    NEXT = {"PRESENT": "I04", "DIFFERENT": "I06", "INDETERMINATE": "I09"}

    def __init__(self, engine: TransitionEngine, adapters: Mapping[str, TargetAdapter], *,
                 clock: Callable[[], float] = time.time):
        self.engine, self.adapters, self.clock = engine, dict(adapters), clock

    def handle(self, item: OutboxItem) -> None:
        args = thaw(item.args)
        self.observe(args.get("intent_id") or args.get("entity_id"))

    def reconcile_pending(self) -> dict[str, str]:
        """Observe every UNKNOWN intent once more (the maintenance slot calls this). Returns intent -> state.

        Internal review CORE-04: an EXECUTING intent whose dispatch is over (no `intent.execute` row of it is PENDING any more) is
        moved to UNKNOWN first (I03). A store write that failed after the claim raised to the outbox, whose next attempt sees an
        intent that is claimed and ends the row; only a restart's recovery moved such an intent before, so an effect already
        made stayed undecided and blocked its target."""
        with self.engine.store.read() as u:
            intents = u.projections.list(MACHINE)
            executing = [p for p in intents if p.state == "EXECUTING"]
            open_rows = {thaw(i.args).get("intent_id") for i in u.outbox.items()
                         if i.effect == "intent.execute" and i.state == "PENDING"} if executing else set()
        for it in executing:
            if it.entity_id not in open_rows:
                try:
                    self.engine.transition(Command(MACHINE, it.entity_id, "I03", it.version, RECONCILER,
                                                   f"dispatch_over:{it.entity_id}:{it.version}", it.data["project_id"]))
                except Conflict:
                    continue                              # its executor recorded an outcome meanwhile: that one stands
        with self.engine.store.read() as u:
            pending = [p.entity_id for p in u.projections.list(MACHINE) if p.state == "UNKNOWN"]
        return {i: self.observe(i) for i in pending}

    def observe(self, intent_id: str) -> str | None:
        with self.engine.store.read() as u:
            it = u.projections.get(MACHINE, intent_id)
        if it is None or it.state != "UNKNOWN":
            return None if it is None else it.state
        if not isinstance(it.data.get("executed_at"), (int, float)):
            # the executor commits `executed_at` before the external call, so none was made; the settle window is measured from
            # now, which is no earlier than any call could be. Without a time the absence could never be confirmed (CORE-04)
            it = self.engine.record_data(MACHINE, intent_id, {"executed_at": self.clock()}, expected_version=it.version,
                                         project_id=it.data["project_id"], actor=RECONCILER,
                                         note="no recorded call: the settle window starts now")
        adapter = self.adapters.get(it.data["kind"])
        try:
            observed, detail = adapter.observe(thaw(it.data)) if adapter else ("INDETERMINATE", {"reason": "no adapter"})
        except Outage as exc:           # the target cannot be asked now, which says nothing about the effect: asked again next round
            if self.clock() < float(it.data["executed_at"]) + OUTAGE_PATIENCE_S:
                return it.state
            observed, detail = "INDETERMINATE", {"error": type(exc).__name__, "reason": "the target could not be asked for a day"}
        except Exception as exc:  # noqa: BLE001 - observation failed: indeterminate, escalated by I09
            observed, detail = "INDETERMINATE", {"error": type(exc).__name__}
        if observed not in OBSERVATIONS:
            observed, detail = "INDETERMINATE", {"reason": f"unknown observation {observed!r}"}
        now = self.clock()
        op = operation(it.data["kind"])
        receipts = list(thaw(it.data).get("receipts", [])) + [{"kind": "OBSERVATION", "observed": observed,
                                                               "detail": thaw(detail), "at": now}]
        tid = self.NEXT.get(observed)
        if observed == "ABSENT":
            settled = now >= float(it.data.get("executed_at") or 0) + float(op["settle_seconds"])
            n_obs = sum(1 for r in receipts if r.get("kind") == "OBSERVATION")
            if op["idempotency"] not in CONFIRMABLE:
                why = f"{it.data['kind']} has no authoritative lookup (idempotency {op['idempotency']})"
            elif absence_confirmed({**thaw(it.data), "receipts": receipts}, now)[0]:
                why, tid = None, "I05"
            elif settled and n_obs > int(op["max_attempts"]) + 1:
                why = f"absence not confirmed within {op['max_attempts']} reconcile attempts"
            else:
                why = None                                    # not settled yet: observed again later
            if why:                                           # the target cannot confirm presence or absence
                receipts[-1] = {**receipts[-1], "observed": "INDETERMINATE",
                                "detail": {"observed": "ABSENT", "reason": why, **thaw(detail)}}
                tid = "I09"
        n = len(receipts)
        it = self.engine.record_data(MACHINE, intent_id, {"receipts": receipts}, expected_version=it.version,
                                     project_id=it.data["project_id"], actor=RECONCILER, note="observation")
        if tid is None:
            return it.state                                   # not settled yet: observed again later
        res = self.engine.transition(Command(MACHINE, intent_id, tid, it.version, RECONCILER,
                                             f"reconcile:{intent_id}:{n}", it.data["project_id"]))
        return res.state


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
