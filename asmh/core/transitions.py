"""Atomic transition function, projections rebuild and recovery (S1.1.2; LLD C02.2, C02.3, C02.7 steps 1-2;
FR-CP-01, FR-CP-02, FR-SM-01, FR-SM-03, FR-CP-09, FR-SM-09, INV-17).

`TransitionEngine.transition(cmd)` is the only way an entity changes state. In ONE store transaction it:

1. returns the stored response when `(subject, idempotency_key)` was already committed for the same request, and
   raises Conflict when the key was used for a different request;
2. plans the primary K2 transition and, after each applied transition, the coupled partner transitions (INV-17): for
   every coupled machine whose entity is in a `from` state of a coupled transition, the first such transition whose
   guard holds is applied too; if none applies the transaction commits only if the pair is still consistent
   (INV-01..06), otherwise it aborts;
3. checks the source state, the expected version (primary only) and the fencing token, and evaluates every `pre`
   predicate through the guard registry (an unregistered predicate fails closed);
4. appends a hash-chained event per applied transition carrying the full after-state of the entity, writes the
   projection from that event, runs the `in_txn` effects through their registered owners and records every `outbox`
   effect in the outbox (never performed here, INV-10).

Anything that fails rolls the whole transaction back; the refusal itself is then recorded as a `request.rejected`
event in a separate transaction (FR-SM-01 "rejected and logged").

Every projection change is an event, so `rebuild()` reproduces the projections from the log alone and `recover()`
(on start) verifies the chain, enters read-only mode on failure, and rebuilds projections that are behind the log.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any, Callable, Mapping

from asmh.core import quotas
from asmh.core.data_admission import (STOP_TRANSITIONS, changed_fields, data_refusal, start_refusal, stop_scope,
                                      transition_scope)
from asmh.core.enablement import RUNTIME_PHASE, refusal
from asmh.core.entities import DEFAULT_DATA_CLASS, EntitySchemaViolation, Overlay, check_write, is_core_entity
from asmh.core.evaluation import evaluation_refusal
from asmh.core.eventlog import EventDraft, event_hash, utc_timestamp
from asmh.core.frozen import FrozenDict, freeze, thaw
from asmh.core.interfaces import (AsmhError, Conflict, NotFound, PolicyDenied, PreconditionFailed, Unavailable,
                                  ValidationError,
                                  is_id, record_digest)
from asmh.core.statemachines import K2Model, Transition, base_name, k2
from asmh.core.store import Projection, StateStore, projection

EVENT_TYPE = {"task": "task.transitioned", "execution_run": "run.transitioned", "project": "project.transitioned",
              "release": "release.transitioned", "side_effect_intent": "intent.transitioned",
              "approval": "approval.decided", "waiver": "waiver.decided", "gate": "gate.state_changed",
              "requirement": "entity.versioned"}
CREATED_TYPE = "entity.versioned"
REJECTED_TYPE = "request.rejected"
IDEMPOTENCY_SCOPE = "transition"

# INV-01..INV-06 (K2 invariants): allowed current-run states per task state.
TASK_RUN = {"LEASED": {"REQUESTED", "NEGOTIATING", "STARTING", "RESUMING", "CANCELLING"},
            "RUNNING": {"RUNNING", "CANCELLING"}, "VERIFYING": {"COMPLETED"}, "SUSPENDED": {"SUSPENDED", "COMPLETED"}}
RUN_TERMINAL = {"REJECTED", "CANCELLED", "COMPLETED", "FAILED", "EXPIRED", "SUPERSEDED"}

# Default partner links: the entity data field that names the coupled entity.
PARTNER_FIELDS = {("task", "execution_run"): "current_run_id", ("execution_run", "task"): "task_id",
                  ("release", "project"): "project_id"}


def promoting_release(view: "ReadView", project: Projection) -> str | None:
    """Partner of a project transition coupled with the release machine (P13 <-> L14): the project's release in
    PROMOTING, as the reference kernel resolves it. Two promoting releases cannot both be the partner (fail closed)."""
    ids = sorted(r.entity_id for r in view.projections("release")
                 if r.state == "PROMOTING" and r.data.get("project_id") == project.entity_id)
    if len(ids) > 1:
        raise Conflict(f"project {project.entity_id} has {len(ids)} releases in PROMOTING: no single coupled partner")
    return ids[0] if ids else None


@dataclass(frozen=True)
class Command:
    machine: str
    subject_id: str
    transition_id: str
    expected_version: int
    actor: Mapping[str, str]
    idempotency_key: str
    project_id: str
    guard_inputs: Mapping[str, Any] = field(default_factory=dict)
    payload: Mapping[str, Any] = field(default_factory=dict)
    fencing_token: int | None = None
    correlation_id: str | None = None
    # CP21-01: controller-owned data written into the PRIMARY entity's after-state by the transition itself (one event,
    # one transaction), e.g. an approval decision's attribution (approver, decided_at, the signed decision item). It
    # only adds keys the entity does not hold (or holds with the same value): it never rewrites what is recorded.
    data_patch: Mapping[str, Any] = field(default_factory=dict)

    def request_digest(self) -> str:
        body = {"machine": self.machine, "subject": self.subject_id, "transition": self.transition_id,
                "expected_version": self.expected_version, "project": self.project_id,
                "guard_inputs": thaw(self.guard_inputs), "payload": thaw(self.payload),
                "fencing_token": self.fencing_token}
        if self.data_patch:          # only when present: the digests of commands without one are unchanged
            body["data_patch"] = thaw(self.data_patch)
        return record_digest(body)


@dataclass(frozen=True)
class TransitionResult:
    replayed: bool
    response: FrozenDict

    @property
    def state(self) -> str:
        return self.response["state"]

    @property
    def version(self) -> int:
        return self.response["version"]

    @property
    def event_ids(self) -> tuple[str, ...]:
        return tuple(self.response["events"])


class ReadView:
    """What a guard may see: reads only (guards never write, LLD C02.13)."""

    def __init__(self, uow):
        self._u = uow

    def projection(self, entity_type: str, entity_id: str) -> Projection | None:
        return self._u.projections.get(entity_type, entity_id)

    def projections(self, entity_type: str) -> list[Projection]:
        return self._u.projections.list(entity_type)

    def now(self) -> datetime:
        """The store's clock, in which its events are dated."""
        return self._u.now()

    def events_since(self, after_seq: int) -> list[Any]:
        """Checkpoint 28 (CP27-02): the committed events after `after_seq`, read in the caller's transaction."""
        return self._u.events.since(after_seq)

    def event_by_key(self, subject_id: str, idempotency_key: str) -> Any:
        """Checkpoint 29 (CP27-03 R2): the committed event of `subject_id` written under `idempotency_key`, or None."""
        return self._u.events.find(subject_id, idempotency_key)

    def idempotency_record(self, scope: str, key: str) -> Any:
        """Checkpoint 29 (CP27-03 R2): the store's immutable idempotency record (scope, key), or None."""
        return self._u.idempotency.get(scope, key)

    def record_provenance(self, entity_type: str, entity_id: str) -> list[Any]:
        """Checkpoint 27 (CP26-03, trust anchor of a control-plane record): the committed events of one entity, oldest
        first, read in the caller's transaction, each checked against its own hash and payload digest and against the
        link of the NEXT event of its project (an event rewritten together with its own hash, its "metadata", breaks
        that link; a consistent rewrite of the whole chain suffix is the signed log anchor's to detect). Raises
        Conflict naming the first problem; an entity never written returns []."""
        out = list(self._u.events.of_subject(entity_type, entity_id))
        for ev in out:
            env = ev.envelope
            try:
                own = event_hash(env) == env["hash"] and record_digest(thaw(env["payload"])) == env["payload_digest"]
            except Exception:  # noqa: BLE001 - an envelope that cannot be hashed is not the one that was written
                own = False
            if not own:
                raise Conflict(f"{entity_type} {entity_id}: event {env['id']} (seq {env['seq']}) does not match its "
                               f"own hash or payload digest", event_id=env["id"])
            nxt = self._u.events.since(int(env["seq"]), project_id=env["project_id"], limit=1)
            if nxt and nxt[0].envelope["prev_hash"] != env["hash"]:
                raise Conflict(f"{entity_type} {entity_id}: event {env['id']} (seq {env['seq']}) is not the event the "
                               f"next event of its project links to (rewritten)", event_id=env["id"])
        return out

    def field_writer(self, entity_type: str, entity_id: str, key: str) -> tuple[Any, Any]:
        """Checkpoint 30 (E02/E04, the provenance of a controller-owned field such as a task's `verification_stop`):
        (value, actor) of ONE data field of an entity, where actor is that of the committed event that last CHANGED
        the field (set, altered or removed), read in the caller's transaction through `record_provenance` (every event
        checked against its own hash, payload digest and the next event's link). A later event that only carries the
        field forward unchanged (another field written, a transition) does not take it over. actor is None when no
        committed event ever recorded the field. Raises Conflict when the provenance is refused or when the projection
        holds a value that no committed event recorded (a projection written around the engine)."""
        missing = object()
        prev, actor = missing, None
        for ev in self.record_provenance(entity_type, entity_id):
            after = thaw(ev.payload).get("projection")
            if not isinstance(after, Mapping) or not isinstance(after.get("data"), Mapping):
                continue                                # not a write of the entity (a refused request, ...)
            v = after["data"].get(key, missing)
            if v is missing and prev is missing or v is not missing and prev is not missing and v == prev:
                continue
            prev, actor = v, thaw(ev.envelope.get("actor"))
        proj = self.projection(entity_type, entity_id)
        cur = missing if proj is None else thaw(proj.data).get(key, missing)
        if (cur is missing) != (prev is missing) or (cur is not missing and cur != prev):
            raise Conflict(f"{entity_type} {entity_id}: {key} on the projection is not what its last committed event "
                           f"recorded", entity_type=entity_type, entity_id=entity_id)
        return (None if cur is missing else cur), actor

    def event_subjects_since(self, after_seq: int, *, project_id: str) -> list[dict]:
        """The committed events of one project after `after_seq`, as {seq, id, ts, subject_type} (read-only, in the
        caller's transaction). An in-transaction effect uses it to refuse a write when anything was committed after
        the snapshot it acts on (the trial conductor's exact completion snapshot, checkpoint 16 review CP15-05)."""
        return [{"seq": int(e.envelope["seq"]), "id": str(e.envelope["id"]), "ts": str(e.envelope["ts"]),
                 "subject_type": str((e.envelope.get("subject") or {}).get("type", ""))}
                for e in self._u.events.since(int(after_seq), project_id=project_id)]

    def project_event_envelopes(self, after_seq: int, *, project_id: str) -> list[FrozenDict]:
        """The committed event envelopes of one project after `after_seq`, frozen (read-only, in the caller's
        transaction). The SR-26 trajectory check (phase 2 S2.7.2, LLD C06.6) evaluates the controller's own log through
        it, inside the T12 guard and the merge decision: never an agent's report."""
        return [freeze(e.envelope) for e in self._u.events.since(int(after_seq), project_id=project_id)]


@dataclass(frozen=True)
class GuardContext:
    view: ReadView
    command: Command
    machine: str
    entity: Projection
    transition: Transition
    arg: str | None


GuardFn = Callable[[GuardContext], "bool | tuple[bool, str]"]


class EffectContext:
    """Handed to an in-transaction effect handler. It may change the transitioning entity's data (`patch`), create or
    update other entities (`put_entity`) and move other entities by their own K2 transitions (`transition`, e.g. the
    replanner's fan-out: T20 on dependent tasks, A04 on stale approvals); all become events in the SAME transaction,
    so rebuild reproduces them and a failure anywhere rolls everything back."""

    def __init__(self, engine: "TransitionEngine", uow, command: Command, machine: str, entity_id: str,
                 event_id: str, effect: str, arg: str | None):
        self._e, self._u, self.command, self.machine, self.entity_id = engine, uow, command, machine, entity_id
        self.event_id, self.effect, self.arg = event_id, effect, arg
        self.view = ReadView(uow)
        self._patch: dict[str, Any] = {}

    def patch(self, **fields: Any) -> None:
        self._patch.update(fields)

    def acting_as(self, actor: Mapping[str, str]) -> "EffectContext":
        """The same transaction and causing event, with `actor` as the actor of the writes and nested transitions made
        through the returned context (checkpoint 30: the replanner's announcement of a dependency version is the
        replanner's act, not the act of whoever wrote the record it observes). It cannot patch the entity."""
        cmd = replace(self.command, actor=dict(actor))
        ctx = EffectContext(self._e, self._u, cmd, self.machine, self.entity_id, self.event_id, self.effect, self.arg)
        ctx.patch = _no_patch                                        # type: ignore[method-assign]
        return ctx

    def outbox(self, effect: str, args: Mapping[str, Any]) -> None:
        """Record post-commit work for an outbox effect of the K2 effect registry (never performed here)."""
        reg = self._e.k2.effect_registry.get(effect)
        if reg is None or reg.get("timing") != "outbox":
            raise Conflict(f"{effect} is not an outbox effect of the K2 effect registry")
        self._u.outbox.add(self.event_id, effect, args)

    def dispose_parked(self, event_id: str, effect: str, disposition: str, *, now: float, note: str) -> Any:
        """Checkpoint 23 Fcold-02: REQUEUE or DISCARD a PARKED outbox row in the SAME transaction as the event that
        records the human disposition (the caller checks the owner's decision); Conflict when the row is not PARKED."""
        return self._u.outbox.dispose_parked(event_id, effect, disposition, now=now, note=note)

    def put_entity(self, entity_type: str, entity_id: str, state: str, data: Mapping[str, Any],
                   expected_version: int, *, project_id: str | None = None) -> Projection:
        """`project_id`: the project whose chain holds the entity, when it is not the command's (phase 7: an organisation's account, which
        must outlive the project that spends on it)."""
        command = self.command if project_id is None else replace(self.command, project_id=project_id)
        return self._e._write_entity(self._u, command, entity_type, entity_id, state, data, expected_version,
                                     causation_id=self.event_id, note=f"effect {self.effect}")[0]

    def transition(self, machine: str, entity_id: str, transition_id: str, *,
                   guard_inputs: Mapping[str, Any] | None = None, if_enabled: bool = False) -> bool:
        """Apply `transition_id` to another entity inside this transaction, with its own guards, couples and effects
        (the reference kernel's nested `fire`). The command keeps this one's actor and correlation; its guard inputs
        are `guard_inputs`; its events are caused by this effect's event. With `if_enabled` a transition that is not
        enabled (state or guard) is skipped and False is returned; otherwise it raises and the whole transaction
        aborts (fail closed). Nesting is bounded (MAX_NESTING)."""
        if self._e._nesting >= MAX_NESTING:
            raise Conflict(f"{self.effect}: nested transitions deeper than {MAX_NESTING}")
        tr = self._e.k2.transition(transition_id)
        if tr.machine != machine:
            raise Conflict(f"{transition_id} is a {tr.machine} transition, not {machine}")
        cur = self._u.projections.get(machine, entity_id)
        if cur is None:
            raise NotFound(f"no {machine} {entity_id}")
        cmd = Command(machine, entity_id, transition_id, cur.version, self.command.actor,
                      f"{self.event_id}:{transition_id}", cur.data.get("project_id") or self.command.project_id,
                      guard_inputs=freeze(dict(guard_inputs or {})), correlation_id=self.command.correlation_id)
        if if_enabled and (cur.state not in tr.from_states or self._e._failed_guards(self._u, cmd, machine, cur, tr)):
            return False
        self._e._nesting += 1
        try:
            self._e._run(self._u, cmd, causation=self.event_id)
        finally:
            self._e._nesting -= 1
        return True


def _no_patch(**_fields: Any) -> None:
    raise ValidationError("a context acting as another actor may not patch the entity")


EffectFn = Callable[[EffectContext], None]
MAX_NESTING = 8                       # effect -> transition -> effect ... (a fan-out is one level; bounded anyway)


def pair_consistent(machine: str, entity: Projection, partner_machine: str, partner: Projection | None) -> bool:
    """INV-01..06 for a task and its current run; other pairs carry no structural invariant here."""
    if {machine, partner_machine} != {"task", "execution_run"}:
        return True
    task, run = (entity, partner) if machine == "task" else (partner, entity)
    if task is None:
        return True
    rs = run.state if run is not None else None
    ts = task.state
    if ts in TASK_RUN:
        return rs in TASK_RUN[ts]
    idle = rs is None or rs in RUN_TERMINAL or rs == "SUSPENDED"
    if ts in ("PENDING", "BLOCKED", "READY", "SUCCEEDED", "FAILED_RETRYABLE"):
        return idle
    if ts == "FAILED_TERMINAL":
        return idle or rs == "CANCELLING"
    if ts in ("CANCELLED", "INVALIDATED"):
        return rs is None or rs in RUN_TERMINAL or rs == "CANCELLING"
    return True


def _split(call: str) -> tuple[str, str | None]:
    name = base_name(call)
    arg = call[len(name):].strip()
    return name, (arg[1:-1].strip() or None) if arg.startswith("(") and arg.endswith(")") else None


class TransitionEngine:
    def __init__(self, store: StateStore, *, guards: Mapping[str, GuardFn], effects: Mapping[str, EffectFn],
                 model: K2Model | None = None, partner_fields: Mapping[tuple[str, str], str] | None = None,
                 partner_resolvers: Mapping[tuple[str, str], Callable[[ReadView, Projection], str | None]] | None = None,
                 enabled_phase: int = RUNTIME_PHASE, entity_overlays: Mapping[str, Overlay] | None = None,
                 deployed_phase: int | None = None):
        self.store, self.k2 = store, model or k2()
        # checkpoint 24 (FR-DT-01): every core-entity write is validated against its K5 schema before its event is
        # appended (asmh.core.entities). `entity_overlays`: owner-approved schema overlays by entity type (CR-0012)
        self.entity_overlays: dict[str, Overlay] = dict(entity_overlays or {})
        # FR-DT-01: K5 fields a transition's after-state must record that only the owner of a fact knows, by K2
        # transition id: fn(view, command, current projection, after-state data) -> keys to set (this transition's fact).
        # The control plane registers the requirement's approver at Q02 (B: the current SPEC approval's approver) and
        # Q06 (C: the derivation's approver). None registered: nothing is added and the K5 check decides.
        self.state_recorders: dict[str, Callable[[ReadView, Command, Projection, Mapping[str, Any]],
                                                 Mapping[str, Any] | None]] = {}
        # phase 7 (P7-IR06): whether the trusted directory gives this person the platform grant. The control plane sets it; nobody has it else
        self.platform_person: Callable[[Any], bool] = lambda who: False
        self.enabled_phase = enabled_phase          # later phases only in contract tests (asmh.core.enablement)
        # the phase the control plane is deployed at: its rules decide how a committed design is read (is_tested_command) and what an
        # agent is told. A plane of phase 1 can run on code that already has phase 2
        self.deployed_phase = enabled_phase if deployed_phase is None else deployed_phase
        self.guards, self.effects = dict(guards), dict(effects)
        self.partner_fields = dict(PARTNER_FIELDS if partner_fields is None else partner_fields)
        self.partner_resolvers = {("project", "release"): promoting_release, **dict(partner_resolvers or {})}
        self._nesting = 0
        # checkpoint 24 (FR-GT-05): observers run inside EVERY put_record transaction after the record (and the
        # caller's `then`) is written, each with an EffectContext on the record (same rules as `then`: it may fire
        # transitions and put entities, never patch the record). The control plane registers the approval re-check:
        # a live approval or waiver whose subject is the record just versioned is offered A04 / W05 there.
        self.record_observers: list[EffectFn] = []
        unknown = set(self.effects) - set(self.k2.effect_registry)
        if unknown:
            raise ValidationError(f"effect handlers for effects not in the K2 effect registry: {sorted(unknown)}")
        outboxed = {e for e in self.effects if self.k2.effect_registry[e].get("timing") != "in_txn"}
        if outboxed:
            raise ValidationError(f"outbox effects cannot run in the transaction (INV-10): {sorted(outboxed)}")

    # ------------------------------------------------------------------------------------------- entities
    # FR-DT-01: a core-entity write refused by its K5 schema commits nothing and is logged (request.rejected, in its
    # own transaction after the rollback), on every write path: create, create_many, put_record, record_data, and
    # transition (whose effects' writes are refused with the transition)
    def _logged(self, fn: Callable[[], Any], *, actor: Mapping[str, str], project_id: str, what: str, key: str
                ) -> Any:
        try:
            return fn()
        except EntitySchemaViolation as exc:
            ext = exc.extensions
            self._record_rejection(Command(str(ext.get("entity_type", "")), str(ext.get("entity_id", "")), what, 0,
                                           actor, key, project_id), exc)
            raise

    def create(self, machine: str, entity_id: str, *, project_id: str, actor: Mapping[str, str],
               idempotency_key: str, data: Mapping[str, Any] | None = None) -> TransitionResult:
        """Create an entity in the initial state of its machine (version 1)."""
        return self._logged(lambda: self._create(machine, entity_id, project_id=project_id, actor=actor,
                                                 idempotency_key=idempotency_key, data=data),
                            actor=actor, project_id=project_id, what="create", key=idempotency_key)

    def _create(self, machine: str, entity_id: str, *, project_id: str, actor: Mapping[str, str],
                idempotency_key: str, data: Mapping[str, Any] | None = None) -> TransitionResult:
        m = self.k2.machine(machine)
        req = record_digest({"create": machine, "entity": entity_id, "project": project_id, "data": thaw(data or {})})
        key = f"{entity_id}:{idempotency_key}"
        with self.store.transaction() as u:
            prior = u.idempotency.get(IDEMPOTENCY_SCOPE, key)
            if prior is not None:
                return self._replay(prior, req)
            if u.projections.get(machine, entity_id) is not None:
                raise Conflict(f"{machine} {entity_id} already exists")
            cmd = Command(machine, entity_id, "", 0, actor, idempotency_key, project_id)
            data = {**thaw(data or {}), "project_id": project_id}       # every entity records its project
            p, ev_id = self._write_entity(u, cmd, machine, entity_id, m.initial, data, 0, causation_id=None,
                                          note="created", idempotency_key=idempotency_key)
            resp = {"events": [ev_id], "state": p.state, "version": p.version}
            u.idempotency.put(IDEMPOTENCY_SCOPE, key, req, resp)
        return TransitionResult(False, freeze(resp))

    def create_many(self, items: list[tuple[str, str, Mapping[str, Any]]], *, project_id: str,
                    actor: Mapping[str, str], idempotency_key: str, scope_id: str,
                    request_digest: str | None = None, check: Callable[[Any], None] | None = None,
                    patches: Callable[[Any], list[tuple[str, str, Mapping[str, Any]]]] | None = None) -> TransitionResult:
        return self._logged(lambda: self._create_many(items, project_id=project_id, actor=actor,
                                                      idempotency_key=idempotency_key, scope_id=scope_id,
                                                      request_digest=request_digest, check=check, patches=patches),
                            actor=actor, project_id=project_id, what="create_many", key=idempotency_key)

    def _create_many(self, items: list[tuple[str, str, Mapping[str, Any]]], *, project_id: str,
                     actor: Mapping[str, str], idempotency_key: str, scope_id: str,
                     request_digest: str | None = None, check: Callable[[Any], None] | None = None,
                     patches: Callable[[Any], list[tuple[str, str, Mapping[str, Any]]]] | None = None) -> TransitionResult:
        """Create several entities (machine, id, data) in their initial states in ONE transaction: all or none
        (an accepted proposal that commits a task graph). Idempotent on (scope_id, idempotency_key).

        `request_digest`: the digest of the caller's REQUEST the key is bound to (default: of the items), for a
        caller whose items carry ids minted per attempt (FR-SM-09: the same request replays, checkpoint 22 Fcore-04).
        `check(unit_of_work)`: runs in the committing transaction before anything is written and raises to refuse
        (FR-CP-15: the lease and fencing check in the same step as the commit, Fcore-05).
        `patches(unit_of_work)`: what the same commit changes on entities that exist, as (machine, id, patch) without a change of their
        state (FR-01-7: the cancel request of the tasks that the new ones replace); it may raise to refuse everything."""
        req = request_digest or record_digest({"create_many": [[m, e, thaw(d)] for m, e, d in items],
                                               "project": project_id})
        key = f"{scope_id}:{idempotency_key}"
        with self.store.transaction() as u:
            prior = u.idempotency.get(IDEMPOTENCY_SCOPE, key)
            if prior is not None:
                return self._replay(prior, req)
            if check is not None:
                check(u)
            events = []
            for machine, entity_id, data in items:
                m = self.k2.machine(machine)
                if u.projections.get(machine, entity_id) is not None:
                    raise Conflict(f"{machine} {entity_id} already exists")
                cmd = Command(machine, entity_id, "", 0, actor, idempotency_key, project_id)
                events.append(self._write_entity(u, cmd, machine, entity_id, m.initial,
                                                 {**thaw(data), "project_id": project_id}, 0, causation_id=None,
                                                 note="created", idempotency_key=f"{key}:{entity_id}")[1])
            for machine, entity_id, patch in patches(u) if patches is not None else ():
                cur = u.projections.get(machine, entity_id)
                cmd = Command(machine, entity_id, "", cur.version, actor, idempotency_key, project_id)
                events.append(self._write_entity(u, cmd, machine, entity_id, cur.state, {**thaw(cur.data), **thaw(patch)}, cur.version,
                                                 causation_id=None, note="changed with what was created", idempotency_key=f"{key}:{entity_id}")[1])
            resp = {"events": events, "entities": [e for _, e, _ in items]}
            u.idempotency.put(IDEMPOTENCY_SCOPE, key, req, resp)
        return TransitionResult(False, freeze(resp))

    def put_record(self, record_type: str, record_id: str, data: Mapping[str, Any], *, project_id: str,
                   actor: Mapping[str, str], idempotency_key: str, expected_version: int = 0,
                   then: EffectFn | None = None) -> Projection:
        return self._logged(lambda: self._put_record(record_type, record_id, data, project_id=project_id, actor=actor,
                                                     idempotency_key=idempotency_key,
                                                     expected_version=expected_version, then=then),
                            actor=actor, project_id=project_id, what=f"put_record:{record_type}", key=idempotency_key)

    def _put_record(self, record_type: str, record_id: str, data: Mapping[str, Any], *, project_id: str,
                    actor: Mapping[str, str], idempotency_key: str, expected_version: int = 0,
                    then: EffectFn | None = None) -> Projection:
        """A controller-owned record with no K2 lifecycle (merge requests, integration records, ...): one
        hash-chained event carrying the full after-state and a versioned projection under entity_type
        `record:<record_type>` in state RECORDED. Optimistic concurrency on `expected_version` (0 creates);
        idempotent per (record_id, key); rebuilt by `rebuild` like any projection; `refusal` still applies.
        `then` runs in the SAME transaction after the record event (an EffectContext on the record, effect name
        `record.<record_type>`; it may put entities and fire transitions but not patch the record): a new version of a
        dependency and its invalidation fan-out commit together (FR-GT-05)."""
        if not isinstance(record_type, str) or not record_type.replace("_", "").isalnum() or not record_type.islower():
            raise ValidationError("record_type is a lower-case identifier")
        if self.k2.machines and record_type in self.k2.machines:
            raise ValidationError(f"{record_type} has a K2 machine: use create/transition, not put_record")
        etype = f"record:{record_type}"
        req = record_digest({"put_record": etype, "id": record_id, "project": project_id, "data": thaw(data),
                             "expected_version": expected_version})
        key = f"{etype}:{record_id}:{idempotency_key}"
        with self.store.transaction() as u:
            prior = u.idempotency.get(IDEMPOTENCY_SCOPE, key)
            if prior is not None:
                self._replay(prior, req)
                return u.projections.get(etype, record_id)
            cmd = Command(etype, record_id, "", expected_version, actor, idempotency_key, project_id)
            p, ev_id = self._write_entity(u, cmd, etype, record_id, "RECORDED", {**thaw(data), "project_id": project_id},
                                          expected_version, causation_id=None, note="record put",
                                          idempotency_key=idempotency_key)
            for fn in ([then] if then is not None else []) + list(self.record_observers):
                ctx = EffectContext(self, u, cmd, etype, record_id, ev_id, f"record.{record_type}", None)
                fn(ctx)
                if ctx._patch:
                    raise ValidationError("a record's `then` may not patch the record (put a new version instead)")
                p = u.projections.get(etype, record_id)
            u.idempotency.put(IDEMPOTENCY_SCOPE, key, req, {"events": [ev_id], "state": p.state, "version": p.version})
            return p

    def put_record_in(self, u: Any, record_type: str, record_id: str, data: Mapping[str, Any], *, project_id: str,
                      actor: Mapping[str, str], causation_id: str | None = None,
                      note: str = "record put") -> Projection:
        """Checkpoint 27 (CP26-03): the FIRST version of a controller-owned record written in the caller's open unit of
        work `u` (one hash-chained event with the full after-state and the projection, exactly as `put_record` writes
        version 1), so that it commits together with whatever else that transaction writes, or not at all (the run
        admission barrier's stop record with the DENY that reached the run's limit). Write-once: Conflict when the
        record exists. No idempotency record and no record observers (nothing binds these records)."""
        if not isinstance(record_type, str) or not record_type.replace("_", "").isalnum() or not record_type.islower():
            raise ValidationError("record_type is a lower-case identifier")
        if self.k2.machines and record_type in self.k2.machines:
            raise ValidationError(f"{record_type} has a K2 machine: use create/transition, not put_record")
        etype = f"record:{record_type}"
        if u.projections.get(etype, record_id) is not None or u.events.of_subject(etype, record_id):
            raise Conflict(f"{etype} {record_id} already exists (write-once)")
        cmd = Command(etype, record_id, "", 0, actor, "", project_id)
        return self._write_entity(u, cmd, etype, record_id, "RECORDED", {**thaw(data), "project_id": project_id}, 0,
                                  causation_id=causation_id, note=note)[0]

    def record_data(self, machine: str, entity_id: str, patch: Mapping[str, Any], *, expected_version: int,
                    project_id: str, actor: Mapping[str, str], note: str,
                    check: Callable[[Projection], Mapping[str, Any] | None] | None = None) -> Projection:
        return self._logged(lambda: self._record_data(machine, entity_id, patch, expected_version=expected_version,
                                                      project_id=project_id, actor=actor, note=note, check=check),
                            actor=actor, project_id=project_id, what=f"record_data:{note}",
                            key=f"record_data:{entity_id}:{expected_version}")

    def _record_data(self, machine: str, entity_id: str, patch: Mapping[str, Any], *, expected_version: int,
                     project_id: str, actor: Mapping[str, str], note: str,
                     check: Callable[[Projection], Mapping[str, Any] | None] | None = None) -> Projection:
        """Controller-owned data change without a state change (receipts, links); recorded as an event. `check(cur)`
        runs in the committing transaction on the entity as it is there: it raises to refuse, and what it returns is
        added to the patch (a value that must be computed at commit time, e.g. a renewed lease expiry, Fcore-05)."""
        with self.store.transaction() as u:
            cur = u.projections.get(machine, entity_id)
            if cur is None:
                raise NotFound(f"no {machine} {entity_id}")
            if check is not None:
                patch = {**thaw(patch), **thaw(check(cur) or {})}
            cmd = Command(machine, entity_id, "", expected_version, actor, "", project_id)
            return self._write_entity(u, cmd, machine, entity_id, cur.state, {**thaw(cur.data), **thaw(patch)},
                                      expected_version, causation_id=None, note=note)[0]

    def _of_the_organisation(self, u, cmd: Command, project_id: Any, entity_type: str, entity_id: str) -> None:
        """NFR-MT-03 (phase 7): whatever a person writes in a project of an organisation, they are one of its people, whichever service asks
        and whatever role it found. Of a project of no organisation nothing is asked. What the plane itself does is not a person's act."""
        if isinstance(cmd.actor, Mapping) and cmd.actor.get("kind") == "human" \
                and (why := quotas.stranger(ReadView(u), project_id, cmd.actor.get("id"), platform=lambda: self.platform_person(cmd.actor.get("id")))):
            raise PolicyDenied(why, entity_type=entity_type, entity_id=entity_id)

    def _still_theirs(self, u, entity_type: str, entity_id: str) -> None:
        """P7-IR07: the service asked who the person is before this transaction. Here, where nothing else can write, it must still be so."""
        if why := quotas.lost(ReadView(u)):
            raise PolicyDenied(why, entity_type=entity_type, entity_id=entity_id)

    def _write_entity(self, u, cmd: Command, entity_type: str, entity_id: str, state: str, data: Mapping[str, Any],
                      expected_version: int, *, causation_id: str | None, note: str,
                      idempotency_key: str | None = None) -> tuple[Projection, str]:
        self._still_theirs(u, entity_type, entity_id)
        cur = u.projections.get(entity_type, entity_id)
        self._of_the_organisation(u, cmd, cmd.project_id if cur is None else cur.data.get("project_id") or cmd.project_id, entity_type, entity_id)
        before = cur.data if cur is not None else None      # cold review D1: what the write adds is what is checked
        why = refusal(entity_type, state, data, cur.state if cur else None, self.enabled_phase, previous=before,
                      entity_id=entity_id) or \
            data_refusal(entity_type, data, cur.state if cur else None, self.enabled_phase, actor=cmd.actor,
                         previous=before, entity_id=entity_id) or \
            evaluation_refusal(entity_type, None if cur is None else cur.data, data, cmd.actor)
        if why:
            raise PolicyDenied(why, entity_type=entity_type, entity_id=entity_id)
        have = cur.version if cur else 0
        if have != expected_version:
            raise Conflict("stale entity version", entity_type=entity_type, entity_id=entity_id,
                           expected_version=expected_version, actual_version=have)
        data = thaw(data)
        if cur is None and is_core_entity(entity_type) and not entity_type.startswith("record:"):
            data = self._attributed(entity_type, data, cmd.actor, cmd.project_id)
        after = {"entity_type": entity_type, "entity_id": entity_id, "state": state, "version": have + 1,
                 "data": data}
        check_write(entity_type, entity_id, state, have + 1, after["data"], overlays=self.entity_overlays)
        ev = u.events.append(EventDraft(cmd.project_id, CREATED_TYPE, entity_type, entity_id, cmd.actor,
                                        {"projection": after, "note": note}, subject_version=have + 1,
                                        causation_id=causation_id, correlation_id=cmd.correlation_id,
                                        idempotency_key=idempotency_key))
        return u.projections.put(projection(entity_type, entity_id, state, have + 1, after["data"], ev.seq),
                                 expected_version=have), ev.id

    def _attributed(self, entity_type: str, data: dict[str, Any], actor: Mapping[str, str], project_id: str
                    ) -> dict[str, Any]:
        """FR-DT-01 / K5: the controller-owned attribution of a NEW core entity (version 1), recorded by the engine
        that commits it: its project (`project_id`, as `create` always recorded), `created_by` (the committing
        command's principal), `created_at` (the store's clock) and
        `data_class` (the plane's data-class policy when composed, else the entity type's K5 default). A value the
        writer recorded is kept (and validated); nothing an agent proposed is rewritten."""
        out = dict(data)
        if "project_id" not in out and project_id:
            out["project_id"] = project_id
        if "created_by" not in out and isinstance(actor, Mapping):
            out["created_by"] = {k: actor[k] for k in ("id", "kind") if k in actor}
        if "created_at" not in out:
            out["created_at"] = utc_timestamp(self.store._clock())
        if "data_class" not in out:
            tag = self.store._classify(entity_type, out) if self.store.write_classifier is not None else None
            out["data_class"] = tag or DEFAULT_DATA_CLASS[entity_type]
        return out

    # ------------------------------------------------------------------------------------------ transition
    def check(self, cmd: Command) -> list[str]:
        """Dry run of the primary transition's structural checks and guards, without writing anything (no
        rejection is logged). Couplings and effects are only checked by `transition`. Empty list = enabled."""
        t = self.k2.transition(cmd.transition_id)
        with self.store.read() as u:
            cur = u.projections.get(cmd.machine, cmd.subject_id)
            if t.machine != cmd.machine or cur is None:
                return [f"no {cmd.machine} {cmd.subject_id} for {cmd.transition_id}"]
            if cur.state not in t.from_states:
                return [f"{cmd.transition_id} is not enabled from {cur.state}"]
            return self._failed_guards(u, cmd, cmd.machine, cur, t)

    @staticmethod
    def _current_lease_token(u, machine: str, cur):
        """LLD C02.2 `leases.current(cmd.subject).token`: the lease belongs to the task. A task carries its own
        `lease_token`; any other subject (an execution run) is fenced by the CURRENT lease of the task it names in
        `task_id`, so a run of a superseded lease cannot move. No task, no token: refused (fail closed)."""
        if machine == "task":
            return cur.data.get("lease_token")
        task_id = cur.data.get("task_id")
        task = u.projections.get("task", task_id) if isinstance(task_id, str) else None
        return None if task is None else task.data.get("lease_token")

    def transition(self, cmd: Command) -> TransitionResult:
        try:
            return self._transition(cmd)
        except (Conflict, PreconditionFailed, NotFound, PolicyDenied, EntitySchemaViolation) as exc:
            self._record_rejection(cmd, exc)
            raise

    def _replay(self, prior, request_digest: str) -> TransitionResult:
        if prior.request_digest != request_digest:
            raise Conflict("idempotency key already used for a different request")
        return TransitionResult(True, prior.response)

    def _transition(self, cmd: Command) -> TransitionResult:
        if not cmd.idempotency_key:
            raise ValidationError("every command carries an idempotency key (FR-SM-09)")
        t = self.k2.transition(cmd.transition_id)
        if t.machine != cmd.machine:
            raise Conflict(f"{cmd.transition_id} is a {t.machine} transition, not {cmd.machine}")
        key = f"{cmd.subject_id}:{cmd.idempotency_key}"
        req = cmd.request_digest()
        with self.store.transaction() as u:
            prior = u.idempotency.get(IDEMPOTENCY_SCOPE, key)
            if prior is not None:
                return self._replay(prior, req)
            resp = self._run(u, cmd)
            u.idempotency.put(IDEMPOTENCY_SCOPE, key, req, resp)
        return TransitionResult(False, freeze(resp))

    def _run(self, u, cmd: Command, *, causation: str | None = None) -> dict[str, Any]:
        """Plan and apply `cmd` and its couples inside the open unit of work `u` (see the module docstring).
        `causation` is set for a transition fired by an effect: its events are caused by that effect's event.

        Checkpoint 28 cold review D1: a K2 transition that STOPS or cleans up work (STOP_TRANSITIONS: suspension,
        failure, expiry, cancellation, ...) runs in the data rule's stop scope, so that while the governance phase
        profile is unusable the audit record it must create (its escalation approval, EVIDENCE_AUDIT) still commits
        with it (asmh.core.data_admission.stop_scope); nothing else is relaxed."""
        if cmd.transition_id in STOP_TRANSITIONS:
            with stop_scope(cmd.transition_id):
                return self._run_planned(u, cmd, causation=causation)
        return self._run_planned(u, cmd, causation=causation)

    def _run_planned(self, u, cmd: Command, *, causation: str | None = None) -> dict[str, Any]:
        events: list[str] = []
        queue: list[tuple[str, str, str, bool]] = [(cmd.machine, cmd.subject_id, cmd.transition_id, True)]
        touched = {(cmd.machine, cmd.subject_id)}
        primary_event: str | None = causation
        while queue:
            machine, eid, tid, primary = queue.pop(0)
            tr = self.k2.transition(tid)
            why = start_refusal(tid)               # cold review D1: no lease, start or resume without a usable profile
            if why:
                raise PolicyDenied(why, entity_type=machine, entity_id=eid, transition_id=tid)
            cur = u.projections.get(machine, eid)
            if cur is None:
                raise NotFound(f"no {machine} {eid}")
            self._of_the_organisation(u, cmd, cur.data.get("project_id") or cmd.project_id, machine, eid)
            if cur.state not in tr.from_states:
                raise Conflict(f"transition {tid} is not enabled from {machine}.{cur.state}", machine=machine,
                               state=cur.state, transition_id=tid)
            if primary and cur.version != cmd.expected_version:
                raise Conflict("stale version", expected_version=cmd.expected_version, actual_version=cur.version)
            failed = self._failed_guards(u, cmd, machine, cur, tr)
            if failed:
                raise PreconditionFailed(f"{tid}: guard failed", transition_id=tid, failed=failed)
            if primary and cmd.fencing_token is not None:
                token = self._current_lease_token(u, machine, cur)
                if token is None or isinstance(cmd.fencing_token, bool) or token != cmd.fencing_token:
                    raise Conflict("stale fencing token", transition_id=tid)
            partners = {}
            for c in tr.couples:
                pm = self.k2.transition(c).machine
                partners.setdefault(pm, []).append(c)
            partner_ids = {pm: self._partner(u, machine, cur, pm) for pm in partners}
            _, ev_id = self._apply(u, cmd, machine, cur, tr, causation=primary_event)
            events.append(ev_id)
            if primary and causation is None:
                primary_event = ev_id
            for pm, cands in partners.items():
                pid = partner_ids[pm]
                if pid is None or (pm, pid) in touched:
                    continue
                pe = u.projections.get(pm, pid)
                if pe is None:
                    continue
                match = [c for c in cands if pe.state in self.k2.transition(c).from_states]
                # K2 partner triggers (S1.2.9): a partner whose trigger names this transition ("task.T10") is the
                # one this primary drives; one triggered by its own event (R14 lease.expired, R13 runtime.error)
                # couples only when IT is the primary. Stable: K2 order decides among equals.
                named = f"{machine}.{tid}"
                match.sort(key=lambda c: named not in (a.strip() for a in self.k2.transition(c).trigger.split("|")))
                ok = [c for c in match if not self._failed_guards(u, cmd, pm, pe, self.k2.transition(c))]
                if ok:
                    queue.append((pm, pid, ok[0], False))
                    touched.add((pm, pid))
                elif not self._pair_ok_now(u, machine, cur.entity_id, pm):
                    raise PreconditionFailed(
                        f"{tid} leaves {pm} {pid} in {pe.state}, which violates INV-01..06, and no coupled "
                        f"transition applies" + (f" (guards of {match} fail)" if match else ""),
                        transition_id=tid, coupled=list(cands))
        primary_after = u.projections.get(cmd.machine, cmd.subject_id)
        return {"events": events, "state": primary_after.state, "version": primary_after.version}

    def _failed_guards(self, u, cmd: Command, machine: str, entity: Projection, tr: Transition) -> list[str]:
        if isinstance(cmd.actor, Mapping) and cmd.actor.get("kind") == "human":
            with quotas.acting(cmd.actor.get("id"), quotas.withheld_roles(
                    ReadView(u), entity.data.get("project_id") or cmd.project_id, cmd.actor.get("id"))):
                return self._guards_that_fail(u, cmd, machine, entity, tr)
        return self._guards_that_fail(u, cmd, machine, entity, tr)

    def _guards_that_fail(self, u, cmd: Command, machine: str, entity: Projection, tr: Transition) -> list[str]:
        failed = []
        view = ReadView(u)
        for call in tr.pre:
            name, arg = _split(call)
            fn = self.guards.get(name)
            if fn is None:
                failed.append(f"{call}: no implementation registered (fail closed)")
                continue
            try:
                res = fn(GuardContext(view, cmd, machine, entity, tr, arg))
            except AsmhError as exc:
                failed.append(f"{call}: {exc.detail}")
                continue
            ok, why = (res, "") if isinstance(res, bool) else (res[0], str(res[1]))
            if ok is not True:
                failed.append(f"{call}: {why or 'false'}")
        return failed

    def _pair_ok_now(self, u, machine: str, entity_id: str, pm: str) -> bool:
        """INV-01..06 against the partner the entity links to NOW (after this transition's effects, which may
        have created a new run), as the reference kernel's task_run_ok does."""
        now = u.projections.get(machine, entity_id)
        pid = self._partner(u, machine, now, pm)
        return pair_consistent(machine, now, pm, u.projections.get(pm, pid) if pid else None)

    def _partner(self, u, machine: str, entity: Projection, pm: str) -> str | None:
        resolver = self.partner_resolvers.get((machine, pm))
        if resolver is not None:
            return resolver(ReadView(u), entity)
        f = self.partner_fields.get((machine, pm))
        value = entity.data.get(f) if f else None
        return value if isinstance(value, str) else None

    def _apply(self, u, cmd: Command, machine: str, cur: Projection, tr: Transition, causation: str | None
               ) -> tuple[Projection, str]:
        self._still_theirs(u, machine, cur.entity_id)
        data = thaw(cur.data)
        written: set[str] = set()       # checkpoint 30: the fields THIS transition's machinery writes (data rule scope)
        if cmd.data_patch and machine == cmd.machine and cur.entity_id == cmd.subject_id \
                and tr.id == cmd.transition_id:
            # CP21-01: the primary transition's controller-owned data (a decision's attribution) is part of THIS
            # after-state and event: the transition and what it records commit together or not at all
            clash = sorted(k for k, v in thaw(cmd.data_patch).items() if k in data and data[k] != v)
            if clash:
                raise ValidationError(f"{tr.id}: the transition's data patch would rewrite recorded {clash}",
                                      transition_id=tr.id)
            data.update(thaw(cmd.data_patch))
            written |= set(thaw(cmd.data_patch))
        step = dict(data) if machine == "task" and tr.id == "T07" else None
        if machine == "task" and tr.id == "T07":
            data["suspended_from"] = cur.state
            # the suspension's reason (K5 suspension_reason, required of a SUSPENDED task) is named by the primary
            # command: T07 itself, or the run's R05 that couples it (FR-DT-01)
            reason = (cmd.payload or {}).get("reason") if cmd.transition_id in ("T07", "R05") else None
            data.pop("suspension_reason", None)        # S1.16.1: what resolves the suspension (T11/T22) is by reason
            data.pop("suspension_need", None)          # a budget suspension: the refused reservation (run 13)
            if isinstance(reason, str) and reason:
                data["suspension_reason"] = reason
                need = (cmd.payload or {}).get("need")
                if isinstance(need, Mapping) and need:
                    data["suspension_need"] = dict(need)
                con = (cmd.payload or {}).get("consultation")
                if reason == "CONSULTATION" and isinstance(con, Mapping) and isinstance(con.get("id"), str):
                    # cp22 F-runtime-04: the blocking consultation is recorded by the suspension itself (one event),
                    # so no crash after T07 can leave a task suspended for a question nobody can see
                    cons = dict(data.get("consultations") or {})
                    if cons.get(con["id"], con) != con:
                        raise ValidationError(f"T07: consultation {con['id']} is already recorded differently",
                                              transition_id=tr.id)
                    cons[con["id"]] = thaw(con)
                    data["consultations"] = cons
        if step is not None:
            written |= changed_fields(step, data) or set()     # the suspension fields T07 wrote or cleared
        if any(_split(call)[0] == "escalation.create" for call in tr.effects):
            # Mid-phase review A03: every escalation of an entity gets its own generation, stamped BEFORE the
            # escalation.create effect runs, so the approval it creates binds to this escalation and to no earlier
            # or later one (the subject's binds provider includes it).
            prev = data.get("escalation") if isinstance(data.get("escalation"), Mapping) else {}
            data["escalation"] = {"generation": int(prev.get("generation", 0)) + 1, "transition": tr.id,
                                  "from": cur.state}
            written.add("escalation")
        recorder = self.state_recorders.get(tr.id)
        if recorder is not None:
            # what the recorder answers is the fact of THIS transition (e.g. the approver of this approval of the
            # current version): it replaces what an earlier transition recorded (a re-approval after a change)
            recorded = thaw(recorder(ReadView(u), cmd, cur, data) or {})
            data.update(recorded)
            written |= set(recorded)
        # checkpoint 29 cold review P2-2: this K2 transition's own write of its entity (the data rule's transition
        # scope: a K2 lifecycle record is rewritten by its machine's transition while the phase profile is unusable,
        # adding no class; the engine's check and the store's own check of the appended event). Checkpoint 30
        # (CP26-02): the scope names exactly this entity and the fields written above, nothing else
        with transition_scope(machine, cur.entity_id, written):
            why = refusal(machine, tr.to, data, cur.state, self.enabled_phase, previous=cur.data,
                          entity_id=cur.entity_id) or \
                evaluation_refusal(machine, cur.data, data, cmd.actor)
            if why:
                raise PolicyDenied(why, entity_type=machine, entity_id=cur.entity_id, transition_id=tr.id)
            after = {"entity_type": machine, "entity_id": cur.entity_id, "state": tr.to, "version": cur.version + 1,
                     "data": data}
            check_write(machine, cur.entity_id, tr.to, cur.version + 1, data, overlays=self.entity_overlays)
            payload = {"projection": after, "from": cur.state, "to": tr.to, "trigger": tr.trigger,
                       "command": {"transition_id": cmd.transition_id, "subject_id": cmd.subject_id,
                                   "payload": thaw(cmd.payload)}}
            ev = u.events.append(EventDraft(cmd.project_id, EVENT_TYPE[machine], machine, cur.entity_id, cmd.actor,
                                            payload, subject_version=cur.version + 1, causation_id=causation,
                                            correlation_id=cmd.correlation_id,
                                            idempotency_key=cmd.idempotency_key if causation is None else None,
                                            fencing_token=cmd.fencing_token if causation is None else None,
                                            transition_id=tr.id))
        p = u.projections.put(projection(machine, cur.entity_id, tr.to, cur.version + 1, data, ev.seq),
                              expected_version=cur.version)
        for call in tr.effects:
            name, arg = _split(call)
            reg = self.k2.effect_registry.get(name)
            if reg is None:
                raise Conflict(f"{tr.id}: effect {name} is not in the K2 effect registry")
            if reg.get("timing") == "in_txn":
                fn = self.effects.get(name)
                if fn is None:
                    raise Unavailable(f"{tr.id}: in-transaction effect {name} has no registered owner "
                                      f"({reg.get('owner')}); refusing to commit without it", effect=name)
                ctx = EffectContext(self, u, cmd, machine, cur.entity_id, ev.id, name, arg)
                fn(ctx)
                if ctx._patch:
                    now = u.projections.get(machine, cur.entity_id)
                    # checkpoint 30: the K2 effect's own patch of the transitioned entity (exactly its fields)
                    with transition_scope(machine, cur.entity_id, set(ctx._patch)):
                        p = self._write_entity(u, cmd, machine, cur.entity_id, now.state,
                                               {**thaw(now.data), **thaw(ctx._patch)}, now.version,
                                               causation_id=ev.id, note=f"effect {name}")[0]
            else:
                u.outbox.add(ev.id, call, {"machine": machine, "entity_id": cur.entity_id, "transition_id": tr.id,
                                           "arg": arg})
        return p, ev.id

    def _record_rejection(self, cmd: Command, exc: AsmhError) -> None:
        if self.store.read_only or not is_id(cmd.subject_id) or not is_id(cmd.project_id):
            return
        try:
            with self.store.transaction() as u:
                u.events.append(EventDraft(cmd.project_id, REJECTED_TYPE, cmd.machine, cmd.subject_id, cmd.actor,
                                           {"transition_id": cmd.transition_id, "status": exc.status,
                                            "reason": exc.detail, "idempotency_key": cmd.idempotency_key,
                                            "expected_version": cmd.expected_version,
                                            "details": _jsonable(exc.extensions)},
                                           correlation_id=cmd.correlation_id))
        except AsmhError:
            pass


def _jsonable(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    if value is None or isinstance(value, (str, int, bool)):
        return value
    if isinstance(value, float):
        return value if value == value and abs(value) != float("inf") else str(value)
    return str(value)


# ------------------------------------------------------------------------------------------- rebuild, recovery

def _latest_after_states(store: StateStore, events: Any) -> dict[tuple[str, str], tuple[int, Mapping[str, Any]]]:
    """(entity type, id) -> (seq, after-state) of the last event of each entity whose content is readable. Withheld content (a
    revoked or shredded project's, cp23 B1; expired, SEC-01) is skipped, and so is an entity whose last version is withheld: an
    older version of it that is still readable is not its state."""
    latest: dict[tuple[str, str], tuple[int, Mapping[str, Any]]] = {}
    for ev in events:
        if not store.event_readable(ev):
            subject = ev.envelope["subject"]
            latest.pop((subject["type"], subject["id"]), None)
            continue
        after = ev.payload.get("projection")
        if after is not None:
            latest[(after["entity_type"], after["entity_id"])] = (ev.seq, after)
    return latest


def rebuild(store: StateStore) -> str:
    """LLD C02.3: truncate projections and replay every event carrying an after-state, in seq order (an entity's last after-state is
    all of its state). Returns the projections digest."""
    latest = _latest_after_states(store, store.iter_events())
    with store.transaction() as u:
        u.projections.clear()
        for seq, after in sorted(latest.values(), key=lambda x: x[0]):
            u.projections.put(projection(after["entity_type"], after["entity_id"], after["state"], after["version"],
                                         thaw(after["data"]), seq))
        return u.projections.digest()


@dataclass(frozen=True)
class RecoveryReport:
    chain_ok: bool
    read_only: bool
    stale_projections: int
    rebuilt: bool
    projections_digest: str | None
    reason: str | None = None                 # why the store is read-only (None: writable)
    ahead: tuple[str, ...] = ()               # projections the log does not explain (truncation / rewrite evidence)


@dataclass(frozen=True)
class ProjectionDivergence:
    """Live projections against the after-states of the log, from ONE read snapshot. `behind`: the log holds a later
    after-state (or the projection is missing): a rebuild repairs it. `ahead`: a live projection the log does not
    explain (no event carries it, or its seq/version is beyond the latest event that does). Events and projections
    commit in one transaction (LLD C02.2), so `ahead` never happens in operation: it is evidence that events were
    removed (tail truncation) or rewritten, and a rebuild would silently adopt the shortened history (checkpoint 22
    full review Fcore-01)."""
    behind: int
    ahead: tuple[str, ...]
    log_head: int


def projection_divergence(store: StateStore) -> ProjectionDivergence:
    with store.read() as u:
        events = u.events.since(0)
        live = {(p.entity_type, p.entity_id): p for p in u.projections.list()}
    head = max((ev.seq for ev in events), default=0)
    latest = _latest_after_states(store, events)
    behind = 0
    ahead: list[str] = []
    for k, (seq, after) in latest.items():
        p = live.get(k)
        if p is None or p.last_seq < seq or p.version < after["version"]:
            behind += 1
        elif p.last_seq > seq or p.version > after["version"]:
            ahead.append(f"{k[0]}/{k[1]}")
    ahead += [f"{k[0]}/{k[1]}" for k in live if k not in latest]
    return ProjectionDivergence(behind, tuple(sorted(ahead)), head)


AHEAD_OF_LOG = "projections ahead of the event log: events were truncated or rewritten (human restore required)"


def recover(store: StateStore, *, checkpoints=(), checkpoint_key: bytes | None = None) -> RecoveryReport:
    """LLD C02.7 steps 1-2: verify the chain (read-only on failure), then rebuild projections if any is behind the
    log. A projection AHEAD of the log (Fcore-01) is divergence, never staleness: the store enters read-only and
    nothing is rebuilt (a rebuild would delete committed state and report the chain as fine). Steps 3-7 (leases,
    outbox re-dispatch, intents) belong to the scheduler, dispatcher and executor."""
    report = store.verify_or_read_only(checkpoints=checkpoints, checkpoint_key=checkpoint_key)
    if not report.ok:
        return RecoveryReport(False, True, 0, False, None, reason=store.read_only_reason)
    d = projection_divergence(store)
    if d.ahead:
        store.enter_read_only(AHEAD_OF_LOG)
        return RecoveryReport(True, True, d.behind + len(d.ahead), False, None, reason=AHEAD_OF_LOG, ahead=d.ahead)
    if d.behind:
        return RecoveryReport(True, False, d.behind, True, rebuild(store))
    with store.read() as u:
        return RecoveryReport(True, False, 0, False, u.projections.digest())
