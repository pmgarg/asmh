"""State store behind a repository interface (S1.1.3; FR-CP-10) holding the event log (S1.1.1), projections, the
outbox and the idempotency index.

Callers depend only on `StateStore` and the repository protocols below. v1 ships two implementations with the same
behaviour, proved by one shared contract suite (tests/dev/test_state_store.py):

* `SqliteStateStore`: the v1 store. WAL mode, `synchronous=FULL`, one writer at a time (`BEGIN IMMEDIATE`), each
  read in its own WAL snapshot without waiting for other reads or the writer (checkpoint 28, NFR-PF-01), the
  event table append-only by database trigger, busy retries with jitter then `Unavailable` (503), disk full fails
  closed, and a broken chain at open puts the store in read-only mode (LLD C02.1, C02.7 step 1, C02.8).
* `InMemoryStateStore`: same semantics in memory (tests, simulations), with an undo log for rollback.

A later PostgreSQL/Temporal store (phase 7, S7.1.1) implements the same protocols; nothing above this module changes.

Writes happen only inside `with store.transaction() as uow:`. Leaving the block normally commits; any exception rolls
back every event, projection, outbox and idempotency change made in the block (all or nothing, LLD C02.2).
"""
from __future__ import annotations

import json
import os
import random
import re
import sqlite3
import threading
import time
import urllib.parse
from abc import ABC, abstractmethod
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any, Callable, Iterator, Mapping, Protocol

from asmh.core.eventlog import (ChainProblem, ChainReport, Event, EventDraft, _no_nonfinite, build_event, event_hash,
                                genesis_hash, is_sealed_payload, utc_timestamp, verify_chain)
from asmh.core.entities import EntityVersion
from asmh.core.frozen import FrozenDict, freeze, thaw
from asmh.core.interfaces import (Conflict, NotFound, PolicyDenied, Unavailable, ValidationError, canonical_json,
                                  new_id, record_digest)

MAX_OUTBOX_ATTEMPTS = 10          # LLD C02.8: after 10 attempts park and alert; never drop
BUSY_RETRIES = 5                  # LLD C02.8: SQLite busy -> retry with jitter up to 5 times, then 503

OUTBOX_PENDING, OUTBOX_DONE, OUTBOX_PARKED = "PENDING", "DONE", "PARKED"
OUTBOX_DISCARDED = "DISCARDED"   # checkpoint 23 Fcold-02: a PARKED row the owner's decision discarded (never performed)
PARKED_DISPOSITIONS = ("REQUEUE", "DISCARD")


class DuplicateEvent(Conflict):
    """`(subject_id, idempotency_key)` already has an event. `existing` is that event (FR-SM-09: the caller returns
    the original response instead of applying the command again)."""

    def __init__(self, existing: Event):
        super().__init__("duplicate idempotency key for subject", subject_id=existing.subject_id,
                         idempotency_key=existing.idempotency_key, event_id=existing.id)
        self.existing = existing


# ------------------------------------------------------------------------------------------------------- records

@dataclass(frozen=True)
class Projection:
    entity_type: str
    entity_id: str
    state: str
    version: int
    data: FrozenDict
    last_seq: int

    def as_dict(self) -> dict[str, Any]:
        return {"entity_type": self.entity_type, "entity_id": self.entity_id, "state": self.state,
                "version": self.version, "data": thaw(self.data), "last_seq": self.last_seq}


def projection(entity_type: str, entity_id: str, state: str, version: int, data: Mapping[str, Any] | None = None,
               last_seq: int = 0) -> Projection:
    if not entity_type or not entity_id or not state:
        raise ValidationError("projection needs entity_type, entity_id and state")
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        raise ValidationError("projection version must be a positive integer")
    data = dict(data or {})
    canonical_json(data)                       # JSON values only
    return Projection(entity_type, entity_id, state, version, freeze(data), int(last_seq))


@dataclass(frozen=True)
class OutboxItem:
    event_id: str
    effect: str
    args: FrozenDict
    args_digest: str
    attempts: int
    next_at: float
    state: str
    last_error: str | None
    order: int


@dataclass(frozen=True)
class IdempotencyRecord:
    scope: str
    key: str
    request_digest: str
    response: FrozenDict


# ------------------------------------------------------------------------------------------------- repositories

class EventRepository(Protocol):
    def append(self, draft: EventDraft) -> Event: ...
    def find(self, subject_id: str, idempotency_key: str) -> Event | None: ...
    def get(self, event_id: str) -> Event | None: ...
    def head(self, project_id: str) -> tuple[int, str] | None: ...
    def last_seq(self) -> int: ...
    def since(self, after_seq: int = 0, *, project_id: str | None = None, limit: int | None = None) -> list[Event]: ...
    def of_subject(self, subject_type: str, subject_id: str) -> list[Event]: ...


class ProjectionRepository(Protocol):
    def get(self, entity_type: str, entity_id: str) -> Projection | None: ...
    def put(self, p: Projection, *, expected_version: int | None = None) -> Projection: ...
    def list(self, entity_type: str | None = None) -> list[Projection]: ...
    def clear(self) -> None: ...
    def digest(self) -> str: ...


class OutboxRepository(Protocol):
    def add(self, event_id: str, effect: str, args: Mapping[str, Any] | None = None, *,
            next_at: float | None = None) -> OutboxItem: ...
    def get(self, event_id: str, effect: str) -> OutboxItem | None: ...
    def due(self, now: float, limit: int = 100) -> list[OutboxItem]: ...
    def mark_done(self, event_id: str, effect: str) -> OutboxItem: ...
    def record_failure(self, event_id: str, effect: str, error: str, retry_at: float) -> OutboxItem: ...
    def dispose_parked(self, event_id: str, effect: str, disposition: str, *, now: float, note: str) -> OutboxItem: ...
    def items(self, state: str | None = None) -> list[OutboxItem]: ...


class IdempotencyRepository(Protocol):
    def get(self, scope: str, key: str) -> IdempotencyRecord | None: ...
    # project_id: whose content the answer holds; required under per-project encryption unless id_only_scope(scope)
    def put(self, scope: str, key: str, request_digest: str, response: Mapping[str, Any], *,
            project_id: str | None = None) -> IdempotencyRecord: ...


class UnitOfWork(Protocol):
    events: EventRepository
    projections: ProjectionRepository
    outbox: OutboxRepository
    idempotency: IdempotencyRepository


def event_aad(project_id: str, event_id: str, seq: int, type_: str, subject_type: str, subject_id: str
              ) -> dict[str, Any]:
    """cp23 B1: the record identity a sealed event payload is bound to (its clear, hash-chained metadata)."""
    return {"store": "state", "kind": "event", "project": project_id, "id": event_id, "seq": seq, "type": type_,
            "subject": [subject_type, subject_id]}


def projection_aad(project_id: str, entity_type: str, entity_id: str, state: str, version: int, last_seq: int
                   ) -> dict[str, Any]:
    """cp23 B1: the record identity a sealed projection data field is bound to (an older ciphertext of the same entity
    carries another version and sequence number and does not open under the current row's)."""
    return {"store": "state", "kind": "projection", "project": project_id, "entity": [entity_type, entity_id],
            "state": state, "version": version, "last_seq": last_seq}


def reply_aad(project_id: str, scope: str, key: str, request_digest: str) -> dict[str, Any]:
    """SEC-03: the record identity a sealed stored answer (idempotency record) is bound to."""
    return {"store": "state", "kind": "reply", "project": project_id, "scope": scope, "key": key,
            "request": request_digest}


def outbox_aad(project_id: str, event_id: str, effect: str, name: str) -> dict[str, Any]:
    """SEC-03: the record identity a sealed outbox field (args, last_error) is bound to."""
    return {"store": "state", "kind": "outbox", "project": project_id, "event": event_id, "effect": effect, "field": name}


# SEC-03: the idempotency scopes whose stored answers hold ids, states, versions, digests and times only (the metadata the
# hash chain keeps in clear too). Every other scope's answer is content and is sealed under its project's key.
_ID_ONLY_SCOPE = re.compile(r"(?:transition|intent\.submit|asmh\.policy\.release|b2:[^:]+:permission:(?:un)?delivered)\Z")


def id_only_scope(scope: str) -> bool:
    return _ID_ONLY_SCOPE.match(scope) is not None


def projections_digest(items: list[Projection]) -> str:
    rows = sorted((p.as_dict() for p in items), key=lambda r: (r["entity_type"], r["entity_id"]))
    return record_digest(rows)


def _args_record(args: Mapping[str, Any] | None) -> tuple[dict[str, Any], str]:
    a = thaw(args or {})
    if not isinstance(a, dict):
        raise ValidationError("outbox args must be an object")
    return a, record_digest(a)


# -------------------------------------------------------------------------------------------------------- store


def _phase_class_gate(draft: EventDraft, current: Callable[[str, str], Any] | None = None) -> None:
    """CR-0029 R3-a (owner decision 2026-12-21: "Stores also refuse customer data in phase 1"): a new event whose
    record carries an explicit `data_class` the runtime phase does not admit (phase 1: CUSTOMER_DATA) is refused by the
    state store itself, with or without the plane's data protection (the engine refuses it first; this covers every
    other writer of the store).

    Checkpoint 28 cold review D1 (fail-safe direction of CP27-01): while the governance phase profile is unusable, the
    record's class is refused only when the write ADMITS it: a new record, or an existing record (`current(entity_type,
    entity_id)`, the projection committed in the writing transaction, read before this event's own projection is put)
    that did not carry this class. An existing record rewritten with its own class (a suspension, a failure, a lease
    expiry, a cancellation) is no admission and still commits, so a run can always be stopped; checkpoint 29 (review
    R1, cold review P2-2): only a K2 transition's own write of its entity, a bookkeeping update of a run's lifecycle
    records or a write inside a stop transition (data_admission.rewrite_allowed), never a product record's new
    content. With the verified
    profile every tag is checked as before. Without `current` every write counts as an admission (fail closed)."""
    payload = draft.payload if isinstance(draft.payload, Mapping) else {}
    after = payload.get("projection") if isinstance(payload.get("projection"), Mapping) else None
    data = (after or {}).get("data") if isinstance((after or {}).get("data"), Mapping) else {}
    tag, about = data.get("data_class"), data.get("content_class")
    if isinstance(about, str) and about != tag:
        # V-UB-01: a memory entry ends with the period of memory and names the class of what it says beside it. That class is
        # admitted or refused as before, when it was the record's own
        from asmh.core.data_admission import store_class_refusal
        from asmh.core.enablement import RUNTIME_PHASE
        store_class_refusal(about, RUNTIME_PHASE, f"{draft.subject_type} write")
    if isinstance(tag, str):
        from asmh.core.data_admission import (phase_profile_problem, rewrite_allowed, stop_audit_allowed,
                                              store_class_refusal)
        from asmh.core.enablement import RUNTIME_PHASE
        if current is not None and phase_profile_problem() is not None:
            et, eid = (after or {}).get("entity_type"), (after or {}).get("entity_id")
            cur = current(et, eid) if isinstance(et, str) and isinstance(eid, str) else None
            before = cur.data if cur is not None and isinstance(cur.data, Mapping) else None
            if before is not None and before.get("data_class") == tag and rewrite_allowed(et, eid, before, data):
                return                              # no class is added: not an admission (D1, fail-safe); a product
                                                    # record is rewritten only in a stop scope (checkpoint 29 R1), a
                                                    # lifecycle record only in its own fields (checkpoint 30)
            if stop_audit_allowed({tag}):
                return                              # the stop transition's own audit record (D1, fail-safe)
        store_class_refusal(tag, RUNTIME_PHASE, f"{draft.subject_type} write")
    elif current is not None and isinstance(after, Mapping) and after.get("version") != 1:
        # checkpoint 30 (CP26-02): a rewrite that DROPS the record's class is checked as a rewrite of that class
        # (pre-fix a record written without a tag was never checked, so its content was replaced unclassified)
        et, eid = after.get("entity_type"), after.get("entity_id")
        cur = current(et, eid) if isinstance(et, str) and isinstance(eid, str) else None
        before = cur.data if cur is not None and isinstance(cur.data, Mapping) else None
        was = before.get("data_class") if before is not None else None
        if isinstance(was, str):
            from asmh.core.data_admission import phase_profile_problem, rewrite_allowed
            why = phase_profile_problem()
            if why is not None and not rewrite_allowed(et, eid, before, data):
                raise PolicyDenied(f"{draft.subject_type} write refused: an existing record classified {was} is "
                                   f"not rewritten without its class in a phase without a usable profile "
                                   f"(CR-0029, fail closed): {why}")


class StateStore(ABC):
    """Common behaviour: id/clock injection, read-only mode, chain verification."""
    seals_content = False             # can hold sealed content (`content_cipher`)
    access_checked = False            # who can reach the store was checked when it was opened (a store without a file)

    def __init__(self, *, ids: Callable[[], str] | None = None, clock: Callable[[], datetime] | None = None,
                 max_outbox_attempts: int = MAX_OUTBOX_ATTEMPTS):
        self._ids = ids or (lambda: new_id("evt"))
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self.max_outbox_attempts = max_outbox_attempts
        self.read_only_reason: str | None = None
        # cp22d Fpolicy-05 (NFR-PR-01): the plane's data-class policy, (entity type, record data) -> K5 class, raising
        # for an unclassified write. Set by the control plane's data protection; every event then carries its class
        # in its payload (inside the hash chain) and every projection write is checked (refused writes roll back)
        self.write_classifier: Callable[[str, Mapping[str, Any]], str] | None = None
        # cp23 B1 (Fpolicy-05 owner decision 2026-12-18; NFR-PR-04): per-project envelope encryption at the store's
        # serialization boundary. When set (by the control plane's data protection, on a SqliteStateStore), every
        # NEW event payload and projection data field is sealed under its project's content key (AES-256-GCM, the
        # record's identity as associated data); the hash chain covers the sealed form, and ids, digests, versions,
        # sequence numbers, timestamps, data classes and project ids stay in clear. The port: seal_json(project, aad,
        # value, scope=) -> sealed, open_json(project, aad, sealed) -> value, readable(project) -> bool; and per retention
        # scope (SEC-01) state_scope(project, class), answer_scope(project), scope_of(sealed), value_readable(project,
        # sealed) -> bool, without_content(sealed) -> sealed.
        self.content_cipher = None
        # SEC-07: called after each commit (outside the store's lock) and before the store closes: event-log shipping
        self.after_commit: list[Callable[[], None]] = []
        self.before_close: list[Callable[[], None]] = []
        self._anchor_mark: str | None = None

    # checkpoint 23 fix wave 2 (Fpolicy-09): installing the cipher fixes the point from which every event and every
    # projection row must be sealed (protected_from); a plaintext record after it is a downgrade/forgery
    @property
    def content_cipher(self) -> Any:
        return self.__dict__.get("_content_cipher")

    @content_cipher.setter
    def content_cipher(self, cipher: Any) -> None:
        self.__dict__["_content_cipher"] = cipher
        if cipher is not None:
            self._cipher_installed()

    def _cipher_installed(self) -> None:
        pass

    def protected_from(self) -> int | None:
        """The first sequence number from which every event payload and projection row must be sealed (None: no
        per-project encryption on this store). A store that cannot hold sealed content has none."""
        return None

    # checkpoint 23 fix wave 2 (Fpolicy-07): the signed log anchor's mark kept IN the store (outside the event rows a
    # cut removes): asmh.core.log_anchor writes and checks it (MACed under the checkpoint key)
    def anchor_mark(self) -> str | None:
        return self._anchor_mark

    def set_anchor_mark(self, text: str) -> None:
        self._anchor_mark = str(text)

    @property
    def read_only(self) -> bool:
        return self.read_only_reason is not None

    def enter_read_only(self, reason: str) -> None:
        """Fail closed: stop accepting writes (chain verification failure, disk full). Clearing needs a human restore."""
        self.read_only_reason = self.read_only_reason or reason

    def now(self) -> datetime:
        """The time an event written now would carry."""
        return self._clock()

    def _check_writable(self) -> None:
        if self.read_only_reason:
            raise Unavailable(f"state store is read-only: {self.read_only_reason}", reason=self.read_only_reason)

    def _classify(self, entity_type: str, data: Any) -> str | None:
        fn = self.write_classifier
        return None if fn is None else fn(entity_type, data if isinstance(data, Mapping) else {})

    def _build(self, draft: EventDraft, seq: int, prev: str | None,
               current: Callable[[str, str], Any] | None = None) -> Event:
        _phase_class_gate(draft, current)           # CR-0029 R3-a: whatever the write classifier / protection
        if self.write_classifier is not None:
            payload = thaw(draft.payload) if draft.payload is not None else {}
            after = payload.get("projection") if isinstance(payload.get("projection"), Mapping) else None
            tag = self._classify(after["entity_type"] if after and "entity_type" in after else draft.subject_type,
                                 (after or {}).get("data") or {})
            if payload.get("data_class", tag) != tag:
                raise ValidationError(f"event data_class {payload['data_class']!r} differs from its record's {tag!r}")
            draft = replace(draft, payload={**payload, "data_class": tag})
        event_id = self._ids()
        cipher = self.content_cipher
        if cipher is not None:
            payload = thaw(draft.payload) if draft.payload is not None else {}
            _no_nonfinite(payload)
            sealed: dict[str, Any] = {"sealed": cipher.seal_json(draft.project_id, event_aad(
                draft.project_id, event_id, seq, draft.type, draft.subject_type, draft.subject_id), payload,
                scope=cipher.state_scope(draft.project_id, payload.get("data_class")))}
            if "data_class" in payload:
                sealed["data_class"] = payload["data_class"]
            draft = replace(draft, payload=sealed)
        ev = build_event(draft, seq=seq, prev_hash=prev or genesis_hash(draft.project_id), event_id=event_id,
                         ts=utc_timestamp(self._clock()))
        return self._opened(ev)

    # -- cp23 B1: per-project content encryption ----------------------------------------------------------
    def _opened(self, ev: Event) -> Event:
        """`ev` with this store's opener when its payload is sealed (opened lazily: the chain needs only the sealed
        form, so a shredded or revoked project's events still verify)."""
        if self.content_cipher is None:
            return ev
        if not is_sealed_payload(ev.envelope["payload"]):
            floor = self.protected_from()
            if floor is not None and ev.seq >= floor:
                return Event(ev.envelope, refused=_downgrade_reason("event", ev.seq, floor))
            return ev
        return Event(ev.envelope, opener=self._open_event)

    def _open_event(self, env: Mapping[str, Any]) -> dict[str, Any]:
        cipher = self.content_cipher
        if cipher is None:
            raise Unavailable("sealed event payload and no content cipher on this store")
        subj = env["subject"]
        _check_scope(cipher, env["payload"], f"event {env['id']}")
        return cipher.open_json(env["project_id"], event_aad(env["project_id"], env["id"], env["seq"], env["type"],
                                                             subj["type"], subj["id"]), thaw(env["payload"]["sealed"]))

    def content_readable(self, project_id: str) -> bool:
        """False when the project's content is withheld (key REVOKED or SHREDDED): rebuild and the divergence check
        skip its events; its projections are not listed."""
        cipher = self.content_cipher
        return True if cipher is None else bool(cipher.readable(project_id))

    def event_readable(self, ev: Event) -> bool:
        """False when the event's payload is withheld: its project's content is, or its retention period ended and its key was
        destroyed (SEC-01)."""
        cipher = self.content_cipher
        if cipher is None or not is_sealed_payload(ev.envelope["payload"]):
            return self.content_readable(ev.project_id)
        return bool(cipher.value_readable(ev.project_id, ev.envelope["payload"]["sealed"]))

    @abstractmethod
    def transaction(self) -> Any: ...

    @abstractmethod
    def read(self) -> Any: ...

    @abstractmethod
    def iter_events(self) -> Iterator[Event]: ...

    def verify_chain(self, *, checkpoints=(), checkpoint_key: bytes | None = None) -> ChainReport:
        events = list(self.iter_events())
        report = verify_chain(events, checkpoints=checkpoints, checkpoint_key=checkpoint_key)
        floor = self.protected_from()
        if floor is None:
            return report
        # checkpoint 23 fix wave 2 (Fpolicy-09): under per-project encryption a plaintext event at or after the point
        # protection began is a forgery (the public code appends a correctly chained plaintext event): the chain does
        # not verify, so start, the anchor job and reinstate send the store read-only
        bad = [ChainProblem(e.seq, e.project_id, _downgrade_reason("event", e.seq, floor)) for e in events
               if e.seq >= floor and not e.sealed]
        if not bad:
            return report
        return ChainReport(False, report.events, report.heads, tuple(report.problems) + tuple(bad[:100]))

    # -- checkpoint 24 (FR-DT-01, LLD C18.1 get(id, version?) / history(id)): version history from the durable log
    def entity_history(self, entity_type: str, entity_id: str) -> list[EntityVersion]:
        """Every committed version of an entity, oldest first, read from the event log (each version's event carries
        its full after-state) in ONE read snapshot with the live projection. Complete or refused: the versions must
        run 1..n without a gap or a repeat and the last must be exactly the live projection (Conflict otherwise: a
        log that lost or rewrote a version, or a projection the log does not explain); a project whose content is
        withheld (key revoked or shredded) is refused (PolicyDenied); an entity never written is NotFound. Each event
        returned must match its own hash (an edited payload is refused); a consistent rewrite of the whole chain suffix
        is the signed log anchor's to detect (verify_chain with checkpoints, LogAnchor), not this query's."""
        with self.read() as u:
            events = u.events.of_subject(entity_type, entity_id)
            live = u.projections.get(entity_type, entity_id)
        out: list[EntityVersion] = []
        for ev in events:
            if not self.event_readable(ev):
                raise PolicyDenied(f"{entity_type} {entity_id}: the content of project {ev.project_id} is withheld, or was "
                                   f"deleted at the end of its retention period")
            if event_hash(ev.envelope) != ev.envelope["hash"]:
                raise Conflict(f"{entity_type} {entity_id}: event {ev.id} (seq {ev.seq}) does not match its hash: the "
                               f"stored version was altered", event_id=ev.id)
            after = ev.payload.get("projection")            # a refused (downgraded) payload raises here: fail closed
            if after is None:
                continue                                    # request.rejected and other events without an after-state
            if (after.get("entity_type"), after.get("entity_id")) != (entity_type, entity_id):
                raise Conflict(f"event {ev.id} of {entity_type} {entity_id} records another entity's after-state",
                               event_id=ev.id)
            v = after.get("version")
            if v != len(out) + 1 or ev.envelope["subject"].get("version") != v:
                raise Conflict(f"{entity_type} {entity_id}: the log does not hold every version in order (expected "
                               f"v{len(out) + 1}, event {ev.id} carries v{v})", event_id=ev.id)
            out.append(EntityVersion(entity_type, entity_id, v, after["state"], freeze(thaw(after["data"])), ev.seq,
                                     ev.id, ev.type, ev.envelope["ts"], freeze(thaw(ev.envelope["actor"]))))
        if live is None and not out:
            raise NotFound(f"no {entity_type} {entity_id}")
        last = out[-1] if out else None
        if live is None or last is None or (live.version, live.state, live.last_seq) != (last.version, last.state,
                                                                                         last.seq) \
                or thaw(live.data) != thaw(last.data):
            raise Conflict(f"{entity_type} {entity_id}: the live projection is not the last version the log holds "
                           f"(live v{None if live is None else live.version}, log v{None if last is None else last.version})")
        return out

    def entity_version(self, entity_type: str, entity_id: str, version: int) -> EntityVersion:
        """One committed version of an entity (LLD C18.1 get(id, version)), from its verified history."""
        if not isinstance(version, int) or isinstance(version, bool) or version < 1:
            raise ValidationError("an entity version is a positive integer")
        for v in self.entity_history(entity_type, entity_id):
            if v.version == version:
                return v
        raise NotFound(f"{entity_type} {entity_id} has no version {version}")

    def verify_or_read_only(self, **kw) -> ChainReport:
        """LLD C02.7 step 1: verify the chain; on failure enter read-only mode."""
        report = self.verify_chain(**kw)
        if not report.ok:
            self.enter_read_only("event chain verification failed")
        return report

    def close(self) -> None:
        pass


# ---------------------------------------------------------------------------------------------------- in memory

class _MemoryData:
    def __init__(self):
        self.events: list[Event] = []
        self.by_id: dict[str, Event] = {}
        self.by_key: dict[tuple[str, str], Event] = {}
        self.heads: dict[str, tuple[int, str]] = {}
        self.projections: dict[tuple[str, str], Projection] = {}
        self.outbox: dict[tuple[str, str], OutboxItem] = {}
        self.outbox_order = 0
        self.idem: dict[tuple[str, str], IdempotencyRecord] = {}


class _MemoryUoW:
    def __init__(self, store: "InMemoryStateStore", writable: bool):
        self._s, self._d, self._writable, self._open = store, store._data, writable, True
        self._undo: list[Callable[[], None]] = []
        self.events, self.projections, self.outbox, self.idempotency = (_MemEvents(self), _MemProjections(self),
                                                                        _MemOutbox(self), _MemIdem(self))

    def now(self) -> datetime:
        return self._s.now()

    def _w(self) -> _MemoryData:
        if not self._open:
            raise Conflict("unit of work is closed")
        if not self._writable:
            raise Conflict("read-only unit of work")
        return self._d

    def _r(self) -> _MemoryData:
        if not self._open:
            raise Conflict("unit of work is closed")
        return self._d

    def _set(self, mapping: dict, key, value) -> None:
        had, old = key in mapping, mapping.get(key)
        mapping[key] = value
        self._undo.append(lambda: mapping.__setitem__(key, old) if had else mapping.pop(key, None))


class _MemEvents:
    def __init__(self, u: _MemoryUoW):
        self._u = u

    def append(self, draft: EventDraft) -> Event:
        d = self._u._w()
        if draft.idempotency_key is not None:
            prior = d.by_key.get((draft.subject_id, draft.idempotency_key))
            if prior is not None:
                raise DuplicateEvent(prior)
        head = d.heads.get(draft.project_id)
        seq = (d.events[-1].seq if d.events else 0) + 1
        ev = self._u._s._build(draft, seq, head[1] if head else None, current=self._u.projections.get)
        if ev.id in d.by_id:
            raise Conflict("event id already used", event_id=ev.id)
        d.events.append(ev)
        self._u._undo.append(d.events.pop)
        self._u._set(d.by_id, ev.id, ev)
        if ev.idempotency_key is not None:
            self._u._set(d.by_key, (ev.subject_id, ev.idempotency_key), ev)
        self._u._set(d.heads, ev.project_id, (ev.seq, ev.hash))
        return ev

    def find(self, subject_id: str, idempotency_key: str) -> Event | None:
        return self._u._r().by_key.get((subject_id, idempotency_key))

    def get(self, event_id: str) -> Event | None:
        return self._u._r().by_id.get(event_id)

    def head(self, project_id: str) -> tuple[int, str] | None:
        return self._u._r().heads.get(project_id)

    def last_seq(self) -> int:
        d = self._u._r()
        return d.events[-1].seq if d.events else 0

    def since(self, after_seq: int = 0, *, project_id: str | None = None, limit: int | None = None) -> list[Event]:
        out = [e for e in self._u._r().events if e.seq > after_seq and (project_id is None or e.project_id == project_id)]
        return out[:limit] if limit is not None else out

    def of_subject(self, subject_type: str, subject_id: str) -> list[Event]:
        return [e for e in self._u._r().events
                if e.envelope["subject"]["id"] == subject_id and e.envelope["subject"]["type"] == subject_type]


class _MemProjections:
    def __init__(self, u: _MemoryUoW):
        self._u = u

    def get(self, entity_type: str, entity_id: str) -> Projection | None:
        return self._u._r().projections.get((entity_type, entity_id))

    def put(self, p: Projection, *, expected_version: int | None = None) -> Projection:
        d = self._u._w()
        cur = d.projections.get((p.entity_type, p.entity_id))
        _check_expected(cur, expected_version, p)
        self._u._s._classify(p.entity_type, p.data)
        self._u._set(d.projections, (p.entity_type, p.entity_id), p)
        return p

    def list(self, entity_type: str | None = None) -> list[Projection]:
        return sorted((p for p in self._u._r().projections.values() if entity_type in (None, p.entity_type)),
                      key=lambda p: (p.entity_type, p.entity_id))

    def clear(self) -> None:
        d = self._u._w()
        old = dict(d.projections)
        d.projections.clear()
        self._u._undo.append(lambda: (d.projections.clear(), d.projections.update(old)))

    def digest(self) -> str:
        return projections_digest(self.list())


class _MemOutbox:
    def __init__(self, u: _MemoryUoW):
        self._u = u

    def add(self, event_id, effect, args=None, *, next_at=None) -> OutboxItem:
        d = self._u._w()
        a, digest = _args_record(args)
        cur = d.outbox.get((event_id, effect))
        if cur is not None:
            return _same_outbox(cur, digest)
        d.outbox_order += 1
        order = d.outbox_order
        self._u._undo.append(lambda: setattr(d, "outbox_order", order - 1))
        item = OutboxItem(event_id, effect, freeze(a), digest, 0, _now_epoch(self._u._s) if next_at is None else
                          float(next_at), OUTBOX_PENDING, None, order)
        self._u._set(d.outbox, (event_id, effect), item)
        return item

    def get(self, event_id, effect) -> OutboxItem | None:
        return self._u._r().outbox.get((event_id, effect))

    def due(self, now: float, limit: int = 100) -> list[OutboxItem]:
        rows = [i for i in self._u._r().outbox.values() if i.state == OUTBOX_PENDING and i.next_at <= now]
        return sorted(rows, key=lambda i: (i.next_at, i.order))[:limit]

    def _update(self, event_id, effect, fn) -> OutboxItem:
        d = self._u._w()
        cur = d.outbox.get((event_id, effect))
        if cur is None:
            raise NotFound("no such outbox item", event_id=event_id, effect=effect)
        new = fn(cur)
        self._u._set(d.outbox, (event_id, effect), new)
        return new

    def mark_done(self, event_id, effect) -> OutboxItem:
        return self._update(event_id, effect, _done)

    def record_failure(self, event_id, effect, error, retry_at) -> OutboxItem:
        return self._update(event_id, effect, lambda c: _failed(c, error, retry_at, self._u._s.max_outbox_attempts))

    def dispose_parked(self, event_id, effect, disposition, *, now, note) -> OutboxItem:
        return self._update(event_id, effect, lambda c: _disposed(c, disposition, now, note))

    def items(self, state: str | None = None) -> list[OutboxItem]:
        return sorted((i for i in self._u._r().outbox.values() if state in (None, i.state)), key=lambda i: i.order)


class _MemIdem:
    def __init__(self, u: _MemoryUoW):
        self._u = u

    def get(self, scope, key) -> IdempotencyRecord | None:
        return self._u._r().idem.get((scope, key))

    def put(self, scope, key, request_digest, response, *, project_id=None) -> IdempotencyRecord:
        d = self._u._w()
        cur = d.idem.get((scope, key))
        rec = _idem_record(scope, key, request_digest, response, cur)
        if cur is None:
            self._u._set(d.idem, (scope, key), rec)
        return rec


class InMemoryStateStore(StateStore):
    def __init__(self, **kw):
        super().__init__(**kw)
        self._data = _MemoryData()
        self._lock = threading.RLock()
        self._active = threading.local()

    @contextmanager
    def transaction(self) -> Iterator[_MemoryUoW]:
        self._check_writable()
        with self._lock:
            if getattr(self._active, "uow", None) is not None:
                raise Conflict("nested transactions are not supported")
            uow = _MemoryUoW(self, writable=True)
            self._active.uow = uow
            try:
                yield uow
            except BaseException:
                for undo in reversed(uow._undo):
                    undo()
                raise
            finally:
                uow._open = False
                self._active.uow = None

    @contextmanager
    def read(self) -> Iterator[_MemoryUoW]:
        with self._lock:
            uow = _MemoryUoW(self, writable=False)
            try:
                yield uow
            finally:
                uow._open = False

    def iter_events(self) -> Iterator[Event]:
        with self._lock:
            events = list(self._data.events)
        return iter(events)

    # Test hook: simulate an attacker with write access to the storage (tamper tests only).
    def _raw_events(self) -> list[Event]:
        return self._data.events


# ------------------------------------------------------------------------------------------------------- SQLite

_DDL = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events(
  seq INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE, project_id TEXT NOT NULL, type TEXT NOT NULL,
  subject_type TEXT NOT NULL, subject_id TEXT NOT NULL, subject_version INTEGER, actor TEXT NOT NULL,
  causation_id TEXT, correlation_id TEXT, idempotency_key TEXT, fencing_token INTEGER, transition_id TEXT,
  payload TEXT NOT NULL, payload_digest TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL, ts TEXT NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS events_idempotency ON events(subject_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS events_project ON events(project_id, seq);
CREATE INDEX IF NOT EXISTS events_subject ON events(subject_type, subject_id, seq);
CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events
  BEGIN SELECT RAISE(ABORT, 'event log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events
  BEGIN SELECT RAISE(ABORT, 'event log is append-only'); END;
CREATE TABLE IF NOT EXISTS projections(
  entity_type TEXT NOT NULL, entity_id TEXT NOT NULL, state TEXT NOT NULL, version INTEGER NOT NULL,
  data TEXT NOT NULL, last_seq INTEGER NOT NULL, PRIMARY KEY(entity_type, entity_id));
CREATE TABLE IF NOT EXISTS outbox(
  ord INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL, effect TEXT NOT NULL, args TEXT NOT NULL,
  args_digest TEXT NOT NULL, attempts INTEGER NOT NULL, next_at REAL NOT NULL, state TEXT NOT NULL, last_error TEXT,
  UNIQUE(event_id, effect));
CREATE INDEX IF NOT EXISTS outbox_due ON outbox(state, next_at, ord);
CREATE TABLE IF NOT EXISTS idempotency(
  scope TEXT NOT NULL, key TEXT NOT NULL, request_digest TEXT NOT NULL, response TEXT NOT NULL,
  PRIMARY KEY(scope, key));
CREATE TRIGGER IF NOT EXISTS idempotency_no_update BEFORE UPDATE ON idempotency
  BEGIN SELECT RAISE(ABORT, 'idempotency records are immutable'); END;
"""
SCHEMA_VERSION = "1"
# checkpoint 27 cold review (NFR-PF-01): indexes added after a store's schema was created, ensured idempotently on every
# open (a store created by an earlier version gets them on its first writable open). An index holds no data of its own
# (derived from the append-only events table: the hash chain, its triggers and verification are unchanged); without it
# `of_subject` (every run decision's record provenance reads) scans the whole event log.
_LATER_INDEXES = (("events_subject", "CREATE INDEX IF NOT EXISTS events_subject ON events(subject_type, subject_id, seq)"),)
_EVENT_COLS = ("seq", "id", "project_id", "type", "subject_type", "subject_id", "subject_version", "actor",
               "causation_id", "correlation_id", "idempotency_key", "fencing_token", "transition_id", "payload",
               "payload_digest", "prev_hash", "hash", "ts")


# what a copy of the log elsewhere is made of (asmh.security.event_shipping): the tables' definition and their columns
EVENT_COLUMNS = _EVENT_COLS
OUTBOX_COLUMNS = ("event_id", "effect", "args", "args_digest", "attempts", "next_at", "state", "last_error")
ANSWER_COLUMNS = ("rowid", "scope", "key", "request_digest", "response")            # of the table idempotency


def state_store_ddl() -> str:
    return _DDL


def _text(value: Any) -> str:
    return canonical_json(thaw(value)).decode("utf-8")


def _event_row(ev: Event) -> tuple:
    e = ev.envelope
    return (e["seq"], e["id"], e["project_id"], e["type"], e["subject"]["type"], e["subject"]["id"],
            e["subject"].get("version"), _text(e["actor"]), e.get("causation_id"), e.get("correlation_id"),
            e.get("idempotency_key"), e.get("fencing_token"), e.get("transition_id"), _text(e["payload"]),
            e["payload_digest"], e["prev_hash"], e["hash"], e["ts"])


def _row_event(row: tuple) -> Event:
    r = dict(zip(_EVENT_COLS, row))
    subject = {"type": r["subject_type"], "id": r["subject_id"]}
    if r["subject_version"] is not None:
        subject["version"] = r["subject_version"]
    env = {"seq": r["seq"], "id": r["id"], "project_id": r["project_id"], "type": r["type"], "subject": subject,
           "actor": json.loads(r["actor"]), "payload": json.loads(r["payload"]),
           "payload_digest": r["payload_digest"], "prev_hash": r["prev_hash"], "hash": r["hash"], "ts": r["ts"]}
    for name in ("causation_id", "correlation_id", "idempotency_key", "fencing_token", "transition_id"):
        if r[name] is not None:
            env[name] = r[name]
    return Event(freeze(env))


def _downgrade_reason(what: str, seq: Any, floor: int) -> str:
    return (f"plaintext {what} (seq {seq}) at or after seq {floor}, where per-project encryption began on this store: "
            f"not sealed, so not written by this plane (a forgery with the public code; checkpoint 23 Fpolicy-09): "
            f"downgrade refused")


def _check_scope(cipher: Any, stored: Mapping[str, Any], what: str) -> None:
    """SEC-01: the class a sealed value was sealed under is the class its row states in clear."""
    scope = cipher.scope_of(stored["sealed"])
    if scope is not None and scope.split("/", 1)[0] != stored.get("data_class"):
        raise PolicyDenied(f"{what} is sealed as {scope} but its row says {stored.get('data_class')!r}: refused")


def _emptied(cipher: Any, project_id: str, scope: str, text: str | None) -> str | None:
    """The stored value without its content when it is sealed under `scope` of the project; None: it is not, or is empty already."""
    if _sealed_project(text) != project_id:
        return None
    stored = json.loads(text)
    if cipher.scope_of(stored["sealed"]) != scope:
        return None
    new = _text({**stored, "sealed": cipher.without_content(stored["sealed"])})
    return None if new == text else new


def _is_sealed_value(v: Any) -> bool:
    return isinstance(v, Mapping) and v.get("asmh_sealed") == "v1" and isinstance(v.get("project"), str)


def _row_projection(row) -> Projection:
    return Projection(row[0], row[1], row[2], row[3], freeze(json.loads(row[4])), row[5])


def _row_outbox(row) -> OutboxItem:
    ord_, event_id, effect, args, digest, attempts, next_at, state, err = row
    return OutboxItem(event_id, effect, freeze(json.loads(args)), digest, attempts, next_at, state, err, ord_)


_OUTBOX_SELECT = "SELECT ord, event_id, effect, args, args_digest, attempts, next_at, state, last_error FROM outbox"


class _SqliteUoW:
    def __init__(self, store: "SqliteStateStore", writable: bool, conn: sqlite3.Connection | None = None):
        self._s, self._writable, self._open = store, writable, True
        self._conn = conn                  # a read's own snapshot connection (SqliteStateStore.read); None: the main one
        self.events, self.projections, self.outbox, self.idempotency = (_SqlEvents(self), _SqlProjections(self),
                                                                        _SqlOutbox(self), _SqlIdem(self))

    def now(self) -> datetime:
        return self._s.now()

    def _x(self, sql: str, params=(), *, write: bool = False):
        if not self._open:
            raise Conflict("unit of work is closed")
        if write and not self._writable:
            raise Conflict("read-only unit of work")
        return self._s._exec(sql, params, conn=self._conn)


class _SqlEvents:
    def __init__(self, u: _SqliteUoW):
        self._u = u

    def append(self, draft: EventDraft) -> Event:
        u = self._u
        u._x("SELECT 1", write=True)
        if draft.idempotency_key is not None:
            prior = self.find(draft.subject_id, draft.idempotency_key)
            if prior is not None:
                raise DuplicateEvent(prior)
        head = self.head(draft.project_id)
        ev = u._s._build(draft, self.last_seq() + 1, head[1] if head else None, current=u.projections.get)
        try:
            u._x(f"INSERT INTO events({', '.join(_EVENT_COLS)}) VALUES ({', '.join('?' * len(_EVENT_COLS))})",
                 _event_row(ev), write=True)
        except sqlite3.IntegrityError as exc:
            raise Conflict(f"event rejected by the store: {exc}") from None
        return ev

    def find(self, subject_id, idempotency_key) -> Event | None:
        row = self._u._x(f"SELECT {', '.join(_EVENT_COLS)} FROM events WHERE subject_id=? AND idempotency_key=?",
                         (subject_id, idempotency_key)).fetchone()
        return self._u._s._opened(_row_event(row)) if row else None

    def get(self, event_id) -> Event | None:
        row = self._u._x(f"SELECT {', '.join(_EVENT_COLS)} FROM events WHERE id=?", (event_id,)).fetchone()
        return self._u._s._opened(_row_event(row)) if row else None

    def head(self, project_id) -> tuple[int, str] | None:
        row = self._u._x("SELECT seq, hash FROM events WHERE project_id=? ORDER BY seq DESC LIMIT 1",
                         (project_id,)).fetchone()
        return (row[0], row[1]) if row else None

    def last_seq(self) -> int:
        return self._u._x("SELECT COALESCE(MAX(seq), 0) FROM events").fetchone()[0]

    def since(self, after_seq=0, *, project_id=None, limit=None) -> list[Event]:
        sql = f"SELECT {', '.join(_EVENT_COLS)} FROM events WHERE seq > ?"
        params: list[Any] = [after_seq]
        if project_id is not None:
            sql += " AND project_id = ?"
            params.append(project_id)
        sql += " ORDER BY seq"
        if limit is not None:
            sql += " LIMIT ?"
            params.append(int(limit))
        return [self._u._s._opened(_row_event(r)) for r in self._u._x(sql, params).fetchall()]

    def of_subject(self, subject_type: str, subject_id: str) -> list[Event]:
        sql = f"SELECT {', '.join(_EVENT_COLS)} FROM events WHERE subject_id = ? AND subject_type = ? ORDER BY seq"
        return [self._u._s._opened(_row_event(r)) for r in self._u._x(sql, (subject_id, subject_type)).fetchall()]


@lru_cache(maxsize=20_000)
def _read_row(entity_type: str, entity_id: str, state: str, version: int, data: str, last_seq: int) -> Projection:
    """A plaintext row as `_SqlProjections._open` reads it. A list reads every row of a type, nearly all as they were the last time; the
    whole row with its text is the key, so what is kept can never be older than what is stored, and a projection cannot be changed."""
    return Projection(entity_type, entity_id, state, version, freeze(json.loads(data)), last_seq)


class _SqlProjections:
    def __init__(self, u: _SqliteUoW):
        self._u = u

    def _open(self, row, data: Any = None) -> Projection:
        """cp23 B1: a sealed data field is opened under the project it names, bound to the row's identity. `data`: the row's column
        as already parsed."""
        data = json.loads(row[4]) if data is None else data
        cipher = self._u._s.content_cipher
        if cipher is not None and not (isinstance(data, dict) and _is_sealed_value(data.get("sealed"))):
            # a plaintext row is served only when the event that wrote it was itself written before per-project
            # encryption (migration-free legacy rows) AND recorded exactly this row; a plaintext row behind a sealed
            # event is a downgrade, and so is one naming no event (last_seq 0 or a seq the log does not hold) or an
            # event that wrote another entity or other data (checkpoint 23 fix Fpolicy-09: legacy status is never
            # inferred from last_seq alone)
            floor = self._u._s.protected_from()
            if floor is not None and (not row[5] or row[5] >= floor):
                # checkpoint 23 fix wave 2: after protection began nothing is written in plaintext (an event plus the
                # row it "wrote", appended with the public code, is a consistent forgery, not a legacy row)
                raise PolicyDenied(f"projection {row[0]}/{row[1]} is not sealed: "
                                   + _downgrade_reason("row", row[5], floor))
            ev = self._u._x("SELECT payload FROM events WHERE seq=?", (row[5],)).fetchone() if row[5] else None
            payload = json.loads(ev[0]) if ev is not None else None
            after = payload.get("projection") if isinstance(payload, dict) else None
            if ev is None or is_sealed_payload(payload) or not isinstance(after, dict) or \
                    (after.get("entity_type"), after.get("entity_id")) != (row[0], row[1]) or \
                    after.get("data") != data:
                raise PolicyDenied(f"projection {row[0]}/{row[1]} is not sealed and is not the legacy row its event "
                                   f"wrote before per-project encryption: downgrade refused")
        if cipher is not None and isinstance(data, dict) and _is_sealed_value(data.get("sealed")):
            pid = data["sealed"].get("project")
            ev = self._u._x("SELECT project_id FROM events WHERE seq=?", (row[5],)).fetchone() if row[5] else None
            if ev is not None and ev[0] != pid:
                raise PolicyDenied(f"projection {row[0]}/{row[1]} is sealed for {pid!r} but was written by an event "
                                   f"of {ev[0]!r}: refused")
            _check_scope(cipher, data, f"projection {row[0]}/{row[1]}")
            self._check_event_scope(row, data)
            data = cipher.open_json(pid, projection_aad(pid, row[0], row[1], row[2], row[3], row[5]), data["sealed"])
        return Projection(row[0], row[1], row[2], row[3], freeze(data), row[5])

    def _withheld(self, row, data: Any = None) -> bool:
        """A sealed row whose content is withheld (its project's key REVOKED or SHREDDED, its retention period ended)."""
        cipher = self._u._s.content_cipher
        if cipher is None:
            return False
        data = json.loads(row[4]) if data is None else data
        if not (isinstance(data, dict) and _is_sealed_value(data.get("sealed"))) or \
                cipher.value_readable(data["sealed"].get("project"), data["sealed"]):
            return False
        self._check_event_scope(row, data)
        return True

    def _event_seal(self, entity_type: str, entity_id: str, last_seq: int | None) -> tuple[str | None, str | None] | None:
        """(data class, retention scope) of the event that wrote this version of the entity; None when that event is not sealed. SEC-01:
        a row is of the class and the scope of its event, also when it is rebuilt later, so its period never starts again."""
        cipher = self._u._s.content_cipher
        ev = self._u._x("SELECT payload, subject_type, subject_id FROM events WHERE seq=?", (last_seq,)).fetchone() if last_seq else None
        payload = json.loads(ev[0]) if ev is not None and (ev[1], ev[2]) == (entity_type, entity_id) else {}
        return (payload.get("data_class"), cipher.scope_of(payload["sealed"])) if _is_sealed_value(payload.get("sealed")) else None

    def _check_event_scope(self, row, data) -> None:
        """V-UB-03: an expired scope in a row's header cannot be proved by opening it; the event's header is under the hash chain."""
        cipher = self._u._s.content_cipher
        scope = cipher.scope_of(data["sealed"])
        if cipher.expired(data["sealed"].get("project"), scope):
            wrote = self._event_seal(row[0], row[1], row[5])
            if wrote is None or wrote[1] != scope:
                raise PolicyDenied(f"projection {row[0]}/{row[1]} names {scope}, deleted at the end of its retention period, but the event that "
                                   f"wrote it does not: altered, refused")

    def get(self, entity_type, entity_id) -> Projection | None:
        row = self._u._x("SELECT entity_type, entity_id, state, version, data, last_seq FROM projections "
                         "WHERE entity_type=? AND entity_id=?", (entity_type, entity_id)).fetchone()
        return self._open(row) if row else None

    def _project_of(self, p: Projection) -> str:
        """The project whose key seals `p`: the project of the event that wrote it (its last_seq), else the record's
        own project_id; a projection with neither is refused under per-project encryption (fail closed)."""
        row = self._u._x("SELECT project_id FROM events WHERE seq=?", (p.last_seq,)).fetchone() if p.last_seq else None
        if row:
            return row[0]
        pid = p.data.get("project_id") if isinstance(p.data, Mapping) else None
        if isinstance(pid, str) and pid:
            return pid
        if p.entity_type == "project":
            return p.entity_id
        raise ValidationError(f"projection {p.entity_type}/{p.entity_id} has no project to seal it under (cp23 B1, "
                              f"per-project encryption, fail closed)")

    def put(self, p: Projection, *, expected_version=None) -> Projection:
        self._u._x("SELECT 1", write=True)
        _check_expected(self.get(p.entity_type, p.entity_id), expected_version, p)
        tag = self._u._s._classify(p.entity_type, p.data)
        stored: Any = p.data
        cipher = self._u._s.content_cipher
        if cipher is not None:
            pid = self._project_of(p)
            if tag is None and p.last_seq:             # a store that is rebuilt without the plane's classifier: its event knows
                ev = self._u._x("SELECT json_extract(payload, '$.data_class') FROM events WHERE seq=?", (p.last_seq,)).fetchone()
                tag = ev and ev[0]
            wrote = self._event_seal(p.entity_type, p.entity_id, p.last_seq)
            tag, scope = wrote if wrote is not None else (tag, cipher.state_scope(pid, tag))
            stored = {"sealed": cipher.seal_json(pid, projection_aad(pid, p.entity_type, p.entity_id, p.state,
                                                                     p.version, p.last_seq), thaw(p.data), scope=scope)}
            if tag is not None:
                stored["data_class"] = tag
        self._u._x("INSERT INTO projections(entity_type, entity_id, state, version, data, last_seq) "
                   "VALUES (?,?,?,?,?,?) ON CONFLICT(entity_type, entity_id) DO UPDATE SET state=excluded.state, "
                   "version=excluded.version, data=excluded.data, last_seq=excluded.last_seq",
                   (p.entity_type, p.entity_id, p.state, p.version, _text(stored), p.last_seq), write=True)
        return p

    def list(self, entity_type=None) -> list[Projection]:
        sql = "SELECT entity_type, entity_id, state, version, data, last_seq FROM projections"
        params: tuple = ()
        if entity_type is not None:
            sql, params = sql + " WHERE entity_type=?", (entity_type,)
        rows = self._u._x(sql + " ORDER BY entity_type, entity_id", params).fetchall()
        if self._u._s.content_cipher is None:
            return [_read_row(*r) for r in rows]
        return [self._open(r, data) for r, data in ((r, json.loads(r[4])) for r in rows) if not self._withheld(r, data)]

    def clear(self) -> None:
        if self._u._s.content_cipher is None:
            self._u._x("DELETE FROM projections", write=True)
            return
        # cp23 B1: rows of a withheld (revoked) project stay; their events are skipped by the rebuild
        rows = self._u._x("SELECT entity_type, entity_id, state, version, data, last_seq FROM projections").fetchall()
        for r in rows:
            if not self._withheld(r):
                self._u._x("DELETE FROM projections WHERE entity_type=? AND entity_id=?", (r[0], r[1]), write=True)

    def drop_project(self, project_id: str) -> int:
        """cp23 B1: delete every sealed projection row of `project_id` (after its key was shredded: unreadable)."""
        n = 0
        for r in self._u._x("SELECT entity_type, entity_id, data FROM projections").fetchall():
            data = json.loads(r[2])
            if isinstance(data, dict) and _is_sealed_value(data.get("sealed")) and \
                    data["sealed"].get("project") == project_id:
                self._u._x("DELETE FROM projections WHERE entity_type=? AND entity_id=?", (r[0], r[1]), write=True)
                n += 1
        return n

    def empty_scope(self, project_id: str, scope: str) -> int:
        """SEC-01: delete the content of every row sealed under an expired scope. The row stays, so a read says that its content is
        gone and not that there never was such an entity."""
        n, cipher = 0, self._u._s.content_cipher
        for et, eid, data in self._u._x("SELECT entity_type, entity_id, data FROM projections").fetchall():
            new = _emptied(cipher, project_id, scope, data)
            if new is not None:
                self._u._x("UPDATE projections SET data=? WHERE entity_type=? AND entity_id=?", (new, et, eid), write=True)
                n += 1
        return n

    def sealed(self, entity_type: str, entity_id: str) -> bool:
        """Whether the stored row's data is sealed per project (checkpoint 23 fix wave 2: security records such as the
        key status are accepted only from a sealed row under a cipher)."""
        row = self._u._x("SELECT data FROM projections WHERE entity_type=? AND entity_id=?",
                         (entity_type, entity_id)).fetchone()
        if row is None:
            return False
        data = json.loads(row[0])
        return isinstance(data, dict) and _is_sealed_value(data.get("sealed"))

    def unsealed(self) -> list[tuple[str, str, int, Any]]:
        """(entity type, id, last_seq, data) of every projection row whose data is not sealed."""
        out = []
        for et, eid, d, seq in self._u._x("SELECT entity_type, entity_id, data, last_seq FROM projections "
                                          "ORDER BY entity_type, entity_id").fetchall():
            data = json.loads(d)
            if not (isinstance(data, dict) and _is_sealed_value(data.get("sealed"))):
                out.append((et, eid, seq, data))
        return out

    def unsealed_count(self) -> int:
        """cp23 B1: projection rows whose data is not sealed (written before per-project encryption)."""
        n = 0
        for (d,) in self._u._x("SELECT data FROM projections").fetchall():
            data = json.loads(d)
            if not (isinstance(data, dict) and _is_sealed_value(data.get("sealed"))):
                n += 1
        return n

    def digest(self) -> str:
        return projections_digest(self.list())


def _sealed_project(text: str | None) -> str | None:
    """The project whose key seals a stored outbox or idempotency value; None for a value in clear."""
    v = json.loads(text) if text is not None and text.startswith("{") else None
    return v["sealed"]["project"] if isinstance(v, dict) and _is_sealed_value(v.get("sealed")) else None


class _SqlOutbox:
    """SEC-03: under per-project encryption the args and the last error (it may quote content) are sealed under the project of
    the event that recorded the item. An item of a project whose key is revoked or shredded is withheld, never dispatched."""

    def __init__(self, u: _SqliteUoW):
        self._u = u

    def _project(self, event_id: str) -> str:
        row = self._u._x("SELECT project_id FROM events WHERE id=?", (event_id,)).fetchone()
        if row is None:
            raise ValidationError(f"outbox item of {event_id}: no such event, so no project to seal it under (fail closed)")
        return row[0]

    def _seal(self, event_id: str, effect: str, name: str, value: Any) -> str:
        """Under the scope of the event that recorded the item."""
        pid, cipher = self._project(event_id), self._u._s.content_cipher
        return _text({"sealed": cipher.seal_json(pid, outbox_aad(pid, event_id, effect, name), value, scope=self._event_scope(event_id))})

    def _event_scope(self, event_id: str) -> str | None:
        cipher = self._u._s.content_cipher
        project, payload = self._u._x("SELECT project_id, payload FROM events WHERE id=?", (event_id,)).fetchone()
        payload = json.loads(payload)
        if _is_sealed_value(payload.get("sealed")):
            return cipher.scope_of(payload["sealed"])
        return cipher.state_scope(project, payload.get("data_class"))

    def _open(self, row) -> OutboxItem:
        cipher = self._u._s.content_cipher
        if cipher is None:
            return _row_outbox(row)
        ord_, event_id, effect, args, digest, attempts, next_at, state, err = row
        pid = _sealed_project(args)
        if pid is None:
            floor = self._u._s.protected_from()
            ev = self._u._x("SELECT seq FROM events WHERE id=?", (event_id,)).fetchone()
            if floor is not None and (ev is None or ev[0] >= floor):
                raise PolicyDenied(f"outbox item {event_id}/{effect} is not sealed: "
                                   + _downgrade_reason("outbox item", ev and ev[0], floor))
        else:
            if pid != self._project(event_id):
                raise PolicyDenied(f"outbox item {event_id}/{effect} is sealed for another project than its event's: refused")
            args = _text(cipher.open_json(pid, outbox_aad(pid, event_id, effect, "args"), json.loads(args)["sealed"]))
        if _sealed_project(err) is not None:
            err = cipher.open_json(pid, outbox_aad(pid, event_id, effect, "last_error"), json.loads(err)["sealed"])
        return _row_outbox((ord_, event_id, effect, args, digest, attempts, next_at, state, err))

    def _withheld(self, row) -> bool:
        cipher = self._u._s.content_cipher
        pid = _sealed_project(row[3]) if cipher is not None else None
        if pid is None or cipher.value_readable(pid, json.loads(row[3])["sealed"]):
            return False
        scope = cipher.scope_of(json.loads(row[3])["sealed"])
        if cipher.expired(pid, scope) and self._event_scope(row[1]) != scope:                      # V-UB-03
            raise PolicyDenied(f"outbox item {row[1]}/{row[2]} names {scope}, deleted at the end of its retention period, but its event does "
                               f"not: altered, refused")
        return True

    def empty_scope(self, project_id: str, scope: str) -> int:
        """SEC-01: delete the content of every item sealed under an expired scope; it is withheld from now on."""
        n, cipher = 0, self._u._s.content_cipher
        for event_id, effect, args, err in self._u._x("SELECT event_id, effect, args, last_error FROM outbox").fetchall():
            new = [_emptied(cipher, project_id, scope, v) for v in (args, err)]
            if new != [None, None]:
                self._u._x("UPDATE outbox SET args=?, last_error=? WHERE event_id=? AND effect=?",
                           (new[0] or args, new[1] or err, event_id, effect), write=True)
                n += 1
        return n

    def add(self, event_id, effect, args=None, *, next_at=None) -> OutboxItem:
        self._u._x("SELECT 1", write=True)
        a, digest = _args_record(args)
        cur = self.get(event_id, effect)
        if cur is not None:
            return _same_outbox(cur, digest)
        text = _text(a) if self._u._s.content_cipher is None else self._seal(event_id, effect, "args", a)
        self._u._x("INSERT INTO outbox(event_id, effect, args, args_digest, attempts, next_at, state) "
                   "VALUES (?,?,?,?,0,?,?)", (event_id, effect, text, digest,
                                              _now_epoch(self._u._s) if next_at is None else float(next_at),
                                              OUTBOX_PENDING), write=True)
        return self.get(event_id, effect)

    def get(self, event_id, effect) -> OutboxItem | None:
        row = self._u._x(_OUTBOX_SELECT + " WHERE event_id=? AND effect=?", (event_id, effect)).fetchone()
        return self._open(row) if row else None

    def due(self, now, limit=100) -> list[OutboxItem]:
        out: list[OutboxItem] = []
        rows = self._u._x(_OUTBOX_SELECT + " WHERE state=? AND next_at<=? ORDER BY next_at, ord",
                          (OUTBOX_PENDING, float(now)))
        while len(out) < int(limit) and (row := rows.fetchone()) is not None:
            if not self._withheld(row):                  # a withheld item never takes the place of a readable one
                out.append(self._open(row))
        return out

    def _store(self, item: OutboxItem) -> OutboxItem:
        err = item.last_error
        if err is not None and self._u._s.content_cipher is not None:
            err = self._seal(item.event_id, item.effect, "last_error", err)
        self._u._x("UPDATE outbox SET attempts=?, next_at=?, state=?, last_error=? WHERE event_id=? AND effect=?",
                   (item.attempts, item.next_at, item.state, err, item.event_id, item.effect), write=True)
        return item

    def _cur(self, event_id, effect) -> OutboxItem:
        cur = self.get(event_id, effect)
        if cur is None:
            raise NotFound("no such outbox item", event_id=event_id, effect=effect)
        return cur

    def mark_done(self, event_id, effect) -> OutboxItem:
        return self._store(_done(self._cur(event_id, effect)))

    def record_failure(self, event_id, effect, error, retry_at) -> OutboxItem:
        return self._store(_failed(self._cur(event_id, effect), error, retry_at, self._u._s.max_outbox_attempts))

    def dispose_parked(self, event_id, effect, disposition, *, now, note) -> OutboxItem:
        return self._store(_disposed(self._cur(event_id, effect), disposition, now, note))

    def items(self, state=None) -> list[OutboxItem]:
        sql, params = _OUTBOX_SELECT, ()
        if state is not None:
            sql, params = sql + " WHERE state=?", (state,)
        return [self._open(r) for r in self._u._x(sql + " ORDER BY ord", params).fetchall() if not self._withheld(r)]

    def drop_project(self, project_id: str) -> int:
        """Delete every item of a crypto-shredded project: nothing of it may be performed or read any more."""
        return self._u._x("DELETE FROM outbox WHERE event_id IN (SELECT id FROM events WHERE project_id=?)", (project_id,),
                          write=True).rowcount

    def unsealed(self) -> int:
        """Items whose args or last error are stored in clear."""
        return sum(1 for args, err in self._u._x("SELECT args, last_error FROM outbox").fetchall()
                   if _sealed_project(args) is None or (err is not None and _sealed_project(err) is None))


class _SqlIdem:
    """SEC-03: under per-project encryption a stored answer that holds content (an API answer, a run endpoint's reply) is sealed
    under its project's key, so it is withheld with a revoked key and unreadable once the project is shredded."""

    def __init__(self, u: _SqliteUoW):
        self._u = u

    def get(self, scope, key) -> IdempotencyRecord | None:
        row = self._u._x("SELECT scope, key, request_digest, response FROM idempotency WHERE scope=? AND key=?",
                         (scope, key)).fetchone()
        if row is None:
            return None
        cipher, response = self._u._s.content_cipher, json.loads(row[3])
        if cipher is not None:
            pid = _sealed_project(row[3])
            if pid is not None:
                response = cipher.open_json(pid, reply_aad(pid, row[0], row[1], row[2]), response["sealed"])
            elif not id_only_scope(scope):
                raise PolicyDenied(f"the stored answer {scope}/{key} is not sealed under its project's key: written before "
                                   f"per-project encryption or forged; it is not answered")
        return IdempotencyRecord(row[0], row[1], row[2], freeze(response))

    def put(self, scope, key, request_digest, response, *, project_id=None) -> IdempotencyRecord:
        self._u._x("SELECT 1", write=True)
        cur = self.get(scope, key)
        rec = _idem_record(scope, key, request_digest, response, cur)
        if cur is None:
            stored, cipher = rec.response, self._u._s.content_cipher
            if cipher is not None and not id_only_scope(scope):
                if not isinstance(project_id, str) or not project_id:
                    raise ValidationError(f"a stored answer of {scope} names no project to seal it under (fail closed)")
                stored = {"sealed": cipher.seal_json(project_id, reply_aad(project_id, scope, key, request_digest),
                                                     thaw(rec.response), scope=cipher.answer_scope(project_id))}
            self._u._x("INSERT INTO idempotency(scope, key, request_digest, response) VALUES (?,?,?,?)",
                       (scope, key, request_digest, _text(stored)), write=True)
        return rec

    def drop_project(self, project_id: str) -> int:
        """Delete every sealed answer of a crypto-shredded project."""
        mine = [(s, k) for s, k, r in self._u._x("SELECT scope, key, response FROM idempotency").fetchall()
                if _sealed_project(r) == project_id]
        for s, k in mine:
            self._u._x("DELETE FROM idempotency WHERE scope=? AND key=?", (s, k), write=True)
        return len(mine)

    def unsealed(self) -> int:
        """Stored answers that hold content in clear."""
        return sum(1 for s, r in self._u._x("SELECT scope, response FROM idempotency").fetchall()
                   if not id_only_scope(s) and _sealed_project(r) is None)


class _WalCheckpointer:
    """Checkpoint 27 (NFR-PF-01 latency root cause): ONE background thread per process that copies committed WAL
    frames into the database file (`PRAGMA wal_checkpoint(PASSIVE)`) on a store's own second connection.

    Without it SQLite's automatic checkpoint runs INSIDE the COMMIT that crosses the 1000-frame threshold: about every
    180 decisions one decision-log commit wrote every page changed since the last checkpoint into the database file and
    fsynced it, while holding the store's connection lock and the policy engine's log lock, so every concurrent
    decision waited behind it (local trace: 30-240 ms commits on a contended disk; the CI p95 52.85 ms / p99 185 ms).
    Here the bulk copy and its fsync run off the commit path, outside the GIL (sqlite3 releases it). Nothing about
    durability changes: a commit is durable when its WAL frames are fsynced (`synchronous=FULL`), as before. The
    automatic checkpoint stays as the bound on WAL growth, at WAL_BOUND_FRAMES while the background pass runs (it then
    only has the frames the pass has not copied yet; at the default 1000 frames it kept firing while a pass held the
    checkpoint lock and paid a database fsync after almost every commit), back at SQLite's default 1000 frames if the
    pass stops. PASSIVE never takes the writer lock, never waits and never blocks a writer. A failure only stops the
    background pass (recorded in `checkpoint_problem`); commits are never affected."""
    COALESCE_S = 0.05                 # at most one pass per store per 50 ms, so the database fsyncs are batched

    def __init__(self) -> None:
        import weakref
        self._ref = weakref.ref
        self._cv = threading.Condition()
        self._pending: dict[int, Any] = {}
        self._thread: threading.Thread | None = None

    def request(self, store: "SqliteStateStore") -> None:
        with self._cv:
            if id(store) not in self._pending:
                self._pending[id(store)] = self._ref(store)
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._run, name="asmh-wal-checkpointer", daemon=True)
                self._thread.start()
            self._cv.notify()

    def _run(self) -> None:
        while True:
            with self._cv:
                while not self._pending:
                    self._cv.wait()
                batch, self._pending = list(self._pending.values()), {}
            for ref in batch:
                store = ref()
                if store is not None:
                    store._checkpoint_passive()
                del store
            time.sleep(self.COALESCE_S)


_CHECKPOINTER = _WalCheckpointer()


class SqliteStateStore(StateStore):
    """v1 store on one SQLite file. Use one instance per process; instances in several processes on the same file
    are serialised by SQLite (`BEGIN IMMEDIATE`)."""
    seals_content = True
    CHECKPOINT_EVERY = 8              # commits between background checkpoint requests (_WalCheckpointer)
    WAL_BOUND_FRAMES = 4000           # automatic checkpoint while the background pass runs (16 MiB of 4 KiB pages)
    DEFAULT_AUTOCHECKPOINT = 1000     # SQLite's default, restored when the background pass stops
    IDLE_READERS = 4                  # idle read connections kept open (checkpoint 28: reads in their own snapshot)

    def __init__(self, path: str | os.PathLike, *, verify_on_open: bool = True, busy_timeout_ms: int = 2000,
                 checkpoints=(), checkpoint_key: bytes | None = None, sandbox_roots=(), sandbox_uids=(),
                 sandbox_gids=(), **kw):
        super().__init__(**kw)
        self.path = os.fspath(path)
        placement = dict(sandbox_roots=tuple(sandbox_roots), sandbox_uids=tuple(sandbox_uids),
                         sandbox_gids=tuple(sandbox_gids))
        if any(placement.values()):                 # FR-CP-03: refuse a log a sandbox identity could reach
            from asmh.core.storage_guard import require_safe_store
            if os.path.exists(self.path):
                require_safe_store(self.path, **placement)
        self._lock = threading.RLock()
        self._in_txn = False
        self._conn = sqlite3.connect(self.path, isolation_level=None, check_same_thread=False,
                                     timeout=busy_timeout_ms / 1000)
        self._exec("PRAGMA journal_mode=WAL")
        self._exec("PRAGMA synchronous=FULL")
        self._exec(f"PRAGMA busy_timeout={int(busy_timeout_ms)}")
        with self._lock:
            for attempt in range(BUSY_RETRIES + 1):
                if self._schema_version() is not None:
                    break
                try:
                    self._conn.executescript("BEGIN IMMEDIATE;" + _DDL + "INSERT OR IGNORE INTO meta(key, value) "
                                             f"VALUES ('schema_version', '{SCHEMA_VERSION}'); COMMIT;")
                    break
                except sqlite3.OperationalError as exc:
                    self._rollback()
                    msg = str(exc).lower()
                    if ("locked" not in msg and "busy" not in msg) or attempt == BUSY_RETRIES:
                        mapped = self._map_error(exc)
                        if mapped is not None:
                            raise mapped from None
                        raise
                    time.sleep(random.uniform(0.01, 0.05) * (attempt + 1))
            row = self._exec("SELECT value FROM meta WHERE key='schema_version'").fetchone()
            if row is None or row[0] != SCHEMA_VERSION:
                raise Unavailable(f"store schema version {row and row[0]} is not {SCHEMA_VERSION}")
            self._ensure_indexes()
        if self._exec("PRAGMA journal_mode").fetchone()[0].lower() != "wal":
            raise Unavailable("SQLite WAL mode is not available for this path")
        # the file this handle opened: the background checkpoint connection opens only this same file (_WalCheckpointer)
        st = os.stat(self.path)
        self._file_id = (st.st_dev, st.st_ino)
        # checkpoint 28 (NFR-PF-01): reads run on their own read-only connections to this same file (`read`)
        self._busy_timeout_s = busy_timeout_ms / 1000
        self._readers: list[sqlite3.Connection] = []        # idle read connections
        self._readers_lock = threading.Lock()
        self._readers_closed = False
        self._reading = threading.local()                    # .conn: this thread's open read (its snapshot)
        self.reader_problem: str | None = None
        self._ckpt_lock = threading.Lock()
        self._ckpt_conn: sqlite3.Connection | None = None
        self._ckpt_closed = False
        self._commits = 0
        self.checkpoint_problem: str | None = None
        self._autocheckpoint = self.WAL_BOUND_FRAMES
        self._exec(f"PRAGMA wal_autocheckpoint={self._autocheckpoint}")
        for suffix in ("", "-wal", "-shm"):          # owner-only files (FR-CP-03)
            try:
                os.chmod(self.path + suffix, 0o600)
            except OSError:
                pass
        if any(placement.values()):
            require_safe_store(self.path, **placement)
        if verify_on_open:
            self.verify_or_read_only(checkpoints=checkpoints, checkpoint_key=checkpoint_key)

    # -- checkpoint 23 fix wave 2: protection start point (Fpolicy-09) and the log anchor's mark (Fpolicy-07) -----
    def _cipher_installed(self) -> None:
        """The cipher fixes the protection start point at the next sequence number (when the log holds no sealed
        event yet; the first sealed event fixes it otherwise, see protected_from)."""
        if "_conn" not in self.__dict__:
            return
        with self._lock:
            last = self._exec("SELECT COALESCE(MAX(seq), 0) FROM events").fetchone()[0]
        cur = self.__dict__.get("_cipher_floor")
        self.__dict__["_cipher_floor"] = last + 1 if cur is None else min(cur, last + 1)

    def protected_from(self) -> int | None:
        """The lower of: the first SEALED event in the log (only a holder of a project content key writes one, so a
        store-file writer cannot move it) and the sequence at which this handle installed the cipher. Every event and
        projection row from there on must be sealed."""
        if self.content_cipher is None:
            return None
        first = self.__dict__.get("_sealed_from")
        if first is None:
            with self._lock:
                first = self._exec("SELECT MIN(seq) FROM events WHERE json_extract(payload, '$.sealed.asmh_sealed') "
                                   "= 'v1'").fetchone()[0]
            if first is not None:
                self.__dict__["_sealed_from"] = first
        found = [x for x in (first, self.__dict__.get("_cipher_floor")) if x is not None]
        return min(found) if found else None

    def anchor_mark(self) -> str | None:
        with self._lock:
            row = self._exec("SELECT value FROM meta WHERE key='log_anchor_mark'").fetchone()
        return row[0] if row else None

    def set_anchor_mark(self, text: str) -> None:
        with self._lock:
            if self._in_txn:
                raise Conflict("the log anchor mark is written outside a transaction")
            self._begin("IMMEDIATE")
            try:
                self._exec("INSERT INTO meta(key, value) VALUES ('log_anchor_mark', ?) ON CONFLICT(key) DO UPDATE "
                           "SET value=excluded.value", (str(text),))
                self._conn.execute("COMMIT")
            except BaseException:
                self._rollback()
                raise

    def _ensure_indexes(self) -> None:
        """Create each of _LATER_INDEXES the store lacks (BEGIN IMMEDIATE; busy: retried). A store that cannot be
        written (a read-only file or medium) keeps working without them, slower; `index_problem` says why."""
        self.index_problem: str | None = None
        have = {r[0] for r in self._exec("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='events'")}
        for name, ddl in _LATER_INDEXES:
            if name in have:
                continue
            for attempt in range(BUSY_RETRIES + 1):
                try:
                    self._conn.executescript(f"BEGIN IMMEDIATE; {ddl}; COMMIT;")
                    break
                except sqlite3.OperationalError as exc:
                    self._rollback()
                    msg = str(exc).lower()
                    if ("locked" in msg or "busy" in msg) and attempt < BUSY_RETRIES:
                        time.sleep(random.uniform(0.01, 0.05) * (attempt + 1))
                        continue
                    if "readonly" in msg or "read-only" in msg or "read only" in msg or "locked" in msg \
                            or "busy" in msg:
                        self.index_problem = f"index {name} not created: {exc}"    # created at a later open
                        break
                    mapped = self._map_error(exc)
                    if mapped is not None:
                        raise mapped from None
                    raise

    def _schema_version(self) -> str | None:
        try:
            row = self._conn.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
        except sqlite3.OperationalError as exc:
            if "no such table" in str(exc).lower():
                return None
            raise
        return row[0] if row else None

    # -- low level -------------------------------------------------------------------------------------------
    def _map_error(self, exc: sqlite3.Error):
        msg = str(exc).lower()
        if "full" in msg:
            self.enter_read_only("disk full")
            return Unavailable("disk full: state store stopped accepting commands", reason="disk full")
        if "locked" in msg or "busy" in msg:
            return Unavailable("state store busy; retry with the same idempotency key", reason="busy")
        if "append-only" in msg or "immutable" in msg:
            return Conflict(str(exc))
        return None

    def _exec(self, sql: str, params=(), *, conn: sqlite3.Connection | None = None):
        try:
            return (conn or self._conn).execute(sql, params)
        except sqlite3.IntegrityError:
            raise
        except sqlite3.Error as exc:
            mapped = self._map_error(exc)
            if mapped is not None:
                raise mapped from None
            raise

    def _begin(self, mode: str = "IMMEDIATE") -> None:
        for attempt in range(BUSY_RETRIES + 1):
            try:
                self._conn.execute(f"BEGIN {mode}")
                return
            except sqlite3.OperationalError as exc:
                msg = str(exc).lower()
                if ("locked" not in msg and "busy" not in msg) or attempt == BUSY_RETRIES:
                    mapped = self._map_error(exc)
                    if mapped is not None:
                        raise mapped from None
                    raise
                time.sleep(random.uniform(0.01, 0.05) * (attempt + 1))

    def _rollback(self) -> None:
        try:
            self._conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass

    # -- transactions --------------------------------------------------------------------------------------
    @contextmanager
    def transaction(self) -> Iterator[_SqliteUoW]:
        self._check_writable()
        if getattr(self._reading, "conn", None) is not None:     # inside this thread's own read, as before
            raise Conflict("nested transactions are not supported")
        with self._lock:
            if self._in_txn:
                raise Conflict("nested transactions are not supported")
            self._begin("IMMEDIATE")
            self._in_txn = True
            uow = _SqliteUoW(self, writable=True)
            try:
                yield uow
            except BaseException:
                self._rollback()
                raise
            else:
                try:
                    self._conn.execute("COMMIT")
                except sqlite3.Error as exc:
                    self._rollback()
                    mapped = self._map_error(exc)
                    if mapped is not None:
                        raise mapped from None
                    raise
                self._committed()
            finally:
                uow._open = False
                self._in_txn = False
        for hook in self.after_commit:
            hook()

    @contextmanager
    def read(self) -> Iterator[_SqliteUoW]:
        """A consistent read: everything committed when it starts, nothing written after (or uncommitted) by others.

        Checkpoint 28 (NFR-PF-01; measured on the composed Pi runtime path: a tool call's permission decision waited
        80-985 ms for conductor turns' long reads and missed its K1 window): a read opened by a thread that holds no
        transaction or read of this store runs in its OWN WAL snapshot on a read-only connection to the same file
        (BEGIN DEFERRED ... ROLLBACK), without the store's lock, so it waits for no other read and no write, and no
        other read or write waits for it. Writes are unchanged: one at a time on the main connection under the lock.
        A read nested in this thread's own read keeps that snapshot; a read inside this thread's own transaction runs
        on the main connection and sees the transaction's writes; a transaction inside a read is refused (Conflict),
        as before. Nothing is cached. Trust anchor: a read connection is opened only on the file this handle opened
        (`_reader`); otherwise the read runs on the main connection under the lock, as before."""
        conn = getattr(self._reading, "conn", None)
        if conn is not None:                                  # nested in this thread's own read: the same snapshot
            uow = _SqliteUoW(self, writable=False, conn=conn)
            try:
                yield uow
            finally:
                uow._open = False
            return
        conn = None if self._lock_held_here() else self._reader()
        if conn is not None:
            order_check = getattr(self._lock, "order_check", None)
            if callable(order_check):                         # the composition's debug lock-order checker (N4-06)
                order_check()
            self._reading.conn = conn
            uow = None
            try:
                try:
                    conn.execute("BEGIN DEFERRED")
                except sqlite3.Error as exc:
                    mapped = self._map_error(exc)
                    if mapped is not None:
                        raise mapped from None
                    raise
                uow = _SqliteUoW(self, writable=False, conn=conn)
                yield uow
            finally:
                if uow is not None:
                    uow._open = False
                self._reading.conn = None
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    conn = self._drop_reader(conn)
                if conn is not None:
                    self._release_reader(conn)
            return
        with self._lock:
            nested = self._in_txn
            if not nested:
                self._begin("DEFERRED")
                self._in_txn = True
            uow = _SqliteUoW(self, writable=False)
            try:
                yield uow
            finally:
                uow._open = False
                if not nested:
                    self._rollback()
                    self._in_txn = False

    def _lock_held_here(self) -> bool:
        """This thread holds the store's lock (its own transaction or main-connection read, or the lock itself)."""
        owned = getattr(self._lock, "_is_owned", None)
        return bool(owned()) if callable(owned) else True     # unknown lock: the main connection, as before

    def reading_here(self) -> bool:
        """This thread has a read of this store open on a read connection (it holds no lock; see `read`)."""
        return getattr(self._reading, "conn", None) is not None

    def _reader(self) -> sqlite3.Connection | None:
        """An idle read connection, or a new one opened READ ONLY (`mode=ro`: never creates a file) on the file this
        handle opened (device and inode, checked before and after the open). Anything else (the path moved, replaced,
        retargeted or gone, not in WAL mode, an error) stops read connections for this handle (`reader_problem`) and
        returns None: the caller reads on the main connection under the lock, as before. Never another file."""
        if self.reader_problem is not None or self._readers_closed:
            return None
        with self._readers_lock:
            if self._readers:
                return self._readers.pop()
        c = None
        try:
            if self._path_file_id() != self._file_id:
                raise OSError("the store path no longer names the file this handle opened")
            c = sqlite3.connect("file:" + urllib.parse.quote(os.path.abspath(self.path)) + "?mode=ro", uri=True,
                                isolation_level=None, check_same_thread=False, timeout=self._busy_timeout_s)
            if self._path_file_id() != self._file_id:
                raise OSError("the store path no longer names the file this handle opened")
            c.execute("PRAGMA query_only=ON")
            if c.execute("PRAGMA journal_mode").fetchone()[0].lower() != "wal":
                raise OSError("the read connection is not in WAL mode")
            return c
        except (OSError, sqlite3.Error) as exc:
            self.reader_problem = f"read connections stopped: {exc}"[:300]
            if c is not None:
                c.close()
            return None

    def _path_file_id(self) -> tuple[int, int] | None:
        try:
            st = os.stat(self.path)
        except OSError:
            return None
        return st.st_dev, st.st_ino

    def _release_reader(self, c: sqlite3.Connection) -> None:
        with self._readers_lock:
            if not self._readers_closed and len(self._readers) < self.IDLE_READERS:
                self._readers.append(c)
                return
        c.close()

    @staticmethod
    def _drop_reader(c: sqlite3.Connection) -> None:
        try:
            c.close()
        except sqlite3.Error:
            pass
        return None

    def iter_events(self) -> Iterator[Event]:
        with self.read() as u:
            rows = u._x(f"SELECT {', '.join(_EVENT_COLS)} FROM events ORDER BY seq").fetchall()
        return (self._opened(_row_event(r)) for r in rows)

    # -- background WAL checkpoint (checkpoint 27, NFR-PF-01): the bulk copy runs off the commit path --------------
    def _committed(self) -> None:
        """After each commit, under the store lock (the only thread that may touch the main connection)."""
        self._commits += 1
        if self.checkpoint_problem is not None:
            if self._autocheckpoint != self.DEFAULT_AUTOCHECKPOINT:   # no background pass: SQLite's own bound again
                self._autocheckpoint = self.DEFAULT_AUTOCHECKPOINT
                try:
                    self._conn.execute(f"PRAGMA wal_autocheckpoint={self._autocheckpoint}")
                except sqlite3.Error:
                    pass
            return
        if self._commits % self.CHECKPOINT_EVERY == 0:
            try:                                   # the commit is done: a checkpoint request never fails it
                _CHECKPOINTER.request(self)
            except Exception as exc:  # noqa: BLE001 - e.g. no thread can be started; the automatic checkpoint bounds the WAL
                self.checkpoint_problem = f"background checkpoint unavailable: {exc}"[:300]

    def _checkpoint_passive(self) -> None:
        """One PASSIVE checkpoint on this store's own checkpoint connection (the checkpointer thread calls it). It is
        opened only on the file this handle opened at start (device and inode); a different file at the path (moved,
        replaced) stops background checkpointing for this handle and is recorded, never followed."""
        with self._ckpt_lock:
            if self._ckpt_closed or self.checkpoint_problem is not None:
                return
            try:
                if self._ckpt_conn is None:
                    st = os.stat(self.path)
                    if (st.st_dev, st.st_ino) != self._file_id:
                        raise OSError("the store path no longer names the file this handle opened")
                    c = sqlite3.connect(self.path, isolation_level=None, check_same_thread=False, timeout=0)
                    c.execute("PRAGMA synchronous=FULL")
                    if c.execute("PRAGMA journal_mode").fetchone()[0].lower() != "wal":
                        c.close()
                        raise OSError("checkpoint connection is not in WAL mode")
                    self._ckpt_conn = c
                self._ckpt_conn.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchall()
            except (OSError, sqlite3.Error) as exc:
                self.checkpoint_problem = f"background checkpoint stopped: {exc}"[:300]
                if self._ckpt_conn is not None:
                    try:
                        self._ckpt_conn.close()
                    except sqlite3.Error:
                        pass
                    self._ckpt_conn = None

    def close(self) -> None:
        hooks, self.before_close = self.before_close, []
        for hook in hooks:
            hook()
        lock = self.__dict__.get("_ckpt_lock")
        if lock is not None:
            with lock:
                self._ckpt_closed = True
                if self._ckpt_conn is not None:
                    self._ckpt_conn.close()
                    self._ckpt_conn = None
        with self._readers_lock:
            self._readers_closed = True
            idle, self._readers = self._readers, []
        for c in idle:
            c.close()
        with self._lock:
            self._conn.close()


# ------------------------------------------------------------------------------------------------------ helpers

def _now_epoch(store: StateStore) -> float:
    return store._clock().timestamp()


def _check_expected(cur: Projection | None, expected_version: int | None, new: Projection) -> None:
    if expected_version is None:
        return
    have = cur.version if cur is not None else 0
    if have != expected_version:
        raise Conflict("stale projection version", entity_type=new.entity_type, entity_id=new.entity_id,
                       expected_version=expected_version, actual_version=have)


def _same_outbox(cur: OutboxItem, digest: str) -> OutboxItem:
    if cur.args_digest != digest:
        raise Conflict("outbox item already recorded with different arguments", event_id=cur.event_id,
                       effect=cur.effect)
    return cur


def _done(cur: OutboxItem) -> OutboxItem:
    if cur.state == OUTBOX_PARKED:
        raise Conflict("parked outbox item needs a human decision", event_id=cur.event_id, effect=cur.effect)
    return replace(cur, state=OUTBOX_DONE, last_error=None)


def _disposed(cur: OutboxItem, disposition: str, now: float, note: str) -> OutboxItem:
    """Checkpoint 23 Fcold-02: the human disposition of a PARKED row (the caller checks the owner's decision and
    records it in the same transaction): REQUEUE (attempts reset, due now) or DISCARD (never performed)."""
    if cur.state != OUTBOX_PARKED:
        raise Conflict(f"outbox item is {cur.state}, not PARKED", event_id=cur.event_id, effect=cur.effect)
    if disposition == "REQUEUE":
        return replace(cur, state=OUTBOX_PENDING, attempts=0, next_at=float(now), last_error=str(note)[:2000])
    if disposition == "DISCARD":
        return replace(cur, state=OUTBOX_DISCARDED, last_error=str(note)[:2000])
    raise ValidationError(f"unknown parked-effect disposition {disposition!r} (REQUEUE or DISCARD)")


def _failed(cur: OutboxItem, error: str, retry_at: float, max_attempts: int) -> OutboxItem:
    if cur.state != OUTBOX_PENDING:
        raise Conflict(f"outbox item is {cur.state}", event_id=cur.event_id, effect=cur.effect)
    attempts = cur.attempts + 1
    return replace(cur, attempts=attempts, next_at=float(retry_at), last_error=str(error)[:2000],
                   state=OUTBOX_PARKED if attempts >= max_attempts else OUTBOX_PENDING)


def _idem_record(scope, key, request_digest, response, cur: IdempotencyRecord | None) -> IdempotencyRecord:
    if cur is not None:
        if cur.request_digest != request_digest:
            raise Conflict("idempotency key already used for a different request", scope=scope, key=key)
        return cur
    if not scope or not key:
        raise ValidationError("idempotency scope and key are required")
    resp = thaw(response)
    if not isinstance(resp, dict):
        raise ValidationError("idempotent response must be an object")
    canonical_json(resp)
    return IdempotencyRecord(scope, key, request_digest, freeze(resp))
