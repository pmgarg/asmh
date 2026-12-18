"""Hash-chained, append-only event log records (S1.1.1; LLD C02.1; FR-CP-02, FR-CP-09, FR-SM-09, NFR-AU-01).

This module owns the event *record*: how an event is built from a draft, how its hash is computed, how a chain is
verified and how a checkpoint makes truncation detectable. Storage lives behind the repository interface in
`asmh.core.store` (S1.1.3), which calls these functions for both the SQLite and the in-memory implementation, so the
two can never disagree on what a valid chain is.

Rules (LLD C02.1):

* Every event is a K5 `events/event` envelope and is schema-validated before it is stored (fail closed).
* `hash = sha256(prev_hash || canonical(event_without_hash))`, where `prev_hash` is the ASCII `sha256:<hex>` text and
  `canonical` is RFC 8785. The event body includes `seq`, `prev_hash` and `payload_digest`, so reordering, removing,
  inserting or editing any event breaks the chain from that point on.
* There is one chain per project. The genesis `prev_hash` of a project is the digest of its project ID.
* `payload_digest` is the record digest of `payload`, checked on verification.
* A chain that an attacker rewrote end to end (every hash recomputed) or truncated at the tail still links, so the log
  is also anchored by checkpoints `(project_id, seq, hash)` that are MAC-signed with a key held outside the store and
  every sandbox. Verification against a signed checkpoint detects both.
"""
from __future__ import annotations

import hashlib
import hmac
import math
from dataclasses import dataclass, field
from types import MappingProxyType
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping

from asmh.core.frozen import FrozenDict, freeze, thaw
from asmh.core.interfaces import (Conflict, ValidationError, bytes_digest, canonical_json, is_digest, is_id, new_id,
                                  record_digest)

EVENT_SCHEMA = "events/event.schema.json"
CHECKPOINT_KIND = "asmh.eventlog.checkpoint/v1"
_SIG_PREFIX = "hmac-sha256:"


def genesis_hash(project_id: str) -> str:
    """The `prev_hash` of the first event of a project: the digest of the project ID (LLD C02.1)."""
    if not is_id(project_id):
        raise ValidationError(f"project_id {project_id!r} is not an ASMH identifier")
    return bytes_digest(project_id.encode("utf-8"))


def event_hash(event: Mapping[str, Any]) -> str:
    """`sha256(prev_hash || canonical(event_without_hash))` over the K5 envelope."""
    body = {k: thaw(v) for k, v in event.items() if k != "hash"}
    prev = body.get("prev_hash")
    if not is_digest(prev):
        raise ValidationError("event has no valid prev_hash")
    try:
        canon = canonical_json(body)
    except Exception as exc:  # rfc8785 raises its own error types for NaN, infinities and non-string keys
        raise ValidationError(f"event is not canonical JSON: {exc}") from None
    return "sha256:" + hashlib.sha256(prev.encode("ascii") + canon).hexdigest()


def utc_timestamp(now: datetime | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError("timestamps must be timezone-aware")
    now = now.astimezone(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


@dataclass(frozen=True)
class EventDraft:
    """What a caller supplies. The store assigns `seq`, `id`, `ts`, `payload_digest`, `prev_hash` and `hash`."""
    project_id: str
    type: str
    subject_type: str
    subject_id: str
    actor: Mapping[str, str]
    payload: Mapping[str, Any] = field(default_factory=dict)
    subject_version: int | None = None
    causation_id: str | None = None
    correlation_id: str | None = None
    idempotency_key: str | None = None
    fencing_token: int | None = None
    transition_id: str | None = None


@dataclass(frozen=True)
class Event:
    """A stored event. Immutable: `envelope` is a deep-frozen K5 envelope; `as_dict()` returns a fresh copy.

    cp23 B1: on a store with per-project content encryption the envelope's payload is SEALED (`{"data_class",
    "sealed"}`; the hash chain covers the sealed form) and `opener` (the store's) opens it: `payload` is then the
    plaintext payload, opened on first use; `envelope` and `as_dict()` stay the stored (sealed) form."""
    envelope: FrozenDict
    opener: Any = field(default=None, compare=False, repr=False)
    # checkpoint 23 fix wave 2 (Fpolicy-09): set by a protected store for a PLAINTEXT payload written after per-project
    # encryption began (a downgrade/forgery): reading the payload is refused with this reason
    refused: str | None = field(default=None, compare=False, repr=False)

    @property
    def seq(self) -> int:
        return self.envelope["seq"]

    @property
    def id(self) -> str:
        return self.envelope["id"]

    @property
    def project_id(self) -> str:
        return self.envelope["project_id"]

    @property
    def type(self) -> str:
        return self.envelope["type"]

    @property
    def subject_id(self) -> str:
        return self.envelope["subject"]["id"]

    @property
    def idempotency_key(self) -> str | None:
        return self.envelope.get("idempotency_key")

    @property
    def transition_id(self) -> str | None:
        return self.envelope.get("transition_id")

    @property
    def payload(self) -> FrozenDict:
        p = self.envelope["payload"]
        if self.refused:
            from asmh.core.interfaces import PolicyDenied
            raise PolicyDenied(self.refused)
        if self.opener is None or not is_sealed_payload(p):
            return p
        opened = self.__dict__.get("_opened")
        if opened is None:
            opened = freeze(self.opener(self.envelope))
            object.__setattr__(self, "_opened", opened)
        return opened

    @property
    def sealed(self) -> bool:
        return is_sealed_payload(self.envelope["payload"])

    @property
    def prev_hash(self) -> str:
        return self.envelope["prev_hash"]

    @property
    def hash(self) -> str:
        return self.envelope["hash"]

    def as_dict(self) -> dict[str, Any]:
        return thaw(self.envelope)


def is_sealed_payload(payload: Any) -> bool:
    """cp23 B1: an event payload sealed per project (`{"data_class": ..., "sealed": {"asmh_sealed": "v1", ...}}`)."""
    return (isinstance(payload, Mapping) and isinstance(payload.get("sealed"), Mapping)
            and payload["sealed"].get("asmh_sealed") == "v1")


def _validator():
    from asmh.schemas import k5
    return k5().validator(EVENT_SCHEMA)


_VALIDATOR = None


def validate_envelope(envelope: Mapping[str, Any]) -> None:
    """K5 schema check; raises ValidationError with every issue (fail closed)."""
    global _VALIDATOR
    if _VALIDATOR is None:
        _VALIDATOR = _validator()
    errors = sorted(_VALIDATOR.iter_errors(thaw(envelope)), key=lambda e: list(e.absolute_path))
    if errors:
        raise ValidationError("event envelope is not valid against K5 events/event",
                              issues=[f"/{'/'.join(map(str, e.absolute_path))}: {e.message}" for e in errors])


def _no_nonfinite(value: Any) -> None:
    if isinstance(value, float) and not math.isfinite(value):
        raise ValidationError("event payload contains a non-finite number")
    if isinstance(value, Mapping):
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValidationError("event payload keys must be strings")
            _no_nonfinite(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _no_nonfinite(v)


def build_event(draft: EventDraft, *, seq: int, prev_hash: str, event_id: str | None = None,
                ts: str | None = None) -> Event:
    """Build, hash and validate the envelope for `draft` at position `seq` after `prev_hash`."""
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
        raise ValidationError("seq must be a positive integer")
    payload = thaw(draft.payload) if draft.payload is not None else {}
    _no_nonfinite(payload)
    subject: dict[str, Any] = {"type": draft.subject_type, "id": draft.subject_id}
    if draft.subject_version is not None:
        subject["version"] = draft.subject_version
    env: dict[str, Any] = {
        "seq": seq, "id": event_id or new_id("evt"), "project_id": draft.project_id, "type": draft.type,
        "subject": subject, "actor": thaw(draft.actor), "payload": payload, "payload_digest": record_digest(payload),
        "prev_hash": prev_hash, "ts": ts or utc_timestamp(),
    }
    for name in ("causation_id", "correlation_id", "idempotency_key", "fencing_token", "transition_id"):
        value = getattr(draft, name)
        if value is not None:
            env[name] = value
    env["hash"] = event_hash(env)
    validate_envelope(env)
    return Event(freeze(env))


# --------------------------------------------------------------------------------------------------- verification

@dataclass(frozen=True)
class ChainProblem:
    seq: int | None
    project_id: str | None
    reason: str

    def as_dict(self) -> dict[str, Any]:
        return {"seq": self.seq, "project_id": self.project_id, "reason": self.reason}


@dataclass(frozen=True)
class ChainReport:
    ok: bool
    events: int
    heads: Mapping[str, tuple[int, str]]          # project_id -> (seq, hash) of its last event
    problems: tuple[ChainProblem, ...]

    def as_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "events": self.events,
                "heads": {p: {"seq": s, "hash": h} for p, (s, h) in sorted(self.heads.items())},
                "problems": [p.as_dict() for p in self.problems]}


def verify_chain(events: Iterable[Mapping[str, Any] | Event], *, checkpoints: Iterable[Mapping[str, Any]] = (),
                 checkpoint_key: bytes | None = None, max_problems: int = 100) -> ChainReport:
    """Verify every event in `seq` order: schema, payload digest, link to the previous event of the same project,
    recomputed hash, strictly increasing `seq`, unique ids. Then check each checkpoint: its signature (when a key is
    given; an unsigned or wrongly signed checkpoint is itself a problem) and that the event at its `seq` still exists
    with the same hash (detects truncation and end-to-end rewrites)."""
    problems: list[ChainProblem] = []
    heads: dict[str, tuple[int, str]] = {}
    by_seq: dict[int, tuple[str, str]] = {}
    seen_ids: set[str] = set()
    last_seq = 0
    n = 0

    def problem(seq, project, reason):
        if len(problems) < max_problems:
            problems.append(ChainProblem(seq, project, reason))

    for raw in events:
        n += 1
        env = raw.envelope if isinstance(raw, Event) else raw
        seq, project = env.get("seq"), env.get("project_id")
        try:
            validate_envelope(env)
        except ValidationError as exc:
            problem(seq, project, f"invalid envelope: {exc.extensions.get('issues', [str(exc)])[:3]}")
            continue
        if seq <= last_seq:
            problem(seq, project, f"seq not increasing (after {last_seq})")
        last_seq = max(last_seq, seq)
        if env["id"] in seen_ids:
            problem(seq, project, "duplicate event id")
        seen_ids.add(env["id"])
        try:
            if env["payload_digest"] != record_digest(thaw(env["payload"])):
                problem(seq, project, "payload digest mismatch")
        except Exception:
            problem(seq, project, "payload is not canonical JSON")
        expected_prev = heads[project][1] if project in heads else genesis_hash(project)
        if env["prev_hash"] != expected_prev:
            problem(seq, project, "broken link: prev_hash does not match the previous event of the project")
        try:
            recomputed = event_hash(env)
        except ValidationError as exc:
            problem(seq, project, str(exc))
            recomputed = None
        if recomputed != env["hash"]:
            problem(seq, project, "hash mismatch: event content changed")
        heads[project] = (seq, env["hash"])
        by_seq[seq] = (project, env["hash"])

    for cp in checkpoints:
        cp_project, cp_seq = cp.get("project_id"), cp.get("seq")
        if checkpoint_key is not None and not checkpoint_signature_ok(cp, checkpoint_key):
            problem(cp_seq, cp_project, "checkpoint signature invalid")
            continue
        at = by_seq.get(cp_seq)
        if at is None:
            problem(cp_seq, cp_project, "checkpointed event missing: log truncated or rewritten")
        elif at != (cp_project, cp.get("hash")):
            problem(cp_seq, cp_project, "checkpointed event changed: log rewritten")
    return ChainReport(not problems, n, MappingProxyType(dict(heads)), tuple(problems))


# ---------------------------------------------------------------------------------------------------- checkpoints

def checkpoint(project_id: str, seq: int, hash_: str, *, created_at: str | None = None) -> dict[str, Any]:
    if not is_digest(hash_):
        raise ValidationError("checkpoint hash must be a sha256 digest")
    return {"kind": CHECKPOINT_KIND, "project_id": project_id, "seq": seq, "hash": hash_,
            "created_at": created_at or utc_timestamp()}


def _checkpoint_body(cp: Mapping[str, Any]) -> bytes:
    return canonical_json({k: cp[k] for k in ("kind", "project_id", "seq", "hash", "created_at")})


def key_id(key: bytes) -> str:
    return _SIG_PREFIX + hashlib.sha256(b"asmh-eventlog-checkpoint-key\0" + key).hexdigest()[:32]


def sign_checkpoint(cp: Mapping[str, Any], key: bytes) -> dict[str, Any]:
    """MAC-sign a checkpoint. The key belongs to the control plane (held outside the store and every sandbox); the
    nightly verification job (LLD C02.1) signs and ships the result to the evidence store."""
    if not isinstance(key, (bytes, bytearray)) or len(key) < 32:
        raise ValidationError("checkpoint key must be at least 32 bytes")
    out = {k: cp[k] for k in ("kind", "project_id", "seq", "hash", "created_at")}
    out["key_id"] = key_id(bytes(key))
    out["signature"] = hmac.new(bytes(key), _checkpoint_body(out), hashlib.sha256).hexdigest()
    return out


def checkpoint_signature_ok(cp: Mapping[str, Any], key: bytes) -> bool:
    try:
        if cp.get("kind") != CHECKPOINT_KIND or cp.get("key_id") != key_id(bytes(key)):
            return False
        sig = cp.get("signature")
        return isinstance(sig, str) and hmac.compare_digest(
            sig, hmac.new(bytes(key), _checkpoint_body(cp), hashlib.sha256).hexdigest())
    except (KeyError, TypeError, ValueError):
        return False


def same_request(existing: Event, draft: EventDraft, *, compare: Callable[[Event, EventDraft], bool] | None = None
                 ) -> bool:
    """True when `draft` repeats the request that produced `existing` (same type, subject, transition and payload).
    Used to tell a harmless replay (return the original) from a reused idempotency key (Conflict)."""
    if compare is not None:
        return compare(existing, draft)
    env = existing.envelope
    same = (env["type"] == draft.type and env["subject"]["id"] == draft.subject_id
            and env.get("transition_id") == draft.transition_id)
    if is_sealed_payload(env["payload"]):          # cp23 B1: compare the opened payload, not the sealed form
        mine = thaw(draft.payload or {})
        theirs = thaw(existing.payload)
        return same and {k: v for k, v in theirs.items() if k != "data_class"} == {
            k: v for k, v in mine.items() if k != "data_class"}
    return same and env["payload_digest"] == record_digest(thaw(draft.payload or {}))


def require_same_request(existing: Event, draft: EventDraft) -> Event:
    if not same_request(existing, draft):
        raise Conflict("idempotency key already used for a different request",
                       subject_id=draft.subject_id, idempotency_key=draft.idempotency_key, event_id=existing.id)
    return existing
