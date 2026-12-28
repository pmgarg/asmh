"""C20.1 knowledge lifecycle (S3.3.1; FR-KN-03; LLD C20.1; P03 §5.4, P04). The plane uses it through asmh.knowledge.service.

Phase 1 delivers per-project memory with proposal-only writes (workstream B: `asmh.thread` ProjectMemory, S1.12.3,
FR-KN-01). This module adds the C20.1 lifecycle on top of it:

* An entry enters ONLY through ProjectMemory's proposal path (schema, policy, provenance, poisoning screen) and starts
  PROPOSED. Its freshness date and status are set by the control plane, never by the proposer.
* PROPOSED -> VERIFIED needs evidence: a verified run, an accepted ADR or a human approval, checked by the injected
  `evidence_check` (fail closed when none is configured). An agent principal can never promote, supersede or retire,
  and an agent observation is not a promotion basis.
* Entries are never edited. A replacement is a new proposal that names the entry it supersedes; the old entry stops
  being served once the replacement is VERIFIED (derived from the set, so a crash between the two record writes
  cannot leave two served versions), and the old record is then marked SUPERSEDED for audit.
* Only VERIFIED, fresh entries that are not bound to a retired version and not superseded by a VERIFIED entry are
  served (`servable`). RETIRED is terminal.

Records: `record:knowledge_entry` through the core TransitionEngine (`put_record`, hash-chained, versioned, optimistic concurrency), under the
id of the `memory_entry` it was adopted from. The K5 memory.propose schema has three kinds and no field for a bound version or a replaced
entry: proposals are validated against the K5 schema in force, and the texts for the rest are CR-0122.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Callable, Iterable, Mapping, Sequence

from asmh.core.api import thaw
from asmh.core.interfaces import NotFound, PolicyDenied, PreconditionFailed, Unavailable, ValidationError

STORY = "S3.3.1"
RECORD = "knowledge_entry"
CONTROL_PLANE = {"id": "asmh-cp", "kind": "service"}


class EntryKind(str, Enum):
    DECISION = "DECISION"
    CONVENTION = "CONVENTION"
    LESSON = "LESSON"
    PATTERN = "PATTERN"
    ANTI_PATTERN = "ANTI_PATTERN"
    FAILED_APPROACH = "FAILED_APPROACH"     # what was tried, why it failed, evidence
    COMPATIBILITY = "COMPATIBILITY"         # combinations observed to work or fail, with versions
    DOMAIN_FACT = "DOMAIN_FACT"


class EntryStatus(str, Enum):
    PROPOSED = "PROPOSED"
    VERIFIED = "VERIFIED"
    SUPERSEDED = "SUPERSEDED"
    RETIRED = "RETIRED"


class PromotionBasis(str, Enum):
    """What may promote PROPOSED -> VERIFIED. An agent observation is not on this list."""
    VERIFIED_RUN = "VERIFIED_RUN"
    ACCEPTED_ADR = "ACCEPTED_ADR"
    HUMAN_APPROVAL = "HUMAN_APPROVAL"


@dataclass(frozen=True)
class KnowledgeEntry:
    entry_id: str
    project_id: str
    kind: EntryKind
    text: str
    data_class: str
    origin_run: str
    status: EntryStatus
    evidence_ref: Mapping[str, Any] | None
    fresh_until: str                       # RFC 3339; past it the entry is stale and not served
    bound_versions: Sequence[str] = ()     # e.g. "fastapi@0.115.2" for COMPATIBILITY; retired versions make it stale
    supersedes: str | None = None
    version: int = 0
    history: Sequence[Mapping[str, Any]] = field(default=())

    @classmethod
    def from_record(cls, entry_id: str, data: Mapping[str, Any], version: int) -> "KnowledgeEntry":
        data = thaw(data)
        return cls(entry_id=entry_id, project_id=data["project_id"], kind=EntryKind(data["kind"]), text=data["text"],
                   data_class=data["data_class"], origin_run=data["origin_run"], status=EntryStatus(data["status"]),
                   evidence_ref=data.get("evidence_ref"), fresh_until=data["fresh_until"],
                   bound_versions=tuple(data.get("bound_versions") or ()), supersedes=data.get("supersedes"),
                   version=version, history=tuple(data.get("history") or ()))

    def record(self) -> dict[str, Any]:
        return {"kind": self.kind.value, "text": self.text, "data_class": self.data_class,
                "origin_run": self.origin_run, "status": self.status.value,
                "evidence_ref": dict(self.evidence_ref) if self.evidence_ref else None,
                "fresh_until": self.fresh_until, "bound_versions": list(self.bound_versions),
                "supersedes": self.supersedes, "history": [dict(h) for h in self.history]}


def parse_time(ts: str) -> datetime:
    if not isinstance(ts, str) or not ts.endswith("Z"):
        raise ValidationError(f"timestamp {ts!r} is not RFC 3339 UTC")
    try:
        return datetime.fromisoformat(ts[:-1] + "+00:00")
    except ValueError as e:
        raise ValidationError(f"timestamp {ts!r} is not RFC 3339 UTC") from e


def format_time(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def servable(entries: Iterable[KnowledgeEntry], *, now: str,
             retired_versions: Iterable[str] = ()) -> list[KnowledgeEntry]:
    """What the context builder may serve (AT-FR-KN-03): VERIFIED, fresh at `now`, bound to no retired version, and
    not superseded by a VERIFIED entry. Pure function over the entry set."""
    t = parse_time(now)
    retired = set(retired_versions)
    entries = list(entries)
    replaced = {e.supersedes for e in entries if e.supersedes and e.status is EntryStatus.VERIFIED}
    return [e for e in entries
            if e.status is EntryStatus.VERIFIED and parse_time(e.fresh_until) > t
            and not (set(e.bound_versions) & retired) and e.entry_id not in replaced]


def _not_agent(actor: Mapping[str, Any], op: str) -> None:
    kind = (actor or {}).get("kind")
    if kind not in ("human", "service") or not (actor or {}).get("id"):
        raise PolicyDenied(f"knowledge {op}: only a human or a control-plane service may {op} entries (actor kind "
                           f"{kind!r}); an agent observation never becomes a rule by itself")


class KnowledgeLifecycle:
    """`memory` is the phase 1 ProjectMemory (anything with its `propose(token, body, entry_id=...)`); `engine` is the
    core TransitionEngine; `evidence_check(basis, evidence_ref, project_id)` returns None when the evidence proves
    the basis (a PASS verified run, an ACCEPTED ADR, a GRANTED human approval of this project) or the reason it does
    not; `freshness` is the policy's freshness window (no built-in default: CR-P3-3)."""

    def __init__(self, engine: Any, memory: Any, *, clock: Callable[[], str], freshness: timedelta,
                 evidence_check: Callable[[str, Mapping[str, Any], str], str | None] | None = None):
        if not isinstance(freshness, timedelta) or freshness <= timedelta(0):
            raise ValidationError("freshness must be a positive window from the knowledge policy")
        self.engine, self.memory, self.clock = engine, memory, clock
        self.freshness, self.evidence_check = freshness, evidence_check

    # ------------------------------------------------------------------ reads
    def get(self, entry_id: str) -> KnowledgeEntry:
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{RECORD}", entry_id)
        if p is None:
            raise NotFound(f"knowledge entry {entry_id} does not exist")
        return KnowledgeEntry.from_record(entry_id, p.data, p.version)

    def entries(self, project_id: str) -> list[KnowledgeEntry]:
        with self.engine.store.read() as u:
            items = u.projections.list(f"record:{RECORD}")
        return sorted((KnowledgeEntry.from_record(p.entity_id, p.data, p.version) for p in items
                       if p.data.get("project_id") == project_id), key=lambda e: e.entry_id)

    def serve(self, token: Any, project_id: str, *, kinds: Iterable[str] | None = None,
              retired_versions: Iterable[str] = ()) -> list[KnowledgeEntry]:
        """The context builder's read: the token's own project only (FR-KN-01), servable entries only."""
        if getattr(token, "project_id", None) != project_id:
            raise PolicyDenied("knowledge is served only to the token's own project")
        want = {EntryKind(k) for k in kinds} if kinds else None
        out = servable(self.entries(project_id), now=self.clock(), retired_versions=retired_versions)
        return [e for e in out if want is None or e.kind in want]

    # ------------------------------------------------------------------ writes
    def propose(self, token: Any, body: Mapping[str, Any], *, bound_versions: Sequence[str] = (),
                supersedes: str | None = None, entry_id: str | None = None) -> KnowledgeEntry:
        """Through ProjectMemory only (it validates schema, provenance and policy and raises on refusal)."""
        project_id = getattr(token, "project_id", None)
        if supersedes is not None:
            old = self.get(supersedes)
            if old.project_id != project_id:
                raise PolicyDenied("an entry can only supersede an entry of its own project")
            if old.status in (EntryStatus.SUPERSEDED, EntryStatus.RETIRED):
                raise PreconditionFailed(f"entry {supersedes} is {old.status.value}: nothing to supersede")
        if any(not isinstance(v, str) or "@" not in v for v in bound_versions):
            raise ValidationError("bound_versions are name@version strings")
        rec = self.memory.propose(token, body, entry_id=entry_id)
        return self.adopt(project_id, {**rec, "bound_versions": list(bound_versions), "supersedes": supersedes})

    def adopt(self, project_id: str, rec: Mapping[str, Any]) -> KnowledgeEntry:
        """The knowledge entry of a committed memory_entry, PROPOSED. Fresh from the day it was proposed, not from the day it is adopted."""
        at = rec["at"]
        e = KnowledgeEntry(entry_id=rec["entry_id"], project_id=project_id, kind=EntryKind(rec["entry_kind"]),
                           text=rec["text"], data_class=rec["data_class"], origin_run=rec["origin_run"],
                           status=EntryStatus.PROPOSED, evidence_ref=None,
                           fresh_until=format_time(parse_time(at) + self.freshness),
                           bound_versions=tuple(rec.get("bound_versions") or ()), supersedes=rec.get("supersedes"),
                           history=({"at": at, "status": "PROPOSED", "by": rec["origin_run"]},))
        return self._put(e, expected_version=0, key="propose")

    def promote(self, actor: Mapping[str, Any], entry_id: str, basis: PromotionBasis | str,
                evidence_ref: Mapping[str, Any]) -> KnowledgeEntry:
        _not_agent(actor, "promote")
        try:
            basis = PromotionBasis(basis)
        except ValueError:
            raise ValidationError(f"{basis!r} is not a promotion basis ({[b.value for b in PromotionBasis]})") from None
        if not isinstance(evidence_ref, Mapping) or not evidence_ref:
            raise ValidationError("promotion needs an evidence reference")
        e = self.get(entry_id)
        if e.status is not EntryStatus.PROPOSED:
            raise PreconditionFailed(f"entry {entry_id} is {e.status.value}; only PROPOSED entries are promoted")
        if self.evidence_check is None:
            raise Unavailable("no evidence check is configured: promotion fails closed")
        reason = self.evidence_check(basis.value, dict(evidence_ref), e.project_id)
        if reason is not None:
            raise PreconditionFailed(f"promotion evidence refused: {reason}")
        now = self.clock()
        if parse_time(e.fresh_until) <= parse_time(now):
            raise PreconditionFailed(f"entry {entry_id} went stale before it was verified; propose it again")
        promoted = _with(e, status=EntryStatus.VERIFIED, evidence_ref=dict(evidence_ref),
                         event={"at": now, "status": "VERIFIED", "by": dict(actor), "basis": basis.value})
        # one transaction: an old entry that stayed VERIFIED would be served again once its replacement is retired
        return self._put(promoted, expected_version=e.version, key=f"promote:{e.version}", then=self._supersede(e, now))

    def _supersede(self, e: KnowledgeEntry, now: str) -> Callable[[Any], None] | None:
        """The end of the entry that `e` replaces, as the effect of the write that verifies `e`. None: there is nothing to end."""
        old = self.get(e.supersedes) if e.supersedes else None
        if old is None or old.status not in (EntryStatus.PROPOSED, EntryStatus.VERIFIED):
            return None
        done = _with(old, status=EntryStatus.SUPERSEDED,
                     event={"at": now, "status": "SUPERSEDED", "by": dict(CONTROL_PLANE), "superseded_by": e.entry_id})

        def effect(ctx: Any) -> None:
            ctx.put_entity(f"record:{RECORD}", old.entry_id, "RECORDED",
                           {**done.record(), "project_id": done.project_id}, old.version)
        return effect

    def retire(self, actor: Mapping[str, Any], entry_id: str, reason: str) -> KnowledgeEntry:
        _not_agent(actor, "retire")
        if not isinstance(reason, str) or not reason.strip():
            raise ValidationError("retirement needs a reason")
        e = self.get(entry_id)
        if e.status is EntryStatus.RETIRED:
            raise PreconditionFailed(f"entry {entry_id} is already RETIRED")
        return self._put(_with(e, status=EntryStatus.RETIRED,
                               event={"at": self.clock(), "status": "RETIRED", "by": dict(actor), "reason": reason}),
                         expected_version=e.version, key=f"retire:{e.version}")

    def _put(self, e: KnowledgeEntry, *, expected_version: int, key: str,
             then: Callable[[Any], None] | None = None) -> KnowledgeEntry:
        p = self.engine.put_record(RECORD, e.entry_id, e.record(), project_id=e.project_id, actor=CONTROL_PLANE,
                                   idempotency_key=f"knowledge:{e.entry_id}:{key}", expected_version=expected_version,
                                   then=then)
        return KnowledgeEntry.from_record(e.entry_id, p.data, p.version)


def _with(e: KnowledgeEntry, *, status: EntryStatus, event: Mapping[str, Any],
          evidence_ref: Mapping[str, Any] | None = None) -> KnowledgeEntry:
    return KnowledgeEntry(entry_id=e.entry_id, project_id=e.project_id, kind=e.kind, text=e.text,
                          data_class=e.data_class, origin_run=e.origin_run, status=status,
                          evidence_ref=evidence_ref if evidence_ref is not None else e.evidence_ref,
                          fresh_until=e.fresh_until, bound_versions=e.bound_versions, supersedes=e.supersedes,
                          version=e.version, history=(*e.history, dict(event)))
