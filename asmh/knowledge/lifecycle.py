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
* The text stays in one place, the `memory_entry`; the knowledge entry holds its digest. So the deletion of the memory at the end of its
  retention period ends the entry too, and no later write of the entry (a promotion) keeps the text longer.
* A copy is not a new observation. An entry that says what an earlier entry of the project said (`same_text`) keeps the earlier one's
  date, and once the earlier one was retired or replaced no run verifies the copy and it is not served. A new period needs a person's decision
  about the copy itself that names what the observation was checked against now (``checked``: current evidence, or an approved decision that is in
  force, with the versions). A signature alone renews nothing: without it the entry keeps the period of its sources, or is refused.
* An entry keeps its sources: those its author names (`derived_from`), and as possible ones those in use when the author's run began (`shown`),
  because the agent may have read them. An entry verified by a run rests on the named ones and is no younger than they are. One that a person
  verified rests on all of them, unless the person says on which (`rests_on`). Once a source is retired or replaced, what rests on it is not
  served, through any number of steps, until a person verifies it after that, with such a check. LIMIT: whether a text is another one in other words is judged by
  nobody here; the harness knows which entries the author could have read, and asks the person.

Records: `record:knowledge_entry` through the core TransitionEngine (`put_record`, hash-chained, versioned, optimistic concurrency), under the
id of the `memory_entry` it was adopted from. The K5 memory.propose schema has three kinds and no field for a bound version or a replaced
entry or a source: proposals are validated against the K5 schema in force, and the texts for the rest are CR-0122.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Callable, Iterable, Mapping, Sequence

from asmh.core.api import record_digest, thaw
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
    text: str | None                       # None: the memory it was adopted from is deleted; the entry says nothing any more
    data_class: str
    origin_run: str
    status: EntryStatus
    evidence_ref: Mapping[str, Any] | None
    fresh_until: str                       # RFC 3339; past it the entry is stale and not served
    bound_versions: Sequence[str] = ()     # e.g. "fastapi@0.115.2" for COMPATIBILITY; retired versions make it stale
    supersedes: str | None = None
    version: int = 0
    history: Sequence[Mapping[str, Any]] = field(default=())
    since: str = ""                        # when what it says was first written down, or proposed to the person who verified it again
    text_digest: str = ""                  # of the exact text
    same_text: str = ""                    # equal for entries that say the same (letter case, spaces and punctuation aside)
    derived_from: Sequence[str] = ()       # the entries its author names as its sources
    shown: Sequence[str] = ()              # the entries in use when the author's run began: it may have read them
    rests_on: Sequence[str] = ()           # the sources that count once it is verified

    @classmethod
    def from_record(cls, entry_id: str, data: Mapping[str, Any], version: int, text: str | None) -> "KnowledgeEntry":
        """`text`: of its memory_entry, None when that is deleted."""
        data = thaw(data)
        return cls(entry_id=entry_id, project_id=data["project_id"], kind=EntryKind(data["kind"]), text=text, since=data["since"],
                   text_digest=data["text_digest"], same_text=data["same_text"],
                   data_class=data["data_class"], origin_run=data["origin_run"], status=EntryStatus(data["status"]),
                   evidence_ref=data.get("evidence_ref"), fresh_until=data["fresh_until"],
                   bound_versions=tuple(data.get("bound_versions") or ()), supersedes=data.get("supersedes"),
                   derived_from=tuple(data.get("derived_from") or ()), shown=tuple(data.get("shown") or ()), rests_on=tuple(data.get("rests_on") or ()),
                   version=version, history=tuple(data.get("history") or ()))

    def record(self) -> dict[str, Any]:
        return {"kind": self.kind.value, "text_digest": self.text_digest, "same_text": self.same_text, "since": self.since, "data_class": self.data_class,
                "origin_run": self.origin_run, "status": self.status.value,
                "evidence_ref": dict(self.evidence_ref) if self.evidence_ref else None,
                "fresh_until": self.fresh_until, "bound_versions": list(self.bound_versions),
                "supersedes": self.supersedes, "derived_from": list(self.derived_from), "shown": list(self.shown), "rests_on": list(self.rests_on),
                "history": [dict(h) for h in self.history]}


def parse_time(ts: str) -> datetime:
    if not isinstance(ts, str) or not ts.endswith("Z"):
        raise ValidationError(f"timestamp {ts!r} is not RFC 3339 UTC")
    try:
        return datetime.fromisoformat(ts[:-1] + "+00:00")
    except ValueError as e:
        raise ValidationError(f"timestamp {ts!r} is not RFC 3339 UTC") from e


def format_time(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def digest_of(text: str) -> str:
    return record_digest({"text": text})


def same_text(kind: EntryKind, text: str, bound_versions: Iterable[str] = ()) -> str:
    """Equal for two entries that say the same. For a compatibility the versions are part of what it says."""
    about = sorted(v.lower() for v in bound_versions) if kind is EntryKind.COMPATIBILITY else []
    return record_digest({"words": re.findall(r"\w+", text.casefold()), "about": about})


def _by_a_person(e: KnowledgeEntry) -> datetime | None:
    """When a person verified the entry; None when nobody did."""
    return next((parse_time(h["at"]) for h in reversed(e.history) if h.get("status") == "VERIFIED"
                 and h.get("basis") in (PromotionBasis.HUMAN_APPROVAL.value, PromotionBasis.ACCEPTED_ADR.value)), None)


def in_use(e: KnowledgeEntry, since: str, until: str) -> bool:
    """`e` was verified before `until`, and neither ended nor stale before `since`."""
    start, end = parse_time(since), parse_time(until)
    return any(h.get("status") == "VERIFIED" and parse_time(h["at"]) <= end for h in e.history) and parse_time(e.fresh_until) > start \
        and not any(h.get("status") in ("RETIRED", "SUPERSEDED") and parse_time(h["at"]) < start for h in e.history)


def ended_sources(e: KnowledgeEntry, entries: Iterable[KnowledgeEntry]) -> list[tuple[KnowledgeEntry, datetime]]:
    """The entries that said what `e` says, or that it rests on through any number of steps, and that were retired or replaced; each with its end."""
    entries = list(entries)
    known = {o.entry_id: o for o in entries}

    def says_the_same(o: KnowledgeEntry) -> set[str]:
        return {o.entry_id} | {x.entry_id for x in entries if x.same_text and x.same_text == o.same_text}

    def with_earlier(o: KnowledgeEntry) -> list[KnowledgeEntry]:
        """`o` and what said the same before it. A later copy that names bad sources takes nothing away from the entry it copies."""
        return [o] + [known[i] for i in says_the_same(o) - {o.entry_id} if parse_time(known[i].history[0]["at"]) < parse_time(o.history[0]["at"])]
    if not e.history:
        return []
    mine = says_the_same(e)
    seen, todo = set(mine), with_earlier(e)
    while todo:                                        # the sources, their copies, and the sources of those
        o = todo.pop()
        for i in (o.rests_on or o.derived_from):
            if i in known and i not in seen:
                todo += [x for x in with_earlier(known[i]) if x.entry_id not in seen]
                seen |= says_the_same(known[i])
    return [(known[i], parse_time(h["at"])) for i in seen - {e.entry_id} if i in known for h in known[i].history
            if h.get("status") in ("RETIRED", "SUPERSEDED") and h.get("superseded_by") not in mine]


def taken_back(e: KnowledgeEntry, entries: Iterable[KnowledgeEntry]) -> bool:
    """What `e` says, or what it rests on, was retired or replaced as another entry, and no person verified `e` after that."""
    ends, looked = [at for _o, at in ended_sources(e, entries)], _by_a_person(e)
    return bool(ends) and (looked is None or looked < max(ends))


def fresh(e: KnowledgeEntry, now: str, keep_days: int | None = None) -> bool:
    """Within its window and within the project's retention period of memory (`keep_days`), whichever ends first."""
    t = parse_time(now)
    return parse_time(e.fresh_until) > t and (keep_days is None or parse_time(e.since) + timedelta(days=keep_days) > t)


def servable(entries: Iterable[KnowledgeEntry], *, now: str,
             retired_versions: Iterable[str] = (), keep_days: int | None = None) -> list[KnowledgeEntry]:
    """What the context builder may serve (AT-FR-KN-03): VERIFIED, fresh at `now`, bound to no retired version, not superseded by a VERIFIED
    entry, no copy of what was taken back, and with its text still there. Pure function over the entry set."""
    retired = set(retired_versions)
    entries = list(entries)
    replaced = {e.supersedes for e in entries if e.supersedes and e.status is EntryStatus.VERIFIED}
    return [e for e in entries
            if e.status is EntryStatus.VERIFIED and e.text is not None and fresh(e, now, keep_days) and not taken_back(e, entries)
            and not (set(e.bound_versions) & retired) and e.entry_id not in replaced]


def _not_agent(actor: Mapping[str, Any], op: str) -> None:
    kind = (actor or {}).get("kind")
    if kind not in ("human", "service") or not (actor or {}).get("id"):
        raise PolicyDenied(f"knowledge {op}: only a human or a control-plane service may {op} entries (actor kind "
                           f"{kind!r}); an agent observation never becomes a rule by itself")


class KnowledgeLifecycle:
    """`memory` is the phase 1 ProjectMemory (anything with its `propose(token, body, entry_id=...)`); `engine` is the
    core TransitionEngine; `evidence_check(basis, evidence_ref, entry)` returns None when the evidence proves this entry
    (a PASS verified run that shows what it says, an ACCEPTED ADR, a GRANTED human approval of this project) or the reason it does
    not; `freshness` is the policy's freshness window (no built-in default: CR-P3-3)."""

    def __init__(self, engine: Any, memory: Any, *, clock: Callable[[], str], freshness: timedelta,
                 evidence_check: Callable[[str, Mapping[str, Any], KnowledgeEntry], str | None] | None = None,
                 keep_days: Callable[[str], int | None] = lambda project_id: None):
        if not isinstance(freshness, timedelta) or freshness <= timedelta(0):
            raise ValidationError("freshness must be a positive window from the knowledge policy")
        self.engine, self.memory, self.clock = engine, memory, clock
        self.freshness, self.evidence_check, self.keep_days = freshness, evidence_check, keep_days

    # ------------------------------------------------------------------ reads
    def get(self, entry_id: str) -> KnowledgeEntry:
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{RECORD}", entry_id)
            found = [] if p is None else [e for e in read_entries(u, str(p.data.get("project_id"))) if e.entry_id == entry_id]
        if not found:
            raise NotFound(f"knowledge entry {entry_id} does not exist")
        return found[0]

    def entries(self, project_id: str) -> list[KnowledgeEntry]:
        with self.engine.store.read() as u:
            return read_entries(u, project_id)

    def serve(self, token: Any, project_id: str, *, kinds: Iterable[str] | None = None,
              retired_versions: Iterable[str] = ()) -> list[KnowledgeEntry]:
        """The context builder's read: the token's own project only (FR-KN-01), servable entries only."""
        if getattr(token, "project_id", None) != project_id:
            raise PolicyDenied("knowledge is served only to the token's own project")
        want = {EntryKind(k) for k in kinds} if kinds else None
        out = servable(self.entries(project_id), now=self.clock(), retired_versions=retired_versions, keep_days=self.keep_days(project_id))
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

    def adopt(self, project_id: str, rec: Mapping[str, Any], *, run_began: str | None = None) -> KnowledgeEntry:
        """The knowledge entry of a committed memory_entry, PROPOSED. Fresh from the day it was proposed, not from the day it is adopted;
        a copy of an earlier entry, and what its author derived from others, from the earliest day of those. `run_began`: of the author's run;
        None: not known, and every entry that was ever verified before counts as possibly read."""
        at, kind = rec["at"], EntryKind(rec["entry_kind"])
        have = {e.entry_id: e for e in self.entries(project_id)}
        named = tuple(dict.fromkeys(rec.get("derived_from") or ()))
        if missing := [i for i in named if i not in have or i == rec["entry_id"]]:
            raise ValidationError(f"it names {missing[0]} as its source, which is no other entry of this project")
        shown = tuple(i for i, o in have.items() if i != rec["entry_id"] and in_use(o, run_began or "0001-01-01T00:00:00Z", at))
        key = same_text(kind, rec["text"], rec.get("bound_versions") or ())
        earlier = [e for e in have.values() if e.same_text == key and parse_time(e.history[0]["at"]) <= parse_time(at)]
        since = max(earlier, key=lambda e: (parse_time(e.history[0]["at"]), e.entry_id)).since if earlier else at
        since = min([since, *(have[i].since for i in named)], key=parse_time)
        e = KnowledgeEntry(entry_id=rec["entry_id"], project_id=project_id, kind=kind, text=rec["text"], since=since,
                           text_digest=digest_of(rec["text"]), same_text=key, data_class=rec["data_class"], origin_run=rec["origin_run"],
                           status=EntryStatus.PROPOSED, evidence_ref=None,
                           fresh_until=format_time(parse_time(since) + self.freshness),
                           bound_versions=tuple(rec.get("bound_versions") or ()), supersedes=rec.get("supersedes"), derived_from=named, shown=shown,
                           history=({"at": at, "status": "PROPOSED", "by": rec["origin_run"]},))
        return self._put(e, expected_version=0, key="propose")

    def promote(self, actor: Mapping[str, Any], entry_id: str, basis: PromotionBasis | str,
                evidence_ref: Mapping[str, Any], *, rests_on: Sequence[str] | None = None) -> KnowledgeEntry:
        """`rests_on`: a person's word on which of the possible sources the entry rests; None: on all of them. What the author named stays, and
        what an earlier decision named. A person's decision starts a new period only with `evidence_ref["checked"]`, which the evidence check
        proved; without it the entry is no younger than its sources, and nothing that rests on an ended one is verified (CR-0122 point 6)."""
        _not_agent(actor, "promote")
        try:
            basis = PromotionBasis(basis)
        except ValueError:
            raise ValidationError(f"{basis!r} is not a promotion basis ({[b.value for b in PromotionBasis]})") from None
        if not isinstance(evidence_ref, Mapping) or not evidence_ref:
            raise ValidationError("promotion needs an evidence reference")
        e = self.get(entry_id)
        by_run = basis is PromotionBasis.VERIFIED_RUN
        entries = self.entries(e.project_id)
        again = e.status is EntryStatus.VERIFIED and not by_run and taken_back(e, entries)
        if e.status is not EntryStatus.PROPOSED and not again:
            raise PreconditionFailed(f"entry {entry_id} is {e.status.value}; only PROPOSED entries are promoted")
        known = (*e.derived_from, *(i for i in e.shown if i not in e.derived_from))
        if rests_on is not None and (by_run or not {*e.derived_from, *e.rests_on} <= set(rests_on) <= set(known)):
            raise ValidationError(f"a person names the sources among {list(known)}, and those its author named stay")
        before = e
        e = replace(e, rests_on=e.derived_from if by_run else tuple(known if rests_on is None else dict.fromkeys(rests_on)))
        if self.evidence_check is None:
            raise Unavailable("no evidence check is configured: promotion fails closed")
        reason = self.evidence_check(basis.value, dict(evidence_ref), e)
        if reason is not None:
            raise PreconditionFailed(f"promotion evidence refused: {reason}")
        now = self.clock()
        if not by_run and evidence_ref.get("checked"):              # checked against what holds now: its own day counts, not the earlier entry's
            e = self.anew(e)
        elif taken_back(e, entries):
            raise PreconditionFailed(f"entry {entry_id} says, or rests on, what was retired or replaced before; only a person verifies it again, "
                                     "and names what it was checked against now")
        elif not by_run:
            e = self.as_old_as_its_sources(e, entries)
        if e.text is None or not fresh(e, now, self.keep_days(e.project_id)):
            raise PreconditionFailed(f"entry {entry_id} went stale before it was verified, or its source did; an approval alone renews nothing")
        promoted = _with(e, status=EntryStatus.VERIFIED, evidence_ref=dict(evidence_ref),
                         event={"at": now, "status": "VERIFIED", "by": dict(actor), "basis": basis.value,
                                # where it came from stays recorded when it is renewed
                                **({"renewed": {"since": before.since, "evidence_ref": before.evidence_ref, "rests_on": list(before.rests_on)}}
                                   if not by_run and evidence_ref.get("checked") else {})})
        # one transaction: an old entry that stayed VERIFIED would be served again once its replacement is retired
        return self._put(promoted, expected_version=e.version, key=f"promote:{e.version}", then=self._supersede(e, now))

    def anew(self, e: KnowledgeEntry) -> KnowledgeEntry:
        """The entry with the period that a person's decision with a present check gives it: from the day it was proposed itself."""
        return self._from(e, str(e.history[0]["at"]))

    def as_old_as_its_sources(self, e: KnowledgeEntry, entries: Iterable[KnowledgeEntry]) -> KnowledgeEntry:
        """The entry with the period that an approval alone leaves it: of the oldest entry it rests on, or copies."""
        return self._from(e, min([e.since, *(o.since for o in entries if o.entry_id in e.rests_on)], key=parse_time))

    def _from(self, e: KnowledgeEntry, since: str) -> KnowledgeEntry:
        return replace(e, since=since, fresh_until=format_time(parse_time(since) + self.freshness))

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
        return KnowledgeEntry.from_record(e.entry_id, p.data, p.version, e.text)


def read_entries(view: Any, project_id: str) -> list[KnowledgeEntry]:
    """The project's entries, each with the text of its memory_entry (None when that is deleted). `view`: a read unit of the state store."""
    texts = {p.entity_id: p.data.get("text") for p in view.projections.list("record:memory_entry") if p.data.get("project_id") == project_id}
    return sorted((KnowledgeEntry.from_record(p.entity_id, p.data, p.version, texts.get(p.entity_id))
                   for p in view.projections.list(f"record:{RECORD}") if p.data.get("project_id") == project_id), key=lambda e: e.entry_id)


def _with(e: KnowledgeEntry, *, status: EntryStatus, event: Mapping[str, Any],
          evidence_ref: Mapping[str, Any] | None = None) -> KnowledgeEntry:
    return replace(e, status=status, evidence_ref=evidence_ref if evidence_ref is not None else e.evidence_ref,
                   history=(*e.history, dict(event)))
