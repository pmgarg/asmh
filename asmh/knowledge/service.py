"""C20 on a running plane (S3.3.1, S3.2.2; FR-KN-02, FR-KN-03): the round that moves knowledge entries, the owner's decisions about them, what the
context builder may serve, and the approved stack as a planning input with its citations.

How an entry moves. An agent's accepted `memory.propose` is a `memory_entry` (asmh.thread). ``round`` adopts it as a knowledge entry in PROPOSED,
so nothing between the two writes can be lost: the next round adopts what is missing. PROPOSED -> VERIFIED happens in two ways only:

* VERIFIED_RUN, by the control plane, for what a run can observe (``OBSERVED``): a lesson, a failed approach, a compatibility. The proposing run
  must be the one whose candidate the task ended with, the task SUCCEEDED, and every obligation of that candidate has current signed PASS
  evidence. The rule-like kinds (decision, convention, pattern, anti-pattern, domain fact) never become rules by an agent's run alone.
* HUMAN_APPROVAL (or ACCEPTED_ADR, naming the ADR), by an owner's signed operation KNOWLEDGE / promote that names the digest of the text it read.

An entry that says the same as an earlier one keeps the earlier one's date, and is verified by no run once that one was taken back (lifecycle.py);
``open_items`` then asks the owner. Freshness never wins over retention: ``keep_days`` is the project's retention period of memory.

An entry whose evidence is revoked is retired in the next round. An entry nobody decides goes stale by its date and is no question any more.

What this trusts: the hash-chained records of the plane; the task's ``verification_job`` and evidence rows through ``evidence_of`` (the
integration worker's reading of the signed store, never the agent's word); the owner's register through the owner operations channel, which
verified the signature before it calls ``decide``. The text of an entry stays untrusted input for whoever reads it."""
from __future__ import annotations

from datetime import timedelta
from typing import Any, Callable, Iterable, Mapping, Sequence

from asmh.core.api import AsmhError, Conflict, PolicyDenied, PreconditionFailed, Unavailable, ValidationError, record_digest, thaw
from asmh.knowledge.catalogue import CatalogueSnapshot, _norm, citation_problems, plan_citations, snapshot
from asmh.knowledge.lifecycle import (CONTROL_PLANE, RECORD, EntryKind, EntryStatus, KnowledgeEntry, KnowledgeLifecycle, PromotionBasis,
                                      digest_of, fresh, read_entries, servable, taken_back)

MEMORY = "memory_entry"
CITATIONS = "stack_citation"
FRESHNESS = timedelta(days=180)                     # CR-0122: the knowledge policy's window
OBSERVED = frozenset({EntryKind.LESSON, EntryKind.FAILED_APPROACH, EntryKind.COMPATIBILITY})
VERIFIER = "asmh-verification-controller"
CAPABILITY, OPERATIONS = "KNOWLEDGE", ("promote", "retire")
MAX_OPEN = 50                                       # entries shown to the owner at once; the rest is counted


def entry_digest(e: KnowledgeEntry) -> str:
    """What an owner's decision binds: the entry's content, not its status."""
    return record_digest({"entry": e.entry_id, "kind": e.kind.value, "text": e.text, "origin_run": e.origin_run,
                          "bound_versions": list(e.bound_versions), "supersedes": e.supersedes})


def chosen_versions(view: Any, project_id: str) -> dict[str, str]:
    """{package: version} the project works with now: its newest admitted dependency proposal of each name (experiments do not count)."""
    rows = [p for p in view.projections.list("record:dependency_proposal") if p.data.get("project_id") == project_id
            and p.data.get("status") == "ADMITTED" and p.data.get("scope") != "SCRATCH"]
    return {_norm(str(p.data["name"])): str(p.data["version"]) for p in sorted(rows, key=lambda p: p.last_seq)}


def _left_behind(e: KnowledgeEntry, now: Mapping[str, str]) -> set[str]:
    """The versions the entry is bound to that the project has replaced by another one."""
    out = set()
    for b in e.bound_versions:
        name, _, version = b.rpartition("@")
        if now.get(_norm(name), version) != version:
            out.add(b)
    return out


def context_entries(view: Any, project_id: str, *, now: str, query: str = "", max_chars: int,
                    keep_days: int | None = None) -> tuple[list[dict[str, Any]], list[str]]:
    """In place of asmh.thread.api.context_entries from phase 3 on (AT-FR-KN-03), same arguments plus ``now`` and the
    project's retention period of memory, same answer: (entries to serve,
    withheld ids with the reason). Provenance and screen are checked by that function as before; of what passes, only entries that are VERIFIED,
    fresh, bound to no version the project left and not replaced are served, each with ``verified_by``."""
    from asmh.thread.api import context_entries as screened
    ranked, withheld = screened(view, project_id, query=query, max_chars=2**62)
    mine = {e.entry_id: e for e in read_entries(view, project_id)}
    chosen = chosen_versions(view, project_id)
    left = {b for e in mine.values() for b in _left_behind(e, chosen)}
    good = {e.entry_id for e in servable(mine.values(), now=now, retired_versions=left, keep_days=keep_days)}
    out, used = [], 0
    for m in ranked:
        e = mine.get(m["entry_id"])
        same = e is not None and e.text_digest == digest_of(m["text"])
        if e is None or e.entry_id not in good or not same:
            withheld.append(f"{m['entry_id']}: " + (
                "not verified yet" if e is None or e.status is EntryStatus.PROPOSED else "its two records differ" if not same
                else e.status.value if e.status is not EntryStatus.VERIFIED
                else "stale, replaced, a copy of what was taken back, or about a version the project left"))
            continue
        if used + len(m["text"]) > max_chars:
            continue
        used += len(m["text"])
        out.append({**m, "verified_by": next((str(h.get("basis")) for h in reversed(e.history) if h.get("status") == "VERIFIED"), "")})
    return out, withheld


class KnowledgeService:
    """``evidence_of(task_id)``: rows {id, outcome, current, candidate} of the task's evidence, as the integration worker reads them.
    ``revoked(project_id)``: the ids of revoked evidence. ``adr_accepted(project_id, adr_id)``: None, or why the ADR is not accepted now.
    A missing port refuses what needs it."""

    def __init__(self, engine: Any, *, clock: Callable[[], str], evidence_of: Callable[[str], Sequence[Mapping[str, Any]]] | None = None,
                 revoked: Callable[[str], Iterable[str]] | None = None, adr_accepted: Callable[[str, str], str | None] | None = None,
                 keep_days: Callable[[str], int | None] = lambda project_id: None, freshness: timedelta = FRESHNESS) -> None:
        self.engine, self.clock, self.evidence_of, self.revoked, self.adr_accepted = engine, clock, evidence_of, revoked, adr_accepted
        self.entries = KnowledgeLifecycle(engine, None, clock=clock, freshness=freshness, evidence_check=self._evidence_problem,
                                          keep_days=keep_days)

    # ------------------------------------------------------------------ evidence
    def _view(self, fn: Callable[[Any], Any]) -> Any:
        with self.engine.store.read() as u:
            return fn(u)

    def verified_run(self, project_id: str, run_id: str) -> dict[str, Any]:
        """{run, task, candidate, evidence} when the run is the one its task succeeded with; raises PreconditionFailed when not (yet)."""
        def read(u: Any) -> tuple[Any, Any]:
            r = u.projections.get("execution_run", run_id)
            t = u.projections.get("task", str(r.data.get("task_id"))) if r is not None else None
            return r, t
        run, task = self._view(read)
        if run is None or run.data.get("project_id") != project_id or task is None or task.data.get("project_id") != project_id:
            raise PreconditionFailed(f"run {run_id} is not a run of a task of this project")
        job = thaw(task.data).get("verification_job") or {}
        if task.state != "SUCCEEDED":
            raise PreconditionFailed(f"task {task.entity_id} of the run is {task.state}")
        if task.data.get("current_run_id") != run_id or job.get("run_id", run_id) != run_id or job.get("by") != VERIFIER or not job.get("candidate"):
            raise PreconditionFailed(f"the verified result of task {task.entity_id} is not the work of run {run_id}")
        if self.evidence_of is None:
            raise Unavailable("no evidence store is composed: no run counts as verified")
        if self.revoked is None:
            raise Unavailable("no list of revoked evidence is composed: an entry could stay in use after its evidence was revoked")
        rows = list(self.evidence_of(task.entity_id))         # a row that could not be read names no candidate: it is missing, not left out
        if not rows or any(r.get("candidate") != job["candidate"] or r.get("outcome") != "PASS" or r.get("current") is not True for r in rows):
            raise PreconditionFailed(f"task {task.entity_id} has no complete current PASS evidence for its candidate")
        return {"run": run_id, "task": task.entity_id, "candidate": job["candidate"], "evidence": sorted(str(r["id"]) for r in rows)}

    def _evidence_problem(self, basis: str, ref: Mapping[str, Any], project_id: str) -> str | None:
        """KnowledgeLifecycle's check, made again at the write: no caller's word is enough."""
        try:
            if basis == PromotionBasis.VERIFIED_RUN.value:
                return None if self.verified_run(project_id, str(ref.get("run"))) == dict(ref) else "the run's evidence is another one"
            if basis == PromotionBasis.ACCEPTED_ADR.value:
                return "no register of decisions is composed" if self.adr_accepted is None else self.adr_accepted(project_id, str(ref.get("adr")))
            return None if ref.get("authorization") and ref.get("decided_by") and ref.get("digest") else "no signed owner decision"
        except AsmhError as e:
            return e.detail

    # ------------------------------------------------------------------ the round
    def round(self, project_id: str) -> list[dict[str, Any]]:
        """Adopt, promote, retire. Safe to repeat; one entry that fails stops no other and is told."""
        out: list[dict[str, Any]] = []
        have = {e.entry_id: e for e in self.entries.entries(project_id)}
        rows = self._view(lambda u: [(p.entity_id, thaw(p.data)) for p in u.projections.list(f"record:{MEMORY}")
                                     if p.data.get("project_id") == project_id and p.data.get("status") == "ACCEPTED"])
        for eid, d in rows:
            if eid not in have:
                out += self._each(eid, "ADOPTED", lambda d=d: self._adopt(project_id, d, have))
        gone = set(self.revoked(project_id)) if self.revoked is not None else set()
        now, keep = self.clock(), self.entries.keep_days(project_id)
        entries = self.entries.entries(project_id)
        for e in entries:
            if e.status is EntryStatus.VERIFIED and gone & set((e.evidence_ref or {}).get("evidence") or ()):
                out += self._each(e.entry_id, "RETIRED", lambda e=e: self.entries.retire(CONTROL_PLANE, e.entry_id, "its evidence was revoked"))
            elif e.status is EntryStatus.PROPOSED and e.kind in OBSERVED and e.text is not None and fresh(e, now, keep) \
                    and not taken_back(e, entries):
                try:
                    ref = self.verified_run(project_id, e.origin_run)
                except (PreconditionFailed, Unavailable):
                    continue                                                    # not yet, or never: it stays a proposal and is not served
                out += self._each(e.entry_id, "VERIFIED",
                                  lambda e=e, ref=ref: self.entries.promote(CONTROL_PLANE, e.entry_id, PromotionBasis.VERIFIED_RUN, ref))
        return out

    @staticmethod
    def _each(eid: str, done: str, act: Callable[[], Any]) -> list[dict[str, Any]]:
        try:
            act()
            return [{"entry": eid, "action": done}]
        except AsmhError as e:
            return [{"entry": eid, "action": "REFUSED", "reason": e.detail}]
        except (KeyError, TypeError, ValueError) as e:
            return [{"entry": eid, "action": "REFUSED", "reason": f"the record is not a memory entry ({type(e).__name__})"}]

    def _adopt(self, project_id: str, d: Mapping[str, Any], have: Mapping[str, KnowledgeEntry]) -> None:
        old = d.get("supersedes")
        if old is not None and self._view(lambda u: (p := u.projections.get(f"record:{MEMORY}", str(old))) is None
                                          or p.data.get("project_id") != project_id or str(old) == d["entry_id"]):
            raise ValidationError(f"it replaces {old}, which is no other entry of this project")
        self.entries.adopt(project_id, d)

    # ------------------------------------------------------------------ the owner
    def open_items(self, project_id: str) -> dict[str, Any]:
        """For the owner's signing round (questions.json): the proposals that only a person can verify, newest first, with what to sign."""
        now, keep = self.clock(), self.entries.keep_days(project_id)
        entries = self.entries.entries(project_id)
        rows = [e for e in entries if e.status is EntryStatus.PROPOSED and e.text is not None and fresh(self.entries.anew(e), now, keep)
                and (e.kind not in OBSERVED or taken_back(e, entries) or not fresh(e, now, keep))]
        rows.sort(key=lambda e: (str(e.history[0].get("at")), e.entry_id), reverse=True)
        return {"entries": [{"entry": e.entry_id, "digest": entry_digest(e), "kind": e.kind.value, "text": e.text, "run": e.origin_run,
                             "until": self.entries.anew(e).fresh_until, **({"copy_of_an_entry_from": e.since} if e.since != e.history[0].get("at") else {}),
                             **({"replaces": e.supersedes} if e.supersedes else {})} for e in rows[:MAX_OPEN]],
                "more": max(0, len(rows) - MAX_OPEN)}

    def decide(self, project_id: str, operation: str, target: Mapping[str, Any], signed: Mapping[str, Any]) -> KnowledgeEntry:
        """The owner's operation KNOWLEDGE / promote {entry, digest, reason, adr?} or / retire {entry, digest, reason}. ``signed`` comes from the
        channel that verified the owner's file: {decided_by, authorization}. Applying the same file twice changes nothing."""
        if operation not in OPERATIONS or set(target) - {"entry", "digest", "reason", "adr"} or not {"entry", "digest", "reason"} <= set(target) \
                or (operation == "retire" and "adr" in target):
            raise ValidationError(f"{CAPABILITY} / {operation}: the target is {{entry, digest, reason}}")
        if not signed.get("decided_by") or not signed.get("authorization"):
            raise PolicyDenied("a knowledge decision needs the owner's verified file")
        e = self.entries.get(str(target["entry"]))
        if e.project_id != project_id:
            raise PolicyDenied("the entry belongs to another project")
        if target["digest"] != entry_digest(e):
            raise Conflict("the entry's text is not the one that was signed")
        who = {"id": str(signed["decided_by"]), "kind": "human"}
        if operation == "retire":
            return e if e.status is EntryStatus.RETIRED else self.entries.retire(who, e.entry_id, str(target["reason"]))
        ref = {"decided_by": who["id"], "authorization": str(signed["authorization"]), "digest": str(target["digest"])}
        if e.status is EntryStatus.VERIFIED and (e.evidence_ref or {}).get("authorization") == ref["authorization"]:
            return e
        if "adr" in target:
            return self.entries.promote(who, e.entry_id, PromotionBasis.ACCEPTED_ADR, {**ref, "adr": str(target["adr"])})
        return self.entries.promote(who, e.entry_id, PromotionBasis.HUMAN_APPROVAL, ref)

    # ------------------------------------------------------------------ the approved stack (S3.2.2)
    def cite(self, project_id: str, catalogue: Mapping[str, Any] | None, plan_digest: str, *, profile: str | None = None) -> dict[str, Any] | None:
        """AT-FR-KN-02: which approved-stack entry each technology of the plan rests on, recorded per plan (``plan_digest``: the current design
        record), catalogue and set of chosen versions. None: the organisation has no catalogue. Asking again for the same writes nothing."""
        if catalogue is None:
            return None
        snap = snapshot(catalogue)
        choices = [{"name": n, "version": v} for n, v in sorted(self._view(lambda u: chosen_versions(u, project_id)).items())]
        rec = {"plan_digest": plan_digest, **stack_citations(snap, choices, profile=profile)}
        rid = "art_" + record_digest({"citation": project_id, **rec}).split(":", 1)[1][:26].upper()
        if self._view(lambda u: u.projections.get(f"record:{CITATIONS}", rid)) is None:
            self.engine.put_record(CITATIONS, rid, rec, project_id=project_id, actor=dict(CONTROL_PLANE), idempotency_key=f"cite:{rid}")
        return {"id": rid, **rec}


# ------------------------------------------------------------------------------------------------ the approved stack
def stack_citations(snap: CatalogueSnapshot, choices: Sequence[Mapping[str, Any]], *, profile: str | None = None) -> dict[str, Any]:
    """{catalogue_digest, choices, citations, research_seeds}. A version the range grammar cannot read (1.2.0rc1) is never taken as approved."""
    plain, odd = [], []
    for c in choices:
        try:
            plan_citations(snap, [c], profile=profile)
            plain.append(dict(c))
        except ValidationError:
            odd.append(f"{c['name']}@{c['version']}")
    got = plan_citations(snap, plain, profile=profile)
    plan = {"catalogue_digest": snap.digest, "choices": plain, "citations": dict(got.cited), "research_seeds": list(got.research_seeds)}
    if problems := citation_problems(snap, plan, profile=profile):
        raise ValidationError(f"the citations do not hold: {problems[:3]}")
    return {**plan, "research_seeds": sorted([*got.research_seeds, *odd])}


def approved_names(catalogue: Mapping[str, Any] | None, *, profile: str | None = None) -> tuple[str, ...]:
    """The names for the depth selector (C09.1 rule 1) and for dependency admission (``OrgContext.approved_stack``, C19.5)."""
    if catalogue is None:
        return ()
    return tuple(sorted({e.name for e in snapshot(catalogue).stack if e.profile is None or e.profile == profile}))


def stack_text(catalogue: Mapping[str, Any] | None, *, profile: str | None = None) -> str | None:
    """The approved stack as an input of discovery, design, research and planning. None: no catalogue, or nothing in it for this profile."""
    if catalogue is None:
        return None
    snap = snapshot(catalogue)
    rows = [e for e in snap.stack if e.profile is None or e.profile == profile]
    if not (rows or snap.template_refs or snap.adr_refs):
        return None
    lines = [f"The organisation's approved stack (catalogue {snap.digest}). Choose from it where it fits and name the entry id in brackets, for "
             "example [stack-1], where you state the choice. A technology that is not in it needs a reason and research."]
    lines += [f"[{e.entry_id}] {e.category}: {e.name} {e.versions}" + (f" ({', '.join(e.adr_refs)})" if e.adr_refs else "") for e in rows]
    lines += [f"Template: {t['name']} ({t['artifact_id']}, {t['digest']})" for t in snap.template_refs]
    lines += [f"Past decision: {a}" for a in snap.adr_refs]
    return "\n".join(lines)


__all__ = ["CAPABILITY", "CITATIONS", "FRESHNESS", "KnowledgeService", "OBSERVED", "OPERATIONS", "approved_names", "chosen_versions",
           "context_entries", "entry_digest", "stack_citations", "stack_text"]
