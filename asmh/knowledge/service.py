"""C20 on a running plane (S3.3.1, S3.2.2; FR-KN-02, FR-KN-03): the round that moves knowledge entries, the owner's decisions about them, what the
context builder may serve, and the approved stack as a planning input with its citations.

How an entry moves. An agent's accepted `memory.propose` is a `memory_entry` (asmh.thread). ``round`` adopts it as a knowledge entry in PROPOSED,
so nothing between the two writes can be lost: the next round adopts what is missing. PROPOSED -> VERIFIED happens in two ways only:

* VERIFIED_RUN, by the control plane, for a lesson or a compatibility (``OBSERVED``) that says exactly what the signed evidence of its run shows
  (``proven_sentence``): this criterion passed, with these versions. The proposing run must be the one whose candidate the task ended with, the
  task SUCCEEDED, every obligation of that candidate has current signed PASS evidence, one of it is about the named criterion, and the
  candidate itself declares the named versions. A successful run proves nothing else: whether other words are true, no test of it decided.
* HUMAN_APPROVAL (or ACCEPTED_ADR, naming the ADR), by an owner's signed operation KNOWLEDGE / promote that names the digest of the text it read.
  It leaves the entry no younger than its sources. A new period for what rests on an expired, revoked or replaced source needs ``checked`` in the
  same signed operation: a criterion with signed evidence that is younger than the entry and than the end of its sources, or an accepted ADR,
  each with the versions that apply (``revalidated``). That this check is about the observation is the owner's signed word.

An entry that says the same as an earlier one keeps the earlier one's date, and is verified by no run once that one was taken back (lifecycle.py);
``open_items`` then asks the owner. Freshness never wins over retention: ``keep_days`` is the project's retention period of memory.

An entry whose evidence is revoked is retired in the next round. An entry nobody decides goes stale by its date and is no question any more.

What this trusts: the hash-chained records of the plane; the task's ``verification_job`` and evidence rows through ``evidence_of`` (the
integration worker's reading of the signed store, never the agent's word); the owner's register through the owner operations channel, which
verified the signature before it calls ``decide``. The text of an entry stays untrusted input for whoever reads it."""
from __future__ import annotations

from dataclasses import replace
from datetime import timedelta
from typing import Any, Callable, Iterable, Mapping, Sequence

from asmh.core.api import BODIES_FROM_PHASE, AsmhError, Conflict, PolicyDenied, PreconditionFailed, Unavailable, ValidationError, record_digest, thaw
from asmh.knowledge.catalogue import CatalogueSnapshot, _norm, citation_problems, plan_citations, snapshot
from asmh.knowledge.lifecycle import (CONTROL_PLANE, RECORD, EntryKind, EntryStatus, KnowledgeEntry, KnowledgeLifecycle, PromotionBasis,
                                      digest_of, ended_sources, fresh, parse_time, read_entries, servable, taken_back)

MEMORY = "memory_entry"
CITATIONS = "stack_citation"
FRESHNESS = timedelta(days=180)                     # CR-0122: the knowledge policy's window
OBSERVED = frozenset({EntryKind.LESSON, EntryKind.COMPATIBILITY})
VERIFIER = "asmh-verification-controller"
CAPABILITY, OPERATIONS = "KNOWLEDGE", ("promote", "retire")
MAX_OPEN = 50                                       # entries shown to the owner at once; the rest is counted


def entry_digest(e: KnowledgeEntry) -> str:
    """What an owner's decision binds: the entry's content and its known sources, not its status."""
    return record_digest({"entry": e.entry_id, "kind": e.kind.value, "text": e.text, "origin_run": e.origin_run,
                          "bound_versions": list(e.bound_versions), "supersedes": e.supersedes, "derived_from": list(e.derived_from), "shown": list(e.shown)})


def proven_sentence(criterion: str, versions: Sequence[str] = ()) -> str:
    """The one sentence that a verified run proves. The versions as the entry is bound to them."""
    return f"{criterion} passed" + (f" with {', '.join(versions)}" if versions else "") + "."


def criterion_of(e: KnowledgeEntry) -> str | None:
    """The criterion the entry is about when it is that sentence; None: it says something else, which no run proves."""
    criterion = (e.text or "").partition(" ")[0]
    return criterion if e.kind in OBSERVED and criterion and e.text == proven_sentence(criterion, e.bound_versions) else None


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
    ranked, withheld = screened(view, project_id, query=query, max_chars=2**62, phase=BODIES_FROM_PHASE)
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
        out.append({**m, "rests_on": list(e.rests_on), "verified_by": next((str(h.get("basis")) for h in reversed(e.history) if h.get("status") == "VERIFIED"), "")})
    return out, withheld


class KnowledgeService:
    """``evidence_of(task_id)``: rows {id, outcome, current, candidate, criterion, at} of the task's evidence, as the integration worker reads them.
    ``versions_of(project_id, commit)``: {package: version} that the commit declares for the product.
    ``revoked(project_id)``: the ids of revoked evidence. ``adr_accepted(project_id, adr_id)``: None, or why the ADR is not accepted now.
    A missing port refuses what needs it."""

    def __init__(self, engine: Any, *, clock: Callable[[], str], evidence_of: Callable[[str], Sequence[Mapping[str, Any]]] | None = None,
                 versions_of: Callable[[str, str], Mapping[str, str]] | None = None,
                 revoked: Callable[[str], Iterable[str]] | None = None, adr_accepted: Callable[[str, str], str | None] | None = None,
                 keep_days: Callable[[str], int | None] = lambda project_id: None, freshness: timedelta = FRESHNESS) -> None:
        self.engine, self.clock, self.evidence_of, self.revoked, self.adr_accepted = engine, clock, evidence_of, revoked, adr_accepted
        self.versions_of = versions_of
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
        return {"run": run_id, "task": task.entity_id, "candidate": job["candidate"], "evidence": sorted(str(r["id"]) for r in rows),
                "criteria": sorted({str(r["criterion"]) for r in rows if r.get("criterion")}), "times": {str(r["id"]): r.get("at") for r in rows}}

    def proof(self, e: KnowledgeEntry) -> dict[str, Any]:
        """The evidence of the entry's own run that shows what the entry says; raises PreconditionFailed when there is none."""
        criterion = criterion_of(e)
        if criterion is None:
            raise PreconditionFailed("a successful run proves only the sentence that a criterion passed, with the versions the entry is bound to")
        run = self.verified_run(e.project_id, e.origin_run)
        if criterion not in run["criteria"]:
            raise PreconditionFailed(f"no evidence of run {e.origin_run} is about {criterion}")
        self._commit_uses(e.project_id, run["candidate"], e.bound_versions)
        return {**{k: v for k, v in run.items() if k != "times"}, "criteria": [criterion]}

    def _commit_uses(self, project_id: str, commit: str, versions: Sequence[str]) -> None:
        if versions and self.versions_of is None:
            raise Unavailable("the versions of a commit cannot be read: no entry about versions is verified by a run")
        used = {_norm(n): v for n, v in self.versions_of(project_id, commit).items()} if versions else {}
        for b in versions:
            name, _, version = b.rpartition("@")
            if used.get(_norm(name)) != version:
                raise PreconditionFailed(f"the verified commit does not use {b}")

    def revalidated(self, e: KnowledgeEntry, checked: Mapping[str, Any]) -> dict[str, Any]:
        """What the owner checked the observation against now, proved: {run, criterion, versions} (current evidence) or {adr, versions} (independently
        approved current provenance). Returns it, for a run with the ids of the evidence; raises when it is not current, not independent of what ended,
        or not for the versions that apply."""
        keys = set(checked) if isinstance(checked, Mapping) else set()
        versions = checked.get("versions") if keys else None
        if keys not in ({"run", "criterion", "versions"}, {"adr", "versions"}) or not isinstance(versions, (list, tuple)) \
                or any(not isinstance(v, str) or not all(v.rpartition("@")[::2]) for v in versions) or not all(isinstance(checked[k], str) for k in keys - {"versions"}):
            raise ValidationError("a check is {run, criterion, versions} or {adr, versions}, the versions as name@version")
        about = {(_norm(n), v) for n, _, v in (b.rpartition("@") for b in versions)}
        if missing := [b for b in e.bound_versions if (_norm(b.rpartition("@")[0]), b.rpartition("@")[2]) not in about]:
            raise PreconditionFailed(f"the check does not say that it was made with {missing[0]}, to which the entry is bound")
        ended = ended_sources(e, self.entries.entries(e.project_id))
        if "adr" in keys:
            if self.adr_accepted is None:
                raise Unavailable("no register of decisions is composed")
            if why := self.adr_accepted(e.project_id, checked["adr"]):
                raise PreconditionFailed(why)
            if any(checked["adr"] in ((o.evidence_ref or {}).get("adr"), ((o.evidence_ref or {}).get("checked") or {}).get("adr")) for o, _at in ended):
                raise PreconditionFailed(f"{checked['adr']} is what the ended entry itself was approved on: no independent provenance")
            now = self._view(lambda u: chosen_versions(u, e.project_id))
            if wrong := sorted(f"{n}@{v}" for n, v in about if now.get(n) != v):
                raise PreconditionFailed(f"the project does not use {wrong[0]} now")
            return {"adr": checked["adr"], "versions": list(versions)}
        criterion = checked["criterion"]
        if criterion_of(e) not in (None, criterion):
            raise PreconditionFailed(f"the entry is about another criterion than {criterion}")
        run = self.verified_run(e.project_id, checked["run"])
        if criterion not in run["criteria"]:
            raise PreconditionFailed(f"no evidence of run {checked['run']} is about {criterion}")
        since = max([parse_time(str(e.history[0]["at"])), *(at for _o, at in ended)])
        if any(not isinstance(at, str) or parse_time(at) < since for at in run["times"].values()):
            raise PreconditionFailed(f"the evidence of run {checked['run']} is older than the entry, or than the end of what it rests on: it checked nothing now")
        self._commit_uses(e.project_id, run["candidate"], versions)
        left = self._view(lambda u: chosen_versions(u, e.project_id))
        if wrong := sorted(f"{n}@{v}" for n, v in about if left.get(n, v) != v):
            raise PreconditionFailed(f"the project does not use {wrong[0]} now")
        return {"run": checked["run"], "criterion": criterion, "versions": list(versions), "candidate": run["candidate"], "evidence": run["evidence"]}

    def _evidence_problem(self, basis: str, ref: Mapping[str, Any], e: KnowledgeEntry) -> str | None:
        """KnowledgeLifecycle's check, made again at the write: no caller's word is enough."""
        try:
            if ref.get("checked") and self.revalidated(e, {k: v for k, v in ref["checked"].items() if k not in ("candidate", "evidence")}) != ref["checked"]:
                return "the check is another one"
            if basis == PromotionBasis.VERIFIED_RUN.value:
                return None if self.proof(e) == dict(ref) else "the run's evidence is another one"
            if basis == PromotionBasis.ACCEPTED_ADR.value:
                return "no register of decisions is composed" if self.adr_accepted is None else self.adr_accepted(e.project_id, str(ref.get("adr")))
            return None if ref.get("authorization") and ref.get("decided_by") and ref.get("digest") == entry_digest(e) else "no signed owner decision about this text"
        except AsmhError as x:
            return x.detail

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
            elif e.status is EntryStatus.PROPOSED and criterion_of(e) is not None and fresh(e, now, keep) and not taken_back(e, entries):
                try:
                    ref = self.proof(e)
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
        run = self._view(lambda u: u.projections.get("execution_run", str(d.get("origin_run"))))
        self.entries.adopt(project_id, d, run_began=None if run is None else run.data.get("created_at"))

    # ------------------------------------------------------------------ the owner
    def open_items(self, project_id: str) -> dict[str, Any]:
        """For the owner's signing round (questions.json): what only a person can verify, newest first, with what to sign and with every known
        source: those the author named (``named``) and those its run could have read. The owner may answer ``rests_on``: the sources that count.
        ``until`` is what a signature alone gives with all of them, null when it gives nothing; ``until_if_checked`` with a present check."""
        now, keep = self.clock(), self.entries.keep_days(project_id)
        entries = self.entries.entries(project_id)
        rows = []
        for e in entries:
            if e.text is not None and e.status in (EntryStatus.PROPOSED, EntryStatus.VERIFIED) and fresh(self.entries.anew(e), now, keep):
                waits = criterion_of(e) is None or not fresh(e, now, keep)
                if taken_back(e, entries) or (e.status is EntryStatus.PROPOSED and waits):
                    rows.append(e)
        rows.sort(key=lambda e: (str(e.history[0].get("at")), e.entry_id), reverse=True)
        known = {e.entry_id: e for e in entries}

        def alone(e: KnowledgeEntry) -> str | None:
            e = replace(e, rests_on=tuple(dict.fromkeys((*e.derived_from, *e.shown))))
            got = self.entries.as_old_as_its_sources(e, entries)
            return got.fresh_until if fresh(got, now, keep) and not taken_back(e, entries) else None

        def sources(e: KnowledgeEntry) -> list[dict[str, Any]]:
            return [{"entry": i, "named": i in e.derived_from, "text": known[i].text, "state": known[i].status.value
                     if known[i].status is not EntryStatus.VERIFIED or known[i] in servable(entries, now=now, keep_days=keep) else "STALE"}
                    for i in dict.fromkeys((*e.derived_from, *e.shown)) if i in known]
        return {"entries": [{"entry": e.entry_id, "digest": entry_digest(e), "kind": e.kind.value, "text": e.text, "run": e.origin_run,
                             **({"bound_versions": list(e.bound_versions)} if e.bound_versions else {}), **({"sources": sources(e)} if e.derived_from or e.shown else {}),
                             "until": alone(e), "until_if_checked": self.entries.anew(e).fresh_until, **({"copy_of_an_entry_from": e.since} if e.since != e.history[0].get("at") else {}),
                             **({"replaces": e.supersedes} if e.supersedes else {})} for e in rows[:MAX_OPEN]],
                "more": max(0, len(rows) - MAX_OPEN)}

    def decide(self, project_id: str, operation: str, target: Mapping[str, Any], signed: Mapping[str, Any]) -> KnowledgeEntry:
        """The owner's operation KNOWLEDGE / promote {entry, digest, reason, adr?, rests_on?, checked?} or / retire {entry, digest, reason}. ``signed`` comes from the
        channel that verified the owner's file: {decided_by, authorization}. Applying the same file twice changes nothing."""
        if operation not in OPERATIONS or set(target) - {"entry", "digest", "reason", "adr", "rests_on", "checked"} or not {"entry", "digest", "reason"} <= set(target) \
                or (operation == "retire" and {"adr", "rests_on", "checked"} & set(target)) or not isinstance(target.get("rests_on", []), (list, tuple)):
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
        about = [str(i) for i in target["rests_on"]] if "rests_on" in target else None
        if "checked" in target:
            if not str(target["reason"]).strip():
                raise ValidationError("the reason says what the check shows about the observation")
            source = replace(e, rests_on=tuple(about) if about is not None else tuple(dict.fromkeys((*e.derived_from, *e.shown))))
            ref["checked"] = self.revalidated(source, target["checked"])
            ref |= {k: v for k, v in ref["checked"].items() if k == "evidence"}           # the round retires the entry when this evidence is revoked
        if "adr" in target:
            return self.entries.promote(who, e.entry_id, PromotionBasis.ACCEPTED_ADR, {**ref, "adr": str(target["adr"])}, rests_on=about)
        return self.entries.promote(who, e.entry_id, PromotionBasis.HUMAN_APPROVAL, ref, rests_on=about)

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
           "context_entries", "criterion_of", "entry_digest", "proven_sentence", "stack_citations", "stack_text"]
