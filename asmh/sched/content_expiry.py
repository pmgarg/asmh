"""Deletion of content at the end of its retention period (NFR-PR-02, NFR-PR-03; LLD C19.4; review finding SEC-01).

Every value the plane's stores hold is sealed under the key of one retention scope: a data class and the day of writing
(asmh.security.project_crypto). Nothing that a project does later renews that period (DEC28-05). `ContentExpiry.run()`, part of the daily `data_lifecycle` job, ends every scope whose
period is over. The owner's signed holds that wait in the inbox are applied first, and nothing is destroyed while one is unread
(`OwnerOperations.take_holds`). For each scope, and each step safe to repeat after a crash:

1. a legal hold on it (the project, the class, or anything the scope holds) keeps it: the conflict is logged, nothing changes;
2. the intent is recorded in the operations project's hash-chained log (`record:content_expiry`, PENDING), with the count and the digest of
   the list of what the scope holds; from here on the scope is withheld;
3. the holds are read again, under the lock a new hold is placed with, and the key is destroyed: in the KMS, its snapshots and every
   custodian copy. The ciphertext in the backups and in the shipped log opens nowhere from then on. What the verification controller's
   service keeps of the project it ends itself, under its own keys and by its own clock, and its receipt goes into the log
   (asmh/verify/controller_retention.py). It is asked once per run what it keeps and until when, and everything is decided from that one
   answer. Before the intent it is asked whether it would end the scope, and it ends its part before the key here is destroyed, so its
   refusal finds that key whole (V-WCC-03). Every key that is destroyed here is written into that service's records first (`record_end`,
   DEC28-05). While it does not answer or cannot write, no key is destroyed, and the job FAILS (V-YBB-06);
4. the content is deleted from the stores. What no store may change stays as ciphertext that nothing opens: the events (the hash
   chain covers their sealed form), the evidence rows, the stored answers (so a request sent again is told that its answer is
   gone, and is not performed twice) and the log lines. Ids, digests, classes and metadata stay for the audit;
5. every copy of the key is looked for. While one is left or cannot be read, the intent stays open and the job FAILS;
6. a backup away from the computer may hold the key too, and nothing here reaches it. While one that was made before the end is not gone,
   the log records HERE: the key is destroyed on this computer, and these copies may still hold it. That is not called a proof
   (DEC28-05). A later run looks again; once the owner signed that the older ones are
   destroyed (asmh.evals.key_recovery), it goes on;
7. the lifecycle manager signs the proof of deletion, and the log records DONE with its digest.

A project that is being retired (FR-OP-05) does not wait for its periods: `end(project, data_class)` ends the scopes of one class at once, by
the same seven steps and with its own reason in the log and in the proof, and `left` says what is not ended. It does so only while the
project's state is RETIRING, and its caller (asmh.ops.retirement) only on the owner's own decision. The verification controller's service
keeps to its own clock: a scope of which it holds a part waits here for the period to be over there.

What is trusted: the log alone says that a scope expired (never the KMS file, which says so too but which whoever writes the data
volume can change). A key that comes back with an older KMS file or custodian copy is destroyed again by the next run.

What it does not reach: the state of the operations project (holds, key decisions and proofs outlive what they are about), content
sealed before there were scopes (only the whole project's deletion ends it), and copies nobody told the plane of (a copy of the disk)."""
from __future__ import annotations

import fcntl
import hashlib
import os
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping

from asmh.core.api import AsmhError, Conflict, NotFound, PolicyDenied, Unavailable, canonical_json, new_id
from asmh.security.api import ContentItem, RetentionIncomplete, SealRefused, content_items, last_events, list_digest, scope_begins, scope_class, scope_due, undated_due

RECORD = "content_expiry"
PENDING, HERE, DONE, HELD = "PENDING", "KEY_DESTROYED_HERE", "DONE", "RETAINED_LEGAL_HOLD"
ENDED = (HERE, DONE)                                 # nothing on this computer opens the scope any more
REASON = "retention period expired"
RETIRED = "the project is retired"
SERVICE = "verification controller"                 # how the names of its stores begin
THERE = frozenset({"TEST_DATA", "EVIDENCE_AUDIT"})     # the classes it keeps: tests, what they printed, manifests
RESTS_ON = frozenset({"SPEC", "EVIDENCE_AUDIT", "TEST_DATA"})
SOON_S = 30 * 86400.0
CONTROLLER = {"id": "asmh-control-plane", "kind": "service"}


def _proof_id(intent: str) -> str:
    return "evd_" + intent.split("_", 1)[1]


class ContentExpiry:
    def __init__(self, cp: Any):
        self.cp = cp
        # the verification controller's service for the one project whose protected tests it holds (asmh.verify.api.VerificationService);
        # a plane of upkeep is given it (asmh.evals.standing_maintenance)
        self.service: Any = getattr(cp, "verification_service", None)
        self.silent: str | None = None                 # why it did not answer; within `one_answer` a later answer does not take that back
        self._answer: dict[str, Any] | None = None     # what it said, within `one_answer`

    @property
    def dp(self) -> Any:
        return self.cp.data_protection

    def _serves(self, project: str) -> bool:
        return self.service is not None and self.service.project == project

    @contextmanager
    def one_answer(self) -> Iterator[None]:
        """V-WCC-03: all that is decided inside rests on one answer of the service. Asked again and again, it was silent once and then not,
        and what only the lost answer named (a longer period, an undated day) counted as not there."""
        if self._answer is not None:
            yield
            return
        self._answer = self._holdings()
        try:
            yield
        finally:
            self._answer = None

    def _holdings(self, *, again: bool = False) -> dict[str, Any]:
        """What the service keeps; nothing, and `silent` says why, while it does not answer. What is decided from it asks `_unheard`.
        `again`: as it is now, not as it was at the beginning of `one_answer`."""
        if self._answer is not None and not again:
            return self._answer
        if self._answer is None:
            self.silent = None
        if self.service is not None:
            try:
                return self.service.holdings()
            except Unavailable as e:
                self.silent = str(e) or type(e).__name__
        return {"keys": (), "items": (), "undated": {}, "periods": {}, "status": None}

    def record_end(self, record: str) -> None:
        """DEC28-05: a key of this deployment is destroyed next. The service writes that down where this user cannot, or nothing is destroyed: a
        restoration from an older backup asks there what was deleted."""
        if self.service is not None:
            self.service.record_end(record)

    def away_there(self) -> dict[str, tuple[float, str | None]]:
        """The backups away from the computer that the service knows."""
        return {} if self.service is None else {n: (at, gone) for n, (at, gone) in self.service.deletion_records()["away"].items()}

    def _unheard(self, project: str, scope: str) -> bool:
        """Whether the silent service may keep a part of the scope."""
        return self.silent is not None and self._serves(project) and scope_class(scope) in THERE

    def _keys_there(self, *, again: bool = False) -> set[tuple[str, str]]:
        """(project, scope) of the keys that the service has."""
        return {(self.service.project, s) for s in self._holdings(again=again)["keys"]}

    def _copies(self, project: str, scope: str, there: set[tuple[str, str]] | None = None) -> list[str]:
        """Where a scope's key still is, or may be. `there`: `_keys_there`, asked for before; without it the service is asked now."""
        mute = False
        if there is None:
            there = self._keys_there(again=True)
            mute = self._unheard(project, scope)
        return (self.dp.kms.scope_copies(project, scope) + ([f"the {SERVICE}'s service"] if (project, scope) in there else [])
                + ([f"the {SERVICE}'s service, which does not answer"] if mute else []))

    # ------------------------------------------------------------------------------------------------ the log
    def records(self) -> dict[tuple[str, str], dict[str, Any]]:
        """(project, scope) -> its latest record, in log order. PolicyDenied when one is not sealed (forged)."""
        out: dict[tuple[str, str], dict[str, Any]] = {}
        for r in self.cp._security_rows(RECORD, "content expiry"):
            key = (r["subject_project"], r["scope"])
            out.pop(key, None)
            out[key] = r
        return out

    def pin(self) -> None:
        """Withhold every scope the log says is deleted, or being deleted, and what a restoration left out (`ended_by_another`)."""
        for (project, scope), r in self.records().items():
            if r["status"] in (PENDING, *ENDED):
                self.dp.cipher.expire(project, scope, r.get("lists") or {})
        for project, scope in self.dp.kms.destroyed_scopes():
            if project not in self.dp.cipher.lasting and self.cp._of_this_log(project) and self.ended_by_another(project, scope):
                self.dp.cipher.expire(project, scope)

    def _record(self, project: str, scope: str, status: str, data: Mapping[str, Any]) -> str:
        rid = new_id("art")
        self.cp.engine.put_record(
            RECORD, rid, {"project_id": self.dp.project, "subject_project": project, "scope": scope, "data_class_of_scope": scope_class(scope),
                          "status": status, "at": self.dp.cipher.today(), **data},
            project_id=self.dp.project, actor=dict(CONTROLLER), idempotency_key=rid)
        return rid

    # ------------------------------------------------------------------------------------------------ what is there
    def stores(self) -> dict[str, Any]:
        cp, roots = self.cp, self.dp.roots
        return {"state": getattr(cp.store, "path", None), "evidence": roots["evidence"], "artifacts": roots["artifacts"],
                "protected tests": cp.protected_root, "logs": roots["logs"], "run archive": roots["run archive"]}

    def items(self, *, there: bool = True) -> list[Any]:
        """What the stores hold; `there`: and the verification controller's service, unless it is `silent`."""
        other = [] if not there else [ContentItem(store, self.service.project, tag, scope, at, ident)
                                      for store, tag, scope, at, ident in self._holdings()["items"]]
        return [x for x in [*content_items(self.stores(), operations_project=self.dp.project), *other]
                if x.store == "run archive" or self.cp._of_this_log(x.project)]

    def _projects(self) -> set[str]:
        """The projects of this log, and the operations project."""
        path = getattr(self.cp.store, "path", None)
        return set() if path is None else {*last_events(path), self.dp.project}

    def _begin_old_states(self, there: Iterable[tuple[str, str]]) -> None:
        """What a project other than the operations project keeps in a scope without a day is from before 28 December 2026, when its period
        began anew with every use. It counts from the first look at it, once: nobody noted when it was written, so never too early."""
        known = self.dp.kms.undated()
        for project, scope in there:
            if project not in self.dp.cipher.lasting and scope_begins(scope) is None and (project, scope) not in known:
                self.dp.kms.note_undated(project, scope)

    def due_at(self, project: str, scope: str, undated: Mapping[tuple[str, str], float | None],
               named: Mapping[tuple[str, str], int] | None = None) -> float | None:
        """From when the job ends a scope, or None: not to be said yet. `named`: :meth:`_named`; a scope ends as a whole, with one
        proof of deletion, so all of it is kept for the longer period."""
        days = max(self.dp.store._days(project, scope_class(scope)), (named or {}).get((project, scope), 0))
        return undated_due(undated[(project, scope)], days) if (project, scope) in undated else scope_due(scope, days)

    def _undated(self) -> dict[tuple[str, str], float | None]:
        """Kms.undated, here and at the verification controller's service, which looks at the clock itself; of two dates the later one."""
        out = dict(self.dp.kms.undated())
        for scope, since in self._holdings()["undated"].items():
            key = (self.service.project, scope)
            out[key] = None if since is None or out.get(key, 0.0) is None else max(since, out.get(key, 0.0))
        return out

    def _named(self) -> dict[tuple[str, str], int]:
        """V-YBB-02: the days that the deployment file names for what the verification controller's service keeps."""
        return {} if self.service is None else {(self.service.project, s): days for s, days in self._holdings()["periods"].items()}

    def ends_soon(self) -> list[tuple[str, str, datetime | None]]:
        """(project, scope, when; None: the service that keeps it did not answer) of what the projects of this log rest on, their specification, audit trail and tests, that ends within
        SOON_S and that no hold keeps."""
        with self.one_answer():
            mine, now, undated, named = self._projects() - self.dp.cipher.lasting, self.dp.cipher.today(), self._undated(), self._named()
            keys = {(p, s) for p in mine for s in self.dp.kms.scopes(p)} | {k for k in self._keys_there() if k[0] in mine}
            at = {k: self.due_at(*k, undated, named) for k in keys if scope_class(k[1]) in RESTS_ON}
            return [(p, s, None if self._unheard(p, s) else datetime.fromtimestamp(t, timezone.utc)) for (p, s), t in sorted(at.items())
                    if t is not None and (self._unheard(p, s) or now < t <= now + SOON_S) and self.held(p, s, scope_class(s)) is None]

    def not_yet(self, project: str, scope: str | None) -> bool:
        """Whether the period of a scope still runs although the day in its name and the project's period say that it is over: it is
        undated, or the deployment file names a longer period for what the verification controller's service keeps of it."""
        if scope is None:
            return False
        with self.one_answer():
            undated, named = self._undated(), self._named()
            if self._unheard(project, scope):
                return True                                         # nobody can say that it is over; the job and the check say why
        if (project, scope) not in {*undated, *named}:
            return False
        at = self.due_at(project, scope, undated, named)
        return at is None or at > self.dp.cipher.today()

    def undated(self) -> list[tuple[str, str]]:
        """The scopes of this log that were written to while the time could not be believed and are not deleted (reported)."""
        gone = {k for k, r in self.records().items() if r["status"] in ENDED}
        return sorted(k for k in self.dp.kms.undated() if k not in gone and "/" in k[1] and self.cp._of_this_log(k[0]))

    def pending(self) -> bool:
        """Whether the job would destroy anything now: a scope whose period is over and that no hold keeps, a record past its own
        period, or a deletion that an earlier run did not finish. `silent` says whether that is all that can be said."""
        with self.one_answer():
            records, there = self.records(), self._keys_there()
            return (any(r["status"] == PENDING and not self._unheard(*k) or r["status"] in ENDED and self._copies(*k, there)
                        or r["status"] == HERE and not self.dp.store.withheld(_proof_id(r["intent"]), ()) for k, r in records.items())
                    or any(self.held(p, s, scope_class(s)) is None for p, s in self.due()) or self.dp.store.any_due() or self._orders_undone())

    def _orders_undone(self) -> bool:
        try:
            return bool(self.cp.orders_to_repeat())
        except Unavailable:                                          # `silent` says it, which the caller of `pending` reports
            return False

    def scopes_of(self, project: str, item: str) -> set[str | None]:
        """The scopes that hold what `item` names in the project: an event, a record of the state (its entity id), an evidence or
        revocation record, an artifact's digest, a protected test. None in it: content without a scope. Empty: nothing has that name."""
        items = [x for x in self.items(there=self._serves(project)) if x.project == project]
        found = {x.scope for x in items if x.ident == item}
        with self.cp.store.read() as u:
            named = {e.id for e in u.events.since(0, project_id=project) if e.subject_id == item}
        return found | {x.scope for x in items if x.store == "state" and x.ident in named}

    def held(self, project: str, scope: str | None, data_class: str) -> str | None:
        """The legal hold that keeps a scope of the project, or None. A hold on one item keeps the whole scope it lies in, since one
        key opens all of it; a hold on something that cannot be found any more keeps everything."""
        for h in self.dp.store.holds(project):
            what = h["scope"]
            if what in ("project", f"class:{data_class}"):
                return what
            if what.startswith("class:"):
                continue
            try:
                if self.dp.store.get(what).project_id == project:
                    continue                                        # a record of the ProtectedStore, under its own key
            except NotFound:
                pass
            where = self.scopes_of(project, what)
            if not where or scope in where:
                return what
        return None

    def ended_by_another(self, project: str, scope: str) -> bool:
        """V-WB-06: the operations project, and so its keys, is the one thing all trials of a deployment share, and each trial has its own
        log. Whichever job comes first ends a scope that is over. DEC28-05: and a restoration from an older backup leaves out what ended
        since (asmh.evals.current_deletions), which the restored log cannot know. A destroyed key that this log does not record is one of these, and no
        more, only when by this plane's own time and period the scope was due and no hold of this plane is on it."""
        try:
            if (project, scope) in self.records():
                return False
        except PolicyDenied:                                        # a forged record: `problems` says so
            return False
        now = self.dp.cipher.today()
        at = self.due_at(project, scope, self.dp.kms.undated())
        return (at is not None and at <= now and (project, scope) in self.dp.kms.destroyed_scopes()
                and self.held(project, scope, scope_class(scope)) is None)

    def ended_elsewhere(self, project: str, scope: str) -> bool:
        """V-ZB-02: the trials of a deployment share the volumes, so a backup and its drill also see what the job of another trial
        deleted. Its log says so and not this one's. Here its destroyed key does: one that is only missing stays a loss."""
        if self.cp._of_this_log(project):
            return self.ended_by_another(project, scope)
        return (project, scope) in self.dp.kms.destroyed_scopes()

    def _listed(self, project: str, scope: str) -> list[list[str]]:
        """What the scope holds, for the intent, [store, id]. What names the scope must open under its key first: the name in a header
        proves nothing (V-WB-05). The artifacts another trial's job already deleted with this scope are named too."""
        dp, out = self.dp, {(x.store, x.ident) for x in self.items() if (x.project, x.scope) == (project, scope)}
        if dp.kms.scope_copies(project, scope):
            try:
                if any(s == "evidence" for s, _ in out):
                    with closing(dp.evidence_store(project, None)) as store:
                        store.require_open(i for s, i in out if s == "evidence")
                for s, i in out:
                    if s == "artifacts":
                        dp.artifact_store(project).get(i)
            except (PolicyDenied, Conflict) as e:
                raise RetentionIncomplete(f"what names this scope does not open under its key, nothing was deleted: {e}") from e
        if self._artifacts(project) is not None:
            out |= {("artifacts", d) for d in dp.artifact_store(project).named().get(scope, ())}
        return sorted([s, i] for s, i in out)

    def _artifacts(self, project: str) -> Path | None:
        root = self.dp.roots["artifacts"]
        return Path(root) / project if root is not None and (Path(root) / project).is_dir() else None

    def due(self) -> list[tuple[str, str]]:
        """(project, scope) of every scope past its period that the log does not record as deleted, without what is `_unheard`."""
        with self.one_answer():
            return self._due()

    def _due(self) -> list[tuple[str, str]]:
        done = {k for k, r in self.records().items() if r["status"] in ENDED}
        gone = {r["subject_project"] for r in self.cp._key_status_records() if r["status"] in ("SHREDDED", "SHRED_PENDING")}
        mine = self._projects()
        there = {(x.project, x.scope) for x in self.items() if x.scope is not None}
        there |= {(p, s) for p in mine for s in self.dp.kms.scopes(p)} | {k for k in self._keys_there() if k[0] in mine}
        self._begin_old_states(there)
        now, undated, named = self.dp.cipher.today(), self._undated(), self._named()
        out = []
        for project, scope in sorted(there - done):
            at = self.due_at(project, scope, undated, named)
            if project not in gone and at is not None and at <= now and not self._unheard(project, scope):
                out.append((project, scope))
        return out

    # ------------------------------------------------------------------------------------------------ the job
    def run(self) -> list[dict[str, Any]]:
        """End every scope that is due and every one an earlier run did not finish. RetentionIncomplete when one could not be
        ended, or nobody can say whether it is due, after all the others were."""
        with self.one_answer():
            return self._run()

    def _run(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        failed: list[str] = []
        records, there = self.records(), self._keys_there()
        for key, r in sorted(records.items()):
            if r["status"] in ENDED:
                try:
                    done = self._again(*key, r, there)
                except Exception as e:  # noqa: BLE001 - as below
                    failed.append(f"{key[1]} of {key[0]}: {e}"[:300])
                    continue
                if done is not None:
                    out.append(done)
        todo = [(k, r["_id"]) for k, r in sorted(records.items()) if r["status"] == PENDING]
        open_ = {k for k, _ in todo}
        for (project, scope), intent in [*todo, *((k, None) for k in self.due() if k not in open_)]:
            try:
                with self._alone(project):
                    out.append(self._end(project, scope, intent))
            except Exception as e:  # noqa: BLE001 - one scope never keeps the others; the job is recorded FAILED below
                failed.append(f"{scope} of {project}: {e}"[:300])
        if self.silent is not None:
            failed.append(f"nobody can say what the {SERVICE}'s service keeps of {self.service.project}: {self.silent}")
        if failed:
            raise RetentionIncomplete("content past its retention period is not deleted everywhere: " + "; ".join(failed[:10]))
        return out

    def _again(self, project: str, scope: str, r: Mapping[str, Any], there: set[tuple[str, str]]) -> dict[str, Any] | None:
        """A scope that has ended: its key is destroyed again where an older KMS file or custodian copy brought it back, and a proof that is
        still owed is signed if it can be now. What this added, or None."""
        if self._copies(project, scope, there):
            self.dp.kms.destroy_scope(project, scope)
            if (project, scope) in there:
                self._end_there(project, scope)
            if left := self._copies(project, scope):
                raise RetentionIncomplete(f"its key is still in {', '.join(left)}")
        return self._prove(project, scope, r) if r["status"] == HERE else None

    # ------------------------------------------------------------------------------------------------ the end of a retired project
    def left(self, project: str, data_class: str) -> list[str]:
        """What of a class of the project is not ended: each scope whose key is somewhere, or whose deletion or proof is owed."""
        with self.one_answer():
            records, there = self.records(), self._keys_there()
            mine = {s for s in self.dp.kms.scopes(project)} | {s for p, s in (*there, *records) if p == project}
            out = []
            for scope in sorted(s for s in mine if scope_class(s) == data_class):
                status = records.get((project, scope), {}).get("status")
                if status == PENDING or self._copies(project, scope, there):
                    out.append(scope)
                elif status == HERE:
                    out.append(f"{scope} (a backup away from this computer may still hold its key)")
            if self._unheard(project, data_class):
                out.append(f"what the {SERVICE}'s service keeps of it, which does not answer")
            return out

    def end(self, project: str, data_class: str) -> None:
        """End every scope of a class of a retiring project now (module doc). RetentionIncomplete when one could not be ended, after all the
        others were; one under a legal hold is logged and stays, and `left` names it."""
        with self.cp.store.read() as u:
            state = getattr(u.projections.get("project", project), "state", None)
        if state != "RETIRING" or project in self.dp.cipher.lasting or not self.cp._of_this_log(project):
            raise PolicyDenied(f"project {project} is {state or 'not one of this plane'}: only what a retiring project holds ends before its period is over")
        failed = []
        with self.one_answer():
            there = self._keys_there()
            records = {s: r for (p, s), r in self.records().items() if p == project}
            for scope in sorted(s for s in {*self.dp.kms.scopes(project), *records, *(s for p, s in there if p == project)} if scope_class(s) == data_class):
                r = records.get(scope, {})
                try:
                    if r.get("status") in ENDED:
                        self._again(project, scope, r, there)
                    else:
                        self._end(project, scope, r["_id"] if r.get("status") == PENDING else None, RETIRED)
                except Exception as e:  # noqa: BLE001 - one scope never keeps the others
                    failed.append(f"{scope}: {e}"[:300])
        if failed:
            raise RetentionIncomplete(f"{data_class} of the retired project is not deleted everywhere: " + "; ".join(failed[:10]))

    @contextmanager
    def _alone(self, project: str) -> Iterator[None]:
        """V-ZB-05: the jobs of all trials end the scopes of the operations project, one job at a time. The next one then finds the key
        destroyed and records the same end in its own log."""
        if project != self.dp.project:
            yield
            return
        fd = os.open(Path(self.dp.kms.path).parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def _end_there(self, project: str, scope: str, *, ask: bool = False) -> dict[str, Any]:
        """Its receipt; `ask`: only whether it would end the scope, which it refuses as the end itself."""
        return self.service.end_scope(scope, self.dp.store._days(project, scope_class(scope)), ask=ask)

    def _conflict(self, project: str, scope: str, hold: str, reason: str) -> dict[str, Any]:
        self.dp.store.log({"event": "deletion.conflict", "project_id": project, "record": f"content:{scope}", "reason": "legal hold",
                           "hold": hold, "request": reason})
        return {"project": project, "scope": scope, "outcome": HELD, "hold": hold}

    def _end(self, project: str, scope: str, intent: str | None, reason: str = REASON) -> dict[str, Any]:
        """`reason`: of a new intent; one that is there keeps its own."""
        dp, tag = self.dp, scope_class(scope)
        if self._unheard(project, scope):
            raise RetentionIncomplete(f"the {SERVICE}'s service may keep a part of it and does not answer")
        if getattr(dp.lifecycle.signer, "absent", False):
            hold = self.held(project, scope, tag) if intent is None else None
            if hold is not None:
                return self._conflict(project, scope, hold, reason)
            raise RetentionIncomplete("no signing service for the proof of deletion is given: nothing was deleted")
        if intent is None:
            hold = self.held(project, scope, tag)
            if hold is not None:
                return self._conflict(project, scope, hold, reason)
            if (project, scope) in self._keys_there():
                self._end_there(project, scope, ask=True)
            if dp.kms.scope_copies(project, scope) and self.ended_by_another(project, scope):          # DEC28-05: restored without it; the custodian's
                dp.kms.destroy_scope(project, scope)                                                  # copies from before the restoration still know it
            what = self._listed(project, scope)
            counts = {s: sum(1 for x in what if x[0] == s) for s in sorted({x[0] for x in what})}
            intent = self._record(project, scope, PENDING, {
                "reason": reason, "records": counts, "lists": {s: list_digest(i for st, i in what if st == s) for s in counts}, "list_digest": "sha256:" + hashlib.sha256(canonical_json(what)).hexdigest()})
        rec = next(r for r in self.records().values() if r["_id"] == intent)
        reason = rec["reason"]
        with dp.hold_lock:
            hold = self.held(project, scope, tag) if self._copies(project, scope) else None      # a hold came in between
            if hold is None:
                dp.cipher.expire(project, scope, rec.get("lists"))
                receipt = None
                if (project, scope) in self._keys_there() or any(s.startswith(SERVICE) for s in rec["records"]):
                    if not self._serves(project):
                        raise RetentionIncomplete(f"the {SERVICE}'s service holds a part of it and is not reachable from here")
                    receipt = self._end_there(project, scope)
                destroyed = dp.kms.destroy_scope(project, scope)
        if hold is not None:
            dp.kms.keep_scope(project, scope)
            self._record(project, scope, HELD, {"intent": intent, "hold": hold, "reason": reason})
            dp.cipher.unexpire(project, scope)
            return self._conflict(project, scope, hold, reason)
        emptied = self._delete(project, scope)
        left = self._copies(project, scope)
        if dp.custody is not None and dp.backups is not None and not dp.custody.backups():
            left.append("the custodian's copies (none can be found: is the custody volume open?)")
        if left:
            raise RetentionIncomplete(f"no proof of deletion yet: the key is in, or cannot be looked for in, {', '.join(left)}")
        ended = {"intent": intent, "reason": reason, "records": dict(rec["records"]), "list_digest": rec["list_digest"], "lists": rec.get("lists"), "destroyed": destroyed,
                 "emptied": emptied, **({"verification_controller": receipt} if receipt is not None else {})}
        done = self._prove(project, scope, ended)
        if done is not None:
            return done
        away = dp.store.withheld(_proof_id(intent), ())
        here = self._record(project, scope, HERE, {**ended, "may_still_hold_the_key": away})
        return {"project": project, "scope": scope, "outcome": HERE, "record": here, "may_still_hold_the_key": away}

    def _prove(self, project: str, scope: str, ended: Mapping[str, Any]) -> dict[str, Any] | None:
        """The signed proof and its record, once no copy of the key can exist (module doc, steps 6 and 7); None: not yet. `ended`: what the
        end on this computer did."""
        dp, proof_id = self.dp, _proof_id(ended["intent"])
        if dp.store.withheld(proof_id, dp.kms.scope_copies(project, scope)):
            return None
        copies = {"kms": 0, "snapshots": 0, "custodian_copies_checked": 0 if dp.custody is None else len(dp.custody.backups())}
        proof = dp.store.scope_proof(proof_id, project, scope, ended["reason"], {
            "scope": scope, "records_by_store": dict(ended["records"]), "list_digest": ended["list_digest"], "keys_left": copies},
            dp.lifecycle.signer)
        done = self._record(project, scope, DONE, {
            **{k: ended[k] for k in ("intent", "reason", "records", "list_digest", "lists", "destroyed", "emptied", "verification_controller") if k in ended},
            "keys_left": copies, "proof_id": proof_id,
            "proof_envelope_sha256": hashlib.sha256(canonical_json(proof["envelope"])).hexdigest()})
        return {"project": project, "scope": scope, "outcome": "DELETED", "proof_id": proof_id, "record": done}

    def _delete(self, project: str, scope: str) -> dict[str, int]:
        """The content of an expired scope out of the stores (module doc, step 4)."""
        from asmh.verify.api import retire_store, store_path
        cp, dp = self.cp, self.dp
        with cp.store.transaction() as u:
            out = {"projections": u.projections.empty_scope(project, scope), "effects": u.outbox.empty_scope(project, scope)}
        if self._artifacts(project) is not None:
            out["artifacts"] = len(dp.artifact_store(project).expire(scope))
        if cp.protected_root is not None and scope_class(scope) == "TEST_DATA":
            cp.forget_protected_store(project)                        # nothing of it is served from memory
            out["protected_test_stores"] = int(retire_store(store_path(cp.protected_root, project), scope))
        return out

    # ------------------------------------------------------------------------------------------------ the check
    def problems(self) -> list[str]:
        """What the data-protection check reports: a deletion that is not finished, a deleted key that is back, a key the KMS file
        says was destroyed although no deletion is recorded."""
        try:
            records = self.records()
        except Exception as e:  # noqa: BLE001 - a forged record: nothing is taken as deleted on its word
            return [f"content expiry records: {e}"]
        out = [f"project {p}: the deletion of {s} is recorded ({r['_id']}) but not finished (the data_lifecycle job finishes it)"
               for (p, s), r in sorted(records.items()) if r["status"] == PENDING]
        out += [f"project {p}: the key of {s}, deleted at the end of its retention period, is back in {', '.join(left)}"
                for (p, s), r in sorted(records.items()) if r["status"] in ENDED and (left := self.dp.kms.scope_copies(p, s))]
        try:
            out += [f"project {p}: the {SERVICE}'s service has the key of {s} again, deleted at the end of its retention period"
                    for p, s in sorted(self._keys_there()) if records.get((p, s), {}).get("status") in ENDED]
            unsaid = self.silent
        except AsmhError as e:
            unsaid = str(e)
        if unsaid is not None:                                          # never "it keeps nothing"
            out.append(f"project {self.service.project}: the {SERVICE}'s service does not say what it keeps: {unsaid}")
        out += [f"KMS: the key of {s} of project {p} is destroyed in the KMS file but no deletion of it is recorded in the log: a "
                f"forged or swapped KMS file; recover it from the custodian copy" for p, s in sorted(self.dp.kms.destroyed_scopes())
                if (p, s) not in records and self.cp._of_this_log(p) and not self.ended_by_another(p, s)]
        named: dict[tuple[str, str, str], list[str]] = {}
        for x in self.items(there=False):                               # V-UB-03: what names a deleted scope is what was deleted
            if x.store in ("evidence", "logs") and records.get((x.project, x.scope), {}).get("status") in (PENDING, *ENDED):
                named.setdefault((x.project, x.scope, x.store), []).append(x.ident)
        for project in sorted({p for p, _ in records if self.dp.cipher.readable(p)}):           # V-WB-05: and the notes of deletion
            there = self.dp.artifact_store(project).named() if self._artifacts(project) is not None else {}
            for (p, scope), r in records.items():
                if p == project and r["status"] in (PENDING, *ENDED) and (scope in there or "artifacts" in (r.get("lists") or {})):
                    named[(p, scope, "artifacts")] = sorted(there.get(scope, ()))
        for (project, scope, store), idents in sorted(named.items()):
            try:
                self.dp.cipher.require_listed(project, scope, store, idents)
            except SealRefused as e:
                out.append(f"project {project}: {e}")
        return out


__all__ = ["ContentExpiry", "RECORD"]
