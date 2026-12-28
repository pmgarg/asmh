"""Retirement of a project: RETIRING to RETIRED (LLD C16.5; FR-OP-02, FR-OP-05; stories S6.1.2, S6.1.5; K2 P18).

The project's own retirement task (created by P16 or P17) runs a checklist. Each round looks at every step again, does what is
missing, and moves no further than the first step that is not shown to be done:

1. WORK: every other task of the project has ended, so nothing makes new content or takes a new credential;
2. ARCHIVE: the archive is exported and can still be found by its digest, or the owner declined it by their own decision;
3. CREDENTIALS: every identity, token and secret of the project is revoked, and none is found that still works;
4. INFRASTRUCTURE: everything the project runs on is taken away, and nothing of it is found;
5. DATA: for each class that is not kept, the legal holds first; then the content is deleted by the data protection of
   asmh.security, whose signed proofs are named. A held class is not deleted, and the project stays RETIRING;
6. ITEMS: open maintenance items and incidents are closed as retired with the project.

What is kept: SPEC and EVIDENCE_AUDIT, the record of what was built and why, to which this retirement belongs. They end with
their own retention periods (asmh/sched/content_expiry.py). SECRET is never in a project store: step 3 ends it in the vault.
The archive and the owner's git repository are the owner's: only what the plane keeps is deleted, and the question says so.

Before it: the owner decides about the end of THIS project in so many words, with the legal holds listed (`ask_end`). K2 P16 asks
for a current ESCALATION approval of the project, and a yes to any other question about the project is one too; so nothing is
taken away after a P16 that does not rest on this decision. P17 (abandoning before the build) is the owner's own act.

Trusted: what the target finds AFTER each step, never that a step was asked for; the owner's decision; the signature of the lifecycle
manager. The result is one signed statement about this task, these proofs and this time. P18 reads that statement, verified,
and only while it is fresh: a credential made since makes the next look say so.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Iterable, Mapping, Protocol, Sequence

from asmh.core.api import Command, NotFound, PreconditionFailed, ReadView, canonical_json, record_digest, thaw
from asmh.ops.incidents import INCIDENT
from asmh.ops.look import FRESH_S
from asmh.ops.maintenance import ITEM
from asmh.ops.records import ACTOR, CLASS, ENDED, Records, bounded, derived, grant_in_force, iso, live, when

RETIREMENT = "project_retirement"
DELETED_CLASSES = ("SOURCE_CODE", "PROMPT_TRACE", "PROJECT_MEMORY", "TEST_DATA", "CUSTOMER_DATA")
KEPT_CLASSES = ("SPEC", "EVIDENCE_AUDIT")
PREDICATE = "urn:asmh:predicate:deletion-proof:v1"        # what the trust policy lets the lifecycle manager sign: the proof about the whole project
P18_STEPS = frozenset({"deletion_proof", "credentials_revoked"})      # asmh/sched/predicates.py RETIREMENT_STEPS
RENEW_S = FRESH_S / 3
SHOWN = 10


class RetirementTarget(Protocol):
    """What the plane does and finds for a project that retires. Every method may be asked again: a second time changes nothing."""

    def export(self, project_id: str) -> Mapping[str, str]: ...     # {"reference", "digest"} of the complete archive
    def archived(self, project_id: str, digest: str) -> bool: ...    # that archive can be read now and has this digest
    def revoke(self, project_id: str) -> None: ...
    def credentials(self, project_id: str) -> Sequence[str]: ...     # identities, tokens, secrets that still work (names only)
    def decommission(self, project_id: str) -> None: ...             # through side effect intents
    def resources(self, project_id: str) -> Sequence[str]: ...       # what is still found where the project ran
    def holds(self, project_id: str) -> Sequence[str]: ...           # the scopes of its legal holds in force
    def delete(self, project_id: str, data_class: str) -> None: ...  # checks the legal holds itself as well
    def left(self, project_id: str, data_class: str) -> Sequence[str]: ...     # what of the class can still be opened here
    def proofs(self, project_id: str, data_class: str) -> Sequence[Mapping[str, str]]: ...
        # {"proof_id", "envelope_sha256"} of every signed proof of deletion of that class, its signature verified
    def sign(self, statement: bytes) -> Mapping[str, Any]: ...       # the lifecycle manager's DSSE envelope


@dataclass(frozen=True)
class RetirementReport:
    complete: bool
    done: tuple[str, ...]                         # steps found to be done in this round
    waits: tuple[str, ...]                        # why the first step that is not done is not done


class _Waits(Exception):
    pass


def _named(things: Iterable[Any]) -> str:
    all_ = [bounded(x, 200) for x in things]
    return ", ".join(all_[:SHOWN]) + (f" and {len(all_) - SHOWN} more" if len(all_) > SHOWN else "")


class Retirement:
    def __init__(self, records: Records, clock: Any, approvals: Any, ask: Callable[..., str | None], said_yes: Callable[[str, str], str | None],
                 verify: Callable[[Mapping[str, Any]], bytes | None] | None):
        """`verify(envelope)`: the payload that the lifecycle manager's key signed, or None. Without it nothing is ever complete."""
        self.approvals = approvals
        self.r, self.clock, self.ask, self.said_yes, self.verify = records, clock, ask, said_yes, verify

    # ------------------------------------------------------------------------------------------------------------ the records
    @staticmethod
    def record_id(project_id: str) -> str:
        return derived("art", project_id, RETIREMENT)

    def get(self, view: Any, project_id: str) -> Any:
        return view.projection(f"record:{RETIREMENT}", self.record_id(project_id))

    @staticmethod
    def task(view: Any, project_id: str) -> Any:
        """The project's retirement task, made by the control plane, to which the steps belong (reference kernel, B12). No agent runs a
        MAINTENANCE task, so it need not be RUNNING; one that was cancelled or failed carries nothing."""
        mine = [t for t in view.projections("task") if t.data.get("project_id") == project_id and t.data.get("kind") == "OPERATIONS"
                and (t.data.get("maintenance_item") or {}).get("kind") == "RETIREMENT_STEP"
                and (t.data.get("created_by") or {}).get("kind") == "service" 
                and t.state not in ("CANCELLED", "FAILED_TERMINAL", "INVALIDATED")]
        return max(mine, key=lambda t: t.entity_id, default=None)

    def _retiring(self, view: Any, project_id: str) -> None:
        p = view.projection("project", project_id)
        if p is None:
            raise NotFound(f"no project {project_id}")
        if p.state != "RETIRING":
            raise PreconditionFailed(f"project {project_id} is {p.state}, not RETIRING: nothing of it is taken away")

    def _keep(self, project_id: str, **new: Any) -> dict[str, Any]:
        return self.r.revise_record(RETIREMENT, self.record_id(project_id), project_id, "retire", lambda v, cur: {
            "data_class": CLASS, "began_at": iso(self.clock.dt()), "had": {}, **(cur or {}), **new})

    # ------------------------------------------------------------------------------------------------------------ the owner's decision
    def ask_end(self, project_id: str, reason: str, target: RetirementTarget, binds: Mapping[str, Any] | None) -> str:
        """Ask the owner to end a project in operation. The legal holds in the question are those the target finds, never the caller's word. `binds`: the project's present binds, as P16 compares them."""
        self.r.require_phase()
        state = self.r.read(lambda v: v.projection("project", project_id))
        if state is None or state.state != "OPERATIONS":
            raise PreconditionFailed(f"project {project_id} is not in OPERATIONS")
        if self.approvals is None or not binds:
            raise PreconditionFailed("an approval of the project's end needs the approval service and the project's binds (fail closed)")
        holds = list(target.holds(project_id))
        text = (f"end project {project_id}: take away its credentials and infrastructure and delete its source, tests, traces, memory "
                f"and customer data for good. Kept until their own periods end: its specification and audit trail. Not touched, because they are yours: "
                f"the archive and the git repository. Legal holds: {_named(holds) or 'none'}. Reason given: {bounded(reason, 300)}")
        rec = self.r.read(lambda v: self.get(v, project_id))
        last = thaw(rec.data).get("end") if rec is not None else None
        if last is not None and last["text"] == text and self.r.read(
                lambda v: (a := v.projection("approval", last["approval"])).state == "REQUESTED" and a.data["binds_digest"] == record_digest(dict(binds))):
            return last["approval"]                              # this question is open
        apr = self.approvals.request(project_id=project_id, kind="ESCALATION", subject=("project", project_id), binds=dict(binds),
                                     scope={"action": "approve.ESCALATION", "target": text}, expires_in_s=7 * 86400,
                                     requested_by={"id": ACTOR["id"], "kind": "service"},
                                     # the same one when a crash came before the note below; another one after an answer
                                     idempotency_key=f"end:{project_id}:{record_digest([dict(binds), text, last and last['approval']])}")
        digest = self.r.read(lambda v: v.projection("approval", apr).data["binds_digest"])
        self._keep(project_id, end={"approval": apr, "binds_digest": digest, "text": text})
        return apr

    def _decided(self, view: Any, project_id: str) -> bool:
        rec = self.get(view, project_id)
        end = rec.data.get("end") if rec is not None else None
        return end is not None and grant_in_force(view, end["approval"], project_id, end["binds_digest"],
                                                  subject={"type": "project", "id": project_id})

    def agreed(self, project_id: str) -> bool:
        return self.r.read(lambda v: self._decided(v, project_id))

    def begin(self, project_id: str) -> None:
        """OPERATIONS -> RETIRING (P16), once the owner said yes to exactly this end."""
        self.r.require_phase()
        p, ok = self.r.read(lambda v: (v.projection("project", project_id), self._decided(v, project_id)))
        if not ok:
            raise PreconditionFailed(f"the owner has not agreed to end project {project_id}")
        self.r.engine.transition(Command("project", project_id, "P16", p.version, ACTOR, f"retire:{project_id}:{p.version}", project_id))

    def _may_end(self, project_id: str) -> str | None:
        with self.r.engine.store.read() as u:
            how = [t for e in u.events.of_subject("project", project_id)
                   if (t := e.transition_id) in ("P16", "P17")]
            if how[-1:] == ["P17"] or (how and self._decided(ReadView(u), project_id)):
                return None
        return "the owner's decision to end this project in so many words is not in force: nothing is taken away"

    # ------------------------------------------------------------------------------------------------------------ the archive
    @staticmethod
    def _archive_key(project_id: str) -> str:
        return f"no-archive:{project_id}"

    def decline_archive(self, project_id: str, reason: str) -> str | None:
        """Ask the owner to retire without an archive; until they say yes, one is exported. The approval asked for."""
        self.r.require_phase()
        self.r.read(lambda v: self._retiring(v, project_id))
        return self.ask(project_id, self._archive_key(project_id),
                        f"Retire this project WITHOUT an archive? Its source, tests, traces and memory are then deleted for good. "
                        f"Reason given: {bounded(reason, 300)}", project=project_id)

    def _archive(self, project_id: str, target: RetirementTarget) -> dict[str, Any]:
        approval = self.said_yes(project_id, self._archive_key(project_id))
        if approval is not None:
            return {"declined_by": approval, "binds": self.r.read(lambda v: v.projection("approval", approval).data["binds_digest"])}
        rec = self.r.read(lambda v: self.get(v, project_id))
        old = thaw(rec.data).get("archive") if rec is not None else None
        if old and "digest" in old and target.archived(project_id, old["digest"]):
            return old
        if rec is not None and rec.data.get("had"):            # content is gone already: a new export would not be the whole project
            raise _Waits(f"the archive {old} cannot be found any more, and the deletion has begun: nothing further is deleted")
        made = target.export(project_id)
        got = {k: str(made[k]) for k in ("reference", "digest")}
        if not target.archived(project_id, got["digest"]):
            raise _Waits(f"the exported archive {got['digest']} cannot be read back")
        return got

    # ------------------------------------------------------------------------------------------------------------ the other steps
    def _work(self, project_id: str, own: str) -> None:
        def others(v: Any) -> list[Any]:
            return [t for t in v.projections("task") if t.data.get("project_id") == project_id and t.entity_id != own and t.state not in ENDED]
        open_ = self.r.read(others)
        if live(open_):
            def stop(ctx: Any, _new: Any) -> None:
                for t in live(others(ctx.view)):
                    ctx.put_entity("task", t.entity_id, t.state, {
                        **thaw(t.data), "cancel_requested": True, "cancel_reason": "the project is being retired"}, t.version)
            self.r.revise_record(RETIREMENT, self.record_id(project_id), project_id, "stop", lambda v, cur: {
                **cur, "stopped": sorted({*cur.get("stopped", ()), *(t.entity_id for t in live(others(v)))})}, stop)
        if open_:
            raise _Waits(f"tasks have not ended: {_named(t.entity_id for t in open_)}")

    @staticmethod
    def _gone(what: str, find: Callable[[], Sequence[str]], act: Callable[[], None]) -> None:
        if find():
            act()
        if left := find():
            raise _Waits(f"{what}: {_named(left)}")

    def _data(self, project_id: str, target: RetirementTarget) -> dict[str, Any]:
        out: dict[str, Any] = {}
        held: list[str] = []
        for cls in DELETED_CLASSES:
            holds = [h for h in target.holds(project_id) if h in ("project", f"class:{cls}") or not h.startswith("class:")]
            left = list(target.left(project_id, cls))
            had = self.r.read(lambda v: self.get(v, project_id)).data["had"]
            if left and cls not in had:                          # what there was, written before anything of it goes
                had = self._keep(project_id, had={**thaw(had), cls: len(left)})["had"]
            if left and any(h in ("project", f"class:{cls}") for h in holds):
                held.append(f"{cls} is under legal hold ({_named(holds)})")
                continue
            if left:
                target.delete(project_id, cls)
                left = list(target.left(project_id, cls))
            if left:
                held.append(f"{cls} is not deleted: {_named(left)}" + (f"; legal holds: {_named(holds)}" if holds else ""))
                continue
            proofs = sorted(({k: str(p[k]) for k in ("proof_id", "envelope_sha256")} for p in target.proofs(project_id, cls)),
                            key=lambda p: p["proof_id"])
            if had.get(cls) and not proofs:
                held.append(f"{cls} is gone, but no signed proof of its deletion can be given yet")
                continue
            out[cls] = {"outcome": "DELETED" if proofs else "NOTHING_HELD", "proofs": proofs}
        if held:
            raise _Waits("; ".join(held))
        return out

    def _items(self, project_id: str) -> None:
        at = iso(self.clock.dt())

        def item(_v: Any, cur: Any) -> Any:
            rec = cur["record"]
            return None if rec["state"] == "DONE" else {**cur, "retired_at": at, "record": {**rec, "state": "DONE", "version": rec["version"] + 1}}

        def incident(_v: Any, cur: Any) -> Any:
            return None if cur["state"] == "CLOSED" else {**cur, "state": "CLOSED", "retired_at": at}
        for p in self.r.read(lambda v: Records.of(v, ITEM, project_id)):
            self.r.revise_record(ITEM, p.entity_id, project_id, "retired", item)
        for p in self.r.read(lambda v: Records.of(v, INCIDENT, project_id)):
            self.r.revise_record(INCIDENT, p.entity_id, project_id, "retired", incident)

    # ------------------------------------------------------------------------------------------------------------ one round
    def round(self, project_id: str, target: RetirementTarget) -> RetirementReport:
        self.r.require_phase()
        self.r.read(lambda v: self._retiring(v, project_id))
        task = self.r.read(lambda v: self.task(v, project_id))
        if task is None:
            return RetirementReport(False, (), ("the project has no retirement task",))
        if why := self._may_end(project_id):
            return RetirementReport(False, (), (why,))
        self._keep(project_id)
        found: dict[str, Any] = {}
        done: list[str] = []

        def archive() -> None:
            found["archive"] = self._archive(project_id, target)
            self._keep(project_id, archive=found["archive"])
        steps: list[tuple[str, Callable[[], None]]] = [
            ("work", lambda: self._work(project_id, task.entity_id)), ("archive", archive),
            ("credentials", lambda: self._gone("still working", lambda: target.credentials(project_id), lambda: target.revoke(project_id))),
            ("infrastructure", lambda: self._gone("still there", lambda: target.resources(project_id), lambda: target.decommission(project_id))),
            ("data", lambda: found.update(data=self._data(project_id, target))), ("items", lambda: self._items(project_id)),
            # taking things away needs credentials of its own: the last word on them is said when everything else is gone
            ("credentials at the end", lambda: self._gone("still working", lambda: target.credentials(project_id),
                                                          lambda: target.revoke(project_id))),
            ("statement", lambda: self._sign(project_id, task.entity_id, found, target))]
        for name, step in steps:
            try:
                step()
            except _Waits as e:
                why = str(e)
            except Exception as e:  # noqa: BLE001 - a step that broke off is not done; the next round tries it again
                why = f"{type(e).__name__}: {bounded(e, 300)}"
            else:
                done.append(name)
                continue
            self._keep(project_id, signed=None, waits=bounded(f"{name}: {why}", 1000))
            return RetirementReport(False, tuple(done), (f"{name}: {why}",))
        ok = self.r.read(lambda v: self.problem(v, project_id, {task.entity_id}, self.clock.dt()))
        return RetirementReport(ok is None, tuple(done), () if ok is None else (ok,))

    # ------------------------------------------------------------------------------------------------------------ what P18 reads
    @staticmethod
    def _says(project_id: str, task: str, archive: Mapping[str, Any], data: Mapping[str, Any]) -> dict[str, Any]:
        return {"project_id": project_id, "task": task, "archive": dict(archive), "deleted": thaw(data),
                "kept": list(KEPT_CLASSES), "credentials_left": 0, "resources_left": 0}

    def _sign(self, project_id: str, task: str, found: Mapping[str, Any], target: RetirementTarget) -> None:
        says = self._says(project_id, task, found["archive"], found["data"])
        rec = thaw(self.r.read(lambda v: self.get(v, project_id)).data)
        old, now = self._signed(rec), self.clock.dt()
        if old is not None and {k: v for k, v in old.items() if k != "seen_at"} == says and (now - when(old["seen_at"])).total_seconds() < RENEW_S:
            return
        says["seen_at"] = iso(now)
        envelope = target.sign(canonical_json({
            "_type": "https://in-toto.io/Statement/v1", "predicateType": PREDICATE,
            "subject": [{"name": f"project:{project_id}", "digest": {"sha256": record_digest(says)[7:]}}],
            "predicate": {"project_id": project_id, "reason": "the project is retired", "at": says["seen_at"], "records": [], "retirement": says}}))
        self._keep(project_id, signed=thaw(dict(envelope)), waits=None, data_deleted=found["data"])

    def _signed(self, rec: Mapping[str, Any]) -> dict[str, Any] | None:
        if self.verify is None or not isinstance(rec.get("signed"), Mapping):
            return None
        payload = self.verify(rec["signed"])
        try:
            st = json.loads(payload) if payload is not None else {}
            says = st["predicate"]["retirement"] if st.get("predicateType") == PREDICATE else None
        except (ValueError, KeyError, TypeError, AttributeError):
            return None                                     # another statement of the same signer
        return says if isinstance(says, dict) and when(says.get("seen_at")) is not None else None

    def problem(self, view: Any, project_id: str, task_ids: set, now: datetime) -> str | None:
        """Why the project is not shown to be retired, read in the caller's transaction; None = it is."""
        rec = self.get(view, project_id)
        says = self._signed(rec.data) if rec is not None else None
        if says is None:
            return f"no signed statement of the retirement ({(rec.data.get('waits') if rec is not None else None) or 'it has not begun'})"
        task = self.task(view, project_id)
        if task is None or task.entity_id not in task_ids:
            return "the retirement task is not one of the project's tasks"
        archive = thaw(rec.data["archive"])
        if record_digest({k: v for k, v in says.items() if k != "seen_at"}) != record_digest(
                self._says(project_id, task.entity_id, archive, rec.data["data_deleted"])):
            return "the signed statement is not about this project's retirement as it is recorded"
        if set(says["deleted"]) != set(DELETED_CLASSES) or any(
                rec.data["had"].get(c) and not d["proofs"] for c, d in says["deleted"].items()):
            return "not every class has its proof of deletion"
        if "declined_by" in archive and not grant_in_force(view, archive["declined_by"], project_id, archive["binds"]):
            return "the owner's decision against an archive is not in force"
        age = (now - when(says["seen_at"])).total_seconds()
        if not -60 <= age <= FRESH_S:
            return f"the last look was at {says['seen_at']}: whether a credential works or a resource exists now is not known"
        others = [t.entity_id for t in view.projections("task") if t.data.get("project_id") == project_id
                  and t.entity_id != task.entity_id and t.state not in ENDED]
        return f"tasks have not ended: {_named(others)}" if others else None


__all__ = ["DELETED_CLASSES", "KEPT_CLASSES", "P18_STEPS", "RETIREMENT", "Retirement", "RetirementReport", "RetirementTarget"]
