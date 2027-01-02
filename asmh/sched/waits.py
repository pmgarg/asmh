"""Bounded persistent waits with an explicit owner escalation (checkpoint 23 B7; CP20-02 residual; LLD C03 escalation,
C02.8 outbox parking; K2 unchanged).

A controller that cannot act on a subject this round (a merge request whose authorisation is refused with a WAIT-class
reason, a system verification request whose inputs are missing, a deferred effect parked after its bounded retries, a
system verification that ended in a result K2 gives no transition for) must never wait silently for ever, and must never
make progress by accident once the owner has been asked. ``WaitBounds`` keeps ONE controller record per (project, wait
key), ``record:persistent_wait``, with a deterministic id, so the count survives a restart (committed state, never memory):

* ``observe(project, key, reason)``: one more round of the same wait. The record counts the rounds and the plane-clock
  time since the wait's first round (``first_seen``). When ``attempts >= max_rounds`` or the elapsed time reaches
  ``max_wait_s`` the wait is ESCALATED;
* ``escalate(project, key, reason)``: escalated at once (a terminal result: a non-repairable system failure, a second
  UNVERIFIABLE, a parked deferred effect);
* ``clear(project, key)``: the subject moved on; a counting (not escalated) wait starts again from zero;
* ``held(project, key)``: the wait is ESCALATED and the owner has not released it: the caller does NOTHING for the
  subject (no accidental progress: a condition that clears by itself never merges, re-runs or advances it).

ESCALATED is written by ONE optimistic-concurrency write of the record (expected version) whose same transaction
(``put_record(..., then=)``) puts the project on hold (LLD C02: a hold leases nothing new; an existing hold and its
reason are kept) and creates the owner's ESCALATION approval (``escalation_in_transaction``), subject the wait record,
bound to the digest of what is escalated. So the escalation is all or nothing, a crash never leaves the decision without
its ask, and two controllers racing on the bound escalate exactly once (the loser re-reads and sees HELD).

Release: the owner GRANTS this wait's OWN ESCALATION approval and the project hold is released: by ``release_holds`` (the
conductor's turn and the ``persistent_waits`` job) when the hold is one a wait placed, or through the K4 hold API. V-SDD-05:
before, only the API could, so a plane without one stopped for good after the owner's answer. ``release_holds`` never touches
a hold somebody else placed, and never one that an open or a denied escalation still needs: a denial keeps the project held
(``deny_ends``: except where the DENY is itself the step, a parked effect discarded) and is listed until the owner re-opens it.
Only then does a later round start a new generation of the wait (count from zero). The hold flag is shared by every
wait of the project, so it never releases a wait by itself (checkpoint 23 Fverify-05): an ask that lapsed undecided
(EXPIRED, REVOKED, absent or not this wait's) is asked again (a new approval, same record; the project held again)
whatever the hold. A DENIED ask whose hold was released is a DURABLE disposition (checkpoint 23 pass 2 P3-RV-07): the
subject stays held and nobody is asked again by itself; the owner re-opens it (``reopen``, ControlPlane.reopen_wait),
and ``denied()`` lists it as the owner's pending item (a denial never drives the subject, and never re-asks either).
An ASK-ONLY wait (``escalate(..., hold=False)``; checkpoint 23 pass 3 P3-ER-02, the verifier capability gap, which never
held its project) is the same ask, re-ask and DENIED listing without the project hold: its decision counts as soon as
the owner made it. ``held()`` performs that re-ask itself (checkpoint 23 F-core-03: the merge and task-verification paths only call
``held()``), and ``reask_lapsed()`` (the ``persistent_waits`` maintenance job) re-asks every escalated wait whose ask
lapsed, so the hold never becomes silent even when no controller looks at the subject any more.

What this trusts (see tests/dev/test_cp23_bounded_waits.py): the committed wait record (written only by the control
plane's service actor through the engine, optimistic concurrency, hash-chained events), the project's on_hold attribute
(service or owner via K4 hold), the approval's K2 state (A01/A02/expiry transitions, human owner only) and the plane
clock. Bounds are constants of this module (TBC, owner-tunable), never read from the record being judged.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from asmh.core.api import Conflict, NotFound, ReadView, new_id, record_digest, thaw
from asmh.policy.api import escalation_in_transaction
from asmh.sched.project import CONTROL_PLANE, hold_fields

WAIT_RECORD = "persistent_wait"
WAIT_SUBJECT = "persistent_wait"        # subject type of the owner's ESCALATION approval (binds: wait_binds)
WAIT_HOLD = "PERSISTENT_WAIT_ESCALATED"
MAX_WAIT_ROUNDS = 200                    # TBC (owner-tunable): rounds of the same silent wait before escalation
MAX_WAIT_S = 4 * 3600.0                  # TBC (owner-tunable): plane-clock seconds since the wait's first round
ESCALATION_EXPIRES_S = 7 * 86400         # as escalation.create (approvals.make_effects)


MAINTENANCE_WAIT = "maintenance-job:"    # SW2-06: key prefix of the ask-only question about a failing maintenance job


def maintenance_questions(view: Any, project_id: str) -> set[str]:
    """V-RD-03: the approval ids of the project's questions about the plane's own maintenance jobs. They tell the owner
    something and the project's work goes on, so an open one says nothing about the product. Read from the wait record,
    and only when the approval IS that wait's own ask and the wait never held the project."""
    out = set()
    for p in view.projections(f"record:{WAIT_RECORD}"):
        d = p.data
        if d.get("project_id") == project_id and str(d.get("key")).startswith(MAINTENANCE_WAIT) \
                and p.entity_id == wait_record_id(project_id, str(d.get("key"))) and not WaitBounds._holds(d):
            apr = WaitBounds._own_ask(view, d, p.entity_id)
            if apr is not None:
                out.add(apr.entity_id)
    return out


PARKED_DISPOSITION = "parked_effect_disposition"   # Fcold-02: the owner-decided REQUEUE / DISCARD of a parked row


def parked_disposition_id(approval_id: str) -> str:
    """Deterministic id of the disposition that uses the owner's decision ``approval_id`` (each decision used once)."""
    h = hashlib.sha256(f"parked-disposition\x00{approval_id}".encode()).digest()
    return new_id("art", ms=0, rand=h[:10])


def wait_record_id(project_id: str, key: str) -> str:
    """Deterministic K5 artifact id of the (project, key) wait: every controller and every restart finds the same one."""
    h = hashlib.sha256(f"{project_id}\x00{key}".encode()).digest()
    return new_id("art", ms=0, rand=h[:10])


def integration_incident_wait_key(inc: Mapping[str, Any]) -> str:
    """WaitBounds key of an integration incident's owner escalation (checkpoint 23 pass 3): one per incident kind,
    target branch and MERGE intent (or merge request), so the same incident again finds its own wait."""
    subj = inc.get("intent") or inc.get("merge_request") or inc.get("merge_commit") or ""
    return f"integration-incident:{inc.get('kind')}:{inc.get('target_branch')}:{subj}"


def wait_binds(view: Any, record_id: str) -> Mapping[str, Any] | None:
    """Binds provider of the WAIT_SUBJECT approval: the digest of the escalation the record names (None: nothing
    escalated, a decision is refused)."""
    p = view.projection(f"record:{WAIT_RECORD}", record_id)
    esc = (p.data.get("escalation") if p is not None else None) or {}
    return {"artifact_digests": [esc["digest"]]} if esc.get("digest") else None


def wait_question(view: Any, approval: Mapping[str, Any]) -> str:
    """What an owner's escalation asks, for the person who answers it: the reason of the wait it is about (the approval holds only its
    digest). "" for any other approval."""
    s = approval.get("subject") or {}
    p = view.projection(f"record:{WAIT_RECORD}", str(s.get("id"))) if s.get("type") == WAIT_SUBJECT else None
    esc = (p.data.get("escalation") if p is not None else None) or {}
    return str(esc.get("reason") or "") if thaw(approval.get("binds") or {}).get("artifact_digests") == [esc.get("digest")] else ""


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))


def _iso(dt: datetime) -> str:
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


class WaitBounds:
    """See the module docstring. ``clock()`` -> aware datetime (the plane clock)."""

    def __init__(self, engine: Any, *, clock: Callable[[], datetime], max_rounds: int = MAX_WAIT_ROUNDS,
                 max_wait_s: float = MAX_WAIT_S, actor: Mapping[str, str] | None = None):
        if int(max_rounds) < 1 or float(max_wait_s) <= 0:
            raise ValueError("wait bounds must be positive")
        self.engine, self.clock = engine, clock
        self.max_rounds, self.max_wait_s = int(max_rounds), float(max_wait_s)
        self.actor = dict(actor) if actor is not None else {"id": CONTROL_PLANE, "kind": "service"}

    # ------------------------------------------------------------------------------------------------ reading
    def record(self, project_id: str, key: str) -> dict | None:
        rid = wait_record_id(project_id, key)
        with self.engine.store.read() as u:
            p = ReadView(u).projection(f"record:{WAIT_RECORD}", rid)
        return None if p is None else thaw(p.data) | {"id": rid, "version": p.version}

    def held(self, project_id: str, key: str) -> bool:
        """The wait is ESCALATED and not RELEASED: the caller does nothing for the subject. An ask that lapsed (or a
        denial whose hold was released) is asked again here, in the same optimistic write as ``observe`` would, so a
        controller that only calls ``held()`` never leaves the hold silent (F-core-03)."""
        rid = wait_record_id(project_id, key)
        with self.engine.store.read() as u:
            view = ReadView(u)
            p = view.projection(f"record:{WAIT_RECORD}", rid)
            prj = view.projection("project", project_id)
            if p is None or p.data.get("status") != "ESCALATED":
                return False
            state = self._release(view, p.data, prj, rid)
        if state == "RELEASED":
            return False
        if state == "DENIED":
            return True             # P3-RV-07: the owner's DENY is durable: held, never asked again by itself
        if state == "REASK" and prj is not None:
            self._step(project_id, key, "escalation asked again (the previous ask lapsed undecided)", None, force=False,
                       reask_only=True)
        return True

    def reask_lapsed(self, project_id: str | None = None) -> list[dict]:
        """The ``persistent_waits`` maintenance sweep: every ESCALATED wait (of ``project_id``, or all) whose ask
        lapsed undecided (EXPIRED, REVOKED, absent or not its own) is asked again and its project held again, once
        per lapse (optimistic concurrency with ``held``/``observe``: exactly one re-ask). A decided ask (GRANTED or
        DENIED) is left to its controller."""
        out = []
        with self.engine.store.read() as u:
            view = ReadView(u)
            due = []
            for p in view.projections(f"record:{WAIT_RECORD}"):
                d = p.data
                pid = d.get("project_id")
                if d.get("status") != "ESCALATED" or not isinstance(pid, str) or \
                        (project_id is not None and pid != project_id):
                    continue
                prj = view.projection("project", pid)
                if prj is None or not isinstance(d.get("key"), str):
                    continue
                apr = self._own_ask(view, d, p.entity_id)
                if apr is None or apr.state not in ("REQUESTED", "GRANTED", "DENIED"):   # lapsed undecided only
                    due.append((pid, d["key"]))
        for pid, key in due:
            out.append(self._step(pid, key, "escalation asked again (the previous ask lapsed undecided)", None,
                                  force=False, reask_only=True))
        return out

    def released_decision(self, project_id: str, key: str) -> str | None:
        """The K2 state of the owner's decision of an ESCALATED wait once it is RELEASED (this wait's own approval
        GRANTED and the project not on hold), else None."""
        rid = wait_record_id(project_id, key)
        with self.engine.store.read() as u:
            view = ReadView(u)
            p = view.projection(f"record:{WAIT_RECORD}", rid)
            if p is None or p.data.get("status") != "ESCALATED" or \
                    self._release(view, p.data, view.projection("project", project_id), rid) != "RELEASED":
                return None
            return view.projection("approval", p.data["escalation"]["approval"]).state

    def owner_decision(self, project_id: str, key: str) -> tuple[str, str, Any] | None:
        """(state, approval id, approver) of the human owner's decision (GRANTED or DENIED) of this ESCALATED wait's
        OWN ask once the project hold is released, else None (open, lapsed, not its own, or still held). For a
        controller whose subject the decision disposes of (Fcold-02: a parked effect requeued or discarded)."""
        rid = wait_record_id(project_id, key)
        with self.engine.store.read() as u:
            view = ReadView(u)
            p = view.projection(f"record:{WAIT_RECORD}", rid)
            prj = view.projection("project", project_id)
            if p is None or p.data.get("status") != "ESCALATED" or prj is None or \
                    (self._holds(p.data) and prj.data.get("on_hold")):
                return None
            apr = self._own_ask(view, p.data, rid)          # this wait's own ask (binds = the escalation digest)
            if apr is None or apr.state not in ("GRANTED", "DENIED"):
                return None
            return apr.state, apr.entity_id, thaw(apr.data.get("approver"))

    def owner_granted(self, project_id: str, key: str) -> bool:
        """The owner GRANTED this wait's own escalation (binds = the escalation digest, subject = the record; checked by
        ``_release``) and released the hold: the escalating controller may take the decided step (e.g. re-run)."""
        return self.released_decision(project_id, key) == "GRANTED"

    @staticmethod
    def _own_ask(view: Any, data: Mapping, record_id: str | None) -> Any:
        """The escalation approval the record names, only when it IS this wait's: an ESCALATION of this project whose
        subject is this record, whose target is it and whose binds are the escalation's digest; else None."""
        esc = thaw(data.get("escalation")) or {}
        apr = view.projection("approval", esc.get("approval")) if esc.get("approval") else None
        if apr is not None and record_id is not None:
            d = thaw(apr.data)
            if (d.get("kind") != "ESCALATION" or d.get("project_id") != data.get("project_id")
                    or (d.get("subject") or {}) != {"type": WAIT_SUBJECT, "id": record_id}
                    or str((d.get("scope") or {}).get("target")).split(": ", 1)[0] != f"{WAIT_RECORD}/{record_id}"
                    or (d.get("binds") or {}).get("artifact_digests") != [esc.get("digest")]):
                apr = None
        return apr

    @classmethod
    def _release(cls, view: Any, data: Mapping, prj: Any, record_id: str | None = None) -> str:
        """RELEASED: this wait's OWN ask was GRANTED (by a human owner: A01) and the project is not on hold. HELD: the
        ask is open, or decided while the project is still held. DENIED (checkpoint 23 pass 2 P3-RV-07): this wait's
        own ask was DENIED by the owner and the hold released: a DURABLE disposition: the subject stays held (the
        caller does nothing for it) and nothing asks the owner again by itself; only the owner re-opens it
        (:meth:`reopen`). Before, a released DENY was asked again at once, so the owner could never say no. REASK: no
        valid ask of this wait (absent or not its own) or an ask that lapsed undecided (EXPIRED, REVOKED, ...) whatever
        the shared hold (Fverify-05: the hold may have been lifted for another wait): asked again and held again."""
        apr = cls._own_ask(view, data, record_id)
        on_hold = prj is None or (cls._holds(data) and bool(prj.data.get("on_hold")))
        if apr is None:
            return "REASK"
        if apr.state == "GRANTED" and not on_hold:      # only the owner's A01 on THIS wait's binds digest releases
            return "RELEASED"
        if apr.state == "REQUESTED" or (apr.state in ("GRANTED", "DENIED") and on_hold):
            return "HELD"
        if apr.state == "DENIED":
            return "DENIED"
        return "REASK"

    @staticmethod
    def _holds(data: Mapping) -> bool:
        """The wait holds its project (every wait but an ask-only one: ``escalate(..., hold=False)``, checkpoint 23
        pass 3 P3-ER-02). An ask-only wait's decision counts without a hold release (it never set one), whatever
        another wait's shared hold."""
        return (thaw(data.get("escalation")) or {}).get("hold", True) is not False

    def denied(self, project_id: str) -> list[dict]:
        """P3-RV-07: the project's waits the owner DENIED (durable disposition, the project held for it or not, V-SDD-05):
        each a person's pending item (only the owner re-opens it), never a silent stop. [{key, record, escalation, reason}]."""
        out = []
        with self.engine.store.read() as u:
            view = ReadView(u)
            for p in view.projections(f"record:{WAIT_RECORD}"):
                d = p.data
                if d.get("project_id") != project_id or d.get("status") != "ESCALATED":
                    continue
                apr = self._own_ask(view, d, p.entity_id)
                if apr is not None and apr.state == "DENIED":
                    esc = thaw(d.get("escalation")) or {}
                    out.append({"key": d.get("key"), "record": p.entity_id, "escalation": esc.get("approval"),
                                "reason": esc.get("reason")})
        return sorted(out, key=lambda x: str(x["key"]))

    # ------------------------------------------------------------------------------------------------ the project's hold
    @staticmethod
    def _hold_of(data: Mapping) -> dict:
        """The hold this wait places on its project. It always says which wait it is, so it is told from anybody else's."""
        out = hold_fields(data.get("hold_reason") or f"{WAIT_HOLD}: {data['key']}")
        return {"hold_detail": f"{WAIT_HOLD}: {data['key']}", **out}

    def _holder(self, view: Any, project_id: str) -> tuple[Any, bool]:
        """(the wait record that placed the project's present hold or None, whether a wait still needs a hold): a wait that
        holds its project needs it until the owner granted it, or denied it where the DENY ends the wait (``deny_ends``). The answer is read through ``_own_ask``, which
        compares the approval's binds with the digest of this wait's own question."""
        prj = view.projection("project", project_id)
        now = {k: prj.data.get(k) for k in ("on_hold", "hold_reason", "hold_detail")}
        owner, needed = None, False
        for p in view.projections(f"record:{WAIT_RECORD}"):
            d = p.data
            if d.get("project_id") != project_id:
                continue
            if self._hold_of(d) == now:
                owner = p
            if d.get("status") == "ESCALATED" and self._holds(d):
                apr = self._own_ask(view, d, p.entity_id)
                ends = ("GRANTED", "DENIED") if d["escalation"].get("deny_ends") else ("GRANTED",)
                needed = needed or apr is None or apr.state not in ends
        return owner, needed

    def release_holds(self, project_id: str) -> list[str]:
        """V-SDD-05: the owner answered what the project was held for, so the hold a wait placed ends with it. Nothing while
        another wait's question is open or denied, and never a hold that no wait placed (a person's own). Decided in the
        transaction that releases it. Returns the key of the wait whose hold ended."""
        for _ in range(8):
            with self.engine.store.read() as u:
                view = ReadView(u)
                prj = view.projection("project", project_id)
                if prj is None or not prj.data.get("on_hold"):
                    return []
                p, needed = self._holder(view, project_id)
            if p is None or needed:
                return []

            def then(ctx: Any, rid: str = p.entity_id) -> None:
                now = ctx.view.projection("project", project_id)
                holder, needed = self._holder(ctx.view, project_id)
                if not now.data.get("on_hold") or needed or holder is None or holder.entity_id != rid:
                    raise Conflict(f"the hold of project {project_id} changed")
                ctx.put_entity("project", project_id, now.state, {**thaw(now.data), "on_hold": False}, now.version)
            try:
                self.engine.put_record(WAIT_RECORD, p.entity_id, {**thaw(p.data), "hold_released_at": _iso(self.clock())},
                                       project_id=project_id, actor=self.actor, expected_version=p.version,
                                       idempotency_key=f"wait-hold-release:{p.version + 1}", then=then)
                return [str(p.data["key"])]
            except Conflict:
                continue
        return []

    def other_hold(self, project_id: str) -> list[dict]:
        """The project is held and no escalation explains it: somebody placed the hold, and only a person ends it."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            prj = view.projection("project", project_id)
            if prj is None or not prj.data.get("on_hold") or self._holder(view, project_id)[1]:
                return []
            return [{"kind": "PROJECT_ON_HOLD", "reason": prj.data.get("hold_detail") or prj.data.get("hold_reason")}]

    def escalated(self, project_id: str, prefix: str) -> list[str]:
        """The keys of the project's ESCALATED waits that start with ``prefix``, decided or not."""
        with self.engine.store.read() as u:
            return sorted(str(p.data["key"]) for p in ReadView(u).projections(f"record:{WAIT_RECORD}")
                          if p.data.get("project_id") == project_id and p.data.get("status") == "ESCALATED"
                          and str(p.data.get("key")).startswith(prefix))

    def reopen(self, project_id: str, key: str, *, by: Mapping[str, str]) -> dict:
        """The owner re-opens a wait whose escalation they DENIED (P3-RV-07): a new generation that counts from zero
        (the subject's controller may act again; at the bound it is escalated again). The caller authenticates ``by``
        as the project's owner (ControlPlane.reopen_wait: the K4 hold authority); a wait that is not DENIED is refused
        (an open ask is decided, a lapsed one is re-asked, a granted one is released by the owner's hold release)."""
        rid = wait_record_id(project_id, key)
        for _ in range(8):
            with self.engine.store.read() as u:
                view = ReadView(u)
                p = view.projection(f"record:{WAIT_RECORD}", rid)
                apr = self._own_ask(view, p.data, rid) if p is not None and p.data.get("status") == "ESCALATED" else None
                state = apr.state if apr is not None else None
            if state != "DENIED":
                raise Conflict(f"wait {key} of project {project_id} is not an owner-denied escalation ({state})")
            cur = thaw(p.data)
            data = {**cur, "status": "WAITING", "generation": int(cur.get("generation", 0)) + 1, "attempts": 0,
                    "first_seen": None, "reopened": {"by": dict(by), "at": _iso(self.clock()),
                                                     "denied": (cur.get("escalation") or {}).get("approval")}}
            try:
                self.engine.put_record(WAIT_RECORD, rid, data, project_id=project_id, actor=self.actor,
                                       idempotency_key=f"wait-reopen:{p.version + 1}", expected_version=p.version)
                self.release_holds(project_id)          # the project was held for the denial (the sweep does it after a crash)
                return {"action": "REOPENED", "record": rid, "key": key, "generation": data["generation"]}
            except Conflict:
                continue
        raise Conflict(f"wait {key} of project {project_id}: too much contention; next round")

    def dispose(self, project_id: str, key: str, *, approval: str) -> None:
        """The controller of the subject USED the owner's decision ``approval`` of this wait (e.g. a parked effect
        discarded on DENY): the wait is DISPOSED (terminal for this generation), so a used DENY is no longer listed as
        the owner's pending item. Only this wait's own decided ask can be named; anything else is ignored."""
        rid = wait_record_id(project_id, key)
        for _ in range(4):
            with self.engine.store.read() as u:
                view = ReadView(u)
                p = view.projection(f"record:{WAIT_RECORD}", rid)
                if p is None or p.data.get("status") != "ESCALATED":
                    return
                apr = self._own_ask(view, p.data, rid)
            if apr is None or apr.entity_id != approval or apr.state not in ("GRANTED", "DENIED"):
                return
            data = {**thaw(p.data), "status": "DISPOSED",
                    "disposed": {"approval": approval, "decision": apr.state, "at": _iso(self.clock())}}
            try:
                self.engine.put_record(WAIT_RECORD, rid, data, project_id=project_id, actor=self.actor,
                                       idempotency_key=f"wait-dispose:{p.version + 1}", expected_version=p.version)
                return
            except Conflict:
                continue

    def withdraw(self, project_id: str, key: str) -> str | None:
        """V-RD-03: what an ASK-ONLY wait was escalated for is over by itself (a maintenance job works again): the wait is
        CLEARED and its question is about nothing any more (``wait_binds`` binds nothing, so A04 ends an open one, and a
        denial is no longer the owner's pending item). A wait that holds its project is never withdrawn: only the owner
        releases that. Returns the question's approval id."""
        rid = wait_record_id(project_id, key)
        for _ in range(4):
            with self.engine.store.read() as u:
                p = ReadView(u).projection(f"record:{WAIT_RECORD}", rid)
            if p is None or p.data.get("status") != "ESCALATED" or self._holds(p.data):
                return None
            data = thaw(p.data)
            esc = data.pop("escalation")
            data = {**data, "status": "CLEARED", "attempts": 0, "first_seen": None, "cleared_at": _iso(self.clock()),
                    "withdrawn": esc}
            try:
                self.engine.put_record(WAIT_RECORD, rid, data, project_id=project_id, actor=self.actor,
                                       idempotency_key=f"wait-withdraw:{p.version + 1}", expected_version=p.version)
                return esc.get("approval")
            except Conflict:
                continue
        return None

    # ------------------------------------------------------------------------------------------------ writing
    def observe(self, project_id: str, key: str, reason: str, *, details: Mapping[str, Any] | None = None,
                count: bool = True) -> dict:
        """One more round of the wait ``key``: counted, escalated at the bound. Returns {action: WAIT_COUNTED |
        WAIT_ESCALATED | HELD | DENIED, record, attempts, ...}. ``count=False`` (a wait observed by a periodic job,
        P2-RV-01): only the plane-clock bound applies and nothing is written between its start and the bound (action
        WAITING), so the observation itself is never mistaken for progress."""
        return self._step(project_id, key, reason, details, force=False, count=count)

    def escalate(self, project_id: str, key: str, reason: str, *, details: Mapping[str, Any] | None = None,
                 hold: bool = True, hold_reason: str | None = None, deny_ends: bool = False) -> dict:
        """Escalate ``key`` now (a terminal result); a second call while held is HELD (escalated once).
        ``hold=False`` (checkpoint 23 pass 3 P3-ER-02: a verifier capability gap, which never held its project): an
        ASK-ONLY wait: the same owner ESCALATION bound to the escalation digest, asked again when it lapses, listed
        when DENIED, but the project is not put on hold, and the owner's decision counts without a hold release.
        ``hold_reason`` (checkpoint 23 pass 3: a site whose hold has its own reason, e.g. CONVERGENCE_STALLED): the
        project's hold reason when this wait holds it (kept on the record, so a re-ask holds with the same reason).
        ``deny_ends`` (V-SDD-05): the owner's DENY is itself the step the controller takes, so the hold ends with it too."""
        return self._step(project_id, key, reason, details, force=True, hold=hold, hold_reason=hold_reason, deny_ends=deny_ends)

    def clear(self, project_id: str, key: str) -> None:
        """The subject moved on: a counting wait starts from zero. An ESCALATED wait is never cleared here (only the
        owner's release ends it)."""
        rid = wait_record_id(project_id, key)
        for _ in range(4):
            with self.engine.store.read() as u:
                p = ReadView(u).projection(f"record:{WAIT_RECORD}", rid)
            if p is None or p.data.get("status") != "WAITING":
                return
            data = {**thaw(p.data), "status": "CLEARED", "attempts": 0, "first_seen": None, "cleared_at": _iso(self.clock())}
            try:
                self.engine.put_record(WAIT_RECORD, rid, data, project_id=project_id, actor=self.actor,
                                       idempotency_key=f"wait-clear:{p.version + 1}", expected_version=p.version)
                return
            except Conflict:
                continue

    def settle(self, project_id: str, key: str) -> None:
        """What an ask-only wait (``hold=False``) asked for has happened: the wait ends, so nothing asks the owner again; its
        open ask binds nothing any more. A wait that holds the project, or that the owner decided, is left alone."""
        rid = wait_record_id(project_id, key)
        for _ in range(4):
            with self.engine.store.read() as u:
                view = ReadView(u)
                p = view.projection(f"record:{WAIT_RECORD}", rid)
                if p is None or p.data.get("status") != "ESCALATED" or self._holds(p.data) \
                        or self._release(view, thaw(p.data), view.projection("project", project_id), rid) in ("RELEASED", "DENIED"):
                    return
            data = {**thaw(p.data), "status": "CLEARED", "attempts": 0, "first_seen": None, "cleared_at": _iso(self.clock()),
                    "escalation": None}
            try:
                self.engine.put_record(WAIT_RECORD, rid, data, project_id=project_id, actor=self.actor,
                                       idempotency_key=f"wait-settle:{p.version + 1}", expected_version=p.version)
                return
            except Conflict:
                continue

    def _step(self, project_id: str, key: str, reason: str, details: Mapping[str, Any] | None, force: bool,
              reask_only: bool = False, count: bool = True, hold: bool = True,
              hold_reason: str | None = None, deny_ends: bool = False) -> dict:
        if not isinstance(key, str) or not key or not str(reason or "").strip():
            raise ValueError("a wait needs a key and a reason")
        rid = wait_record_id(project_id, key)
        for _ in range(8):                      # optimistic concurrency: re-read on a lost race
            now = self.clock()
            with self.engine.store.read() as u:
                view = ReadView(u)
                p = view.projection(f"record:{WAIT_RECORD}", rid)
                prj = view.projection("project", project_id)
                cur = thaw(p.data) if p is not None else {}
                state = self._release(view, cur, prj, rid) if cur.get("status") == "ESCALATED" else None
            if prj is None:
                raise NotFound(f"project {project_id}")
            version = p.version if p is not None else 0
            if state == "DENIED":                # P3-RV-07: durable; nothing written, nobody asked again
                esc = cur["escalation"]
                return {"action": "DENIED", "record": rid, "key": key, "escalation": esc.get("approval"),
                        "reason": esc.get("reason")}
            if state == "HELD" or (reask_only and state != "REASK"):
                if state == "RELEASED" or state is None:
                    return {"action": "RELEASED" if state else "NOT_ESCALATED", "record": rid, "key": key}
                esc = cur["escalation"]
                return {"action": "HELD", "record": rid, "key": key, "escalation": esc.get("approval"),
                        "reason": esc.get("reason")}
            if state == "REASK":
                data = {**cur, "escalation": {**cur["escalation"], "approval": new_id("apr"),
                                              "asks": int(cur["escalation"].get("asks", 1)) + 1,
                                              "reasked_at": _iso(now)}}
                action = "ESCALATION_REASKED"
            else:
                generation = int(cur.get("generation", 0)) + (1 if state == "RELEASED" or not cur else 0)
                counting = cur.get("status") == "WAITING" and state is None
                attempts = (int(cur.get("attempts", 0)) if counting else 0) + 1
                first = cur.get("first_seen") if counting and cur.get("first_seen") else _iso(now)
                elapsed = (now - _parse(first)).total_seconds()
                hit = force or (count and attempts >= self.max_rounds) or elapsed >= self.max_wait_s
                if not count and counting and not hit:
                    return {"action": "WAITING", "record": rid, "key": key, "attempts": int(cur.get("attempts", 0)),
                            "first_seen": first}
                data = {"project_id": project_id, "key": key, "generation": generation,
                        "status": "ESCALATED" if hit else "WAITING", "attempts": attempts, "first_seen": first,
                        "last_seen": _iso(now), "last_reason": str(reason)[:500],
                        "bounds": {"max_rounds": self.max_rounds, "max_wait_s": self.max_wait_s}}
                if hold_reason:
                    data["hold_reason"] = str(hold_reason)[:200]
                action = "WAIT_COUNTED"
                if hit:
                    why = str(reason) if force else (
                        f"waited {attempts} rounds over {int(elapsed)} s (bounds {self.max_rounds} rounds, "
                        f"{int(self.max_wait_s)} s): {reason}")
                    esc = {"reason": why[:1000], "key": key, "generation": generation, "attempts": attempts,
                           "first_seen": first, "at": _iso(now), "details": thaw(dict(details or {})),
                           "terminal": bool(force)}
                    if not hold:
                        esc["hold"] = False
                    if deny_ends:
                        esc["deny_ends"] = True
                    esc["digest"] = record_digest(esc)
                    data["escalation"] = {**esc, "approval": new_id("apr"), "asks": 1}
                    action = "WAIT_ESCALATED"
            then = (lambda ctx, d=data, t=now: self._hold_and_ask(ctx, project_id, rid, d, t)) \
                if action in ("WAIT_ESCALATED", "ESCALATION_REASKED") else None
            try:
                self.engine.put_record(WAIT_RECORD, rid, data, project_id=project_id, actor=self.actor,
                                       idempotency_key=f"wait:{version + 1}", expected_version=version, then=then)
            except Conflict:
                continue
            out = {"action": action, "record": rid, "key": key, "attempts": data["attempts"]}
            if "escalation" in data and action != "WAIT_COUNTED":
                out["escalation"] = data["escalation"]["approval"]
            return out
        raise Conflict(f"wait {key} of project {project_id}: too much contention; next round")

    def _hold_and_ask(self, ctx: Any, project_id: str, rid: str, data: Mapping, now: datetime) -> None:
        prj = ctx.view.projection("project", project_id)
        if prj is not None and not prj.data.get("on_hold") and self._holds(data):
            ctx.put_entity("project", project_id, prj.state,
                           {**thaw(prj.data), **self._hold_of(data)},
                           prj.version)
        esc = data["escalation"]
        # V-TCA-02: whoever answers from the list of open approvals (K4) reads what is asked, not only a digest; the K5 approval has no other
        # field for words. They are for reading: what the answer binds is the digest of the escalation
        escalation_in_transaction(ctx, esc["approval"], subject=(WAIT_SUBJECT, rid),
                                  binds={"artifact_digests": [esc["digest"]]}, target=f"{WAIT_RECORD}/{rid}: {esc['reason']}",
                                  requested_by=self.actor, now=now, expires_in_s=ESCALATION_EXPIRES_S)


__all__ = ["ESCALATION_EXPIRES_S", "MAINTENANCE_WAIT", "MAX_WAIT_ROUNDS", "MAX_WAIT_S", "PARKED_DISPOSITION", "WAIT_HOLD", "WAIT_RECORD", "WAIT_SUBJECT",
           "WaitBounds", "integration_incident_wait_key", "maintenance_questions", "parked_disposition_id", "wait_binds", "wait_question", "wait_record_id"]
