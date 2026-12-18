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

Release: the owner decides the ESCALATION approval (or it expires) and releases the project hold through the K4 hold API.
Only then does a later round start a new generation of the wait (count from zero). An ESCALATION that EXPIRED while the
project is still held is asked again (a new approval, same record) so the hold never becomes silent.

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
from asmh.sched.project import CONTROL_PLANE

WAIT_RECORD = "persistent_wait"
WAIT_SUBJECT = "persistent_wait"        # subject type of the owner's ESCALATION approval (binds: wait_binds)
WAIT_HOLD = "PERSISTENT_WAIT_ESCALATED"
MAX_WAIT_ROUNDS = 200                    # TBC (owner-tunable): rounds of the same silent wait before escalation
MAX_WAIT_S = 4 * 3600.0                  # TBC (owner-tunable): plane-clock seconds since the wait's first round
ESCALATION_EXPIRES_S = 7 * 86400         # as escalation.create (approvals.make_effects)
REASK_STATES = frozenset({"EXPIRED"})    # an ask that lapsed while the project is still held is asked again


def wait_record_id(project_id: str, key: str) -> str:
    """Deterministic K5 artifact id of the (project, key) wait: every controller and every restart finds the same one."""
    h = hashlib.sha256(f"{project_id}\x00{key}".encode()).digest()
    return new_id("art", ms=0, rand=h[:10])


def wait_binds(view: Any, record_id: str) -> Mapping[str, Any] | None:
    """Binds provider of the WAIT_SUBJECT approval: the digest of the escalation the record names (None: nothing
    escalated, a decision is refused)."""
    p = view.projection(f"record:{WAIT_RECORD}", record_id)
    esc = (p.data.get("escalation") if p is not None else None) or {}
    return {"artifact_digests": [esc["digest"]]} if esc.get("digest") else None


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
        rid = wait_record_id(project_id, key)
        with self.engine.store.read() as u:
            view = ReadView(u)
            p = view.projection(f"record:{WAIT_RECORD}", rid)
            prj = view.projection("project", project_id)
            return p is not None and p.data.get("status") == "ESCALATED" and \
                self._release(view, p.data, prj, rid) != "RELEASED"

    def released_decision(self, project_id: str, key: str) -> str | None:
        """The K2 state of the owner's decision of an ESCALATED wait once it is RELEASED (this wait's own approval
        decided and the project not on hold), else None."""
        rid = wait_record_id(project_id, key)
        with self.engine.store.read() as u:
            view = ReadView(u)
            p = view.projection(f"record:{WAIT_RECORD}", rid)
            if p is None or p.data.get("status") != "ESCALATED" or \
                    self._release(view, p.data, view.projection("project", project_id), rid) != "RELEASED":
                return None
            return view.projection("approval", p.data["escalation"]["approval"]).state

    def owner_granted(self, project_id: str, key: str) -> bool:
        """The owner GRANTED this wait's own escalation (binds = the escalation digest, subject = the record; checked by
        ``_release``) and released the hold: the escalating controller may take the decided step (e.g. re-run)."""
        return self.released_decision(project_id, key) == "GRANTED"

    @staticmethod
    def _release(view: Any, data: Mapping, prj: Any, record_id: str | None = None) -> str:
        """RELEASED (the owner decided the ask and the project is not on hold), REASK (no valid ask of this wait, or
        it lapsed while the project is held: asked again and held again) or HELD. The ask counts only when it IS this wait's: an ESCALATION of this project whose subject is this record
        and whose binds are the escalation's digest (a record pointing at another decided approval never releases;
        it is asked again)."""
        esc = thaw(data.get("escalation")) or {}
        apr = view.projection("approval", esc.get("approval")) if esc.get("approval") else None
        if apr is not None and record_id is not None:
            d = thaw(apr.data)
            if (d.get("kind") != "ESCALATION" or d.get("project_id") != data.get("project_id")
                    or (d.get("subject") or {}) != {"type": WAIT_SUBJECT, "id": record_id}
                    or (d.get("scope") or {}).get("target") != f"{WAIT_RECORD}/{record_id}"
                    or (d.get("binds") or {}).get("artifact_digests") != [esc.get("digest")]):
                apr = None
        on_hold = prj is None or bool(prj.data.get("on_hold"))
        if apr is not None and apr.state != "REQUESTED" and not on_hold:
            return "RELEASED"
        if apr is None or (on_hold and apr.state in REASK_STATES):
            return "REASK"            # no valid ask of this wait (absent or not its own), or it lapsed while held
        return "HELD"

    # ------------------------------------------------------------------------------------------------ writing
    def observe(self, project_id: str, key: str, reason: str, *, details: Mapping[str, Any] | None = None) -> dict:
        """One more round of the wait ``key``: counted, escalated at the bound. Returns {action: WAIT_COUNTED |
        WAIT_ESCALATED | HELD, record, attempts, ...}."""
        return self._step(project_id, key, reason, details, force=False)

    def escalate(self, project_id: str, key: str, reason: str, *, details: Mapping[str, Any] | None = None) -> dict:
        """Escalate ``key`` now (a terminal result); a second call while held is HELD (escalated once)."""
        return self._step(project_id, key, reason, details, force=True)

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

    def _step(self, project_id: str, key: str, reason: str, details: Mapping[str, Any] | None, force: bool) -> dict:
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
            if state == "HELD":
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
                hit = force or attempts >= self.max_rounds or elapsed >= self.max_wait_s
                data = {"project_id": project_id, "key": key, "generation": generation,
                        "status": "ESCALATED" if hit else "WAITING", "attempts": attempts, "first_seen": first,
                        "last_seen": _iso(now), "last_reason": str(reason)[:500],
                        "bounds": {"max_rounds": self.max_rounds, "max_wait_s": self.max_wait_s}}
                action = "WAIT_COUNTED"
                if hit:
                    why = str(reason) if force else (
                        f"waited {attempts} rounds over {int(elapsed)} s (bounds {self.max_rounds} rounds, "
                        f"{int(self.max_wait_s)} s): {reason}")
                    esc = {"reason": why[:1000], "key": key, "generation": generation, "attempts": attempts,
                           "first_seen": first, "at": _iso(now), "details": thaw(dict(details or {})),
                           "terminal": bool(force)}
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
        if prj is not None and not prj.data.get("on_hold"):
            ctx.put_entity("project", project_id, prj.state,
                           {**thaw(prj.data), "on_hold": True, "hold_reason": f"{WAIT_HOLD}: {data['key']}"},
                           prj.version)
        esc = data["escalation"]
        escalation_in_transaction(ctx, esc["approval"], subject=(WAIT_SUBJECT, rid),
                                  binds={"artifact_digests": [esc["digest"]]}, target=f"{WAIT_RECORD}/{rid}",
                                  requested_by=self.actor, now=now, expires_in_s=ESCALATION_EXPIRES_S)


__all__ = ["ESCALATION_EXPIRES_S", "MAX_WAIT_ROUNDS", "MAX_WAIT_S", "WAIT_HOLD", "WAIT_RECORD", "WAIT_SUBJECT",
           "WaitBounds", "wait_binds", "wait_record_id"]
