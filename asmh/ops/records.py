"""The operations loop's records on the control plane's event log: one optimistic write, tried again after a lost race.

Every record of C16 is written by the control plane as a service, through the transition engine (one hash-chained event
with the full after-state). An agent writes none of them.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import Conflict, NotFound, ReadView, Unavailable, ValidationError, new_id, record_digest, thaw
from asmh.ops.interface import OPERATIONS_PHASE
from asmh.security.api import has_personal

ACTOR = {"id": "asmh-operations", "kind": "service"}
CLASS = "EVIDENCE_AUDIT"                      # ids, states, times and bounded reasons
RACES = 8
ENDING = ("RETIRING", "RETIRED")                 # the project's states in which nothing is operated or repaired any more
ENDED_BADLY = ("ROLLED_BACK", "FAILED")       # how a release ends that does not serve (K2)
TURN = 3                                      # OPERATIONS tasks before the owner is asked, and again after each yes
LIVE_REPAIRS = 3                              # repairs of one incident or item at work at one time
ENDED = ("SUCCEEDED", "FAILED_TERMINAL", "CANCELLED", "INVALIDATED")


def iso(t: datetime) -> str:
    t = t.astimezone(timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def when(text: Any) -> datetime | None:
    """A recorded time, or None when it is none (a missing time zone counts as none: nothing is guessed)."""
    try:
        t = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo is not None else None


def derived(prefix: str, *parts: Any) -> str:
    """The same id for the same things, so that two writers of one record meet in one version check."""
    return new_id(prefix, ms=0, rand=hashlib.sha256(record_digest([str(p) for p in parts]).encode()).digest()[:10])


def bounded(text: Any, size: int = 500) -> str:
    """Text of a stranger as one line of printable characters, cut with its cut shown."""
    t = " ".join("".join(c if c.isprintable() else " " for c in str(text)[:4 * size]).split())
    return t if len(t) <= size and len(str(text)) <= 4 * size else t[:size - 12] + " [cut short]"


def told(text: Any, size: int = 500) -> str:
    """`bounded` for what a person wrote: refused with anything that has the form of personal data, which has no place in the harness, its evidence or a
    model's context (NFR-PR-01, CR-0135)."""
    if has_personal(str(text)):
        raise ValidationError("the text holds an e-mail address, a telephone, card or account number: write it without, no person's data is kept here")
    return bounded(text, size)


def grant_in_force(view: Any, approval_id: str, project_id: str, binds_digest: str, *, kind: str = "ESCALATION",
                   subject: Mapping[str, str] | None = None, now: datetime | None = None) -> bool:
    """The owner's yes, read in the caller's transaction: this approval of this project and kind is granted, and binds what the
    caller compares it with. `now`: it must not have run out either."""
    p = view.projection("approval", approval_id)
    if p is None or p.state != "GRANTED" or p.data.get("kind") != kind or p.data.get("project_id") != project_id:
        return False
    if p.data.get("binds_digest") != binds_digest or (subject is not None and dict(p.data.get("subject") or {}) != dict(subject)):
        return False
    return now is None or (when(p.data.get("expires_at")) or now) > now


class Records:
    def __init__(self, engine: Any):
        self.engine = engine

    def require_phase(self) -> None:
        if self.engine.enabled_phase < OPERATIONS_PHASE:
            raise Unavailable(f"the operations loop (C16) is disabled until phase {OPERATIONS_PHASE} (R31; runtime phase "
                              f"{self.engine.enabled_phase})")

    def read(self, fn: Callable[[Any], Any]) -> Any:
        with self.engine.store.read() as u:
            return fn(ReadView(u))

    @staticmethod
    def of(view: Any, record_type: str, project_id: str) -> list[Any]:
        return [p for p in view.projections(f"record:{record_type}") if p.data.get("project_id") == project_id]

    def revise_record(self, record_type: str, record_id: str, project_id: str, what: str,
                      edit: Callable[[Any, dict[str, Any] | None], Mapping[str, Any] | None],
                      then: Callable[[Any, Mapping[str, Any]], None] | None = None) -> dict[str, Any] | None:
        """`edit(view, present data or None)` gives the new data, or None to leave the record as it is. It runs again on
        the present state after a lost race. `then(ctx, data)` runs in the transaction that commits the data and may refuse
        it. Returns the data in force."""
        self.require_phase()
        for _ in range(RACES):
            with self.engine.store.read() as u:
                view = ReadView(u)
                p = view.projection(f"record:{record_type}", record_id)
                cur = None if p is None else thaw(p.data)
                new = edit(view, None if cur is None else dict(cur))
            if new is None or (cur is not None and record_digest({**thaw(new), "project_id": project_id}) == record_digest(cur)):
                return cur
            version = 0 if p is None else p.version
            data = thaw(new)
            try:
                self.engine.put_record(record_type, record_id, data, project_id=project_id, actor=ACTOR,
                                       idempotency_key=f"{what}:{version + 1}:{record_digest(data)[7:23]}",
                                       expected_version=version,
                                       then=None if then is None else (lambda ctx, d=data: then(ctx, d)))
            except Conflict as e:
                if "stale entity version" not in str(e):
                    raise
                continue
            return data
        raise Conflict(f"{record_type} {record_id}: too much contention; next round")


def operations_task(view: Any, project_id: str, basis: Mapping[str, str], objective: str, check: str) -> dict[str, Any]:
    """The control plane's OPERATIONS task of an incident or a maintenance item (AUTH-3): read-only, under the project's
    planning budget."""
    p = view.projection("project", project_id)
    if p is None:
        raise NotFound(f"no project {project_id}")
    prj = thaw(p.data)
    budget = prj.get("planning_budget") or prj.get("budget") or {"tokens": 0, "cost_usd": 0, "wall_seconds": 0}
    return {"kind": "OPERATIONS", "role": "planner", "workspace": "ro", "project_id": project_id, "depends_on": [],
            "created_by": {"id": "asmh-control-plane", "kind": "service"}, "objective": objective[:1000], "completion_check": check[:1000],
            "requirement_refs": [], "acceptance_criteria_refs": [], "required_policies": [], "attempt": 0, "max_attempts": 3,
            "authorization_basis": dict(basis), "affected_components": [project_id], "risk_class": prj["risk_class"],
            "budget": {k: budget[k] for k in ("tokens", "cost_usd", "wall_seconds")}}


def repairs_by(view: Any, project_id: str, own: Iterable[str]) -> list[Any]:
    """The REPAIR tasks of the project that were added by one of these OPERATIONS tasks."""
    mine = set(own)
    return [t for t in view.projections("task") if t.data.get("kind") == "REPAIR" and t.data.get("project_id") == project_id
            and (t.data.get("created_by") or {}).get("id") in mine]


def repair_lost(view: Any, facts: Any, project_id: str, repairs: Iterable[Any], worked_on: Iterable[str]) -> str | None:
    """None: a merged repair serves, or a release with it can still come. Else why none does: nothing was merged (""), or the newest release that
    contains each merged repair ended badly, and the same tree never comes again. `worked_on`: the releases of other open incidents;
    who works on one of those works on top of the repairs it contains."""
    done = [t.entity_id for t in repairs if t.state == "SUCCEEDED"]
    worked, lost = set(worked_on), dict[str, str]()

    def order(p: Any) -> tuple[int, str]:
        made = view.projection("record:release_manifest", p.entity_id)
        return int(made.data.get("sequence") or 0) if made is not None else 0, p.entity_id
    holds = [(p, set(facts.merged_tasks(view, p.entity_id))) for p in sorted((p for p in view.projections("release")
                                                                           if p.data.get("project_id") == project_id), key=order)] if done else []
    for t in done:
        mine = [p for p, tasks in holds if t in tasks]
        if not mine or mine[-1].state not in ENDED_BADLY or worked & {p.entity_id for p in mine}:
            return None
        lost[mine[-1].entity_id] = mine[-1].state
    return "; ".join(f"release {r} with a merged repair ended {s}" for r, s in lost.items())


def bounded_repair(add: Mapping[str, Any], cap: Mapping[str, float], at_work: int, what: str) -> str | None:
    """Why this added task is no bounded repair of `what`; None = it is."""
    if add.get("kind") != "REPAIR":
        return f"K10: {what} is repaired by REPAIR tasks, not {bounded(add.get('kind'), 40)}"
    asked = add.get("budget") if isinstance(add.get("budget"), Mapping) else {}
    over = [k for k in cap if isinstance(asked.get(k), bool) or not isinstance(asked.get(k), (int, float)) or not 0 <= asked[k] <= cap[k]]
    if over:
        return f"K10: a repair's budget is at most {dict(cap)} ({', '.join(sorted(over))} is not within it)"
    return f"K10: {LIVE_REPAIRS} repairs of {what} are at work already; wait for one to end" if at_work >= LIVE_REPAIRS else None


def live(tasks: Iterable[Any]) -> list[Any]:
    """The tasks that may still do work."""
    return [t for t in tasks if t.state not in ENDED and not t.data.get("cancel_requested")]
