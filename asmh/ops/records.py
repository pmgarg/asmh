"""The operations loop's records on the control plane's event log: one optimistic write, tried again after a lost race.

Every record of C16 is written by the control plane as a service, through the transition engine (one hash-chained event
with the full after-state). An agent writes none of them.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import Conflict, ReadView, Unavailable, new_id, record_digest, thaw
from asmh.ops.interface import OPERATIONS_PHASE

ACTOR = {"id": "asmh-operations", "kind": "service"}
CLASS = "EVIDENCE_AUDIT"                      # ids, states, times and bounded reasons
RACES = 8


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


def live(tasks: Iterable[Any]) -> list[Any]:
    """The tasks that may still do work."""
    over = ("SUCCEEDED", "FAILED_TERMINAL", "CANCELLED", "INVALIDATED")
    return [t for t in tasks if t.state not in over and not t.data.get("cancel_requested")]
