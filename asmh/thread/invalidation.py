"""Digital-thread side of invalidation (C18.thread; S1.12.1, S1.12.2; K2 T20 effect `evidence.mark_stale`).

* `mark_stale` (in-transaction effect of T20, owner C18.thread): the invalidated task's recorded obligation set no
  longer counts. Every observation is marked `current: false` on the task (a projection change, so an event in the
  same transaction as T20), with a `stale` note naming the causing event and the evidence ids. Evidence itself is
  signed and append-only: it is never edited. Its status is derived (`evidence_status`), and `evidence_current_signed`
  and D's obligation guards ignore non-current observations, so a late or replayed result for the old dependency
  versions can never satisfy T12. A task without an obligation set gets only the note (idempotent).
* `trace_impact(view, project_id, node)`: the impact provider for the replanner's fan-out. It reads the
  trace_link records from the transaction's own view (no second read of the store inside the transaction) and walks
  the same edges as `TraceGraph.impact`, by node identity (type, id) and across versions: at fan-out time the
  changed node already has its new version, so links bound to the old version must still be followed. REJECTED
  links are ignored; PROPOSED, VALIDATED and STALE ones are followed (over-invalidation is safe, missing a dependant
  is not). Returns [{type, id}] without the start node.
"""
from __future__ import annotations

from collections import deque
from typing import Any, Iterable, Mapping

from asmh.core.api import thaw
from asmh.thread.trace import RECORD, TOWARD_INTENT

IMPACT_EDGES_TO = TOWARD_INTENT | {"constrains", "depends_on", "governs"}


def mark_stale(ctx: Any) -> None:
    p = ctx.view.projection(ctx.machine, ctx.entity_id)
    d = thaw(p.data) if p is not None else {}
    obs_set = d.get("obligation_set")
    note = {"by_event": ctx.event_id, "transition": ctx.command.transition_id, "evidence_ids": []}
    if isinstance(obs_set, Mapping):
        observed = [{**o, "current": False} for o in obs_set.get("observed") or []]
        note["evidence_ids"] = sorted({o["evidence_id"] for o in observed if "evidence_id" in o})
        ctx.patch(obligation_set={**obs_set, "observed": observed}, evidence_stale=note)
    else:
        ctx.patch(evidence_stale=note)


def _links(view: Any, project_id: str) -> list[dict]:
    out = []
    for p in view.projections(f"record:{RECORD}"):
        d = thaw(p.data)
        if d.get("project_id") == project_id and d.get("validation", {}).get("status") != "REJECTED":
            out.append(d)
    return out


def trace_impact(view: Any, project_id: str, node: Mapping[str, Any]) -> list[dict[str, str]]:
    links = _links(view, project_id)
    key = lambda n: (n["type"], n["id"])  # noqa: E731
    start = key(node)
    seen, q = {start}, deque([start])
    while q:
        n = q.popleft()
        for lk in links:
            f, t = key(lk["from"]), key(lk["to"])
            nxt = None
            if t == n and lk["edge"] in IMPACT_EDGES_TO:
                nxt = f
            elif lk["edge"] == "derives" and f == n:
                nxt = t
            if nxt is not None and nxt not in seen:
                seen.add(nxt)
                q.append(nxt)
    return [{"type": ty, "id": i} for ty, i in sorted(seen - {start})]


def thread_effects() -> dict[str, Any]:
    """In-transaction effects owned by C18.thread, for the composition root's effect registry."""
    return {"evidence.mark_stale": mark_stale}


__all__: Iterable[str] = ["mark_stale", "trace_impact", "thread_effects", "IMPACT_EDGES_TO"]
