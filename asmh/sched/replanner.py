"""Replanner: invalidation fan-out on a new version of a dependency (S1.2.5; LLD C03.4; FR-SM-07, FR-GT-05; K2 effect
registry owner C03.replanner).

```
on new version of X (requirement | decision | code baseline | policy bundle | test suite):
  affected = trace_graph.downstream(X.previous_version, ...)
  tasks -> T20, evidence -> STALE, gates -> STALE, approvals -> A04 (waivers W05), trace links -> STALE
  planning_task.create(PLANNING, reason=X)
```

Everything happens in ONE transaction with the event that made the new version (FR-GT-05):

* a requirement version change is a K2 transition whose effect is `invalidation.fan_out` (Q04 superseded by an
  approved new version, Q05 withdrawn, P06 change needed: the changed requirements are the project's SUPERSEDED or
  WITHDRAWN ones and those with a recorded `pending_change`, as C's change_needed guard reads them);
* the other four dependency types have no K2 machine: `new_version()` writes the version announcement as the
  controller record `record:dependency_version` and fans out in the same transaction (TransitionEngine.put_record
  `then`).

What is affected (no guessing: only links that exist):
* tasks that reference X directly (requirement_refs ids, depends_on, component_refs, interface_refs, and
  `dependency_refs` [{type, id}] for decisions, code baselines, policy bundles and test suites), tasks the trace
  graph reaches from X (an injected `impact(view, project_id, node)` provider, B's TraceGraph.impact at the
  composition root), and, transitively, tasks that depend on an invalidated task (they were built on its output);
  each moves by T20 through the engine, so its own guard (`dependency_new_version`, task branch: the trigger fact
  `changed` meets the task's dependencies), couples (R09/R15/R16 for a live run) and effects (lease.revoke,
  evidence.mark_stale, planning_task.create(PLANNING)) apply;
* approvals (GRANTED, REQUESTED) and waivers (REQUESTED, ACTIVE) of the project are offered A04 / W05: the owner's
  guard (B: the subject's current binds digest differs from the recorded one) decides, never this module;
* evidence status and trace-link status are derived from the versions in force (B), so they read STALE as soon as
  the new version commits; other owners' in-transaction marks (gate state) plug in as `marks`;
* exactly one PLANNING task per project is opened for the change (planning_task.create deduplicates).
"""
from __future__ import annotations

import hashlib
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import Conflict, EffectContext, GuardContext, ValidationError, is_id, thaw
from asmh.sched.project import open_planning_task

OWNER = "C03.replanner"
RECORD = "dependency_version"
DEPENDENCY_TYPES = ("REQUIREMENT", "DECISION", "COMMIT", "POLICY", "TEST")       # FR-SM-07's five kinds (trace types)
TASK_LIVE = ("PENDING", "BLOCKED", "READY", "LEASED", "RUNNING", "SUSPENDED", "VERIFYING", "SUCCEEDED",
             "FAILED_RETRYABLE", "FAILED_TERMINAL")                               # T20 from-states
APPROVAL_LIVE = ("GRANTED", "REQUESTED")
WAIVER_LIVE = ("REQUESTED", "ACTIVE")
REPLANNER = {"id": "asmh-replanner", "kind": "service"}

CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def stable_id(prefix: str, key: str) -> str:
    """A K5 id (<prefix>_<26 Crockford chars>, 128 bits) derived from `key`: one record per announced version."""
    n = int.from_bytes(hashlib.sha256(key.encode()).digest()[:16], "big")
    return f"{prefix}_" + "".join(CROCKFORD[(n >> (5 * i)) & 31] for i in reversed(range(26)))


Impact = Callable[[Any, str, Mapping[str, str]], Iterable[Mapping[str, str]]]
Mark = Callable[[EffectContext, list[dict]], None]


def task_dependencies(data: Mapping[str, Any]) -> set[str]:
    """Ids a task depends on (K5 task fields plus the planner's typed `dependency_refs`)."""
    d = thaw(data)
    out: set[str] = set()
    for ref in d.get("requirement_refs") or []:
        rid = ref.get("id") if isinstance(ref, dict) else ref.split("@", 1)[0] if isinstance(ref, str) else None
        if isinstance(rid, str):
            out.add(rid)
    for f in ("depends_on", "component_refs", "interface_refs"):
        out.update(x for x in d.get(f) or [] if isinstance(x, str))
    for ref in d.get("dependency_refs") or []:
        if isinstance(ref, dict) and isinstance(ref.get("id"), str):
            out.add(ref["id"])
    return out


class Replanner:
    def __init__(self, *, impact: Impact | None = None, marks: Iterable[Mark] = ()):
        self.impact, self.marks = impact, tuple(marks)

    def effects(self) -> dict[str, Callable[[EffectContext], None]]:
        return {"invalidation.fan_out": self.fan_out}

    def machine_scoped(self) -> dict[str, dict[str, Callable[[GuardContext], object]]]:
        """The task branch of the shared trigger fact dependency_new_version (B owns approval/waiver)."""
        return {"dependency_new_version": {"task": self.task_dependency_changed}}

    # ------------------------------------------------------------------------------------------------ guard
    @staticmethod
    def task_dependency_changed(ctx: GuardContext):
        changed = {c for c in (ctx.command.guard_inputs or {}).get("changed") or [] if isinstance(c, str)}
        hit = changed & (task_dependencies(ctx.entity.data) | {ctx.entity.entity_id})
        return bool(hit), "no dependency of the task changed"

    # ------------------------------------------------------------------------------------------------ effect
    def fan_out(self, ctx: EffectContext) -> None:
        if ctx.machine == "requirement":
            p = ctx.view.projection("requirement", ctx.entity_id)
            changed = [{"type": "REQUIREMENT", "id": ctx.entity_id, "version": str(p.data.get("version", p.version))}]
            project_id = p.data.get("project_id") or ctx.command.project_id
        elif ctx.machine == "project":
            project_id = ctx.entity_id
            changed = [{"type": "REQUIREMENT", "id": r.entity_id, "version": str(r.data.get("version", r.version))}
                       for r in ctx.view.projections("requirement") if r.data.get("project_id") == project_id
                       and (r.state in ("SUPERSEDED", "WITHDRAWN") or r.data.get("pending_change"))]
            if not changed:
                raise Conflict("invalidation.fan_out: P06 without a changed requirement (fail closed)")
        else:
            raise Conflict(f"invalidation.fan_out has no rule for a {ctx.machine} (fail closed)")
        self._fan_out(ctx, project_id, changed)

    def _fan_out(self, ctx: EffectContext, project_id: str, changed: list[dict]) -> dict[str, list[str]]:
        reached: set[str] = {c["id"] for c in changed}
        if self.impact is not None:
            for c in changed:
                reached.update(n["id"] for n in self.impact(ctx.view, project_id, c) if isinstance(n.get("id"), str))
        tasks = [t for t in ctx.view.projections("task") if t.data.get("project_id") == project_id]
        deps = {t.entity_id: task_dependencies(t.data) for t in tasks}
        hit: list[str] = []
        frontier = set(reached)
        while frontier:                                   # direct links, trace reach, then dependants of the hit
            new = sorted(t.entity_id for t in tasks if t.entity_id not in hit and t.state in TASK_LIVE
                         and (deps[t.entity_id] | {t.entity_id}) & frontier)
            hit.extend(new)
            reached.update(new)
            frontier = set(new)
        moved: dict[str, list[str]] = {"T20": [], "A04": [], "W05": []}
        fact = {"changed": sorted(reached)}
        for tid in hit:
            if ctx.transition("task", tid, "T20", guard_inputs=fact, if_enabled=True):
                moved["T20"].append(tid)
        for machine, live, trans in (("approval", APPROVAL_LIVE, "A04"), ("waiver", WAIVER_LIVE, "W05")):
            for a in ctx.view.projections(machine):
                if a.data.get("project_id") == project_id and a.state in live:
                    if ctx.transition(machine, a.entity_id, trans, guard_inputs=fact, if_enabled=True):
                        moved[trans].append(a.entity_id)
        for mark in self.marks:
            mark(ctx, [dict(c) for c in changed])
        if not moved["T20"]:                               # no task carried the change: plan it anyway, once
            open_planning_task(ctx, project_id, "PLANNING", reason=changed, dedupe=True)
        return moved

    # ------------------------------------------------------------------------------------------------ service
    def new_version(self, engine: Any, *, project_id: str, node: Mapping[str, Any], actor: Mapping[str, str],
                    idempotency_key: str, previous_version: str | None = None) -> dict[str, list[str]]:
        """Announce a new version of a decision, code baseline, policy bundle or test suite (or a requirement known
        only by id) and fan out in the SAME transaction. Idempotent on (node, key)."""
        n = thaw(node)
        if n.get("type") not in DEPENDENCY_TYPES or not isinstance(n.get("id"), str) or "version" not in n:
            raise ValidationError(f"a dependency version names type {DEPENDENCY_TYPES}, id and version")
        if not is_id(project_id):
            raise ValidationError("project_id")
        out: dict[str, list[str]] = {}
        changed = [{"type": n["type"], "id": n["id"], "version": str(n["version"])}]

        def then(ctx: EffectContext) -> None:
            out.update(self._fan_out(ctx, project_id, changed))

        rid = stable_id("art", f"{project_id}:{n['type']}:{n['id']}:{n['version']}")   # one record per version
        engine.put_record(RECORD, rid, {**changed[0], "previous_version": previous_version}, project_id=project_id,
                          actor=actor, idempotency_key=idempotency_key, expected_version=0, then=then)
        return out
