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

Checkpoint 30 (D7, FR-SM-07; L2a's production defect: only the policy bundle was ever announced): the composed plane
announces every new version of the four non-K2 dependency types from where it learns of it. A decision (a new version of
a record:architecture_decision) and a code baseline (a new record:verified_baseline: the previous baseline's commit is
what changed) are announced by `announce_record_version`, a record observer of the plane engine, IN the record write's
transaction (`announce_in`); a test suite (the protected store's digest, outside the state store) by
ControlPlane.announce_test_suite through `new_version`; a policy bundle by ControlPlane.announce_policy_bundle.

Replanning only for what depends on the change (FR-SM-07: "that a task or evidence depends on"; K2 T20 opens PLANNING for
each invalidated task through its own effect): an announced version that moved nothing (no task, approval, waiver or gate,
no trace-graph link to the changed node) opens NO planning task (an ordinary merge, an edit of a decision nobody cites).
Anything that did depend still replans, also without an invalidated task (fail closed). The requirement path (K2 Q04/Q05/
P06, effect invalidation.fan_out) keeps opening its PLANNING task in every case, as before.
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
        always = True
        if ctx.machine == "requirement":
            p = ctx.view.projection("requirement", ctx.entity_id)
            changed = [{"type": "REQUIREMENT", "id": ctx.entity_id, "version": str(p.data.get("version", p.version))}]
            project_id = p.data.get("project_id") or ctx.command.project_id
            always = ctx.command.transition_id != "Q05" or _was_approved(ctx.view, ctx.entity_id)
        elif ctx.machine == "project":
            project_id = ctx.entity_id
            changed = [{"type": "REQUIREMENT", "id": r.entity_id, "version": str(r.data.get("version", r.version))}
                       for r in ctx.view.projections("requirement") if r.data.get("project_id") == project_id
                       and (r.state in ("SUPERSEDED", "WITHDRAWN") or r.data.get("pending_change"))]
            if not changed:
                raise Conflict("invalidation.fan_out: P06 without a changed requirement (fail closed)")
        else:
            raise Conflict(f"invalidation.fan_out has no rule for a {ctx.machine} (fail closed)")
        self._fan_out(ctx, project_id, changed, replan_always=always)

    def _fan_out(self, ctx: EffectContext, project_id: str, changed: list[dict], *,
                 replan_always: bool = True) -> dict[str, list[str]]:
        reached: set[str] = {c["id"] for c in changed}
        linked = False                                    # the trace graph links something to a changed node
        if self.impact is not None:
            for c in changed:
                nodes = [n["id"] for n in self.impact(ctx.view, project_id, c) if isinstance(n.get("id"), str)]
                linked = linked or bool(nodes)
                reached.update(nodes)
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
        marked = False
        for mark in self.marks:
            marked = bool(mark(ctx, [dict(c) for c in changed])) or marked
        dependents = bool(hit or moved["A04"] or moved["W05"] or marked or linked)
        if not moved["T20"] and (replan_always or dependents):
            # no task carried the change (T20's own effect opens PLANNING for an invalidated task): plan it once. A new
            # version of a non-K2 dependency nothing depends on (cp30: an ordinary merge) opens no planning task
            open_planning_task(ctx, project_id, "PLANNING", reason=changed, dedupe=True)
        return moved

    # ------------------------------------------------------------------------------------------------ service
    def new_version(self, engine: Any, *, project_id: str, node: Mapping[str, Any], actor: Mapping[str, str],
                    idempotency_key: str, previous_version: str | None = None,
                    record_id: str | None = None) -> dict[str, list[str]]:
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
            out.update(self._fan_out(ctx, project_id, changed, replan_always=False))

        rid = record_id or stable_id("art", f"{project_id}:{n['type']}:{n['id']}:{n['version']}")   # one per version
        engine.put_record(RECORD, rid, {**changed[0], "previous_version": previous_version}, project_id=project_id,
                          actor=actor, idempotency_key=idempotency_key, expected_version=0, then=then)
        return out

    def announce_in(self, ctx: EffectContext, *, project_id: str, node: Mapping[str, Any],
                    previous_version: str | None = None) -> dict[str, list[str]]:
        """`new_version` inside an open transaction (a record observer of the record that IS the new version, FR-GT-05):
        the announcement record:dependency_version (one per version, write-once) and the fan-out, both caused by the
        record's event and attributed to the replanner service."""
        n = thaw(node)
        if n.get("type") not in DEPENDENCY_TYPES or not isinstance(n.get("id"), str) or "version" not in n:
            raise ValidationError(f"a dependency version names type {DEPENDENCY_TYPES}, id and version")
        if not is_id(project_id):
            raise ValidationError("project_id")
        changed = [{"type": n["type"], "id": n["id"], "version": str(n["version"])}]
        rid = stable_id("art", f"{project_id}:{n['type']}:{n['id']}:{n['version']}")
        rc = ctx.acting_as(REPLANNER)
        if ctx.view.projection(f"record:{RECORD}", rid) is None:
            rc.put_entity(f"record:{RECORD}", rid, "RECORDED",
                          {**changed[0], "previous_version": previous_version, "project_id": project_id}, 0)
        # a record already at that id (written by someone else before this version existed) never suppresses the
        # fan-out: the observer sees each record version once, so this version has not been fanned out yet (fail closed)
        return self._fan_out(rc, project_id, changed, replan_always=False)

    @staticmethod
    def _earlier_commit(ctx: EffectContext) -> Any:
        return _earlier_commit_of(ctx.view, ctx.machine, ctx.entity_id)

    def announce_record_version(self, ctx: EffectContext) -> None:
        """Record observer (TransitionEngine.record_observers) of the composed plane: a new version of a decision or a code
        baseline is announced in the transaction that writes it (FR-SM-07, FR-GT-05).

        * record:architecture_decision version >= 2 -> DECISION <ADR id>, version = the record version (the trace node's
          version, asmh.sched.trace_nodes), previous = version - 1;
        * record:verified_baseline created (version 1) with sequence >= 1 -> COMMIT <the commit of the project's previous
          baseline>, version = the new baseline's commit: the code every task built on the previous baseline rests on.
          Baseline 0 (no previous baseline) and a first ADR version change nothing that existed;
        * record:verified_baseline rewritten in place (version >= 2) with another commit -> COMMIT <its earlier commit>.
        Every other record: nothing."""
        p = ctx.view.projection(ctx.machine, ctx.entity_id)
        if p is None:
            return
        pid = p.data.get("project_id") or ctx.command.project_id
        if ctx.machine == ADR_RECORD and p.version >= 2:
            self.announce_in(ctx, project_id=pid,
                             node={"type": "DECISION", "id": ctx.entity_id, "version": str(p.version)},
                             previous_version=str(p.version - 1))
        elif ctx.machine == BASELINE_RECORD and p.version >= 2:
            # a baseline rewritten in place (the integration controller never does; any other put_record caller could):
            # if its commit changed, the code it named changed (fail closed: announced like a new baseline)
            old = self._earlier_commit(ctx)
            new = p.data.get("commit")
            if isinstance(old, str) and isinstance(new, str) and old != new:
                self.announce_in(ctx, project_id=pid, node={"type": "COMMIT", "id": old, "version": new},
                                 previous_version=old)
        elif ctx.machine == BASELINE_RECORD and p.version == 1:
            seq = p.data.get("sequence")
            if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1 or not isinstance(p.data.get("commit"), str):
                return
            prior = [b.data for b in ctx.view.projections(BASELINE_RECORD) if b.entity_id != ctx.entity_id
                     and b.data.get("project_id") == pid and isinstance(b.data.get("sequence"), int)
                     and b.data["sequence"] < seq and isinstance(b.data.get("commit"), str)]
            if not prior:
                return
            prev = max(prior, key=lambda d: d["sequence"])["commit"]
            if prev != p.data["commit"]:
                self.announce_in(ctx, project_id=pid, node={"type": "COMMIT", "id": prev, "version": p.data["commit"]},
                                 previous_version=prev)


TRUSTED_ANNOUNCERS = (("asmh-replanner", "service"), ("asmh-control-plane", "service"))


def announced_by_plane(view: Any, record_id: str) -> bool:
    """Trust anchor of an announcement: exactly one committed event (write-once), intact by its own hash, payload digest
    and the next event's link (ReadView.record_provenance), whose actor is the replanner or the control plane service.
    Anything else (written by another caller of put_record, rewritten, versioned in place) is no announcement."""
    try:
        evs = view.record_provenance(f"record:{RECORD}", record_id)
    except Conflict:
        return False
    if len(evs) != 1:
        return False
    a = thaw(evs[0].envelope.get("actor")) or {}
    return (a.get("id"), a.get("kind")) in TRUSTED_ANNOUNCERS


def _earlier_commit_of(view: Any, entity_type: str, entity_id: str) -> Any:
    """The `commit` the record held before its latest committed write (its provenance; a refused provenance: None)."""
    try:
        evs = view.record_provenance(entity_type, entity_id)
    except Conflict:
        return None
    datas = [((thaw(e.payload).get("projection") or {}).get("data") or {}) for e in evs]
    datas = [d for d in datas if isinstance(d, Mapping)]
    return datas[-2].get("commit") if len(datas) >= 2 else None


def _was_approved(view: Any, requirement_id: str) -> bool:
    """Whether a requirement was ever APPROVED: what was not, no design and no plan is made of, so its withdrawal alone calls for
    no planning (V-PC-01). A provenance that cannot be read counts as approved (fail closed: it is planned again)."""
    try:
        evs = view.record_provenance("requirement", requirement_id)
    except Conflict:
        return True
    return any((thaw(e.payload).get("projection") or {}).get("state") == "APPROVED" for e in evs)


def latest_announced(view: Any, project_id: str, typ: str, ident: str) -> str | None:
    """The latest version of (typ, ident) the PLANE announced in the project (announced_by_plane): the announced version
    no later announcement names as its previous one (announcements are write-once and chain by previous_version).
    None: never announced by the plane."""
    anns = [thaw(r.data) for r in view.projections(f"record:{RECORD}") if r.data.get("project_id") == project_id
            and r.data.get("type") == typ and r.data.get("id") == ident and announced_by_plane(view, r.entity_id)]
    named = {a.get("previous_version") for a in anns}
    heads = sorted(str(a["version"]) for a in anns if a.get("version") not in named)
    return heads[-1] if heads else None


ADR_RECORD = "record:architecture_decision"
BASELINE_RECORD = "record:verified_baseline"
