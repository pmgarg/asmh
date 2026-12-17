"""Project lifecycle (S1.2.8; FR-CP-12; K2 machine `project`, P01-P18; LLD C02 owns the machine, C03 drives it).

The lifecycle state says which task kinds may be authorised (K2 `allowed_task_kinds`, enforced by the scheduler's
`project_allows_kind`); hold is an attribute (`on_hold`, `hold_reason`), not a state. This module provides:

* the C03-owned STATE / TRIGGER_FACT predicates of P transitions that read only controller-owned projections:
  `request_accepted`, `requirement_approved`, `increment_tasks_succeeded`, `release_deployed`,
  `release_not_deployed`; every other P predicate belongs to its owning component (approvals and owner identity to C04,
  research depth to C09, design compilation to C07/C08, evidence to C14, requirement change to C06) and fails closed
  until that component registers it;
* the in-transaction effects `planning_task.create(<kind>)` (owner C03.planner_queue) and `tasks.cancel_all` (owner
  C03.scheduler);
* `hold` / `release_hold`, recorded as events on the project.

Cancellation: `tasks.cancel_all` marks every unfinished task of the project `cancel_requested` in the same
transaction; the scheduler's next tick fires T18 for each task without a live lease. Tasks with a live lease are
cancelled through the run (R09 then T19), the cancellation path of S1.2.6.
"""
from __future__ import annotations

from typing import Callable, Mapping

from asmh.core.api import Command, EffectContext, GuardContext, PolicyDenied, TransitionEngine, new_id, thaw
from asmh.sched.scheduler import task_kinds

CONTROL_PLANE = "asmh-control-plane"
FINISHED = ("SUCCEEDED", "CANCELLED", "INVALIDATED")
HOLDERS = {CONTROL_PLANE, "scheduler"}          # services that may place a hold (FR-TG-08 convergence escalation)


def _of_project(view, machine: str, project_id: str):
    return [p for p in view.projections(machine) if p.data.get("project_id") == project_id]


def open_planning_task(ctx: EffectContext, pid: str, kind: str | None, *, reason: list | None = None,
                       dedupe: bool = False) -> str | None:
    """Create a control-plane task of `kind` for project `pid` in the effect's transaction (C03.planner_queue).
    With `dedupe`, an existing unstarted control-plane task of the kind is reused (its id is returned)."""
    kinds = task_kinds()
    if kind not in kinds["pre_specification"] + kinds["specification_bound"]:
        raise PolicyDenied(f"planning_task.create: unknown task kind {kind!r}")
    if dedupe:
        for t in _of_project(ctx.view, "task", pid):
            if (t.data.get("kind") == kind and t.data.get("created_by") == CONTROL_PLANE
                    and t.state in ("PENDING", "BLOCKED", "READY") and not t.data.get("cancel_requested")):
                return t.entity_id
    data = {"kind": kind, "role": "research" if kind == "RESEARCH" else "planner", "depends_on": [],
            "workspace": "ro", "created_by": CONTROL_PLANE, "project_id": pid,
            "objective": f"{kind} for project {pid}", "requirement_refs": [], "acceptance_criteria_refs": [],
            "created_by_transition": ctx.command.transition_id, "created_by_event": ctx.event_id}
    if reason:
        data["reason"] = thaw(reason)
    prj = ctx.view.projection("project", pid)                # S1.3.4: a control-plane task runs under a budget
    pdata = {} if prj is None else thaw(prj.data)
    budget = pdata.get("planning_budget") or pdata.get("budget")
    if isinstance(budget, Mapping):
        data["budget"] = dict(budget)                       # none: budget_reserved refuses the lease (fail closed)
    if kind in kinds["pre_specification"]:
        data["authorization_basis"] = {"kind": "PROJECT_REQUEST"}
    elif kind == "OPERATIONS":                             # AUTH-3: retirement work is a maintenance item
        item = new_id("art")                              # maintenance-item artifact id (K5)
        data["authorization_basis"] = {"kind": "MAINTENANCE", "ref": item}
        data["affected_components"] = [pid]
        data["maintenance_item"] = {"id": item, "kind": "RETIREMENT_STEP", "source": f"project:{pid}",
                                    "severity": "MEDIUM", "state": "OPEN"}
    else:                                                  # DESIGN: AUTH-2 against the current approvals
        data["authorization_basis"] = {"kind": "APPROVED_REQUIREMENTS"}
        data["requirement_refs"] = approved_requirement_refs(ctx.view, pid)
    tid = new_id("tsk")
    ctx.put_entity("task", tid, "PENDING", data, 0)
    return tid


def approved_requirement_refs(view, project_id: str) -> list[dict]:
    """K5 versionRefs of every APPROVED, non-stale requirement of the project (sorted by id)."""
    out = []
    for r in sorted(_of_project(view, "requirement", project_id), key=lambda p: p.entity_id):
        d = thaw(r.data)
        if r.state == "APPROVED" and not d.get("stale") and type(d.get("version")) is int:
            out.append({"id": r.entity_id, "version": d["version"]})
    return out


class ProjectLifecycle:
    """Predicates and effects C03 contributes to the project machine, plus the hold attribute."""

    def __init__(self, engine: TransitionEngine | None = None,
                 may_hold: Callable[[Mapping[str, str], str], bool] | None = None):
        self.engine = engine
        kinds = task_kinds()
        self.pre_spec = set(kinds["pre_specification"])
        self.may_hold = may_hold or (lambda actor, action: actor.get("kind") == "service" and
                                     actor.get("id") in HOLDERS)

    # ----------------------------------------------------------------------------------------------- guards
    def predicates(self) -> dict[str, Callable[[GuardContext], object]]:
        return {"request_accepted": self.request_accepted, "requirement_approved": self.requirement_approved,
                "increment_tasks_succeeded": self.increment_tasks_succeeded,
                "release_deployed": self.release_deployed, "release_not_deployed": self.release_not_deployed}

    @staticmethod
    def request_accepted(ctx: GuardContext):
        d = thaw(ctx.entity.data)
        return (d.get("request_accepted") is True and bool(d.get("owner")) and bool(d.get("risk_class"))), \
            "request not accepted or owner/risk class unset"

    @staticmethod
    def requirement_approved(ctx: GuardContext):
        if not approved_requirement_refs(ctx.view, ctx.entity.entity_id):
            return False, "no APPROVED requirement"
        # run 41 (49893759862) / CR-0021 condition 8: one APPROVED requirement used to let the project leave
        # ELICITATION while drafts carrying request statements were still open; the APPROVED set alone must cover the
        # accepted request (or the owner resolved the part) before DESIGN starts
        from asmh.req.api import approved_request_coverage_findings
        found = approved_request_coverage_findings(ctx.view, ctx.entity.entity_id)
        return not found, "request coverage of the APPROVED specification is incomplete (CR-0021): " + "; ".join(found[:8])

    @staticmethod
    def increment_tasks_succeeded(ctx: GuardContext):
        tasks = _of_project(ctx.view, "task", ctx.entity.entity_id)
        work = [t for t in tasks if t.data.get("kind") in ("IMPLEMENTATION", "REPAIR")]
        bad = [t.entity_id for t in work if t.state not in FINISHED]
        done = any(t.data.get("kind") == "IMPLEMENTATION" and t.state == "SUCCEEDED" for t in work)
        # cold review P2-10 (composed repair cycle): while a planning task is still open the increment's build work is
        # not known yet. After P11 (verification.failed) opened its PLANNING task, every earlier build task was still
        # SUCCEEDED, so P10 fired again at once on the unrepaired product, before the planner planned the repair
        planning = [t.entity_id for t in tasks if t.data.get("kind") == "PLANNING"
                    and t.state not in FINISHED + ("FAILED_TERMINAL",)]
        if planning:
            return False, f"planning tasks still open: {planning}"
        # ... and a SUCCEEDED build task whose merge request is still in flight is not in the product yet: P10 fired on
        # the repair's SUCCEEDED before its merge, so system verification ran on the unrepaired product
        built = {t.entity_id for t in work if t.state == "SUCCEEDED"}
        merging = sorted(m.entity_id for m in ctx.view.projections("record:merge_request")
                         if m.data.get("project_id") == ctx.entity.entity_id and m.data.get("task") in built
                         and m.data.get("status") in ("AWAITING_VERIFICATION", "AUTHORISED"))
        if merging:
            return False, f"merge requests of SUCCEEDED build tasks still open: {merging}"
        return (done and not bad), f"implementation tasks not SUCCEEDED: {bad}"

    @staticmethod
    def release_deployed(ctx: GuardContext):
        rel = _of_project(ctx.view, "release", ctx.entity.entity_id)
        return any(r.state == "DEPLOYED" for r in rel), "no DEPLOYED release"

    @staticmethod
    def release_not_deployed(ctx: GuardContext):
        rel = _of_project(ctx.view, "release", ctx.entity.entity_id)
        return any(r.state in ("ROLLED_BACK", "FAILED") for r in rel), "no rolled back or failed release"

    # ---------------------------------------------------------------------------------------------- effects
    def effects(self) -> dict[str, Callable[[EffectContext], None]]:
        return {"planning_task.create": self.create_planning_task, "tasks.cancel_all": self.cancel_all}

    def create_planning_task(self, ctx: EffectContext) -> None:
        """planning_task.create(KIND). On a project transition the project is the entity; on a task transition
        (T20 invalidation) it is the task's project, and one open task of the kind is enough: a fan-out that
        invalidates many tasks opens a single PLANNING task (LLD C03.4)."""
        if ctx.machine == "project":
            open_planning_task(ctx, ctx.entity_id, ctx.arg)
        else:
            me = ctx.view.projection(ctx.machine, ctx.entity_id)
            pid = (me.data.get("project_id") if me is not None else None) or ctx.command.project_id
            open_planning_task(ctx, pid, ctx.arg, reason=[{"type": ctx.machine.upper(), "id": ctx.entity_id}],
                               dedupe=True)

    @staticmethod
    def cancel_all(ctx: EffectContext) -> None:
        for t in _of_project(ctx.view, "task", ctx.entity_id):
            if t.state not in FINISHED and not t.data.get("cancel_requested"):
                ctx.put_entity("task", t.entity_id, t.state,
                               {**thaw(t.data), "cancel_requested": True, "cancel_reason": ctx.command.transition_id},
                               t.version)

    # ------------------------------------------------------------------------------------------------- hold
    def hold(self, project_id: str, reason: str, *, actor: Mapping[str, str], expected_version: int):
        return self._set_hold(project_id, True, reason, actor, expected_version, "hold")

    def release_hold(self, project_id: str, *, actor: Mapping[str, str], expected_version: int, reason: str = ""):
        return self._set_hold(project_id, False, reason, actor, expected_version, "release_hold")

    def _set_hold(self, project_id, on, reason, actor, expected_version, action):
        if not self.may_hold(dict(actor), action):
            raise PolicyDenied(f"{actor.get('id')} may not {action} project {project_id}")
        if on and not str(reason).strip():
            raise PolicyDenied("a hold needs a reason")
        return self.engine.record_data("project", project_id, {"on_hold": on, "hold_reason": reason if on else None},
                                       expected_version=expected_version, project_id=project_id, actor=actor,
                                       note=action)


def fire_project(engine: TransitionEngine, project_id: str, transition_id: str, *, actor: Mapping[str, str],
                 key: str, guard_inputs: Mapping | None = None):
    """Fire a P transition on the project at its current version (convenience for controllers and tests)."""
    with engine.store.read() as u:
        p = u.projections.get("project", project_id)
    return engine.transition(Command("project", project_id, transition_id, p.version, actor, key, project_id,
                                     guard_inputs=guard_inputs or {}))
