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

from typing import Any, Callable, Mapping

from asmh.verify.api import not_selected
from asmh.core.api import Command, EffectContext, GuardContext, PolicyDenied, TransitionEngine, new_id, thaw
from asmh.sched.scheduler import task_kinds

CONTROL_PLANE = "asmh-control-plane"
CONTROL_PLANE_PRINCIPAL = {"id": CONTROL_PLANE, "kind": "service"}    # K5 principal of control-plane-created tasks
NO_BUDGET = {"tokens": 0, "cost_usd": 0, "wall_seconds": 0}    # K5 budget granting nothing
MAX_ATTEMPTS = 3                                  # LLD C03.4 max_attempts default (TBC), as asmh.sched.task_effects
# K5 project.hold_reason (FR-DT-01): the enum class of a hold; the free text a holder gives is kept in `hold_detail`
HOLD_REASONS = ("HUMAN", "CONVERGENCE_STALLED", "BUDGET", "INCIDENT")


def hold_fields(reason: str) -> dict:
    """The project data of a hold for `reason` (K5 project: on_hold, hold_reason in HOLD_REASONS; the holder's text
    in hold_detail). A reason naming a K5 class (as its first word) is that class; any other hold (an owner's, an
    escalation to the owner) waits for a person: HUMAN."""
    text = str(reason).strip()
    head = text.split(":", 1)[0].split()[0].upper() if text else ""
    cls = head if head in HOLD_REASONS else "HUMAN"
    out = {"on_hold": True, "hold_reason": cls}
    if text and text != cls:
        out["hold_detail"] = text[:500]
    return out


def is_control_plane_task(data) -> bool:
    by = data.get("created_by")
    return isinstance(by, Mapping) and by.get("id") == CONTROL_PLANE and by.get("kind") == "service"
FINISHED = ("SUCCEEDED", "CANCELLED", "INVALIDATED")
HOLDERS = {CONTROL_PLANE, "scheduler"}          # services that may place a hold (FR-TG-08 convergence escalation)


def _of_project(view, machine: str, project_id: str):
    return [p for p in view.projections(machine) if p.data.get("project_id") == project_id]


def _newest_release(ctx: GuardContext) -> str | None:
    """The state of the release composed last (its number is in its manifest). An older one says nothing about now: a project that changed a
    released product would otherwise count as deployed, or as not deployed, for good."""
    def number(r: Any) -> int:
        m = ctx.view.projection("record:release_manifest", r.entity_id)
        n = None if m is None else m.data.get("sequence")
        return n if type(n) is int else 0
    return max(((number(r), r.entity_id, r.state) for r in _of_project(ctx.view, "release", ctx.entity.entity_id)), default=(0, "", None))[2]


def open_planning_task(ctx: EffectContext, pid: str, kind: str | None, *, reason: list | None = None,
                       dedupe: bool = False, like: Mapping[str, Any] | None = None) -> str | None:
    """Create a control-plane task of `kind` for project `pid` in the effect's transaction (C03.planner_queue).
    With `dedupe`, an existing unstarted control-plane task of the kind is reused (its id is returned), but not one that the
    scheduler ends without another run (V-SBA-02: its run was lost after its result, which knows nothing of this reason).
    `like`: the data of an ended task of the kind this one repeats (`repeats`: its id): it asks the same question about the same areas."""
    from asmh.sched.accepted_work import accepted_work
    kinds = task_kinds()
    if kind not in kinds["pre_specification"] + kinds["specification_bound"]:
        raise PolicyDenied(f"planning_task.create: unknown task kind {kind!r}")
    if dedupe:
        for t in _of_project(ctx.view, "task", pid):
            if (t.data.get("kind") == kind and is_control_plane_task(t.data)
                    and t.state in ("PENDING", "BLOCKED", "READY") and not t.data.get("cancel_requested")
                    and accepted_work(ctx.view, t) is None):
                return t.entity_id
    prj = ctx.view.projection("project", pid)                # S1.3.4: a control-plane task runs under a budget
    pdata = {} if prj is None else thaw(prj.data)
    # FR-DT-01: a K5 task (entities/task): the control plane's principal, its completion check, no runtime policies
    # beyond the profile's, the project's risk class, attempt 0 of MAX_ATTEMPTS
    data = {"kind": kind, "role": "research" if kind == "RESEARCH" else "planner", "depends_on": [],
            "workspace": "ro", "created_by": dict(CONTROL_PLANE_PRINCIPAL), "project_id": pid,
            "objective": f"{kind} for project {pid}",
            "completion_check": f"the {kind} stage's proposals for project {pid} are committed",
            "requirement_refs": [], "acceptance_criteria_refs": [], "required_policies": [],
            "attempt": 0, "max_attempts": MAX_ATTEMPTS,
            "created_by_transition": ctx.command.transition_id, "created_by_event": ctx.event_id}
    if isinstance(pdata.get("risk_class"), str):
        data["risk_class"] = pdata["risk_class"]            # none: the task is not a K5 task and is refused
    if reason:
        data["reason"] = thaw(reason)
    data.update({k: thaw(like[k]) for k in ("objective", "component_refs", "interface_refs", "repeats") if (like or {}).get(k)})
    budget = pdata.get("planning_budget") or pdata.get("budget")
    # K5 task.budget is required: a project that grants no budget gives its control-plane task a zero budget (nothing
    # granted), which budget_reserved refuses at every lease (fail closed, as a task without a budget always was)
    data["budget"] = dict(budget) if isinstance(budget, Mapping) else dict(NO_BUDGET)
    if kind in kinds["pre_specification"]:
        data["authorization_basis"] = {"kind": "PROJECT_REQUEST"}
        if isinstance(pdata.get("request_ref"), Mapping):  # K5 AUTH-1: the accepted request it is authorised by
            data["authorization_basis"]["request_ref"] = dict(pdata["request_ref"])
    elif kind == "OPERATIONS":                             # AUTH-3: retirement work is a maintenance item
        item = new_id("art")                              # maintenance-item artifact id (K5)
        data["authorization_basis"] = {"kind": "MAINTENANCE", "maintenance_item": item}
        data["affected_components"] = [pid]
        data["maintenance_item"] = {"id": item, "kind": "RETIREMENT_STEP", "source": f"project:{pid}",
                                    "severity": "MEDIUM", "state": "OPEN"}
    else:                                                  # DESIGN: AUTH-2 against the current approvals
        data["authorization_basis"] = {"kind": "APPROVED_REQUIREMENTS"}
        data["requirement_refs"] = approved_requirement_refs(ctx.view, pid)
    tid = new_id("tsk")
    ctx.put_entity("task", tid, "PENDING", data, 0)
    return tid


SYSTEM_FAILURE_REASON = "SYSTEM_VERIFICATION"   # reason type of P11's PLANNING task: the failed system record


def system_failure_routed(view, project_id: str, record_id: str) -> bool:
    """Whether a task of the project already cites system verification `record_id` as its reason (P11 fired on it)."""
    return any(isinstance(r, Mapping) and r.get("type") == SYSTEM_FAILURE_REASON and r.get("id") == record_id
               for t in _of_project(view, "task", project_id) for r in (t.data.get("reason") or ()))


OPEN_MERGE_STATES = ("AWAITING_VERIFICATION", "AUTHORISED")
EXCLUSION_RECORD = "increment_exclusion"        # an owner's exclusion of a SUCCEEDED build candidate from the increment


def increment_excluded(view, project_id: str, task_id: str, candidate: str) -> bool:
    """Cold review N2-16: an explicit exclusion of `task_id`'s verified `candidate` from the project's increment, recorded
    by the control plane for a human owner (ControlPlane.exclude_from_increment). An exclusion of another candidate of
    the task, of another project, or not made by a human does not count."""
    if task_id in not_selected(view, project_id):                  # S5.3.1: it lost its group's selection
        return True
    for r in view.projections(f"record:{EXCLUSION_RECORD}"):
        d = r.data
        by = d.get("by") or {}
        if d.get("project_id") == project_id and d.get("task") == task_id and d.get("candidate") == candidate \
                and by.get("kind") == "human" and str(d.get("reason") or "").strip():
            return True
    return False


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
        self.left_design: Callable[[EffectContext], None] | None = None      # phase 2: DesignCompiler.left_design
        self.design_waits: Callable[[Any, str], str | None] | None = None      # phase 2: DesignCompiler.review_pending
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

    def increment_tasks_succeeded(self, ctx: GuardContext):
        tasks = _of_project(ctx.view, "task", ctx.entity.entity_id)
        if self.design_waits is not None:
            # phase 2: the build work of a design that is still being changed, or is not accepted yet, is not known, and no DESIGN
            # task may run after this transition
            designing = [t.entity_id for t in tasks if t.data.get("kind") == "DESIGN" and t.state not in FINISHED + ("FAILED_TERMINAL",)]
            if designing or (why := self.design_waits(ctx.view, ctx.entity.entity_id)) is not None:
                return False, f"design tasks still open: {designing}" if designing else why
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
        pid = ctx.entity.entity_id
        built = {t.entity_id: (thaw(t.data.get("verification_job")) or {}).get("candidate") for t in work
                 if t.state == "SUCCEEDED"}
        requests = [m for m in ctx.view.projections("record:merge_request")
                    if m.data.get("project_id") == pid and m.data.get("task") in built]
        merging = sorted(m.entity_id for m in requests if m.data.get("status") in OPEN_MERGE_STATES)
        if merging:
            return False, f"merge requests of SUCCEEDED build tasks still open: {merging}"
        # cold review N2-16: settled is not merged. A SUCCEEDED build task whose request was REFUSED (e.g. past
        # MAX_INTEGRATION_RETURNS), MISMATCH or EVIDENCE_NOT_CURRENT, or that never asked, is not in the product, and
        # system verification would run on a product without it. Every SUCCEEDED build task needs a MERGED request of
        # exactly its verified candidate, or an owner's recorded exclusion of that candidate from the increment
        merged = {m.data.get("task") for m in requests if m.data.get("status") == "MERGED"
                  and built.get(m.data.get("task")) and m.data.get("requested_commit") == built[m.data.get("task")]}
        excluded = {t for t, cand in built.items() if cand and increment_excluded(ctx.view, pid, t, cand)}
        missing = sorted(set(built) - merged - excluded)
        if missing:
            why = {t: sorted(f"{m.entity_id}:{m.data.get('status')}" for m in requests if m.data.get("task") == t)
                   or ["no merge request"] for t in missing}
            return False, (f"SUCCEEDED build tasks not merged into the product (N2-16): {why}; candidates "
                           f"{ {t: built[t] for t in missing} } (the owner leaves one out for good with a signed "
                           f"INCREMENT_EXCLUSION exclude: task, candidate, reason)")
        return (done and not bad), f"implementation tasks not SUCCEEDED: {bad}"

    @staticmethod
    def release_deployed(ctx: GuardContext):
        return _newest_release(ctx) == "DEPLOYED", "the project's newest release is not DEPLOYED"

    @staticmethod
    def release_not_deployed(ctx: GuardContext):
        return _newest_release(ctx) in ("ROLLED_BACK", "FAILED"), "the project's newest release was not rolled back and did not fail"

    # ---------------------------------------------------------------------------------------------- effects
    def effects(self) -> dict[str, Callable[[EffectContext], None]]:
        return {"planning_task.create": self.create_planning_task, "tasks.cancel_all": self.cancel_all}

    def create_planning_task(self, ctx: EffectContext) -> None:
        """planning_task.create(KIND). On a project transition the project is the entity; on a task transition
        (T20 invalidation) it is the task's project, and one open task of the kind is enough: a fan-out that
        invalidates many tasks opens a single PLANNING task (LLD C03.4)."""
        if ctx.machine == "project":
            # CP20-02 residual: P11's PLANNING task names the system verification that failed (the planner's reason, and
            # what makes that failure single use: system_verification_failed refuses a record a task already cites)
            sysrec = ((ctx.command.guard_inputs or {}).get("system_record")
                      if ctx.command.transition_id == "P11" else None)
            reason = [{"type": SYSTEM_FAILURE_REASON, "id": sysrec}] if isinstance(sysrec, str) else None
            if ctx.command.transition_id == "P09":      # the feedback record that asked for the redesign (FR-AC-08)
                reason = thaw((ctx.command.guard_inputs or {}).get("feedback")) or None
            open_planning_task(ctx, ctx.entity_id, ctx.arg, reason=reason)
            if ctx.command.transition_id == "P07" and self.left_design is not None:
                self.left_design(ctx)                   # after its PLANNING task, which an invalidated task then reuses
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
        return self.engine.record_data("project", project_id, hold_fields(reason) if on else {"on_hold": False},
                                       expected_version=expected_version, project_id=project_id, actor=actor,
                                       note=action)   # a released hold keeps its last K5 hold_reason (on_hold false)


def fire_project(engine: TransitionEngine, project_id: str, transition_id: str, *, actor: Mapping[str, str],
                 key: str, guard_inputs: Mapping | None = None):
    """Fire a P transition on the project at its current version (convenience for controllers and tests)."""
    with engine.store.read() as u:
        p = u.projections.get("project", project_id)
    return engine.transition(Command("project", project_id, transition_id, p.version, actor, key, project_id,
                                     guard_inputs=guard_inputs or {}))
