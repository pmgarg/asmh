"""Planner admission of task-graph proposals (S1.2.4; FR-TG-01, FR-TG-06, FR-TG-07; LLD C03.1, C02.9).

A planner never creates tasks. Its run submits a `task_graph.update` proposal; the control plane admits it only if
every check below passes, then commits all new tasks in one transaction (all or none); removals of unstarted tasks
are recorded as cancel requests in the same commit (the scheduler cancels them with T18):

1. authority of the submitter: the proposing task holds a live lease and the fencing token is current (FR-CP-15);
   its (role, task kind) pair is listed for `task_graph.update` in proposal-kinds.yaml; its project is the target;
2. the body is valid against K5 `proposals/task-graph-update.schema.json` (unknown fields refused);
3. bounded objectives (FR-TG-06): at most `max_objectives` objectives (default 3), every new task names one of them
   and carries a non-empty observable completion check;
4. kinds and roles (FR-TG-07): VERIFICATION_JOB only from the verification controller (AUTH-4); OPERATIONS,
   DISCOVERY and PLANNING only from control-plane effects; the role follows the kind;
5. links (FR-TG-01, AUTH-1/AUTH-2): specification-bound tasks link APPROVED, current, non-stale requirement
   versions of this project; IMPLEMENTATION and REPAIR also link criteria of those versions; pre-specification tasks
   link the accepted project request;
6. graph (FR-TG-01): client refs unique; every dependency is a task of this proposal or a live task of this project
   (dangling refused); removed tasks must be unstarted tasks of this project that nothing kept depends on; the
   combined graph is acyclic (Kahn's algorithm).

7. risk (S1.17.11 STR-07): a task's risk_class is never below its project's owner-assessed risk class. The planner
   may raise it, never lower it: the stored class is max(declared, project), because verification depth (D's
   select_levels), gate applicability and model routes read it. A project without a known risk class admits nothing.

8. SR-24 (S1.16.6, FR-TG-10, reviewer 3 AT3-05, reviewer 2 A8): IMPLEMENTATION and REPAIR tasks are admitted only
   after a planning cycle derived the priorities (asmh.sched.planning, stored in the capability register); their
   objective must be a derived priority and their criteria must belong to the selected capability.
9. leasable as planned (real-model run 14): a task whose own fields already fail the lease (T03) is refused here,
   with findings the planner can fix in the same run, instead of sitting READY forever: its own budget must take the
   first call (the run part of the T03 budget_reserved check, on a fresh run), and, when a runtime
   catalogue is composed (`runtime_for`), some composed runtime must serve its `required_policies` (the finding
   names the policies the composed runtimes serve). T03 still re-checks both in the lease transaction.

10. design first (phase 2 S2.2.4, FR-AC-04, LLD C10.3-C10.7; only with the `design_first` port composed): an
   IMPLEMENTATION task is admitted only once the current design compilation covers each requirement it links at the
   current approved version (an interface realising and a test obligation covering every criterion), every interface
   it targets is in that compilation, and an independent coverage check of that exact compilation is COMPLETE
   (`design_first(view, project_id, task) -> reasons`; the composition root's `ControlPlane._design_first`).
11. compiled order (phase 2 S2.4.2, FR-AC-05, LLD C10.7; only when the design record in force is the design compiler's):
   an IMPLEMENTATION task depends, directly or through others, on the task that builds each interface its own
   interfaces call, unless that interface is implemented already (`design_order_errors`).

Not here: K10 incident repairs (phase 6, R31).
"""
from __future__ import annotations

from collections import deque
from functools import lru_cache
from importlib import resources
from typing import Any, Callable, Mapping


from asmh.core.api import (BUDGET_DIMENSIONS, IDEMPOTENCY_SCOPE, Conflict, PolicyDenied, ReadView, TransitionEngine,
                           ValidationError, budget_amounts, budget_headroom, freeze, new_id, proposal_kinds, record_digest, thaw)
from asmh.schemas import k5, validator_for
from asmh.sched.budget import first_call
from asmh.sched.leases import LeaseManager

MIN_RUN_CALLS = 2          # check 9: a task budget holds at least two worst-case call reservations of its runtime
RISK_ORDER = ("LOW", "MEDIUM", "HIGH", "CRITICAL")      # K5 common riskClass, ascending (pinned by a test)


def effective_risk(declared: str, project_risk: str | None) -> str:
    """max(declared, project): the planner restricts only (raises), never relaxes below the owner's assessment."""
    if project_risk not in RISK_ORDER:
        raise ValidationError(f"project risk class {project_risk!r} is unknown: no task can be admitted")
    return max(declared, project_risk, key=RISK_ORDER.index)
from asmh.sched.convergence import RECORD as CAPABILITY_REGISTER
from asmh.arch.api import criterion_realisers, current_design_record, order_problems
from asmh.sched.design_stage import compilation_of, current_cli_only_criteria
from asmh.sched.integration.controller import BASELINE_RECORD as VERIFIED_BASELINE
from asmh.sched.phase2_design import implemented_interfaces
from asmh.sched.planning import BUILD_KINDS, build_task_errors
from asmh.sched.project import MAX_ATTEMPTS, approved_requirement_refs
from asmh.sched.scheduler import criterion_requirement, task_kinds

PROPOSAL = "task_graph.update"
BODY_SCHEMA = "proposals/task-graph-update.schema.json"
# CR-0013 overlay (byte copy of governance/change-requests/CR-0013.task-graph-update.schema.json): a body carrying the
# planner's capability list or SR-24 candidates is validated against it; every other body against the frozen schema.
OVERLAY_FILE = "task-graph-update.cr-0013.schema.json"
PLANNING_MEMBERS = ("capabilities", "planning_cycle")
MAX_OBJECTIVES = 3
ROLE_OF = {"IMPLEMENTATION": "builder", "REPAIR": "builder", "DESIGN": "planner", "ELICITATION": "planner",
           "RESEARCH": "research"}
CONTROL_PLANE_KINDS = ("OPERATIONS", "DISCOVERY", "PLANNING")
WORKSPACE = {"builder": "rw", "planner": "ro", "research": "none"}
UNSTARTED = ("PENDING", "BLOCKED", "READY")
DEAD = ("CANCELLED", "INVALIDATED")


@lru_cache(maxsize=1)
def overlay_schema() -> dict:
    import json
    return json.loads(resources.files("asmh.sched").joinpath("contracts", OVERLAY_FILE).read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def _overlay_validator():
    return validator_for(overlay_schema(), registry=k5().registry)


def body_problems(body: Mapping[str, Any]) -> list[str]:
    """task_graph.update body against the frozen K5 schema, or the CR-0013 overlay when it carries a planning member."""
    v = _overlay_validator() if any(k in body for k in PLANNING_MEMBERS) else k5().validator(BODY_SCHEMA)
    return [f"schema: {e.message} at /{'/'.join(map(str, e.absolute_path))}" for e in v.iter_errors(body)]


def split_planning_proposal(message: Any) -> tuple[Any, list[str]]:
    """CR-0013 for every validator of K1 proposal messages (C's run endpoint, A's pipeline): a task_graph.update
    message whose body carries a planning member is returned as (the message without those members, which the frozen
    K1 envelope validates, the full body's problems against the overlay). Any other message: (message, [])."""
    body = message.get("body") if isinstance(message, Mapping) else None
    if not (isinstance(body, Mapping) and message.get("kind") == "task_graph.update"
            and any(k in body for k in PLANNING_MEMBERS)):
        return message, []
    return ({**message, "body": {k: v for k, v in body.items() if k not in PLANNING_MEMBERS}}, body_problems(body))


def incident_of(task: Mapping[str, Any]) -> str | None:
    """The incident an OPERATIONS task was created for (K5 authorization_basis, written by the control plane); None: any other task."""
    basis = task.get("authorization_basis")
    if task.get("kind") != "OPERATIONS" or not isinstance(basis, Mapping) or basis.get("kind") != "INCIDENT":
        return None
    return str(basis["incident_id"]) if basis.get("incident_id") else None


def maintenance_of(task: Mapping[str, Any]) -> str | None:
    """The maintenance item (a record:maintenance_item) an OPERATIONS task was created for (FR-OP-04); None: any other task. A step of a
    project's retirement carries its item on the task itself and is worked by no agent."""
    basis = task.get("authorization_basis")
    if (task.get("kind") != "OPERATIONS" or not isinstance(basis, Mapping) or basis.get("kind") != "MAINTENANCE"
            or task.get("maintenance_item") is not None):
        return None
    return str(basis["maintenance_item"]) if basis.get("maintenance_item") else None


class Rejected(ValidationError):
    """A proposal refused with every reason found (422-style validation, nothing committed)."""

    def __init__(self, reasons: list[str]):
        super().__init__("; ".join(reasons), reasons=list(reasons))
        self.reasons = list(reasons)


def kahn_acyclic(nodes: set[str], edges: list[tuple[str, str]]) -> list[str]:
    """Kahn's algorithm over (task, dependency) edges; returns the nodes left on a cycle (empty = acyclic)."""
    indeg = {n: 0 for n in nodes}
    out: dict[str, list[str]] = {n: [] for n in nodes}
    for task, dep in edges:
        indeg[task] += 1
        out[dep].append(task)
    q = deque(n for n, d in indeg.items() if d == 0)
    seen = 0
    while q:
        n = q.popleft()
        seen += 1
        for m in out[n]:
            indeg[m] -= 1
            if indeg[m] == 0:
                q.append(m)
    return sorted(n for n, d in indeg.items() if d > 0)


@lru_cache(maxsize=1)
def _policies() -> tuple[str, ...]:
    """Every policy a task may require (K5 task-graph-update `required_policies` enum)."""
    item = k5().schema(BODY_SCHEMA)["properties"]["add_tasks"]["items"]
    return tuple(item["properties"]["required_policies"]["items"]["enum"])


def _intake(d: Mapping[str, Any]) -> bool:
    """Baseline 0 (CR-0010): the owner-accepted intake record (sequence exactly 0), never a merged increment."""
    return type(d.get("sequence")) is int and d.get("sequence") == 0


def first_increment_errors(view, pid: str, add_tasks, ids: Mapping[str, str], existing: Mapping[str, Any],
                           live: set[str], edges: list[tuple[str, str]]) -> list[str]:
    """CR-0019 (owner card 2026-12-16 07:19 UTC, "Complete first build task"; run 31 found it): every merge of a runnable
    product needs a CURRENT PASS MERGE_CANDIDATE session of the whole product (FR-VR-37/K04: build, install, start and
    every mandatory journey), so before the project's first merged increment one IMPLEMENTATION task must carry every
    mandatory criterion (service, build and install together) and every other IMPLEMENTATION task must depend on it,
    directly or through others. Run 31 split server and packaging into two tasks, and neither could ever merge alone.

    Applies only while no increment has merged (no record:verified_baseline), when the current design has a runtime
    interface, and to a proposal that adds IMPLEMENTATION tasks. Returns the planner-fixable refusals."""
    from asmh.verify.api import RUNTIME_INTERFACE_KINDS, requirements_view
    if not any(a["kind"] == "IMPLEMENTATION" for a in add_tasks):
        return []
    # a merged increment is a verified baseline of sequence >= 1 (checkpoint 29: baseline 0, the owner-accepted intake
    # of CR-0010, is recorded before the first build and is no merge)
    if any(p.data.get("project_id") == pid and not _intake(p.data)
           for p in view.projections(f"record:{VERIFIED_BASELINE}")):
        return []
    comp, _ = compilation_of(current_design_record(view, pid))
    if not comp or not any(i.get("kind") in RUNTIME_INTERFACE_KINDS for i in comp.get("interfaces", []) or ()):
        return []
    mandatory = set(requirements_view(view, pid).mandatory_criteria)
    if not mandatory:
        return []
    names = {ids[a["client_ref"]]: a["client_ref"] for a in add_tasks}
    build = {ids[a["client_ref"]]: set(a.get("acceptance_criteria_refs", [])) for a in add_tasks
             if a["kind"] == "IMPLEMENTATION"}
    build.update({t: set(thaw(existing[t].data).get("acceptance_criteria_refs", []) or ()) for t in live
                  if existing[t].data.get("kind") == "IMPLEMENTATION" and existing[t].state != "FAILED_TERMINAL"})
    deps: dict[str, set] = {}
    for a, b in edges:
        deps.setdefault(a, set()).add(b)

    def reaches(t, goal, seen=None):
        seen = set() if seen is None else seen
        for d in deps.get(t, ()):
            if d == goal or (d not in seen and not seen.add(d) and reaches(d, goal, seen)):
                return True
        return False

    whole = sorted(t for t, crit in build.items() if mandatory <= crit)
    why = ("CR-0019: every merge must be a complete, installable product that passes every mandatory journey "
           "(whole-product validation, FR-VR-37/K04), and nothing has merged yet")
    if not whole:
        best = max(build.values(), key=lambda c: len(c & mandatory), default=set())
        return [f"{why}: one IMPLEMENTATION task must carry every mandatory acceptance criterion {sorted(mandatory)} "
                f"(service, build and install together) and every other IMPLEMENTATION task must depend on it; no "
                f"build task does (missing even from the fullest one: {sorted(mandatory - best)})"]
    loose = {f: sorted(names.get(t, t) for t in build if t != f and not reaches(t, f)) for f in whole}
    order = sorted(t for t in build if t not in names) + [ids[a["client_ref"]] for a in add_tasks]
    first = min(whole, key=lambda f: (len(loose[f]), order.index(f)))     # ties: existing first, then proposal order
    if not loose[first]:
        return []
    return [f"{why}: IMPLEMENTATION task(s) {loose[first]} must depend on {names.get(first, first)!r}, the task that "
            f"carries the whole product, so that they extend it after it merges"]


def design_order_errors(view, pid: str, add_tasks, ids: Mapping[str, str], existing: Mapping[str, Any],
                        live: set[str], edges: list[tuple[str, str]]) -> list[str]:
    """Check 11 (S2.4.2, C10.7): the new IMPLEMENTATION tasks follow the call edges of the compiled design. A task builds
    the interfaces it names and those realising its criteria. An interface counts as implemented when a SUCCEEDED build
    task carried its criteria or the design controller derived it IMPLEMENTED or later from signed evidence; a FAILED
    task, or a record another identity wrote, implements nothing. Phase 1 designs carry no compiled order."""
    new = [a for a in add_tasks if a["kind"] == "IMPLEMENTATION"]
    rec = current_design_record(view, pid)
    if not new or rec is None or "compiled" not in rec.data:
        return []
    comp, _ = compilation_of(rec)
    if not comp:
        return []                                      # check 10 refuses the task
    by_criterion, defined = criterion_realisers(comp), {i["id"] for i in comp["interfaces"]}

    def builds(data: Mapping[str, Any], named: bool = True) -> set[str]:
        out = {i for c in data.get("acceptance_criteria_refs") or () for i in by_criterion.get(c, ())}
        for r in (data.get("interface_refs") or ()) if named else ():
            out.add(r["id"] if isinstance(r, Mapping) else str(r))
        return out & defined

    names = {ids[a["client_ref"]]: a["client_ref"] for a in add_tasks}
    targets = {ids[a["client_ref"]]: builds(a) for a in add_tasks if a["kind"] in BUILD_KINDS}
    built = implemented_interfaces(view, pid)
    for t in live:
        if existing[t].data.get("kind") in BUILD_KINDS and existing[t].state != "FAILED_TERMINAL":
            targets[t] = builds(thaw(existing[t].data))
            if existing[t].state == "SUCCEEDED":
                built |= builds(thaw(existing[t].data), named=False)
    deps: dict[str, set[str]] = {}
    for a, b in edges:
        deps.setdefault(a, set()).add(b)
    show = lambda t: names.get(t, t)                                                               # noqa: E731
    found = order_problems(comp, {show(t): v for t, v in targets.items()},
                           {show(t): {show(d) for d in v} for t, v in deps.items()}, built,
                           [a["client_ref"] for a in new])
    return [f"C10.7 compiled order: {t}: {w}" for t, why in found.items() for w in why]


def _planned_already(planner: str, add_tasks, existing) -> list[str]:
    """V-PAA-03: a planning task plans its work once. A second proposal of the same task that names the same criteria for a build again
    would have the same product built, verified and merged twice. One that depends on the earlier build extends it, and another planning
    task may plan it anew (a repair, a changed requirement)."""
    mine = {frozenset(thaw(t.data).get("acceptance_criteria_refs") or ()): t for t in existing
            if t.data.get("kind") == "IMPLEMENTATION" and (t.data.get("created_by") or {}).get("id") == planner and t.state not in DEAD}
    return [f"FR-TG-01: {a['client_ref']}: an accepted proposal of this planning task already gave exactly these acceptance criteria to build task "
            f"{t.entity_id} ({t.state}); leave this task out, let it depend on {t.entity_id}, or name that one in remove_task_ids to replace it while it has not started"
            for a in add_tasks if a["kind"] == "IMPLEMENTATION"
            and (t := mine.get(frozenset(a.get("acceptance_criteria_refs") or ()))) is not None
            and t.entity_id not in a["depends_on"]]


class _Planned:
    """A task as planned (not yet committed), for the T03 checks admission can already decide."""

    def __init__(self, client_ref: str, data: Mapping[str, Any]):
        self.entity_id, self.data = client_ref, freeze(dict(data))


class PlannerAdmission:
    def __init__(self, engine: TransitionEngine, leases: LeaseManager, *, max_objectives: int = MAX_OBJECTIVES,
                 runtime_for: Callable[[Mapping[str, Any]], Any] | None = None,
                 call_reservation: Callable[[Mapping[str, Any]], Mapping[str, Any] | None] | None = None,
                 design_first: Callable[[Any, str, Mapping[str, Any]], list[str]] | None = None,
                 repair_refusal: Callable[[Any, str, Mapping[str, Any]], str | None] | None = None):
        if type(max_objectives) is not int or not 1 <= max_objectives <= MAX_OBJECTIVES:
            raise ValidationError("max_objectives is an integer from 1 to 3 (tighten-only)")
        self.engine, self.leases, self.max_objectives = engine, leases, max_objectives
        self.runtime_for = runtime_for        # C's catalogue.select(task).runtime (None: no runtime composed)
        self.call_reservation = call_reservation  # task -> what one model call of its run reserves (None: floor only)
        self.design_first = design_first      # check 10 (phase 2 S2.2.4); None: not composed
        # R31 INC-b (phase 6): why the incident's own OPERATIONS task may not add this repair (asmh.ops); None: no repair is admitted
        self.repair_refusal = repair_refusal
        kinds = task_kinds()
        self.pre_spec, self.spec_bound = set(kinds["pre_specification"]), set(kinds["specification_bound"])

    def submit(self, task_id: str, token: Any, body: Mapping[str, Any], *, idempotency_key: str) -> list[str]:
        """Admit and commit a task_graph.update from the run of `task_id`. Returns the new task ids in proposal
        order; raises Conflict (stale token), PolicyDenied (authority) or Rejected (validation)."""
        self.leases.lease_live(task_id, token)                                   # 1. fencing, FR-CP-15
        body = thaw(body)
        # Fcore-04 (FR-SM-09): the key is bound to the REQUEST (planner task and body), not to the task ids minted per
        # attempt, and a key already committed answers with the tasks it created, without planning again (a retry
        # after a crash between the commit and the run's ack was re-planned against its own commit and REJECTED)
        req = record_digest({"proposal": PROPOSAL, "task": task_id, "body": body})
        scope = f"{PROPOSAL}:{task_id}"
        with self.engine.store.read() as u:
            prior = u.idempotency.get(IDEMPOTENCY_SCOPE, f"{scope}:{idempotency_key}")
        if prior is not None:
            if prior.request_digest != req:
                raise Conflict("idempotency key already used for a different request")
            tasks = [str(e) for e in thaw(prior.response).get("entities") or ()]
        else:
            with self.engine.store.read() as u:
                view = ReadView(u)
                planner = view.projection("task", task_id)
                plan = self._plan(view, planner, body)
            tasks, items = plan
            # Fcore-05 (FR-CP-15, LLD C03.11): the fencing token and lease expiry are checked again in the committing
            # transaction, so a lease that ended while the graph was planned commits nothing
            self.engine.create_many(items, project_id=planner.data["project_id"],
                                    actor={"id": task_id, "kind": "agent_role"}, idempotency_key=idempotency_key,
                                    scope_id=scope, request_digest=req,
                                    check=lambda uow: self.leases.check_live(
                                        task_id, uow.projections.get("task", task_id), token),
                                    patches=lambda uow: self._cancel_requests(uow, body.get("remove_task_ids", []), task_id))
        return tasks

    # ------------------------------------------------------------------------------------------------ checks
    def _plan(self, view, planner, body):
        d = thaw(planner.data)
        allowed = proposal_kinds(self.engine.enabled_phase)[PROPOSAL]
        if d.get("role") not in allowed["roles"] or d.get("kind") not in allowed["task_kinds"]:
            raise PolicyDenied(f"{PROPOSAL} is not allowed for role {d.get('role')} on a {d.get('kind')} task")
        if planner.state not in ("LEASED", "RUNNING"):
            raise PolicyDenied(f"proposing task is {planner.state}, not running")
        incident, item = incident_of(d), maintenance_of(d)
        if d.get("kind") == "OPERATIONS" and incident is None and item is None:
            raise PolicyDenied(f"{PROPOSAL}: only the OPERATIONS task of an incident or of a maintenance item plans work, and only its "
                               f"repairs (R31)")
        pid = d["project_id"]
        errs = [f"schema: {e.message} at /{'/'.join(map(str, e.absolute_path))}"
                for e in k5().validator(BODY_SCHEMA).iter_errors(body)]
        if errs:
            raise Rejected(errs)      # planning members (CR-0013) are committed by the proposal committer first
        objectives = body["objectives"]
        if len(objectives) > self.max_objectives:
            errs.append(f"FR-TG-06: {len(objectives)} objectives exceed the bound {self.max_objectives}")
        if len(set(objectives)) != len(objectives):
            errs.append("FR-TG-06: duplicate objectives")
        approved = {r["id"]: r["version"] for r in approved_requirement_refs(view, pid)}
        project = view.projection("project", pid)
        request_ok = project is not None and project.data.get("request_accepted") is True
        cli_only = current_cli_only_criteria(view, pid, phase=self.engine.deployed_phase)
        project_risk = None if project is None else project.data.get("risk_class")
        if project_risk not in RISK_ORDER:
            errs.append(f"risk: project risk class {project_risk!r} is not a known class (fail closed)")
        refs = [a["client_ref"] for a in body["add_tasks"]]
        if len(set(refs)) != len(refs):
            errs.append("FR-TG-01: duplicate client_ref")
        for a in body["add_tasks"]:
            errs += self._task_errors(view, a, objectives, approved, request_ok, cli_only)
            errs += self._repair_errors(view, planner.entity_id, incident, item, a)
            errs += self._lease_errors(view, pid, a)
            if self.design_first is not None and a["kind"] == "IMPLEMENTATION":
                errs += [f"FR-AC-04 design first: {a['client_ref']}: {w}" for w in self.design_first(view, pid, a)]
        reg = view.projection(f"record:{CAPABILITY_REGISTER}", pid)
        errs += build_task_errors(view, None if reg is None else thaw(reg.data), body["add_tasks"])   # 8. SR-24
        existing = {t.entity_id: t for t in view.projections("task") if t.data.get("project_id") == pid}
        removed = set(body.get("remove_task_ids", []))
        for rid in sorted(removed):
            t = existing.get(rid)
            if t is None or t.state not in UNSTARTED:
                errs.append(f"FR-TG-01: remove {rid}: not an unstarted task of this project")
            elif incident is not None and t.data.get("repairs_incident") != incident:
                errs.append(f"R31: remove {rid}: the OPERATIONS task of {incident} replaces only repairs of that incident")
            elif item is not None and (t.data.get("created_by") or {}).get("id") != planner.entity_id:
                errs.append(f"R31: remove {rid}: the OPERATIONS task of maintenance item {item} replaces only the repairs it added itself")
            elif incident is None and t.data.get("repairs_incident"):
                errs.append(f"R31: remove {rid}: a repair of an incident is replaced only by that incident's OPERATIONS task")
        errs += _planned_already(planner.entity_id, body["add_tasks"], [t for i, t in existing.items() if i not in removed])
        ids = {r: new_id("tsk") for r in refs}
        live = {i for i, t in existing.items() if t.state not in DEAD and i not in removed}
        edges = []
        for a in body["add_tasks"]:
            for dep in a["depends_on"]:
                if dep in ids:
                    edges.append((ids[a["client_ref"]], ids[dep]))
                elif dep in live:
                    edges.append((ids[a["client_ref"]], dep))
                else:
                    errs.append(f"FR-TG-01: {a['client_ref']} depends on {dep!r}, which is neither in this proposal "
                                f"nor a live task of this project (dangling)")
        for tid in live:
            for dep in existing[tid].data.get("depends_on", []):
                if dep in removed:
                    errs.append(f"FR-TG-01: {tid} still depends on removed task {dep}")
                elif dep in live:
                    edges.append((tid, dep))
        cyc = kahn_acyclic(set(ids.values()) | live, edges)
        if cyc:
            back = {v: k for k, v in ids.items()}
            errs.append(f"FR-TG-01: dependency cycle through {[back.get(n, n) for n in cyc]}")
        else:
            errs += first_increment_errors(view, pid, body["add_tasks"], ids, existing, live, edges)
            errs += design_order_errors(view, pid, body["add_tasks"], ids, existing, live, edges)    # 11. S2.4.2
        if errs:
            raise Rejected(errs)
        items = []
        request_ref = project.data.get("request_ref") if project is not None else None
        for a in body["add_tasks"]:
            kind = a["kind"]
            basis = {"kind": "PROJECT_REQUEST" if kind in self.pre_spec and not a["requirement_refs"]
                     else "APPROVED_REQUIREMENTS"}
            if basis["kind"] == "PROJECT_REQUEST" and isinstance(request_ref, Mapping):
                basis["request_ref"] = thaw(request_ref)          # K5 AUTH-1: the accepted request (FR-DT-01)
            items.append(("task", ids[a["client_ref"]], freeze({
                "kind": kind, "role": a["role"], "objective": a["objective"],
                "completion_check": a["completion_check"], "client_ref": a["client_ref"],
                "authorization_basis": basis, **({"repairs_incident": incident} if incident is not None else {}),
                "requirement_refs": a["requirement_refs"],
                "acceptance_criteria_refs": a.get("acceptance_criteria_refs", []),
                "depends_on": [ids.get(x, x) for x in a["depends_on"]],
                "interface_refs": a.get("interface_refs", []), "required_policies": a["required_policies"],
                "risk_class": effective_risk(a["risk_class"], project_risk), "budget": a["budget"], "workspace": WORKSPACE[a["role"]],
                # K5 principal: the planner task's agent role that proposed it (FR-DT-01); attempt 0 of the LLD
                # C03.4 default
                "created_by": {"id": planner.entity_id, "kind": "agent_role"}, "attempt": 0,
                "max_attempts": MAX_ATTEMPTS})))
        return [ids[r] for r in refs], items

    def _task_errors(self, view, a, objectives, approved, request_ok, cli_only=frozenset()) -> list[str]:
        c, kind, errs = a["client_ref"], a["kind"], []
        if a["objective"] not in objectives:
            errs.append(f"FR-TG-06: {c}: objective {a['objective']!r} is not one of this cycle's objectives")
        if not a["completion_check"].strip():
            errs.append(f"FR-TG-06: {c}: no observable completion check")
        if kind == "VERIFICATION_JOB":
            return errs + [f"AUTH-4: {c}: VERIFICATION_JOB is created only by the verification controller"]
        if kind in CONTROL_PLANE_KINDS:
            return errs + [f"FR-TG-07: {c}: {kind} tasks are created by the control plane, not by a planner"]
        if a["role"] != ROLE_OF.get(kind):
            errs.append(f"FR-TG-07: {c}: a {kind} task holds role {ROLE_OF.get(kind)}, not {a['role']}")
        for r in a["requirement_refs"]:
            if approved.get(r["id"]) != r["version"]:
                errs.append(f"AUTH-2: {c}: requirement {r['id']} v{r['version']} is not an APPROVED, current, "
                            f"non-stale version of this project")
        if kind in self.spec_bound and not a["requirement_refs"]:
            errs.append(f"FR-TG-01: {c}: specification-bound {kind} links no approved requirement version")
        if kind in self.pre_spec and not a["requirement_refs"] and not request_ok:
            errs.append(f"FR-TG-01: {c}: pre-specification {kind} needs the accepted project request")
        if kind in ("IMPLEMENTATION", "REPAIR"):
            crit = a.get("acceptance_criteria_refs", [])
            ref_ids = {r["id"] for r in a["requirement_refs"]}
            if not crit:
                errs.append(f"AUTH-2: {c}: {kind} needs acceptance criteria")
            for k in crit:
                rid = criterion_requirement(k)
                req = view.projection("requirement", rid) if rid in ref_ids else None
                if req is None or k not in thaw(req.data).get("criteria", []):
                    errs.append(f"AUTH-2: {c}: criterion {k} is not in a linked requirement version")
            if crit and set(crit) <= cli_only:
                # CR-0018: these criteria have no protected test; T12 would get an empty expected set (INV-14) and the
                # task could never pass verification. The product-validation journey verifies them after merge.
                errs.append(f"CR-0018: {c}: every acceptance criterion {sorted(crit)} is realised only by CLI_COMMAND "
                            f"interfaces, which the whole-product validation journey verifies, not build-task "
                            f"verification; give this work to a build task that also carries at least one criterion "
                            f"verified by a protected test")
        return errs

    def _repair_errors(self, view, planner_id: str, incident: str | None, item: str | None, a: Mapping[str, Any]) -> list[str]:
        """R31 INC-b, LLD C16 "Repair during suspension": a repair is an owned link. The OPERATIONS task of an incident adds REPAIR tasks
        that name this incident and nothing else; no other task may name one. The OPERATIONS task of a maintenance item (FR-OP-04) adds
        REPAIR tasks too; they belong to the item by who added them."""
        c, named = a["client_ref"], a.get("repairs_incident")
        if item is not None and (a["kind"] != "REPAIR" or "repairs_incident" in a):
            return [f"R31: {c}: the OPERATIONS task of maintenance item {item} adds only REPAIR tasks, without repairs_incident"]
        if incident is None and item is None:
            return [] if "repairs_incident" not in a else [
                f"R31: {c}: incident repairs are planned only by the incident's own OPERATIONS task (phase 6)"]
        if incident is not None and (a["kind"] != "REPAIR" or named != incident):
            return [f"R31: {c}: the OPERATIONS task of incident {incident} adds only REPAIR tasks with repairs_incident {incident!r}"]
        if self.repair_refusal is None:
            return [f"R31: {c}: no operations component is composed, so nobody can say what repairs {incident or item} (fail closed)"]
        why = self.repair_refusal(view, planner_id, a)
        return [] if why is None else [f"R31: {c}: {why}"]

    def _lease_errors(self, view, pid: str, a: Mapping[str, Any]) -> list[str]:
        """Check 9: what of the lease (T03) the task's own fields already decide."""
        c, errs = a["client_ref"], []
        planned = _Planned(c, {"project_id": pid, "budget": a["budget"]})
        call = self._call_reservation(pid, a)
        why = [w for w in budget_headroom(view, planned, call) if not w.startswith("project")]
        if why:                               # the project's budget is the owner's to raise, not the planner's to fix
            shown = {d: round(v, 6) for d, v in call.items() if v}
            errs.append(f"T03 budget_reserved: {c}: its budget {a['budget']} could never be leased ({'; '.join(why)}); "
                        f"give it a budget that can take its model calls: each call reserves up to "
                        f"{ {d: round(v / MIN_RUN_CALLS, 6) for d, v in shown.items()} } before it is made, and the "
                        f"budget must hold at least {shown} ({MIN_RUN_CALLS} calls) on top of what the task is expected "
                        f"to spend")
        if self.runtime_for is not None:
            need = list(a.get("required_policies") or ())
            if self.runtime_for({"required_policies": need}) is None:
                served = [x for x in sorted(set(need) | set(_policies()))
                          if self.runtime_for({"required_policies": [x]}) is not None]
                errs.append(f"T03 runtime_negotiable: {c}: no composed runtime serves required_policies {need}; the "
                            f"composed runtimes serve {served}: require only policies from that list")
        return errs

    def _call_reservation(self, pid: str, a: Mapping[str, Any]) -> dict[str, float]:
        """What check 9 asks a task budget to hold: the scheduler's first-call floor, raised to MIN_RUN_CALLS times
        what one model call of the task's run reserves (the composed `call_reservation(task)` port: the gateway
        reserves the context plus the model's maximum output before every call). Real-model run 49612264317: a build
        task budget of USD 0.80 could not take its second call (one call reserved USD 0.76 with 64,000 output
        tokens)."""
        est = first_call(None)
        if self.call_reservation is None:
            return est
        got = self.call_reservation({"project_id": pid, "kind": a.get("kind"), "role": a.get("role"),
                                     "required_policies": list(a.get("required_policies") or ())})
        if got:                               # an agent run makes at least two calls (a tool call, then its answer)
            per = budget_amounts(got)
            est = {d: max(est[d], MIN_RUN_CALLS * per[d]) for d in BUDGET_DIMENSIONS}
        return est

    @staticmethod
    def _cancel_requests(u: Any, task_ids: list[str], by: str) -> list[tuple[str, str, Mapping[str, Any]]]:
        """FR-01-7: the cancel requests of the replaced tasks, written with the new tasks. A task that was started since the plan was
        checked refuses the whole proposal, so the old and the new one never both run."""
        out = []
        for task_id in sorted(set(task_ids)):
            t = u.projections.get("task", task_id)
            if t is None or t.state not in UNSTARTED:
                raise Conflict(f"task {task_id} was started while the graph was planned: it cannot be replaced; plan again")
            if t.data.get("cancel_requested") is not True:
                out.append(("task", task_id, {"cancel_requested": True, "cancel_reason": f"{PROPOSAL} {by}"}))
        return out
