"""S1.2.3 (with the S1.2.7 AUTH rules and the S1.2.8 kind table): the scheduler leases only READY tasks whose
dependencies succeeded, whose authorisation rule holds against current approvals, whose project allows the kind and
is not on hold, with no unreconciled dependent intent, and at most one builder writer per tree. Property tests never
lease a guarded task (FR-TG-02, FR-TG-03, FR-TG-05, FR-RQ-03, FR-TG-07)."""
from __future__ import annotations

from hypothesis import HealthCheck, given, settings, strategies as st

from asmh.core.api import InMemoryStateStore, PolicyDenied, TransitionEngine, new_id, thaw
from asmh.core.statemachines import k2
from asmh.core.transitions import Command
from asmh.sched.leases import LeaseManager
from asmh.sched.scheduler import Scheduler, SchedulerGuards, allowed_task_kinds, critical_path
import pytest

from asmh.core.entities import EntitySchemaViolation
from tests.dev.k5_fixtures import REQUEST_REF, k5_entity, k5_project, k5_requirement, k5_task
from tests.dev.later_phase_data import use_phase1_data_profile_for_later_phases


@pytest.fixture(autouse=True)
def _later_phase_machines_use_phase1_data(monkeypatch):
    """Later-phase machines run under the verified phase 1 data profile (tests/dev/later_phase_data.py, CP27-01)."""
    use_phase1_data_profile_for_later_phases(monkeypatch)


K2 = k2()
SVC = {"id": "planner-admission", "kind": "service"}
PREDICATES = {p.split("(")[0].strip() for t in K2.transitions.values() for p in t.pre}
IN_TXN = [e for e, v in K2.effect_registry.items() if v.get("timing") == "in_txn"]



VC = {"id": "asmh-verification-controller", "kind": "service"}        # K5 principal (D's CONTROLLER)
PLANNER_P = {"id": "planner", "kind": "agent_role"}

def REF(req_id, version):
    return {"id": req_id, "version": version}                    # K5 versionRef


def AC(req_id, n):
    return f"{req_id}.AC{n}"                                     # K5 criterionId


def create_run(ctx):
    r = new_id("run")
    ctx.put_entity("execution_run", r, "REQUESTED", k5_entity("execution_run", {"task_id": ctx.entity_id}, "REQUESTED"), 0)
    ctx.patch(current_run_id=r)


class World:
    def __init__(self, enabled_phase=1):
        self.store = InMemoryStateStore()
        guards = {p: (lambda ctx: True) for p in PREDICATES}       # other owners' predicates: not under test here
        leases = LeaseManager(None)
        guards.update(leases.guards())
        guards.update(SchedulerGuards(enabled_phase).predicates())
        effects = {e: (lambda ctx: None) for e in IN_TXN}
        effects.update(leases.effects())
        effects["run.create_or_resume"] = create_run
        self.eng = TransitionEngine(self.store, guards=guards, effects=effects, enabled_phase=enabled_phase)
        leases.engine = self.eng
        self.prj = new_id("prj")
        self.eng.create("project", self.prj, project_id=self.prj, actor=SVC, idempotency_key="c",
                        data=k5_project(**{"request_accepted": True, "on_hold": False}))
        self.sched = Scheduler(self.eng, self.prj)

    def set(self, machine, eid, state=None, **data):
        with self.store.read() as u:
            p = u.projections.get(machine, eid)
        with self.store.transaction() as u:
            self.eng._write_entity(u, Command(machine, eid, "", 0, SVC, "", self.prj), machine, eid,
                                   state or p.state, k5_entity(machine, {**thaw(p.data), **data}, state or p.state), p.version, causation_id=None,
                                   note="fixture")

    def requirement(self, state="APPROVED", version=1, criteria=(1,), stale=False):
        r = new_id("req")
        self.eng.create("requirement", r, project_id=self.prj, actor=SVC, idempotency_key="c",
                        data=k5_requirement(**{"version": version, "criteria": [AC(r, n) for n in criteria], "stale": stale}))
        self.set("requirement", r, state)
        return r

    def task(self, kind, *, role=None, deps=(), refs=(), criteria=(), basis=None, workspace=None, **extra):
        t = new_id("tsk")
        role = role or {"IMPLEMENTATION": "builder", "REPAIR": "builder", "OPERATIONS": "builder",
                        "VERIFICATION_JOB": "verifier", "RESEARCH": "research"}.get(kind, "planner")
        basis = basis or ({"kind": "PROJECT_REQUEST"} if kind in ("DISCOVERY", "ELICITATION", "RESEARCH", "PLANNING")
                          else {"kind": "ASSURANCE_ORDER", "ordered_by": dict(VC), "subject_ref": dict(REQUEST_REF)}
                          if kind == "VERIFICATION_JOB" else {"kind": "APPROVED_REQUIREMENTS"})
        workspace = workspace or ("rw" if role == "builder" else "ro")
        self.eng.create("task", t, project_id=self.prj, actor=SVC, idempotency_key="c",
                        data=k5_task(**{"kind": kind, "role": role, "depends_on": list(deps),
                              **({"requirement_refs": list(refs)} if refs else {}),
                              **({"acceptance_criteria_refs": list(criteria)} if criteria else {}),
                              "authorization_basis": basis, "workspace": workspace, **extra}))
        return t

    def state(self, machine, eid):
        with self.store.read() as u:
            return u.projections.get(machine, eid).state


def test_new_project_runs_discovery_and_elicitation_only():
    w = World()
    disc, elic, impl = w.task("DISCOVERY"), w.task("ELICITATION"), w.task("IMPLEMENTATION")
    w.sched.tick()
    assert w.state("task", disc) == "LEASED" and w.state("task", elic) == "LEASED"
    assert w.state("task", impl) == "BLOCKED"                 # INTAKE allows no IMPLEMENTATION; no approvals


def test_specification_bound_task_needs_the_approved_current_version_and_its_criteria():
    w = World()
    w.set("project", w.prj, "IMPLEMENTATION")
    r = w.requirement(version=2)
    other = w.requirement(version=1)
    ok = w.task("IMPLEMENTATION", refs=[REF(r, 2)], criteria=[AC(r, 1)])
    old_version = w.task("IMPLEMENTATION", refs=[REF(r, 1)], criteria=[AC(r, 1)], tree="other1")
    missing_criterion = w.task("IMPLEMENTATION", refs=[REF(r, 2)], criteria=[AC(r, 9)], tree="other3")
    unreferenced_req = w.task("IMPLEMENTATION", refs=[REF(r, 2)], criteria=[AC(other, 1)], tree="other4")
    # FR-DT-01: a build task with no criteria, or a requirement reference that is not a K5 versionRef, is not a K5
    # task: refused at write, so no scheduler ever sees it
    with pytest.raises(EntitySchemaViolation):
        w.task("IMPLEMENTATION", refs=[REF(r, 2)], criteria=[], acceptance_criteria_refs=[], tree="other2")
    with pytest.raises(EntitySchemaViolation):
        w.task("IMPLEMENTATION", refs=[f"{r}@2"], criteria=[AC(r, 1)], tree="other5")
    w.sched.tick()
    assert w.state("task", ok) == "LEASED"
    assert {w.state("task", t) for t in (old_version, missing_criterion, unreferenced_req)} == {"BLOCKED"}


def test_stale_or_unapproved_requirements_block_and_unblock():
    w = World()
    w.set("project", w.prj, "DESIGN")
    r = w.requirement(state="PROPOSED")
    t = w.task("DESIGN", refs=[REF(r, 1)])
    w.sched.tick()
    assert w.state("task", t) == "BLOCKED"
    w.set("requirement", r, "APPROVED", stale=True)
    w.sched.tick()
    assert w.state("task", t) == "BLOCKED"
    w.set("requirement", r, stale=False)
    w.sched.tick()
    assert w.state("task", t) == "LEASED"


def test_dependencies_hold_and_intents_block():
    w = World()
    w.set("project", w.prj, "DISCOVERY")
    a = w.task("PLANNING")
    b = w.task("PLANNING", deps=[a])
    w.sched.tick()
    assert w.state("task", a) == "LEASED" and w.state("task", b) == "BLOCKED"
    w.set("task", a, "SUCCEEDED")
    it = new_id("int")
    w.eng.create("side_effect_intent", it, project_id=w.prj, actor=SVC, idempotency_key="c", data={"task_id": a})
    w.sched.tick()
    assert w.state("task", b) == "BLOCKED"                     # INV-11: dependency has an INTENDED intent
    w.set("side_effect_intent", it, "CONFIRMED")
    w.set("project", w.prj, on_hold=True)
    w.sched.tick()
    assert w.state("task", b) == "BLOCKED"                     # project on hold: nothing moves
    w.set("project", w.prj, on_hold=False)
    w.sched.tick()
    assert w.state("task", b) == "LEASED"


def test_every_unreconciled_intent_state_blocks_the_dependent():
    w = World()
    w.set("project", w.prj, "DISCOVERY")
    for state in ("INTENDED", "EXECUTING", "UNKNOWN", "MISMATCH", "CONFIRMED"):
        a = w.task("PLANNING")
        w.set("task", a, "SUCCEEDED")
        b = w.task("PLANNING", deps=[a])
        it = new_id("int")
        w.eng.create("side_effect_intent", it, project_id=w.prj, actor=SVC, idempotency_key="c", data={"task_id": a})
        w.set("side_effect_intent", it, state)
        w.sched.tick()
        assert w.state("task", b) == ("LEASED" if state == "CONFIRMED" else "BLOCKED"), state


def test_one_builder_writer_per_tree_and_ordering_by_priority_and_critical_path():
    w = World()
    w.set("project", w.prj, "IMPLEMENTATION")
    r = w.requirement()
    ref, crit = [REF(r, 1)], [AC(r, 1)]
    low = w.task("IMPLEMENTATION", refs=ref, criteria=crit, priority=5)
    high = w.task("IMPLEMENTATION", refs=ref, criteria=crit, priority=1)
    other_tree = w.task("IMPLEMENTATION", refs=ref, criteria=crit, priority=9, tree="feature-x")
    w.sched.tick()
    assert w.state("task", high) == "LEASED" and w.state("task", other_tree) == "LEASED"
    assert w.state("task", low) == "READY"                     # waits for the write lease
    assert critical_path({"a": {}, "b": {"depends_on": ["a"]}, "c": {"depends_on": ["b"]}}) == {"a": 3, "b": 2, "c": 1}


def test_auth_rules_for_operations_verification_jobs_and_pre_specification():
    w = World(enabled_phase=6)                                    # OPERATIONS runs only once phase 6 enables it
    w.set("project", w.prj, "OPERATIONS")
    r = w.requirement()
    ops_ok = w.task("OPERATIONS", basis={"kind": "INCIDENT", "incident_id": new_id("inc")}, refs=[REF(r, 1)],
                    tree="o1")
    job_ok = w.task("VERIFICATION_JOB", created_by=VC)
    job_bad = w.task("VERIFICATION_JOB", created_by=PLANNER_P)
    job_human = w.task("VERIFICATION_JOB", created_by={"id": "asmh-verification-controller", "kind": "human"}, tree="h")
    ops_item_only = w.task("OPERATIONS", basis={"kind": "MAINTENANCE", "maintenance_item": "mi-1"},
                           affected_components=[w.prj], tree="o3")
    rw_planner = w.task("PLANNING", workspace="rw")
    # FR-DT-01: a task the K5 task schema already rules out (AUTH-3/AUTH-4 shapes: an OPERATIONS task on the project
    # request, a job whose principal is a bare id, a job with another role or basis) is refused at write, before any
    # scheduler sees it
    for kind, kw in (("OPERATIONS", dict(basis={"kind": "PROJECT_REQUEST"}, refs=[REF(r, 1)], tree="o2")),
                     ("VERIFICATION_JOB", dict(created_by="asmh-verification-controller", tree="b")),
                     ("VERIFICATION_JOB", dict(created_by=VC, role="builder", tree="v")),
                     ("VERIFICATION_JOB", dict(created_by=VC, basis={"kind": "PROJECT_REQUEST"}))):
        with pytest.raises(EntitySchemaViolation):
            w.task(kind, **kw)
    w.sched.tick()
    assert {w.state("task", t) for t in (ops_ok, job_ok, ops_item_only)} == {"LEASED"}
    assert {w.state("task", t) for t in (job_bad, job_human, rw_planner)} == {"BLOCKED"}


# ------------------------------------------------------------------------------------- property: never lease

KINDS = ["DISCOVERY", "ELICITATION", "RESEARCH", "PLANNING", "DESIGN", "IMPLEMENTATION", "REPAIR", "OPERATIONS",
         "VERIFICATION_JOB"]
PROJECT_STATES = list(allowed_task_kinds())


def oracle_may_lease(snap, t):
    """Independent restatement of the lease conditions over a snapshot (dicts), used to judge the scheduler."""
    d = snap["task"][t]["data"]
    pj = snap["project"]
    if pj["data"].get("on_hold") or d["kind"] not in allowed_task_kinds()[pj["state"]]:
        return False
    if any(snap["task"].get(x, {}).get("state") != "SUCCEEDED" for x in d["depends_on"]):
        return False
    if any(i["data"].get("task_id") in d["depends_on"] and i["state"] in ("INTENDED", "EXECUTING", "UNKNOWN",
                                                                          "MISMATCH") for i in snap["intent"].values()):
        return False

    def approved(ref):
        rq = snap["requirement"].get(ref["id"])
        return rq is not None and rq["state"] == "APPROVED" and rq["data"]["version"] == ref["version"] and \
            not rq["data"]["stale"]
    k = d["kind"]
    if k in ("DISCOVERY", "ELICITATION", "RESEARCH", "PLANNING"):
        return pj["data"].get("request_accepted") is True and d["workspace"] == "ro"
    if k == "VERIFICATION_JOB":
        return d.get("created_by") == VC and d["role"] == "verifier" and \
            d["authorization_basis"].get("kind") == "ASSURANCE_ORDER"
    if k == "OPERATIONS":
        return False                                              # R31: disabled until phase 6 at runtime phase 1
    if not d["requirement_refs"] or not all(approved(x) for x in d["requirement_refs"]):
        return False
    if k in ("IMPLEMENTATION", "REPAIR"):
        if not d["acceptance_criteria_refs"]:
            return False
        for c in d["acceptance_criteria_refs"]:
            rid = c.split(".AC")[0]
            if rid not in {x["id"] for x in d["requirement_refs"]} or c not in snap["requirement"][rid]["data"]["criteria"]:
                return False
    return True


def snapshot(w):
    with w.store.read() as u:
        def m(name):
            return {p.entity_id: {"state": p.state, "data": thaw(p.data)} for p in u.projections.list(name)}
        return {"task": m("task"), "requirement": m("requirement"), "intent": m("side_effect_intent"),
                "project": {"state": u.projections.get("project", w.prj).state,
                            "data": thaw(u.projections.get("project", w.prj).data)}}


step = st.one_of(
    st.tuples(st.just("tick")),
    st.tuples(st.just("tick")),
    st.tuples(st.just("approve"), st.integers(0, 2), st.sampled_from(["APPROVED", "PROPOSED"]), st.booleans()),
    st.tuples(st.just("version"), st.integers(0, 2), st.integers(1, 2)),
    st.tuples(st.just("project"), st.sampled_from(PROJECT_STATES), st.booleans(), st.booleans()),
    st.tuples(st.just("succeed"), st.integers(0, 7)),
    st.tuples(st.just("intent"), st.integers(0, 7), st.sampled_from(["INTENDED", "UNKNOWN", "CONFIRMED", "ABORTED"])),
)
task_spec = st.tuples(st.sampled_from(KINDS), st.lists(st.integers(0, 7), max_size=2), st.integers(0, 2),
                      st.booleans(), st.sampled_from(["main", "b"]), st.booleans())


@settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(st.sampled_from(["IMPLEMENTATION", "DESIGN", "RETIRING", "DISCOVERY"]),
       st.lists(st.tuples(st.sampled_from(["APPROVED", "PROPOSED"]), st.integers(1, 2), st.booleans()),
                min_size=3, max_size=3),
       st.lists(task_spec, min_size=1, max_size=8), st.lists(step, min_size=1, max_size=25))
def test_property_scheduler_never_leases_a_guarded_task(start, req_init, specs, steps):
    w = World()
    w.set("project", w.prj, start)
    reqs = [w.requirement(state=a, version=v, stale=stale, criteria=[1, 2]) for a, v, stale in req_init]
    tasks = []
    for n, (kind, deps, rq, good_criterion, tree, controller) in enumerate(specs):
        deps = [tasks[d] for d in deps if d < len(tasks)]
        ver = 2 if rq == 2 else 1                                      # versions drawn independently above
        ref = REF(reqs[rq], ver)
        crit = AC(reqs[rq], 1) if good_criterion else AC(reqs[(rq + 1) % 3] if kind == "REPAIR" else reqs[rq], 7)
        tasks.append(w.task(kind, deps=deps, refs=[ref], criteria=[crit],
                            tree=tree, created_by=VC if controller else PLANNER_P,
                            basis=({"kind": "INCIDENT", "incident_id": new_id("inc")} if controller
                                   else {"kind": "MAINTENANCE"}) if kind == "OPERATIONS" else None))
    intents = {}
    for s in steps:
        if s[0] == "tick":
            before = snapshot(w)
            moved = w.sched.tick()
            for t in moved["T03"]:
                assert oracle_may_lease(before, t), (t, before["task"][t])
            after = snapshot(w)
            writers = [(d["data"]["project_id"], d["data"].get("tree", "main")) for d in after["task"].values()
                       if d["state"] in ("LEASED", "RUNNING") and d["data"]["role"] == "builder"
                       and d["data"]["workspace"] == "rw"]
            assert len(writers) == len(set(writers)), writers          # FR-TG-03 one writer per tree
        elif s[0] == "approve":
            w.set("requirement", reqs[s[1]], s[2], stale=s[3])
        elif s[0] == "version":
            w.set("requirement", reqs[s[1]], version=s[2])
        elif s[0] == "project":
            try:
                w.set("project", w.prj, s[1], on_hold=s[2], request_accepted=s[3])
            except PolicyDenied:
                assert s[1] in ("RELEASE", "OPERATIONS")              # R31: unreachable at runtime phase 1
        elif s[0] == "succeed" and s[1] < len(tasks):
            if w.state("task", tasks[s[1]]) in ("LEASED", "RUNNING", "READY", "PENDING", "BLOCKED"):
                w.set("task", tasks[s[1]], "SUCCEEDED")
        elif s[0] == "intent" and s[1] < len(tasks):
            key = tasks[s[1]]
            if key not in intents:
                intents[key] = new_id("int")
                w.eng.create("side_effect_intent", intents[key], project_id=w.prj, actor=SVC, idempotency_key="c",
                             data={"task_id": key})
            w.set("side_effect_intent", intents[key], s[2])
