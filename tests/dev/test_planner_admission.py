"""S1.2.4 (FR-TG-01, FR-TG-06, with FR-TG-07): cyclic, dangling, untraced, unauthorised or oversized task-graph
proposals are rejected and commit nothing; an accepted proposal commits all its tasks in one transaction, and the
scheduler then authorises them on their own merits."""
from __future__ import annotations

import dataclasses

import pytest
from hypothesis import given, settings, strategies as st

from asmh.core.api import (RUNTIME_PHASE, Command, Conflict, InMemoryStateStore, PolicyDenied, SqliteStateStore, TransitionEngine,
                           freeze, new_id, thaw)
from asmh.core.entities import EntitySchemaViolation
from asmh.core.statemachines import k2
from asmh.sched.admission import PlannerAdmission, Rejected, kahn_acyclic
from asmh.sched.convergence import ProjectCapabilities
from asmh.sched.leases import LeaseManager
from asmh.sched.project import ProjectLifecycle
from asmh.sched.scheduler import Scheduler, SchedulerGuards
from tests.dev.k5_fixtures import k5_entity, k5_project, k5_task

K2 = k2()
SVC = {"id": "asmh-control-plane", "kind": "service"}
PREDICATES = {p.split("(")[0].strip() for t in K2.transitions.values() for p in t.pre}
IN_TXN = [e for e, v in K2.effect_registry.items() if v.get("timing") == "in_txn"]
BUDGET = {"tokens": 1000, "cost_usd": 0.1, "wall_seconds": 600}


def create_run(ctx):
    r = new_id("run")
    ctx.put_entity("execution_run", r, "REQUESTED", k5_entity("execution_run", {"task_id": ctx.entity_id, "project_id": ctx.command.project_id}, "REQUESTED"), 0)
    ctx.patch(current_run_id=r)


class World:
    def __init__(self, store, planner_kind="PLANNING", planned=True, phase=RUNTIME_PHASE):
        self.store = store
        self.leases = LeaseManager(None)
        life = ProjectLifecycle()
        guards = {p: (lambda ctx: True) for p in PREDICATES}
        guards.update(self.leases.guards())
        guards.update(SchedulerGuards(enabled_phase=phase).predicates())
        guards.update(life.predicates())
        effects = {e: (lambda ctx: None) for e in IN_TXN}
        effects.update(self.leases.effects())
        effects.update(life.effects())
        effects["run.create_or_resume"] = create_run
        self.eng = TransitionEngine(store, guards=guards, effects=effects, enabled_phase=phase)
        self.leases.engine = life.engine = self.eng
        self.prj = new_id("prj")
        self.eng.create("project", self.prj, project_id=self.prj, actor=SVC, idempotency_key="c",
                        data=k5_project(**{"request_accepted": True, "owner": "usr-o", "risk_class": "LOW"}))
        self.set("project", self.prj, "DESIGN")
        self.req = self.new("requirement", "APPROVED", version=2, stale=False)
        self.set("requirement", self.req, criteria=[f"{self.req}.AC1", f"{self.req}.AC2"])
        self.sched = Scheduler(self.eng, self.prj)
        basis = {"kind": "APPROVED_REQUIREMENTS"} if planner_kind == "DESIGN" else {"kind": "PROJECT_REQUEST"}
        self.planner = self.new("task", "PENDING", kind=planner_kind, role="planner", workspace="ro", depends_on=[],
                                authorization_basis=basis, requirement_refs=[{"id": self.req, "version": 2}])
        self.sched.tick()
        assert self.state(self.planner) == "LEASED"
        self.token = self.proj("task", self.planner).data["lease_token"]
        self.adm = PlannerAdmission(self.eng, self.leases)
        self.caps = ProjectCapabilities(self.eng, criterion_results=lambda v, p, c: {})
        self.caps.define(self.prj, [{"id": "CAP-1", "name": "core", "requirement_refs": [{"id": self.req, "version": 2}]}],
                         actor=SVC, idempotency_key="caps")
        if planned:                                    # SR-24 (S1.16.6): build work needs a derived planning cycle
            self.plan(["o1"])

    def plan(self, objectives, cls="GROWTH", capability="CAP-1", **signals):
        sig = {"importance": 0.5, "severity": 0.0, "dependency_criticality": 0.5, "repair_cost": 0.3,
               "regression_history": 0.0, "budget_fit": 1, "expected_gain": 0.5, "evidence_uncertainty": 0.1, **signals}
        return self.caps.plan_cycle(self.prj, [{"objective": o, "class": cls, "capability": capability, "signals": sig}
                                               for o in objectives], actor=SVC, idempotency_key=new_id("evt"))

    def proj(self, machine, eid):
        with self.store.read() as u:
            return u.projections.get(machine, eid)

    def state(self, tid):
        return self.proj("task", tid).state

    def set(self, machine, eid, state=None, **data):
        p = self.proj(machine, eid)
        with self.store.transaction() as u:
            self.eng._write_entity(u, Command(machine, eid, "", 0, SVC, "", self.prj), machine, eid,
                                   state or p.state, k5_entity(machine, {**thaw(p.data), **data}, state or p.state), p.version, causation_id=None,
                                   note="fixture")

    def new(self, machine, state, **data):
        eid = new_id({"requirement": "req", "task": "tsk"}[machine])
        self.eng.create(machine, eid, project_id=self.prj, actor=SVC, idempotency_key="c", data=k5_entity(machine, data))
        self.set(machine, eid, state)
        return eid

    def tasks(self):
        with self.store.read() as u:
            return {t.entity_id: t for t in u.projections.list("task") if t.data.get("project_id") == self.prj}

    def item(self, ref, kind="IMPLEMENTATION", deps=(), objective="o1", **over):
        role = {"IMPLEMENTATION": "builder", "REPAIR": "builder", "DESIGN": "planner", "ELICITATION": "planner",
                "RESEARCH": "research", "VERIFICATION_JOB": "verifier"}.get(kind, "planner")
        a = {"client_ref": ref, "objective": objective, "completion_check": f"tests for {ref} pass", "kind": kind,
             "role": role, "requirement_refs": [{"id": self.req, "version": 2}], "depends_on": list(deps),
             "required_policies": ["egress_control"], "risk_class": "LOW", "budget": BUDGET}
        if kind in ("IMPLEMENTATION", "REPAIR"):
            a["acceptance_criteria_refs"] = [f"{self.req}.AC1"]
        a.update(over)
        return a

    def submit(self, add, objectives=("o1",), remove=(), token=None, key=None):
        body = {"objectives": list(objectives), "add_tasks": add, "remove_task_ids": list(remove)}
        return self.adm.submit(self.planner, self.token if token is None else token, body,
                               idempotency_key=key or new_id("evt"))


@pytest.fixture(params=["memory", "sqlite"])
def w(request, tmp_path):
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    yield World(s)
    s.close()


def rejected(w, add, **kw):
    before = set(w.tasks())
    with pytest.raises(Rejected) as e:
        w.submit(add, **kw)
    assert set(w.tasks()) == before                              # nothing committed
    return " ".join(e.value.reasons)


def test_accepted_graph_commits_all_tasks_and_they_are_scheduled(w):
    ids = w.submit([w.item("a"), w.item("b", deps=["a"]), w.item("d", kind="DESIGN", objective="o2")],
                   objectives=["o1", "o2"])
    t = w.tasks()
    a, b, d = (t[i] for i in ids)
    assert thaw(b.data["depends_on"]) == [a.entity_id] and thaw(a.data["created_by"]) == {"id": w.planner, "kind": "agent_role"}  # AT-FR-TG-01: POSITIVE valid-graph-committed
    assert a.data["workspace"] == "rw" and d.data["workspace"] == "ro"
    assert a.data["authorization_basis"]["kind"] == "APPROVED_REQUIREMENTS"
    w.set("project", w.prj, "IMPLEMENTATION")
    w.sched.tick()
    assert w.state(a.entity_id) == "LEASED" and w.state(b.entity_id) == "BLOCKED"


def test_cycles_including_existing_tasks_are_rejected(w):
    """Proves AT-FR-TG-01: a proposal with a cycle is rejected with a validation error (Rejected), nothing committed."""
    assert "cycle" in rejected(w, [w.item("a", deps=["b"]), w.item("b", deps=["a"])])  # AT-FR-TG-01: NEGATIVE cycle-rejected
    assert "cycle" in rejected(w, [w.item("a", deps=["a"])])
    (x,) = w.submit([w.item("x")])
    w.set("task", x, depends_on=[])                              # existing x; a new task depending on x is fine
    w.submit([w.item("y", deps=[x])])


def test_a_planning_task_gives_the_same_work_out_once(w):
    """V-PAA-03: a second proposal of the same planning task with the same criteria would build and merge the product twice."""
    (x,) = w.submit([w.item("x")])
    for state in ("PENDING", "RUNNING", "SUCCEEDED"):
        w.set("task", x, state)
        why = rejected(w, [w.item("again")])
        assert x in why and "already gave exactly these acceptance criteria" in why
    w.submit([w.item("other", acceptance_criteria_refs=[f"{w.req}.AC2"]), w.item("more", deps=[x])])       # other work, and one that extends it
    w.set("task", x, "PENDING", created_by={"id": new_id("tsk"), "kind": "agent_role"})                    # another planning task's
    (y,) = w.submit([w.item("anew", acceptance_criteria_refs=[f"{w.req}.AC1", f"{w.req}.AC2"])])
    w.submit([w.item("instead", acceptance_criteria_refs=[f"{w.req}.AC1", f"{w.req}.AC2"])], remove=[y])   # replaced before it started


def test_dangling_dependencies_are_rejected(w):
    """Proves AT-FR-TG-01: dangling dependencies (unknown, ended, other project) are rejected with a validation error."""
    assert "dangling" in rejected(w, [w.item("a", deps=["nope"])])  # AT-FR-TG-01: NEGATIVE dangling-dependency-rejected
    dead = w.new("task", "CANCELLED", kind="DESIGN", role="planner", depends_on=[])
    assert "dangling" in rejected(w, [w.item("a", deps=[dead])])
    other_project_task = new_id("tsk")
    w.eng.create("task", other_project_task, project_id=new_id("prj"), actor=SVC, idempotency_key="c",
                 data=k5_task(**{"kind": "DESIGN", "depends_on": []}))
    assert "dangling" in rejected(w, [w.item("a", deps=[other_project_task])])


@pytest.mark.parametrize("over,why", [
    ({"requirement_refs": []}, "links no approved requirement"),
    ({"requirement_refs": [{"id": "req_01M9MRT67F3AF3YG7ZXSA47NTW", "version": 2}]}, "not an APPROVED"),
    ({"acceptance_criteria_refs": []}, "needs acceptance criteria"),
    ({"acceptance_criteria_refs": ["req_01M9MRT67F3AF3YG7ZXSA47NTW.AC1"]}, "not in a linked requirement"),
    ({"acceptance_criteria_refs": ["SELF.AC9"]}, "not in a linked requirement"),
    ({"role": "planner"}, "holds role builder"),
    ({"objective": "unlisted"}, "not one of this cycle's objectives"),
    ({"completion_check": "  "}, "no observable completion check"),
    ({"kind": "VERIFICATION_JOB", "role": "verifier"}, "AUTH-4"),
    ({"kind": "OPERATIONS"}, "created by the control plane"),
    ({"kind": "PLANNING"}, "created by the control plane"),
    ({"repairs_incident": "inc_01M9MRT67F3AF3YG7ZXSA47NTW"}, "R31"),
])
def test_untraced_or_unauthorised_tasks_are_rejected(w, over, why):
    """Proves AT-FR-TG-01: specification-bound tasks without approved requirement links are rejected with a validation error."""
    if over.get("acceptance_criteria_refs") == ["SELF.AC9"]:
        over = {"acceptance_criteria_refs": [f"{w.req}.AC9"]}           # the linked requirement has AC1, AC2 only
    assert why in rejected(w, [w.item("a", **over)])  # AT-FR-TG-01: NEGATIVE spec-task-without-approved-link-rejected


def test_stale_or_old_requirement_versions_are_untraced(w):
    assert "not an APPROVED" in rejected(w, [w.item("a", requirement_refs=[{"id": w.req, "version": 1}])])
    w.set("requirement", w.req, stale=True)
    assert "not an APPROVED" in rejected(w, [w.item("a")])


def test_pre_specification_tasks_need_the_accepted_request(w):
    """Proves AT-FR-TG-01: a pre-specification task without the accepted project request is rejected with a validation error."""
    (e,) = w.submit([w.item("e", kind="ELICITATION", requirement_refs=[])])
    request_ref = thaw(w.proj("project", w.prj).data["request_ref"])
    # the accepted pre-specification task is committed and links the project's accepted request (FR-TG-01 clause)
    assert thaw(w.tasks()[e].data["authorization_basis"]) == {"kind": "PROJECT_REQUEST", "request_ref": request_ref}  # AT-FR-TG-01: POSITIVE pre-spec-task-with-accepted-request-committed
    w.set("project", w.prj, request_accepted=False)
    assert "accepted project request" in rejected(w, [w.item("e", kind="ELICITATION", requirement_refs=[])])  # AT-FR-TG-01: NEGATIVE pre-spec-task-without-request-rejected


def test_oversized_and_malformed_proposals_are_rejected(w):
    assert "schema" in rejected(w, [w.item("a")], objectives=["o1", "o2", "o3", "o4"])
    narrow = PlannerAdmission(w.eng, w.leases, max_objectives=2)
    body = {"objectives": ["o1", "o2", "o3"], "add_tasks": [w.item("a")], "remove_task_ids": []}
    with pytest.raises(Rejected, match="exceed the bound 2"):
        narrow.submit(w.planner, w.token, body, idempotency_key="k")
    assert "schema" in rejected(w, [dict(w.item("a"), write_scope=["src/"])])           # unknown field
    assert "duplicate client_ref" in rejected(w, [w.item("a"), w.item("a")])
    with pytest.raises(Exception):
        PlannerAdmission(w.eng, w.leases, max_objectives=4)                             # tighten-only


def test_authority_of_the_submitter(w):
    with pytest.raises(Conflict):
        w.submit([w.item("a")], token=w.token + 1)                                      # stale fencing token
    builder = w.new("task", "LEASED", kind="IMPLEMENTATION", role="builder", depends_on=[], lease_token=1, lease_id="x#1",
                    lease_expires=10**12)
    body = {"objectives": ["o1"], "add_tasks": [w.item("a")], "remove_task_ids": []}
    with pytest.raises(PolicyDenied):
        w.adm.submit(builder, 1, body, idempotency_key="k")                             # not in proposal-kinds


def test_removal_only_of_unstarted_tasks_nothing_depends_on(w):
    a, b = w.submit([w.item("a"), w.item("b", deps=["a"])])
    assert "still depends on removed" in rejected(w, [], remove=[a])
    w.submit([], remove=[b])
    assert w.tasks()[b].data["cancel_requested"]
    w.sched.tick()
    assert w.state(b) == "CANCELLED"
    w.set("task", a, "RUNNING")
    assert "not an unstarted task" in rejected(w, [], remove=[a])


def test_idempotent_replay_and_key_reuse(w):
    """FR-SM-09 (checkpoint 22 full review Fcore-04: this test asserted the defect before, a retry of the SAME proposal
    under its key refused because admission minted fresh task ids): the same key and request replays the original
    answer, creating nothing; the same key for a different graph is refused."""
    add = [w.item("a")]
    first = w.submit(add, key="same")
    n = len(w.tasks())
    assert w.submit(add, key="same") == first           # the same delivery, retried: the original tasks
    assert len(w.tasks()) == n and first
    with pytest.raises(Conflict):                       # the same key for a different graph is refused
        w.submit([w.item("b")], key="same")
    assert len(w.tasks()) == n


@settings(max_examples=200, deadline=None)
@given(st.integers(1, 7).flatmap(lambda n: st.tuples(
    st.just(n), st.lists(st.tuples(st.integers(0, n - 1), st.integers(0, n - 1)), max_size=12))))
def test_kahn_agrees_with_a_dfs_cycle_check(graph):
    n, edges = graph
    nodes = {str(i) for i in range(n)}
    e = [(str(a), str(b)) for a, b in edges]
    adj = {x: [b for a, b in e if a == x] for x in nodes}
    state = {}

    def cyclic(x):
        state[x] = 1
        for y in adj[x]:
            if state.get(y) == 1 or (state.get(y) is None and cyclic(y)):
                return True
        state[x] = 2
        return False
    has_cycle = any(state.get(x) is None and cyclic(x) for x in sorted(nodes))
    assert bool(kahn_acyclic(nodes, e)) == has_cycle


def test_risk_enum_matches_k5():
    import json
    from importlib import resources
    from asmh.sched.admission import RISK_ORDER
    common = json.loads((resources.files("asmh.schemas") / "k5" / "common.schema.json").read_text())
    assert list(RISK_ORDER) == common["$defs"]["riskClass"]["enum"]


@pytest.mark.parametrize("project, declared, stored", [
    ("LOW", "LOW", "LOW"), ("LOW", "HIGH", "HIGH"), ("HIGH", "LOW", "HIGH"), ("MEDIUM", "LOW", "MEDIUM"),
    ("HIGH", "CRITICAL", "CRITICAL"), ("CRITICAL", "MEDIUM", "CRITICAL")])
def test_a_planner_can_raise_a_task_risk_class_but_never_lower_it_below_the_project(w, project, declared, stored):
    """S1.17.11 STR-07: risk_class is a planner claim read by verification depth, gate applicability and model
    routes, so the stored class is max(declared, the owner-assessed project class)."""
    w.set("project", w.prj, risk_class=project)
    (tid,) = w.submit([w.item("a", risk_class=declared)])
    assert w.tasks()[tid].data["risk_class"] == stored


def test_a_project_without_a_known_risk_class_admits_no_task(w):
    # FR-DT-01: a K5 project's risk class is LOW..CRITICAL; another is refused at write and nothing is committed
    p = w.proj("project", w.prj)
    with pytest.raises(EntitySchemaViolation, match="risk_class"):
        w.set("project", w.prj, risk_class="UNASSESSED")
    assert w.proj("project", w.prj) == p
    with w.store.transaction() as u:                         # a project a store held before the K5 check
        u.projections.put(dataclasses.replace(p, data=freeze({**thaw(p.data), "risk_class": "UNASSESSED"})),
                          expected_version=p.version)
    assert "risk class" in rejected(w, [w.item("a")])


# ------------------------------------------------------------------------------------------------ R31 INC-b (phase 6)
INCIDENT, OTHER = "inc_01M9MRT67F3AF3YG7ZXSA47NTW", "inc_01M9MRT67F3AF3YG7ZXSA47NTX"


class IncidentWorld(World):
    """The project in OPERATIONS with the OPERATIONS task the control plane created for INCIDENT, leased at enabled phase 6."""

    def __init__(self, store, basis=None, phase=6, **task):
        super().__init__(store, phase=phase)
        self.set("project", self.prj, "OPERATIONS")
        self.asked = []
        self.adm = PlannerAdmission(self.eng, self.leases, repair_refusal=self.refusal)
        self.planner = self.new("task", "PENDING", kind="OPERATIONS", role="planner", workspace="ro", depends_on=[],
                                authorization_basis=basis or {"kind": "INCIDENT", "incident_id": INCIDENT},
                                requirement_refs=[{"id": self.req, "version": 2}], **task)
        self.sched.tick()
        assert self.state(self.planner) == "LEASED"
        self.token = self.proj("task", self.planner).data["lease_token"]

    def refusal(self, view, planner_task_id, add):
        self.asked.append((planner_task_id, add.get("repairs_incident")))
        return None

    def repair(self, ref="fix", **over):
        return self.item(ref, kind="REPAIR", **{"repairs_incident": INCIDENT, **over})


@pytest.fixture(params=["memory", "sqlite"])
def iw(request, tmp_path, phase6_data):
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    yield IncidentWorld(s)
    s.close()


def test_the_incidents_own_operations_task_plans_its_repair_and_the_repair_can_run(iw):
    """RV30-INC-b: before, no path created the repair, so a suspending incident could never end. The link stays on the task."""
    (tid,) = iw.submit([iw.repair()])
    task = iw.tasks()[tid]
    assert task.data["kind"] == "REPAIR" and task.data["repairs_incident"] == INCIDENT
    assert task.data["created_by"] == {"id": iw.planner, "kind": "agent_role"} and iw.asked == [(iw.planner, INCIDENT)]
    iw.sched.tick()
    assert iw.state(tid) == "LEASED"


@pytest.mark.parametrize("over", [{"repairs_incident": OTHER}, {"kind": "IMPLEMENTATION"}, {"kind": "RESEARCH", "role": "research"}])
def test_an_incident_task_adds_nothing_but_repairs_of_its_own_incident(iw, over):
    item = iw.item("a", **{"kind": "REPAIR", "repairs_incident": INCIDENT, **over})
    assert "adds only REPAIR tasks" in rejected(iw, [item]) and iw.asked == []
    plain = iw.repair("b")
    del plain["repairs_incident"]
    assert "adds only REPAIR tasks" in rejected(iw, [plain])


def test_the_operations_component_decides_and_without_it_nothing_is_admitted(iw):
    iw.adm.repair_refusal = lambda view, planner, add: "the incident is closed"
    assert "the incident is closed" in rejected(iw, [iw.repair()])
    iw.adm.repair_refusal = None
    assert "fail closed" in rejected(iw, [iw.repair()])


def test_an_incident_task_leaves_other_work_alone_and_nobody_else_removes_its_repairs(iw):
    build = iw.new("task", "PENDING", kind="IMPLEMENTATION", role="builder", workspace="rw", depends_on=[],
                   authorization_basis={"kind": "APPROVED_REQUIREMENTS"}, requirement_refs=[{"id": iw.req, "version": 2}],
                   acceptance_criteria_refs=[f"{iw.req}.AC1"])
    assert "replaces only repairs of that incident" in rejected(iw, [iw.repair()], remove=[build])
    (fix,) = iw.submit([iw.repair()])
    (again,) = iw.submit([iw.repair("fix2")], remove=[fix])                                # its own unstarted repair: replaced
    assert iw.tasks()[fix].data["cancel_requested"] is True
    planner = iw.new("task", "PENDING", kind="PLANNING", role="planner", workspace="ro", depends_on=[],
                     authorization_basis={"kind": "PROJECT_REQUEST"}, requirement_refs=[{"id": iw.req, "version": 2}])
    iw.set("task", again, requirement_refs=[{"id": iw.req, "version": 1}])                    # not ready: stays unstarted
    iw.sched.tick()
    iw.planner, iw.token = planner, iw.proj("task", planner).data["lease_token"]
    assert "only by that incident's OPERATIONS task" in rejected(iw, [iw.item("x")], remove=[again])
    assert "planned only by the incident's own OPERATIONS task" in rejected(iw, [iw.repair()])


ITEM = {"kind": "MAINTENANCE", "maintenance_item": "art_01M9MRT67F3AF3YG7ZXSA47NTW"}


def test_the_task_of_a_maintenance_item_plans_its_repairs_and_nothing_else(phase6_data):
    """FR-OP-04: the repairs belong to the item by who added them; they name no incident, and it removes only what it added itself."""
    w6 = IncidentWorld(InMemoryStateStore(), basis=ITEM)
    fix = w6.repair()
    del fix["repairs_incident"]
    for wrong in (w6.repair(), {**fix, "kind": "IMPLEMENTATION"}):
        assert "adds only REPAIR tasks, without repairs_incident" in rejected(w6, [wrong])
    foreign = w6.new("task", "PENDING", kind="REPAIR", role="builder", workspace="rw", depends_on=[], repairs_incident=INCIDENT,
                     authorization_basis={"kind": "APPROVED_REQUIREMENTS"}, requirement_refs=[{"id": w6.req, "version": 2}],
                     acceptance_criteria_refs=[f"{w6.req}.AC1"])
    assert "replaces only the repairs it added itself" in rejected(w6, [fix], remove=[foreign])
    (tid,) = w6.submit([fix])
    assert w6.tasks()[tid].data["created_by"]["id"] == w6.planner and w6.asked[-1] == (w6.planner, None)
    (again,) = w6.submit([{**fix, "client_ref": "fix2"}], remove=[tid])
    assert w6.tasks()[tid].data["cancel_requested"] is True and w6.state(again) == "PENDING"
    w6.adm.repair_refusal = lambda view, planner, add: "the item is done"
    assert "the item is done" in rejected(w6, [{**fix, "client_ref": "fix3"}])


def test_a_step_of_a_retirement_plans_nothing(phase6_data):
    """AT-FR-OP-05: no run is leased for it, and a run that had one all the same could add nothing."""
    step = {"id": ITEM["maintenance_item"], "kind": "RETIREMENT_STEP", "source": "project:p"}
    w6 = IncidentWorld(InMemoryStateStore(), basis=ITEM)
    own = w6.new("task", "PENDING", kind="OPERATIONS", role="planner", workspace="ro", depends_on=[], authorization_basis=ITEM,
                 requirement_refs=[{"id": w6.req, "version": 2}], maintenance_item=step)
    w6.sched.tick()
    assert w6.state(own) != "LEASED" and not w6.proj("task", own).data.get("lease_token")
    w6.eng.record_data("task", w6.planner, {"maintenance_item": step}, expected_version=w6.proj("task", w6.planner).version, project_id=w6.prj,
                       actor={"id": "asmh-control-plane", "kind": "service"}, note="test: the leased task is a step of the retirement")
    with pytest.raises(PolicyDenied, match="only the OPERATIONS task of an incident or of a maintenance item"):
        w6.submit([w6.repair()])


def test_below_phase_6_no_operations_task_may_plan(phase6_data):
    from asmh.core.api import proposal_kinds
    for phase in (2, 3, 4, 5):
        assert "OPERATIONS" not in proposal_kinds(phase)["task_graph.update"]["task_kinds"]
    six = proposal_kinds(6)
    assert "OPERATIONS" in six["task_graph.update"]["task_kinds"]
    assert {k: v for k, v in six.items() if k != "task_graph.update"} == {k: v for k, v in proposal_kinds(5).items() if k != "task_graph.update"}
