"""S1.2.8 (FR-CP-12): every project transition P01-P18 is exercised with its effects; the C03-owned predicates refuse
when their facts are absent; predicates of other components fail closed until registered; the scheduler refuses to make
READY a task whose kind the project state does not allow and leases nothing while the project is on hold."""
from __future__ import annotations

import dataclasses

import pytest

from asmh.core.api import (Command, InMemoryStateStore, PolicyDenied, PreconditionFailed, SqliteStateStore,
                           TransitionEngine, freeze, new_id, thaw)
from asmh.core.entities import EntitySchemaViolation
from asmh.core.statemachines import k2
from asmh.sched.leases import LeaseManager
from asmh.sched.project import ProjectLifecycle, approved_requirement_refs, fire_project
from asmh.sched.scheduler import Scheduler, SchedulerGuards, allowed_task_kinds
from tests.dev.k5_fixtures import REQUEST_REF, k5_entity, k5_project, k5_requirement
from tests.dev.later_phase_data import use_phase1_data_profile_for_later_phases


@pytest.fixture(autouse=True)
def _later_phase_machines_use_phase1_data(monkeypatch):
    """Later-phase machines run under the verified phase 1 data profile (tests/dev/later_phase_data.py, CP27-01)."""
    use_phase1_data_profile_for_later_phases(monkeypatch)


@pytest.fixture(autouse=True)
def _no_request_in_these_fixtures(monkeypatch):
    """These unit fixtures build projects without an accepted request, so CR-0021's approved-set coverage (P03/P04,
    P07, the design committer) would fail closed on every one. They test the other rules with the coverage pass off;
    tests/dev/test_run41_approved_coverage.py and the scripted trials test the gates with it on."""
    import asmh.req.coverage as cov
    monkeypatch.setattr(cov, "REQUEST_COVERAGE", False)


K2 = k2()
SVC = {"id": "asmh-control-plane", "kind": "service"}
OWNER = {"id": "usr-owner", "kind": "human"}
PREDICATES = {p.split("(")[0].strip() for t in K2.transitions.values() for p in t.pre}
IN_TXN = [e for e, v in K2.effect_registry.items() if v.get("timing") == "in_txn"]
P_IDS = sorted((t for t, v in K2.transitions.items() if v.machine == "project"), key=lambda x: int(x[1:]))


def create_run(ctx):
    r = new_id("run")
    ctx.put_entity("execution_run", r, "REQUESTED", k5_entity("execution_run", {"task_id": ctx.entity_id, "project_id": ctx.command.project_id}, "REQUESTED"), 0)
    ctx.patch(current_run_id=r)


class World:
    def __init__(self, store, *, foreign_predicates=True, enabled_phase=1):
        self.store = store
        self.life = ProjectLifecycle()
        leases = LeaseManager(None)
        guards = {p: (lambda ctx: True) for p in PREDICATES} if foreign_predicates else {}
        guards.update(leases.guards())
        guards.update(SchedulerGuards(enabled_phase).predicates())
        guards.update(self.life.predicates())
        effects = {e: (lambda ctx: None) for e in IN_TXN}
        effects.update(leases.effects())
        effects.update(self.life.effects())
        effects["run.create_or_resume"] = create_run
        self.eng = TransitionEngine(store, guards=guards, effects=effects, enabled_phase=enabled_phase)
        leases.engine = self.life.engine = self.eng
        self.prj = new_id("prj")
        self.eng.create("project", self.prj, project_id=self.prj, actor=SVC, idempotency_key="c",
                        data=k5_project(**{"request_accepted": True, "owner": "usr-owner", "risk_class": "LOW"}))
        self.sched = Scheduler(self.eng, self.prj)

    def proj(self, machine, eid):
        with self.store.read() as u:
            return u.projections.get(machine, eid)

    def set(self, machine, eid, state=None, **data):
        p = self.proj(machine, eid)
        with self.store.transaction() as u:
            self.eng._write_entity(u, Command(machine, eid, "", 0, SVC, "", self.prj), machine, eid,
                                   state or p.state, k5_entity(machine, {**thaw(p.data), **data}, state or p.state), p.version, causation_id=None,
                                   note="fixture")

    def new(self, machine, state, **data):
        eid = new_id({"requirement": "req", "task": "tsk", "release": "rel"}[machine])
        self.eng.create(machine, eid, project_id=self.prj, actor=SVC, idempotency_key="c", data=k5_entity(machine, data))
        self.set(machine, eid, state)
        return eid

    def tasks(self):
        with self.store.read() as u:
            return {t.entity_id: t for t in u.projections.list("task") if t.data.get("project_id") == self.prj}

    def fire(self, tid):
        return fire_project(self.eng, self.prj, tid, actor=SVC, key=f"{tid}:{new_id('evt')}")


@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path):
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    yield s
    s.close()


CAND_A, CAND_B = "a" * 40, "b" * 40


def _why(exc_info) -> str:
    """The failed guards' reasons of a refused transition."""
    return str(getattr(exc_info.value, "extensions", {}) or {}) + str(exc_info.value)


def merge_request(w, task_id, commit, status="MERGED"):
    """D's merge request record of a build task (the fields increment_tasks_succeeded reads)."""
    rid = new_id("art")
    w.eng.put_record("merge_request", rid, {"project_id": w.prj, "task": task_id, "requested_commit": commit,
                                            "status": status}, project_id=w.prj, actor=SVC, idempotency_key=rid)
    return rid


def facts_for(w, tid):
    """Make the C03-owned predicates of `tid` true with real projections (other owners' predicates are stubbed)."""
    pre = {p.split("(")[0] for p in K2.transition(tid).pre}
    # FR-DT-01: the DESIGN task P05/P09 opens cites the project's approved requirements (K5 AUTH-2), as every project
    # that reached RESEARCH or IMPLEMENTATION has them
    if "requirement_approved" in pre or "planning_task.create(DESIGN)" in K2.transition(tid).effects:
        w.new("requirement", "APPROVED", version=1, criteria=[], stale=False)
    if "increment_tasks_succeeded" in pre:
        t = w.new("task", "SUCCEEDED", kind="IMPLEMENTATION", role="builder", verification_job={"candidate": CAND_A})
        merge_request(w, t, CAND_A)                     # N2-16: the SUCCEEDED build task's candidate is merged
    if "release_deployed" in pre:
        w.new("release", "DEPLOYED")
    if "release_not_deployed" in pre:
        w.new("release", "FAILED")


@pytest.mark.parametrize("tid", P_IDS)
def test_every_project_transition_fires_from_every_source_state_with_its_effects(store, tid):
    """Contract test of the whole machine: RELEASE and OPERATIONS states need a later-phase engine (R31).
    Proves AT-FR-CP-12: every project transition P01 to P18 is exercised (fired from each of its source states).
    """
    t = K2.transition(tid)
    for source in sorted(t.from_states):
        w = World(store, enabled_phase=6)
        w.set("project", w.prj, source)
        facts_for(w, tid)
        before = set(w.tasks())
        w.fire(tid)
        assert w.proj("project", w.prj).state == t.to  # AT-FR-CP-12: POSITIVE project-transition-reaches-its-target-state
        created = [w.tasks()[x] for x in set(w.tasks()) - before]
        kinds = sorted(e[len("planning_task.create("):-1] for e in t.effects if e.startswith("planning_task.create("))
        assert sorted(c.data["kind"] for c in created) == kinds, (tid, source)
        for c in created:
            assert c.state == "PENDING" and thaw(c.data["created_by"]) == {"id": "asmh-control-plane", "kind": "service"}
            assert c.data["created_by_transition"] == tid


def test_created_planning_tasks_are_authorised_and_scheduled(store):
    w = World(store)
    w.fire("P01")                                          # INTAKE -> DISCOVERY creates a DISCOVERY task
    w.sched.tick()
    (disc,) = w.tasks().values()
    assert disc.data["kind"] == "DISCOVERY" and w.proj("task", disc.entity_id).state == "LEASED"
    w.set("project", w.prj, "REQUIREMENTS")
    r = w.new("requirement", "APPROVED", version=3, criteria=[], stale=False)
    w.new("requirement", "APPROVED", version=1, criteria=[], stale=True)        # stale approvals are not a basis
    w.fire("P04")                                          # REQUIREMENTS -> DESIGN creates DESIGN bound to approvals
    design = next(t for t in w.tasks().values() if t.data["kind"] == "DESIGN")
    assert thaw(design.data["requirement_refs"]) == [{"id": r, "version": 3}]
    w.sched.tick()
    assert w.proj("task", design.entity_id).state == "LEASED"


@pytest.mark.parametrize("tid,missing", [
    ("P01", "owner"), ("P01", "risk_class"), ("P01", "request_accepted"),
    ("P03", "requirement"), ("P04", "requirement"),
    ("P10", "succeeded_implementation"), ("P10", "unfinished_repair"),
    ("P13", "release"), ("P14", "release")])
def test_c03_predicates_refuse_without_their_facts(store, tid, missing):
    w = World(store, enabled_phase=6)
    w.set("project", w.prj, sorted(K2.transition(tid).from_states)[0])
    if missing == "owner":
        w.set("project", w.prj, owner=None)
    elif missing == "risk_class":
        # FR-DT-01: a K5 project always records its risk class; writing one without is refused, nothing committed
        p = w.proj("project", w.prj)
        with pytest.raises(EntitySchemaViolation, match="risk_class"):
            w.set("project", w.prj, risk_class=None)
        assert w.proj("project", w.prj) == p
        with w.store.transaction() as u:                     # a project a store held before the K5 check
            u.projections.put(dataclasses.replace(p, data=freeze({**thaw(p.data), "risk_class": None})),
                              expected_version=p.version)
    elif missing == "request_accepted":
        w.set("project", w.prj, request_accepted="yes")       # only the boolean True counts
    elif missing == "requirement":
        w.new("requirement", "PROPOSED", version=1, criteria=[], stale=False)
        w.new("requirement", "SUPERSEDED", version=1, criteria=[], stale=False)
    elif missing == "succeeded_implementation":
        w.new("task", "RUNNING", kind="IMPLEMENTATION")
        w.new("task", "SUCCEEDED", kind="REPAIR")
    elif missing == "unfinished_repair":
        w.new("task", "SUCCEEDED", kind="IMPLEMENTATION")
        w.new("task", "READY", kind="REPAIR")
    elif missing == "release":
        w.new("release", "DEPLOYING_STAGING" if tid == "P13" else "DEPLOYED")
    with pytest.raises(PreconditionFailed):
        w.fire(tid)
    assert w.proj("project", w.prj).state in K2.transition(tid).from_states


@pytest.mark.parametrize("second", ["REFUSED", "MISMATCH", "EVIDENCE_NOT_CURRENT", "no request", "other commit",
                                    "AWAITING_VERIFICATION", "AUTHORISED", "other project"])
def test_p10_needs_every_succeeded_build_task_merged_or_excluded(store, second):
    """Cold review N2-16: P10 held only for merge requests still AWAITING_VERIFICATION or AUTHORISED, so a SUCCEEDED
    build task whose request was REFUSED (e.g. past MAX_INTEGRATION_RETURNS), MISMATCH or EVIDENCE_NOT_CURRENT, or that
    never asked, let P10 run system verification on a product without it. Every SUCCEEDED build task now needs a MERGED
    request of exactly its verified candidate, or an owner's recorded exclusion of that candidate."""
    w = World(store, enabled_phase=6)
    w.set("project", w.prj, "IMPLEMENTATION")
    a = w.new("task", "SUCCEEDED", kind="IMPLEMENTATION", verification_job={"candidate": CAND_A})
    b = w.new("task", "SUCCEEDED", kind="REPAIR", verification_job={"candidate": CAND_B})
    merge_request(w, a, CAND_A)
    if second == "other commit":
        merge_request(w, b, "d" * 40)                      # MERGED, but not the candidate the task verified
    elif second == "other project":
        rid = new_id("art")
        w.eng.put_record("merge_request", rid, {"project_id": new_id("prj"), "task": b, "requested_commit": CAND_B,
                                                "status": "MERGED"}, project_id=new_id("prj"), actor=SVC,
                         idempotency_key=rid)
    elif second != "no request":
        merge_request(w, b, CAND_B, second)
    with pytest.raises(PreconditionFailed) as e:
        w.fire("P10")
    assert ("still open" if second in ("AWAITING_VERIFICATION", "AUTHORISED") else "not merged") in _why(e)
    assert w.proj("project", w.prj).state == "IMPLEMENTATION"
    if second in ("AWAITING_VERIFICATION", "AUTHORISED"):
        return                                             # in flight: only the merge itself moves it on

    def exclude(by, candidate=CAND_B, reason="the owner dropped this repair"):
        rid = new_id("art")
        w.eng.put_record("increment_exclusion", rid, {"project_id": w.prj, "task": b, "candidate": candidate,
                                                      "reason": reason, "by": by}, project_id=w.prj, actor=SVC,
                         idempotency_key=rid)
    exclude(SVC)                                           # not a human's
    exclude(OWNER, candidate="d" * 40)                     # another candidate of the task
    exclude(OWNER, reason=" ")                             # no reason
    with pytest.raises(PreconditionFailed) as e:
        w.fire("P10")
    assert "not merged" in _why(e)
    exclude(OWNER)                                         # the owner's explicit exclusion of exactly this candidate
    w.fire("P10")
    assert w.proj("project", w.prj).state == "VERIFICATION"


def test_p10_fires_once_every_succeeded_build_task_is_merged(store):
    w = World(store, enabled_phase=6)
    w.set("project", w.prj, "IMPLEMENTATION")
    a = w.new("task", "SUCCEEDED", kind="IMPLEMENTATION", verification_job={"candidate": CAND_A})
    b = w.new("task", "SUCCEEDED", kind="IMPLEMENTATION", verification_job={"candidate": CAND_B})
    merge_request(w, a, CAND_A)
    merge_request(w, b, CAND_B, "REFUSED")                 # an earlier refused request of the task ...
    with pytest.raises(PreconditionFailed) as e:
        w.fire("P10")
    assert "not merged" in _why(e)
    merge_request(w, b, CAND_B)                            # ... and its later merge
    w.fire("P10")
    assert w.proj("project", w.prj).state == "VERIFICATION"


def test_other_projects_facts_do_not_count(store):
    w = World(store)
    other = new_id("prj")
    foreign = new_id("req")
    w.eng.create("requirement", foreign, project_id=other, actor=SVC, idempotency_key="c",
                 data=k5_requirement(**{"version": 1, "stale": False}))
    w.set("requirement", foreign, "APPROVED")
    w.set("project", w.prj, "REQUIREMENTS")
    with w.store.read() as u:
        from asmh.core.transitions import ReadView
        assert approved_requirement_refs(ReadView(u), w.prj) == []
    with pytest.raises(PreconditionFailed):
        w.fire("P04")


def test_predicates_of_other_components_fail_closed_until_registered(store):
    w = World(store, foreign_predicates=False)
    w.set("project", w.prj, "DESIGN")
    with pytest.raises(PreconditionFailed):
        w.fire("P07")                                       # design_coverage_complete etc. are not registered
    w.set("project", w.prj, "INTAKE")
    w.fire("P01")                                           # P01 needs only C03's request_accepted
    assert w.proj("project", w.prj).state == "DISCOVERY"


def test_retirement_cancels_unfinished_tasks_and_creates_the_maintenance_task(store):
    w = World(store)
    w.set("project", w.prj, "DESIGN")
    pending = w.new("task", "PENDING", kind="PLANNING", role="planner", workspace="ro", depends_on=[],
                    authorization_basis={"kind": "PROJECT_REQUEST"})
    blocked = w.new("task", "BLOCKED", kind="RESEARCH", role="research", workspace="ro", depends_on=[],
                    authorization_basis={"kind": "PROJECT_REQUEST"})
    done = w.new("task", "SUCCEEDED", kind="DESIGN", role="planner")
    w.fire("P17")
    tasks = w.tasks()
    assert tasks[pending].data["cancel_requested"] and tasks[blocked].data["cancel_requested"]
    assert not tasks[done].data.get("cancel_requested")
    (ops,) = [t for t in tasks.values() if t.data["kind"] == "OPERATIONS"]
    assert ops.data["authorization_basis"]["kind"] == "MAINTENANCE"
    assert thaw(ops.data["affected_components"]) == [w.prj]
    moved = w.sched.tick()
    assert sorted(moved["T18"]) == sorted([pending, blocked])
    assert {w.proj("task", x).state for x in (pending, blocked)} == {"CANCELLED"}
    assert w.proj("task", done).state == "SUCCEEDED"
    assert w.proj("task", ops.entity_id).state == "BLOCKED"  # R31: OPERATIONS tasks never run before phase 6


def test_scheduler_respects_the_kind_table_in_every_state(store):
    """Proves AT-FR-CP-12: in every project state, T01 (make READY) is refused for each task kind the state does not allow."""
    w = World(store, enabled_phase=6)
    r = w.new("requirement", "APPROVED", version=1, criteria=[], stale=False)
    ref = [{"id": r, "version": 1}]
    w.set("requirement", r, criteria=[f"{r}.AC1"])
    specs = {
        "DISCOVERY": dict(role="planner", authorization_basis={"kind": "PROJECT_REQUEST"}),
        "ELICITATION": dict(role="planner", authorization_basis={"kind": "PROJECT_REQUEST"}),
        "RESEARCH": dict(role="research", authorization_basis={"kind": "PROJECT_REQUEST"}),
        "PLANNING": dict(role="planner", authorization_basis={"kind": "PROJECT_REQUEST"}),
        "DESIGN": dict(role="planner", authorization_basis={"kind": "APPROVED_REQUIREMENTS"}, requirement_refs=ref),
        "IMPLEMENTATION": dict(role="builder", workspace="rw", authorization_basis={"kind": "APPROVED_REQUIREMENTS"},
                               requirement_refs=ref, acceptance_criteria_refs=[f"{r}.AC1"]),
        "REPAIR": dict(role="builder", workspace="rw", authorization_basis={"kind": "APPROVED_REQUIREMENTS"},
                       requirement_refs=ref, acceptance_criteria_refs=[f"{r}.AC1"]),
        "OPERATIONS": dict(role="planner", authorization_basis={"kind": "INCIDENT", "incident_id": new_id("inc")},
                           requirement_refs=ref),
        "VERIFICATION_JOB": dict(role="verifier", created_by={"id": "asmh-verification-controller", "kind": "service"},
                                 authorization_basis={"kind": "ASSURANCE_ORDER", "subject_ref": dict(REQUEST_REF),
                                                      "ordered_by": {"id": "asmh-verification-controller",
                                                                     "kind": "service"}}),
    }
    for state, allowed in allowed_task_kinds().items():
        w.set("project", w.prj, state)
        for kind, spec in specs.items():
            tid = w.new("task", "PENDING", kind=kind, depends_on=[], **{"workspace": "ro", **spec})
            p = w.proj("task", tid)
            enabled = not w.eng.check(Command("task", tid, "T01", p.version, SVC, "k", w.prj))
            assert enabled == (kind in allowed), (state, kind)  # AT-FR-CP-12: NEGATIVE kind-the-state-does-not-allow-never-made-ready
            w.set("task", tid, "CANCELLED")


def test_hold_is_an_attribute_that_stops_all_leasing(store):
    """Proves AT-FR-CP-12: while the project is on hold the scheduler leases nothing (T03 empty, T01 refused)."""
    w = World(store)
    w.set("project", w.prj, "DISCOVERY")
    t = w.new("task", "PENDING", kind="PLANNING", role="planner", workspace="ro", depends_on=[],
              authorization_basis={"kind": "PROJECT_REQUEST"})
    v = w.proj("project", w.prj).version
    with pytest.raises(PolicyDenied):
        w.life.hold(w.prj, "convergence", actor=OWNER, expected_version=v)     # owner holds go through C04 policy
    with pytest.raises(PolicyDenied):                                           # a human cannot pose as the service
        w.life.hold(w.prj, "x", actor={"id": "asmh-control-plane", "kind": "human"}, expected_version=v)
    with pytest.raises(PolicyDenied):
        w.life.hold(w.prj, " ", actor=SVC, expected_version=v)
    w.life.hold(w.prj, "no net verified capability for 3 cycles", actor=SVC, expected_version=v)
    assert w.proj("project", w.prj).state == "DISCOVERY"                        # not a state  # AT-FR-CP-12: POSITIVE hold-is-an-attribute-not-a-state
    assert w.sched.tick()["T03"] == [] and w.proj("task", t).state == "PENDING"  # AT-FR-CP-12: NEGATIVE nothing-leased-while-on-hold
    p = w.proj("task", t)
    assert w.eng.check(Command("task", t, "T01", p.version, SVC, "k", w.prj))   # guard refuses too  # AT-FR-CP-12: NEGATIVE ready-refused-while-on-hold
    w.life.release_hold(w.prj, actor=SVC, expected_version=w.proj("project", w.prj).version)
    w.sched.tick()
    assert w.proj("task", t).state == "LEASED"  # AT-FR-CP-12: POSITIVE leased-once-the-hold-is-released
    with w.store.read() as u:
        notes = [e.envelope["payload"].get("note") for e in u.events.since(0, project_id=w.prj)]
    assert "hold" in notes and "release_hold" in notes                         # both recorded as events


def test_release_and_operations_paths_fail_closed_at_the_runtime_phase(store):
    """Owner review 2026-12-12 item 5 / R31: the engine refuses them whatever path asks."""
    w = World(store)
    w.set("project", w.prj, "VERIFICATION")
    with pytest.raises(PolicyDenied, match="disabled until phase 4"):
        w.fire("P12")                                        # VERIFICATION -> RELEASE
    assert w.proj("project", w.prj).state == "VERIFICATION"
    with w.store.read() as u:
        rejected = [e for e in u.events.since(0, project_id=w.prj) if e.envelope["type"] == "request.rejected"]
    assert rejected and "phase 4" in rejected[-1].envelope["payload"]["reason"]
    for state in ("RELEASE", "OPERATIONS"):
        with pytest.raises(PolicyDenied):
            w.set("project", w.prj, state)                   # not even a direct write
    with pytest.raises(PolicyDenied, match="release entities"):
        w.eng.create("release", new_id("rel"), project_id=w.prj, actor=SVC, idempotency_key="r", data={})
    w.set("project", w.prj, "RETIRING")
    ops = w.new("task", "PENDING", kind="OPERATIONS", role="planner", workspace="ro", depends_on=[],
                authorization_basis={"kind": "MAINTENANCE", "maintenance_item": new_id("art")},
                affected_components=[w.prj])
    w.sched.tick()
    assert w.proj("task", ops).state == "BLOCKED"
    with pytest.raises(PolicyDenied, match="phase 6"):
        w.set("task", ops, "LEASED")


_PB = {"tokens": 10, "cost_usd": 1.0, "wall_seconds": 60}
_PL = {"tokens": 5, "cost_usd": 0.1, "wall_seconds": 30}


@pytest.mark.parametrize("project_data,expected", [({"budget": _PB}, _PB), ({"budget": _PB, "planning_budget": _PL}, _PL),
                                                   ({}, {"tokens": 0, "cost_usd": 0, "wall_seconds": 0})])
def test_planning_tasks_run_under_the_projects_planning_budget(store, project_data, expected):
    """S1.3.4: a control-plane task carries a budget (planning_budget, else the project budget); without one it
    carries the zero budget (FR-DT-01: K5 task.budget is required; nothing granted), which the T03 guard
    budget_reserved refuses to lease (tests/dev/test_budget_ledger.py::test_no_budget_no_lease)."""
    w = World(store)
    if project_data:
        w.set("project", w.prj, **project_data)
    w.fire("P01")
    (disc,) = w.tasks().values()
    assert thaw(disc.data).get("budget") == expected
