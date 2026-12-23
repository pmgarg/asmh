"""S1.2.5 / AT-FR-SM-07 (FR-SM-07, FR-GT-05; LLD C03.4): a new version of each of the five dependency types
(requirement, decision, code baseline, policy bundle, test suite) invalidates exactly the tasks linked to it (directly,
through the trace graph, and their dependants), offers A04/W05 to the approvals and waivers of the project (the
owner's guard decides), opens one PLANNING task, and does all of it in ONE transaction with the version change."""
from __future__ import annotations

import pytest

from asmh.core.api import Conflict, InMemoryStateStore, TransitionEngine, Unavailable, new_id, thaw
from asmh.core.statemachines import k2
from asmh.core.transitions import Command, rebuild
from asmh.sched.api import CONTROL_PLANE, ProjectLifecycle, Replanner, TaskRunEffects, task_dependencies
from asmh.sched.leases import LeaseManager
from tests.dev.k5_fixtures import k5_entity, k5_project, k5_requirement, k5_run, k5_task

K2 = k2()
SVC = {"id": "svc", "kind": "service"}
OWNER = {"id": "owner", "kind": "human"}
PREDICATES = {p.split("(")[0].strip() for t in K2.transitions.values() for p in t.pre}
IN_TXN = [e for e, v in K2.effect_registry.items() if v.get("timing") == "in_txn"]


def approval_binds_changed(ctx):
    """Stand-in for B's approval/waiver branch (binds digest differs): the record names what it binds."""
    changed = set((ctx.command.guard_inputs or {}).get("changed") or [])
    return bool(changed & set(ctx.entity.data.get("binds_ids") or [])), "binding still current"


class World:
    def __init__(self, *, impact=None, marks=(), fail_mark_stale=False):
        self.store = InMemoryStateStore()
        self.replanner = Replanner(impact=impact, marks=marks)
        self.marked: list[str] = []
        guards = {p: (lambda ctx: True) for p in PREDICATES}           # other owners' predicates: not under test
        scoped = {**self.replanner.machine_scoped()["dependency_new_version"],
                  "approval": approval_binds_changed, "waiver": approval_binds_changed}
        guards["dependency_new_version"] = lambda ctx: scoped[ctx.machine](ctx)
        effects = {e: (lambda ctx: None) for e in IN_TXN}

        def mark_stale(ctx):                                          # B's evidence.mark_stale, recorded
            if fail_mark_stale:
                raise Unavailable("evidence store down")
            self.marked.append(ctx.entity_id)
        effects["evidence.mark_stale"] = mark_stale
        effects.update(LeaseManager(None).effects())
        effects.update(TaskRunEffects().effects())
        effects.update(ProjectLifecycle().effects())
        effects.update(self.replanner.effects())
        self.eng = TransitionEngine(self.store, guards=guards, effects=effects)
        self.prj = new_id("prj")
        self.eng.create("project", self.prj, project_id=self.prj, actor=SVC, idempotency_key="c",
                        data=k5_project(**{"request_accepted": True, "on_hold": False}))

    def set(self, machine, eid, state=None, **data):
        p = self.get(machine, eid)
        with self.store.transaction() as u:
            self.eng._write_entity(u, Command(machine, eid, "", 0, SVC, "", self.prj), machine, eid,
                                   state or p.state, k5_entity(machine, {**thaw(p.data), **data}, state or p.state), p.version, causation_id=None,
                                   note="fixture")

    def get(self, machine, eid):
        with self.store.read() as u:
            return u.projections.get(machine, eid)

    def requirement(self, version=1):
        r = new_id("req")
        self.eng.create("requirement", r, project_id=self.prj, actor=SVC, idempotency_key="c",
                        data=k5_requirement(**{"version": version, "criteria": [f"{r}.AC1"]}))
        self.set("requirement", r, "APPROVED")
        return r

    def task(self, state="PENDING", *, refs=(), deps=(), dependency_refs=(), **extra):
        t = new_id("tsk")
        self.eng.create("task", t, project_id=self.prj, actor=SVC, idempotency_key="c",
                        # no refs given: the K5 fixture's own approved-requirement reference (FR-DT-01: a build task
                        # always cites one), which no test here changes
                        data=k5_task(**{"kind": "IMPLEMENTATION", "role": "builder",
                                        **({"requirement_refs": list(refs)} if refs else {}),
                                        "depends_on": list(deps), "dependency_refs": list(dependency_refs), **extra}))
        if state != "PENDING":
            self.set("task", t, state)
        return t

    def approval(self, binds_ids, state="GRANTED", machine="approval"):
        a = new_id("apr")                                         # waivers are approval records (K5)
        self.eng.create(machine, a, project_id=self.prj, actor=SVC, idempotency_key="c",
                        data=k5_entity(machine, {"binds_ids": list(binds_ids)}))
        self.set(machine, a, state)
        return a

    def states(self, *ids, machine="task"):
        return [self.get(machine, i).state for i in ids]

    def planning_tasks(self):
        with self.store.read() as u:
            return [t for t in u.projections.list("task") if t.data.get("project_id") == self.prj
                    and t.data.get("kind") == "PLANNING" and thaw(t.data.get("created_by")) == {"id": CONTROL_PLANE, "kind": "service"}]

    def supersede(self, req):
        return self.eng.transition(Command("requirement", req, "Q04", self.get("requirement", req).version, OWNER,
                                           f"Q04:{req}", self.prj))

    def announce(self, typ, ident, version, key="k"):
        return self.replanner.new_version(self.eng, project_id=self.prj, node={"type": typ, "id": ident,
                                                                               "version": version},
                                          actor=SVC, idempotency_key=key)


def REF(r, v=1):
    return {"id": r, "version": v}


def seeded():
    """One task per dependency type plus an unrelated one, each in a different live state."""
    w = World()
    req, other_req = w.requirement(), w.requirement()
    ids = {"DECISION": new_id("art"), "COMMIT": "3620e9d" * 5 + "abcde", "POLICY": "sha256:" + "ab" * 32,
           "TEST": new_id("art")}
    tasks = {"REQUIREMENT": w.task("READY", refs=[REF(req)]),
             "DECISION": w.task("SUCCEEDED", dependency_refs=[{"type": "DECISION", "id": ids["DECISION"]}]),
             "COMMIT": w.task("BLOCKED", dependency_refs=[{"type": "COMMIT", "id": ids["COMMIT"]}]),
             "POLICY": w.task("FAILED_RETRYABLE", dependency_refs=[{"type": "POLICY", "id": ids["POLICY"]}]),
             "TEST": w.task("FAILED_TERMINAL", dependency_refs=[{"type": "TEST", "id": ids["TEST"]}])}
    unrelated = w.task("READY", refs=[REF(other_req)])
    return w, req, ids, tasks, unrelated


@pytest.mark.parametrize("kind", ["REQUIREMENT", "DECISION", "COMMIT", "POLICY", "TEST"])
def test_each_dependency_type_invalidates_exactly_its_linked_tasks(kind):
    w, req, ids, tasks, unrelated = seeded()
    before = {k: w.get("task", t).state for k, t in tasks.items()}
    if kind == "REQUIREMENT":
        w.supersede(req)
        assert w.get("requirement", req).state == "SUPERSEDED"
    else:
        moved = w.announce(kind, ids[kind], "2")
        assert moved["T20"] == [tasks[kind]]
    for k, t in tasks.items():
        assert w.get("task", t).state == ("INVALIDATED" if k == kind else before[k]), k
    assert w.get("task", unrelated).state == "READY"
    assert w.marked == [tasks[kind]]                         # T20's evidence.mark_stale ran for that task only
    assert len(w.planning_tasks()) == 1                      # one PLANNING task for the change


def test_dependants_of_an_invalidated_task_are_invalidated_transitively_and_only_they():
    w = World()
    req, other = w.requirement(), w.requirement()
    a = w.task("SUCCEEDED", refs=[REF(req)])
    b = w.task("SUCCEEDED", deps=[a])
    c = w.task("PENDING", deps=[b])
    side = w.task("SUCCEEDED", refs=[REF(other)])
    d = w.task("PENDING", deps=[side])
    w.supersede(req)
    assert w.states(a, b, c) == ["INVALIDATED"] * 3
    assert w.states(side, d) == ["SUCCEEDED", "PENDING"]
    assert len(w.planning_tasks()) == 1                      # three T20s, one planning task (deduplicated)
    assert {r["id"] for r in w.planning_tasks()[0].data["reason"]} <= {a, b, c}


def test_trace_graph_reach_invalidates_tasks_without_a_direct_reference():
    seen = []

    def impact(view, project_id, node):
        seen.append((project_id, node["type"], node["id"]))
        return [{"type": "INTERFACE", "id": "if-orders"}]     # e.g. DECISION decides INTERFACE

    w = World(impact=impact)
    dec = new_id("art")
    via_trace = w.task("READY", interface_refs=["if-orders"])
    untouched = w.task("READY", interface_refs=["if-billing"])
    moved = w.announce("DECISION", dec, "2")
    assert moved["T20"] == [via_trace] and seen == [(w.prj, "DECISION", dec)]
    assert w.states(via_trace, untouched) == ["INVALIDATED", "READY"]


def test_approvals_and_waivers_go_stale_only_when_their_owner_guard_says_so():
    w = World()
    req, other = w.requirement(), w.requirement()
    bound, requested = w.approval([req]), w.approval([req], state="REQUESTED")
    unrelated, denied = w.approval([other]), w.approval([req], state="DENIED")
    waiver, waiver_other = w.approval([req], "ACTIVE", "waiver"), w.approval([other], "ACTIVE", "waiver")
    w.supersede(req)
    assert w.states(bound, requested, unrelated, denied, machine="approval") == ["STALE", "STALE", "GRANTED",
                                                                                   "DENIED"]
    assert w.states(waiver, waiver_other, machine="waiver") == ["STALE", "ACTIVE"]


def test_a_live_run_is_stopped_in_the_same_transaction_and_the_lease_revoked():
    w = World()
    req = w.requirement()
    t = w.task("PENDING", refs=[REF(req)])
    run = new_id("run")
    w.eng.create("execution_run", run, project_id=w.prj, actor=SVC, idempotency_key="c", data=k5_run(t, **{"task_id": t}))
    w.set("execution_run", run, "RUNNING")
    w.set("task", t, "RUNNING", current_run_id=run, lease_token=4, lease_id=f"{t}#4", lease_expires=9e12)
    w.supersede(req)
    task = w.get("task", t)
    assert task.state == "INVALIDATED" and w.get("execution_run", run).state == "CANCELLING"   # R09 coupled
    assert task.data["lease_token"] > 4 or task.data.get("lease_id") is None                  # lease.revoke


def test_any_failure_rolls_back_the_version_change_and_every_mark():
    w = World(fail_mark_stale=True)
    req = w.requirement()
    t = w.task("READY", refs=[REF(req)])
    a = w.approval([req])
    with pytest.raises(Unavailable):
        w.supersede(req)
    assert w.get("requirement", req).state == "APPROVED"          # the new version did not commit either
    assert w.states(t) == ["READY"] and w.states(a, machine="approval") == ["GRANTED"]
    assert w.planning_tasks() == []


def test_a_change_no_task_depends_on_still_plans_once_and_announcements_are_idempotent():
    w = World()
    pol = "sha256:" + "cd" * 32
    # checkpoint 30 (D7, FR-SM-07 "that a task or evidence depends on"): a new version NOTHING depends on is announced
    # (its record is written) but opens no PLANNING task: before, every such announcement (every merge, once code
    # baselines were announced) opened one. The name of this test predates that; the node id is cited, so it stays.
    assert w.announce("POLICY", pol, "7", key="k1") == {"T20": [], "A04": [], "W05": []}
    assert w.planning_tasks() == []
    assert w.announce("POLICY", pol, "7", key="k1") == {}          # replay: nothing done twice
    with pytest.raises(Conflict):
        w.announce("POLICY", pol, "7", key="k2")                   # one announcement per version
    with pytest.raises(Exception):
        w.announce("SPREADSHEET", "x", "1")                        # not one of the five dependency types
    assert w.planning_tasks() == []
    # the same announcement with an approval that depends on it (the owner's guard moves it) still replans, once
    apr = w.approval([pol])
    assert w.announce("POLICY", pol, "8", key="k3") == {"T20": [], "A04": [apr], "W05": []}
    assert len(w.planning_tasks()) == 1


def test_project_change_needed_fans_out_the_changed_requirements_and_fails_closed_without_one():
    w = World()
    req, kept = w.requirement(), w.requirement()
    t, other = w.task("SUCCEEDED", refs=[REF(req)]), w.task("SUCCEEDED", refs=[REF(kept)])
    w.set("project", w.prj, "IMPLEMENTATION")
    with pytest.raises(Conflict):                                   # nothing changed: P06 refuses to commit
        w.eng.transition(Command("project", w.prj, "P06", w.get("project", w.prj).version, OWNER, "p06a", w.prj))
    assert w.get("project", w.prj).state == "IMPLEMENTATION"
    w.set("requirement", req, pending_change={"answer": "q1"})
    w.eng.transition(Command("project", w.prj, "P06", w.get("project", w.prj).version, OWNER, "p06b", w.prj))
    assert w.get("project", w.prj).state == "REQUIREMENTS"
    assert w.states(t, other) == ["INVALIDATED", "SUCCEEDED"]


def test_other_owners_marks_run_inside_the_transaction_and_rebuild_reproduces_everything():
    calls = []
    w = World(marks=[lambda ctx, changed: calls.append((ctx.effect, [c["id"] for c in changed]))])
    req = w.requirement()
    t = w.task("READY", refs=[REF(req)])
    w.supersede(req)
    assert calls == [("invalidation.fan_out", [req])]
    with w.store.read() as u:
        before = u.projections.digest()
    assert rebuild(w.store) == before
    assert w.get("task", t).state == "INVALIDATED"


def test_task_dependencies_reads_every_k5_reference_form():
    deps = task_dependencies({"requirement_refs": [{"id": "req_A", "version": 2}, "req_B@3"],
                              "depends_on": ["tsk_1"], "component_refs": ["cmp_1"], "interface_refs": ["if-x"],
                              "dependency_refs": [{"type": "TEST", "id": "art_S"}, {"bad": 1}]})
    assert deps == {"req_A", "req_B", "tsk_1", "cmp_1", "if-x", "art_S"}
