"""S5.1.1 and S5.1.4 at the scheduler (LLD C03.7; FR-TG-04, FR-TG-09): the real scheduler of the composed plane, with the design the design
controller compiled and accepted, leases a second builder only when the two tasks are really apart.

What it trusts: the records of the design and integration controllers and the runtime's own statement of where a worker runs. Probed: the
statement absent, shared, or with a network; no baseline; the design altered, not accepted, or being changed; work still on its way."""
from __future__ import annotations

import copy
from types import SimpleNamespace as NS

import pytest

from asmh.core.api import RUNTIME_PHASE, ReadView, new_id, thaw
from asmh.sched import phase2_adaptation as AD
from asmh.sched.parallel import integration as PI
from asmh.sched.parallel.api import ParallelWriters, container_isolation, plan_parallel
from asmh.sched.scheduler import WRITER_STATES
from tests.dev import test_integration_flow as IF
from tests.dev.phase2_trial import submission
from tests.dev.test_p2_ancestor_adaptation import adder, build, commit, page, project, report
from tests.dev.test_p2_ancestor_adaptation import end_planning
from tests.dev.test_phase2_architecture import end_design_tasks
from tests.dev.test_phase2_design import p07, review_design

RUNTIME = NS(adapter=NS(network="none"))
CONTROLLER = {"id": "asmh-integration-controller", "kind": "service"}


def baseline(p, sequence=1):
    p.eng.put_record("verified_baseline", new_id("art"), {"sequence": sequence, "commit": "c" * 40, "tree": "d" * 40},
                     project_id=p.prj, actor=CONTROLLER, idempotency_key=new_id("evt"))


def hook(p, ask):
    """The scheduler's guard with the question of asmh.sched.parallel in it (the call the joining change makes in write_lease_free)."""
    def write_lease_free(ctx):
        d = ctx.entity.data
        if d.get("role") != "builder" or d.get("workspace") != "rw":
            return True
        tree = lambda x: (x.get("project_id"), x.get("tree", "main"))                                         # noqa: E731
        return ask(ctx.view, ctx.entity, [t for t in ctx.view.projections("task") if t.entity_id != ctx.entity.entity_id
                                          and t.state in WRITER_STATES and t.data.get("role") == "builder"
                                          and t.data.get("workspace") == "rw" and tree(t.data) == tree(d)])
    p.eng.guards["write_lease_free"] = write_lease_free


def world(phase=5, isolation=None, change=lambda ifaces: None, merged=True, **kw):
    """The project of the page (shows what is added), the adding call and the report on its own, designed and in IMPLEMENTATION."""
    p = project()
    ifaces = [page([p.c[0]]), adder([p.c[1]]), report([p.c[2]])]
    change({i["id"]: i for i in ifaces})
    commit(p, submission(p, ifaces, domain="GENERIC"))
    end_design_tasks(p)
    review_design(p)
    assert p07(p) == []
    end_planning(p)
    if merged:
        baseline(p)
    p.ask = ParallelWriters(isolation=isolation or container_isolation(RUNTIME), enabled_phase=phase, **kw)
    hook(p, p.ask)
    return p


def why(p, task, *writers):
    with p.eng.store.read() as u:
        view = ReadView(u)
        ok, reason = p.ask(view, view.projection("task", task), [view.projection("task", w) for w in writers])
    assert ok is (reason == "")
    return reason


def at_work(p, *tasks):
    return sorted(t for t in tasks if p.state("task", t) == "LEASED")


def put(p, task, state, **data):
    t = p.proj("task", task)
    p.eng.put_record("test_marker", new_id("art"), {"task": task}, project_id=p.prj, actor=IF.SVC, idempotency_key=new_id("evt"),
                     then=lambda ctx: ctx.put_entity("task", task, state, {**thaw(t.data), **data}, t.version))


# ------------------------------------------------------------------------------------------------ the honest case and the old rule
def test_two_builders_that_are_apart_work_at_the_same_time():                          # AT-FR-TG-04, AT-FR-TG-09 (honest case)
    p = world()
    a, b = build(p, p.c[1]), build(p, p.c[2])
    p.tick()
    assert at_work(p, a, b) == sorted([a, b])
    runs = {p.proj("task", t).data["current_run_id"] for t in (a, b)}
    assert len(runs) == 2 and all(p.proj("task", t).data.get("lease_token") for t in (a, b))        # each its own run and lease


def test_below_phase_5_one_builder_works_as_before():
    p = world(phase=RUNTIME_PHASE)
    a, b = build(p, p.c[1]), build(p, p.c[2])
    p.tick()
    (only,) = at_work(p, a, b)
    assert why(p, ({a, b} - {only}).pop(), only) == f"write scope held by {only}"


# ------------------------------------------------------------------------------------------------ FR-TG-04: each precondition
SHARED = {"worktree": "projects/x", "network": "none", "database": "db-1"}


@pytest.mark.parametrize("isolation, says", [
    (lambda v, t: None, "no isolated worktree"),                                                    # absent
    (lambda v, t: {}, "no isolated worktree"),                                                      # empty
    (lambda v, t: {"worktree": t.entity_id, "network": "none"}, "no isolated worktree"),            # the database is not stated
    (lambda v, t: SHARED, "share the worktree"),
    (lambda v, t: {**SHARED, "worktree": t.entity_id}, "share the database"),
    (container_isolation(NS(adapter=NS(network="bridge"))), "its ports are not its own"),
    (container_isolation(NS()), "no isolated worktree")])
def test_a_second_builder_is_refused_without_isolation(isolation, says):                              # AT-FR-TG-04
    p = world(isolation=isolation)
    a, b = build(p, p.c[1]), build(p, p.c[2])
    p.tick()
    (only,) = at_work(p, a, b)
    assert says in why(p, ({a, b} - {only}).pop(), only)


def test_the_first_build_task_works_alone_until_it_is_merged():                                      # AT-FR-TG-04, CR-0019
    p = world(merged=False)
    a, b = build(p, p.c[1]), build(p, p.c[2])
    p.tick()
    (only,) = at_work(p, a, b)
    other = ({a, b} - {only}).pop()
    assert "CR-0019" in why(p, other, only) and "no isolated worktree" in why(p, other, only)
    baseline(p, 0)                                                      # the owner's accepted start is not a merged product
    assert "CR-0019" in why(p, other, only)
    baseline(p, 1)
    p.tick()
    assert at_work(p, a, b) == sorted([a, b])


def test_a_second_builder_is_refused_without_a_stable_contract():                                    # AT-FR-TG-04
    p = world()
    a, b = build(p, p.c[1]), build(p, p.c[2])
    assert why(p, b, a) == ""
    force = p.listing(f"record:{AD.IN_FORCE}")[0]
    p.eng.put_record("test_marker", new_id("art"), {"x": 1}, project_id=p.prj, actor=IF.SVC, idempotency_key=new_id("evt"),
                     then=lambda ctx: ctx.put_entity(f"record:{AD.IN_FORCE}", force.entity_id, "RECORDED", thaw(force.data), force.version))
    assert "cannot be trusted" in why(p, b, a)                          # the same words, written by somebody else


def test_a_design_that_is_being_changed_is_no_stable_contract():                                     # AT-FR-TG-04
    p = world()
    a, b = build(p, p.c[1]), build(p, p.c[2])
    commit(p, submission(p, [page([p.c[0]]), adder([p.c[1]], op="POST /costs"), report([p.c[2]])], domain="GENERIC"))
    assert why(p, b, a) != ""


def test_a_task_whose_callee_is_not_built_yet_works_alone():                                         # AT-FR-TG-04
    p = world()
    a, c = build(p, p.c[0]), build(p, p.c[2])                           # the page needs what adding an expense produces
    assert f"{a} needs interfaces ['IF-ADD'], which are not implemented" in why(p, a, c)


def test_a_task_without_its_own_tests_works_alone(monkeypatch):                                       # AT-FR-TG-04
    p = world()
    a, b = build(p, p.c[1]), build(p, p.c[2])
    from asmh.sched.parallel import workers
    real = workers.task_expected
    monkeypatch.setattr(workers, "task_expected", lambda v, c, t, d, **k: [] if t == b else real(v, c, t, d, **k))
    assert f"{b} has no test obligation of its own" in why(p, b, a)
    monkeypatch.setattr(workers, "task_expected", lambda v, c, t, d, **k: [{"id": "TO-SHARED"}])
    assert "judged by the same tests: ['TO-SHARED']" in why(p, b, a)


# ------------------------------------------------------------------------------------------------ FR-TG-09: overlap
def located(iid, location):
    return lambda i: i[iid].update(location=location)


@pytest.mark.parametrize("change, says", [
    (located("IF-REPORT", "src/add"), "the same file or folder"),
    (located("IF-REPORT", "./SRC/Add.py#report"), "the same file or folder"),
    (located("IF-REPORT", "src/add/report.py:12"), "the same file or folder"),
    (located("IF-REPORT", "src"), "the same file or folder"),
    (located("IF-REPORT", "."), "the same file or folder"),
    (located("IF-REPORT", "../src/report"), "names no file for ['IF-REPORT']"),
    (located("IF-REPORT", "api:/report"), "names no file for ['IF-REPORT']"),
    (located("IF-REPORT", "?:0"), "names no file for ['IF-REPORT']")])
def test_overlapping_tasks_are_never_at_work_together(change, says):                                  # AT-FR-TG-09
    p = world(change=change)
    a, b = build(p, p.c[1]), build(p, p.c[2])
    p.tick()
    (only,) = at_work(p, a, b)
    assert says in why(p, ({a, b} - {only}).pop(), only)


def test_the_producer_and_the_consumer_of_an_event_are_not_at_work_together():                        # AT-FR-TG-09
    p = world()
    a, b = build(p, p.c[0]), build(p, p.c[1])
    p.tick()
    (only,) = at_work(p, a, b)
    assert "connected to" in why(p, ({a, b} - {only}).pop(), only)


@pytest.mark.parametrize("state, status, held", [("VERIFYING", None, True), ("SUCCEEDED", "AWAITING_VERIFICATION", True),
                                                 ("SUCCEEDED", "AUTHORISED", True), ("SUCCEEDED", "MERGED", False),
                                                 ("SUCCEEDED", "REFUSED", False), ("FAILED_RETRYABLE", None, False)])
def test_work_that_is_not_in_the_product_yet_holds_only_what_it_collides_with(state, status, held):   # AT-FR-TG-09
    p = world()
    a, near, far = build(p, p.c[1]), build(p, p.c[1]), build(p, p.c[2])
    put(p, a, state)
    if status:
        p.eng.put_record("merge_request", new_id("art"), {"task": a, "status": status}, project_id=p.prj, actor=CONTROLLER,
                         idempotency_key=new_id("evt"))
    assert bool(why(p, near)) is held and why(p, far) == ""


def test_no_more_builders_than_allowed_are_at_work():                                                 # AT-FR-TG-04 (LLD C03.7 cap)
    p = world()
    a, b, c = build(p, p.c[1]), build(p, p.c[2]), build(p, p.c[2])
    assert "2 of at most 2 builders" in why(p, c, a, b)
    p = world(max_workers=1)
    a, b = build(p, p.c[1]), build(p, p.c[2])
    p.tick()
    assert len(at_work(p, a, b)) == 1


# ------------------------------------------------------------------------------------------------ the pair rule on its own
def comp(edges=(), flows=(), kinds=None, configuration=(), n=5):
    return {"interfaces": [{"id": f"IF-{i}", "kind": (kinds or {}).get(i, "LIBRARY_API"), "location": f"src/m{i}.py", "realises": [f"C{i}"]}
                           for i in range(n)], "call_edges": [[f"IF-{a}", f"IF-{b}"] for a, b in edges],
            "data_flows": [{"event": "e", "producer": f"IF-{a}", "consumer": f"IF-{b}"} for a, b in flows],
            "configuration": list(configuration)}


def T(*crit, **kw):
    return {"acceptance_criteria_refs": [f"C{c}" for c in crit], **kw}


def test_a_dependency_cycle_is_one_unit_even_when_its_ends_do_not_touch():                            # AT-FR-TG-09
    ring = comp(edges=[(0, 1), (1, 2), (2, 3)], flows=[(0, 3)])                    # 3 consumes what 0 produces: 0>1>2>3>0
    assert PI.cycles(PI.interface_graph(ring))["IF-0"] == {"IF-0", "IF-1", "IF-2", "IF-3"}
    assert any("dependency cycle" in x for x in PI.conflicts(ring, T(0), T(2)))
    line = comp(edges=[(0, 1), (1, 2), (2, 3)])
    assert PI.conflicts(line, T(0), T(2)) == [] and PI.conflicts(line, T(0), T(1)) != []
    assert PI.conflicts(comp(edges=[(0, 4), (1, 4)]), T(0), T(1)) == []             # a callee both only read is no conflict


def test_migrations_and_startup_settings_are_shared_resources():                                      # AT-FR-TG-09
    assert "stored data" in PI.conflicts(comp(kinds={0: "DATA_ENTITY", 1: "DATA_ENTITY"}), T(0), T(1))[0]
    assert PI.conflicts(comp(kinds={0: "DATA_ENTITY"}), T(0), T(1)) == []
    port = [{"name": "PORT", "criteria": ["C0", "C1"]}]
    assert "startup setting ['PORT']" in PI.conflicts(comp(configuration=port), T(0), T(1))[0]


def test_a_task_the_design_does_not_know_is_apart_from_nothing():
    assert PI.conflicts(comp(), T(0), T(9)) and PI.conflicts(comp(), T(0), T(1, interface_refs=["IF-GONE"]))


def test_the_plan_takes_the_critical_path_first_and_no_conflict():                                    # AT-FR-TG-09
    tasks = {"a": T(0), "b": T(0), "c": T(1), "d": T(2)}
    assert plan_parallel(tasks, comp(), critical={"b": 3, "d": 2}) == ["b", "d"]
    assert plan_parallel(tasks, comp(), critical={"b": 3, "a": 2}, max_workers=3) == ["b", "c", "d"]
    group = {n: T(0, nversion_group={"group_id": "art_1", "candidate_no": n}) for n in (1, 2)}
    assert plan_parallel(group, comp(), critical={}) == [1, 2]                      # the versions of one critical part (C03.8)
