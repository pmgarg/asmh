"""S2.4.2 on the composed plane (FR-AC-05, LLD C10.7): the planner's build tasks follow the compiled order."""
from __future__ import annotations

import pytest

from asmh.arch.api import design_record_digest
from asmh.core.api import thaw
from asmh.sched import phase2_design as PD
from asmh.sched.admission import PlannerAdmission, Rejected
from asmh.sched.project import fire_project
from tests.dev import test_integration_flow as IF
from tests.dev.phase2_trial import api, iface, submission
from tests.dev.test_phase2_design import AGENT, current, designing, review_design, submit

EVENT = {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}


def planning():
    """A leased PLANNING task over a design where the report operation (c2) calls the stored entity (c3)."""
    p, c1 = designing(more=[("OPTIONAL", dict(IF.crit("the expense report REPORT-1 is returned"), when="the manager asks for the report")),
                            ("OPTIONAL", dict(IF.crit("the expense list LIST-1 is returned"), when="the manager asks for the list"))])
    c2, c3 = p.more
    report = api("IF-REPORT", "POST /report", [c2])
    report = dict(report, produces=["report.stored"],
                  signature=dict(report["signature"], event_schemas={"report.stored": EVENT}))
    comp = submission(p, [
        api("IF-APPROVE", "POST /approve", [c1]),
        report,
        api("IF-LIST", "GET /list", [c3]),
        dict(iface("IF-STORE", "DATA_ENTITY", {"entity": "report", "attributes": {"id": "string"},
                                               "operation": "GET /store",
                                               "event_schemas": {"report.stored": EVENT}}, [c3]),
             consumes=["report.stored"])], "BACKEND_SERVICE")
    submit(p, comp)
    assert ["IF-REPORT", "IF-STORE"] in [list(e) for e in thaw(current(p).data)["content"]["call_edges"]]
    review_design(p)
    fire_project(p.eng, p.prj, "P07", actor=IF.SVC, key="p07")
    p.tick()
    planner = p.task_of("PLANNING")
    refs = [{"id": c.split(".")[0], "version": 1} for c in (c1, c2, c3)]
    p.cp.capabilities.define(p.prj, [{"id": "CAP-1", "name": "expenses", "requirement_refs": refs}], actor=IF.SVC,
                             idempotency_key="caps-0")
    sig = {"importance": 0.9, "severity": 0.0, "dependency_criticality": 0.5, "repair_cost": 0.3,
           "regression_history": 0.0, "budget_fit": 1, "expected_gain": 0.9, "evidence_uncertainty": 0.1}
    p.cp.capabilities.plan_cycle(p.prj, [{"objective": "o1", "class": "GROWTH", "capability": "CAP-1", "signals": sig}],
                                 actor=IF.SVC, idempotency_key="plan-1")
    return p, planner, (c1, c2, c3)


def item(ref, crits, deps=()):
    return {**IF.build_item(crits[0].split(".")[0]), "client_ref": ref, "acceptance_criteria_refs": list(crits),
            "requirement_refs": [{"id": c.split(".")[0], "version": 1} for c in crits], "depends_on": list(deps)}


def plan(p, planner, tasks, key):
    return PlannerAdmission(p.eng, p.leases, design_first=p.cp._design_first).submit(
        planner.entity_id, planner.data["lease_token"],
        {"objectives": ["o1"], "add_tasks": tasks, "remove_task_ids": []}, idempotency_key=key)


def test_a_callers_task_waits_for_the_task_that_builds_its_callee():                        # AT-FR-AC-05
    p, planner, (c1, c2, c3) = planning()
    first = item("first", [c1])
    with pytest.raises(Rejected, match="report: it builds IF-REPORT, which calls IF-STORE: depend on store") as e:
        plan(p, planner, [first, item("report", [c2], ["first"]), item("store", [c3], ["first"])], "g1")
    assert str(e.value).count("C10.7") == 1 and not p.tasks("IMPLEMENTATION")                       # refused as a whole
    with pytest.raises(Rejected, match="no task builds IF-STORE"):                          # the callee is not planned
        plan(p, planner, [first, item("report", [c2], ["first"])], "g2")
    with pytest.raises(Rejected, match="store: .*|report: it builds IF-REPORT"):            # the wrong way round
        plan(p, planner, [first, item("report", [c2], ["first"]), item("store", [c3], ["report"])], "g3")
    # a later plan sees the tasks of the earlier one; a dependency through another task counts
    ids = plan(p, planner, [first, item("store", [c3], ["first"]), item("report", [c2], ["store"])], "g4")
    assert len(ids) == 3


def test_one_task_may_build_caller_and_callee():
    p, planner, (c1, c2, c3) = planning()
    assert len(plan(p, planner, [item("all", [c1, c2, c3])], "g1")) == 1


@pytest.mark.parametrize("forged", [False, True])
def test_only_the_controllers_state_of_this_design_makes_a_callee_implemented(forged):
    """The implementation state is trusted only when the design controller wrote its last version for exactly the design
    in force; absent, of an older design or written by an agent (with the right digest), nothing is implemented."""
    p, planner, (c1, c2, c3) = planning()
    tasks = [item("first", [c1]), item("report", [c2], ["first"])]
    rid = PD._stable(PD.IMPLEMENTATION, p.prj)
    prior = p.proj(f"record:{PD.IMPLEMENTATION}", rid)
    good = {"interfaces": {i: "IMPLEMENTED" for i in ("IF-APPROVE", "IF-REPORT", "IF-LIST", "IF-STORE")},
            "design_digest": design_record_digest(current(p).data), "definitions": {}}
    v = prior.version if prior else 0
    n = 0
    for n, data in enumerate([dict(good, design_digest="sha256:" + "0" * 64), dict(good, interfaces={}),
                              dict(good, interfaces={"IF-STORE": "IN_PROGRESS"})]):
        p.eng.put_record(PD.IMPLEMENTATION, rid, data, project_id=p.prj, actor=PD.CONTROLLER, idempotency_key=f"i{n}",
                         expected_version=v + n)
        with pytest.raises(Rejected, match="not implemented yet"):
            plan(p, planner, tasks, f"g{n}")
    if forged:
        p.eng.put_record(PD.IMPLEMENTATION, rid, good, project_id=p.prj, actor=AGENT, idempotency_key="ok",
                         expected_version=v + n + 1)
        with pytest.raises(Rejected, match="not implemented yet"):
            plan(p, planner, tasks, "forged")
        return
    p.eng.put_record(PD.IMPLEMENTATION, rid, good, project_id=p.prj, actor=PD.CONTROLLER, idempotency_key="ok",
                     expected_version=v + n + 1)
    assert len(plan(p, planner, tasks, "ok")) == 2
