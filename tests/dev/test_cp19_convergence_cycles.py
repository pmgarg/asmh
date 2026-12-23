"""CP19-07 (S1.2.10, FR-TG-08): "the control plane shall evaluate convergence each planning cycle". Before this, only a
caller of ProjectCapabilities.close_cycle evaluated convergence and no production path called it, so a planner that
kept planning cycles never closed one and a non-converging project was never held. Now each new planning cycle
(plan_cycle, which the planner's planning_cycle proposal commits) first closes the open one with facts from committed
state (open defects, spend since the last closed cycle), and three cycles without a verified gain hold the project
with an escalation, on the composed plane."""
from __future__ import annotations

import pytest

from asmh.core.api import InMemoryStateStore, Unavailable
from asmh.sched.convergence import ProjectCapabilities
from tests.dev.test_integration_flow import SVC, Platform, store, to_implementation  # noqa: F401
from tests.dev.test_sr24_planning import sig


def _planned(p, rid):
    caps = p.cp.capabilities
    caps.define(p.prj, [{"id": "CAP-1", "name": "approve expense", "requirement_refs": [{"id": rid, "version": 1}]}],
                actor=SVC, idempotency_key="cv-caps")
    return caps, [{"objective": "build", "class": "GROWTH", "capability": "CAP-1", "signals": sig(gain=0.4)}]


def test_each_planning_cycle_closes_the_last_and_a_non_converging_project_is_held(store):  # noqa: F811
    p = Platform(store, criterion_results=lambda view, pid, crit: {})        # nothing ever verifies
    rid, impl = to_implementation(p)
    caps, cands = _planned(p, rid)
    assert caps.register(p.prj)["cycles"] == []           # the planner's own first cycle (to_implementation) is open
    caps.plan_cycle(p.prj, cands, actor=SVC, idempotency_key="cv-plan-1")
    reg = caps.register(p.prj)
    assert [c["cycle"] for c in reg["cycles"]] == [1] and reg["cycles"][0]["objectives"] == ["o1"]   # closed by it
    caps.plan_cycle(p.prj, cands, actor=SVC, idempotency_key="cv-plan-2")
    reg = caps.register(p.prj)
    assert [c["cycle"] for c in reg["cycles"]] == [1, 2] and reg["convergence"]["state"] != "STALLED"
    assert reg["cycles"][1]["objectives"] == ["build"]
    assert all(c["open_defects"] == 0 and c["spend_usd"] == 0.0 for c in reg["cycles"])
    assert not p.proj("project", p.prj).data.get("on_hold")  # AT-FR-TG-08: NEGATIVE not-held-before-the-configured-cycles
    caps.plan_cycle(p.prj, cands, actor=SVC, idempotency_key="cv-plan-3")     # closes cycle 3: no gain in 3 cycles
    reg = caps.register(p.prj)
    assert len(reg["cycles"]) == 3 and reg["convergence"]["state"] == "STALLED"
    prj = p.proj("project", p.prj)
    assert prj.data["on_hold"] is True and prj.data["hold_reason"] == "CONVERGENCE_STALLED"  # AT-FR-TG-08: POSITIVE non-converging-project-held-after-the-configured-cycles
    # checkpoint 23 pass 3: the STALLED ask is the project's convergence wait (WaitBounds: re-asked when it lapses,
    # used once, a DENY durable), its subject the wait record, bound to the wait's escalation digest
    from asmh.sched.waits import wait_record_id
    esc = [a for a in p.listing("approval") if a.data.get("kind") == "ESCALATION"
           and a.data["subject"] == {"type": "persistent_wait", "id": wait_record_id(p.prj, "convergence-stalled")}]
    assert len(esc) == 1 and esc[0].state == "REQUESTED" and esc[0].data["project_id"] == p.prj  # AT-FR-TG-08: POSITIVE hold-carries-an-escalation


def test_a_cycle_is_closed_with_the_committed_open_defects_and_the_spend_since_the_last_one(store):  # noqa: F811
    p = Platform(store, criterion_results=lambda view, pid, crit: {})
    rid, impl = to_implementation(p)
    caps, cands = _planned(p, rid)
    facts = iter([{"open_defects": 2, "spent_usd": 0.75}, {"open_defects": 1, "spent_usd": 1.25}])
    caps.cycle_facts = lambda pid: next(facts)
    for i in (1, 2):
        caps.plan_cycle(p.prj, cands, actor=SVC, idempotency_key=f"cv-plan-{i}")
    cycles = caps.register(p.prj)["cycles"]
    assert [(c["open_defects"], c["spend_usd"]) for c in cycles] == [(2, 0.75), (1, 0.5)]   # spend is per cycle


def test_the_composed_cycle_facts_read_the_projects_committed_state(store):  # noqa: F811
    p = Platform(store)
    rid, impl = to_implementation(p)
    assert p.cp._cycle_facts(p.prj) == {"open_defects": 0, "spent_usd": 0.0}


def test_an_open_cycle_without_cycle_facts_is_refused_never_skipped():
    s = InMemoryStateStore()
    try:
        p = Platform(s, criterion_results=lambda view, pid, crit: {})
        rid, impl = to_implementation(p)
        caps, cands = _planned(p, rid)
        bare = ProjectCapabilities(caps.engine, criterion_results=caps.criterion_results, hold=caps.hold,
                                   escalate=caps.escalate)
        with pytest.raises(Unavailable, match="FR-TG-08"):      # the planner's first cycle is open
            bare.plan_cycle(p.prj, cands, actor=SVC, idempotency_key="cv-plan-1")
        assert bare.register(p.prj)["cycles"] == []
    finally:
        s.close()
