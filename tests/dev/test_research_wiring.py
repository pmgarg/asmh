"""Phase 2 w3 batch 2 wiring (patch for workstream A): ControlPlane composes the C09 research controller's
committers and the automated P05 route only when `research_factory` is given; without it the phase 1 behaviour is
unchanged. The automated route is used only from phase 5 (research_level2); before that P05 stays on the expert
route."""
from __future__ import annotations

from asmh.core.api import InMemoryStateStore
from asmh.research import api as R
from asmh.sched import design_stage as DS
from tests.dev.test_integration_flow import Platform

KINDS = ("research_plan.update", "research_evidence.add", "spike_report.submit", "research_report.submit")


def _factory(engine):
    return R.ResearchController(engine, catalog=R.SourceCatalog.from_mapping({}))


def test_without_factory_phase1_composition_is_unchanged():
    p = Platform(InMemoryStateStore(), deployed_phase=1)
    pipe = p.cp.proposal_pipeline(decide=lambda inp: {"decision": "ALLOW"})
    assert p.cp.research is None
    assert pipe.committers["research_plan.update"].__qualname__.startswith("design_committers")
    assert not ({"research_evidence.add", "spike_report.submit", "research_report.submit"} & set(pipe.committers))


def test_with_factory_research_kinds_are_committed_by_c09():
    p = Platform(InMemoryStateStore(), research_factory=_factory, research_run_profile=lambda run: None)
    pipe = p.cp.proposal_pipeline(decide=lambda inp: {"decision": "ALLOW"})
    assert isinstance(p.cp.research, R.ResearchController) and p.cp.research.engine is p.cp.engine
    for k in KINDS:
        assert "asmh.research" in pipe.committers[k].__module__, k
        assert p.cp.proposal_owners[k] == "A"


def test_a_plan_keeps_the_expert_route_until_phase_5_and_the_automated_route_is_needed_too():
    calls = []
    route = lambda ctx: (calls.append(ctx) or (True, ""))          # noqa: E731
    early = DS.DesignStagePredicates(phase=2, automated_research=route)
    late = DS.DesignStagePredicates(phase=5, automated_research=route)
    none = DS.DesignStagePredicates(phase=5)

    class V:
        def projections(self, t):
            return [type("P", (), {"entity_id": "art_1", "data": {"project_id": "prj_1", "plan": {}}, "last_seq": 1, "version": 1, "state": "RECORDED"})()] \
                if t == "record:research_plan" else []

        def projection(self, t, i):
            return next((p for p in self.projections(t) if p.entity_id == i), None)

    class C:
        machine, view = "project", V()
        entity = type("E", (), {"entity_id": "prj_1"})()
    assert late.research_resolved(C()) == (True, "") and len(calls) == 1
    assert none.research_resolved(C())[0] is False
    ok, why = early.research_resolved(C())
    assert not ok and "expert-review route" in why and len(calls) == 2       # both are asked: the route and the REVIEW
    refusing = DS.DesignStagePredicates(phase=2, automated_research=lambda ctx: (False, "not audited"))
    assert refusing.research_resolved(C()) == (False, "not audited")
    phase1 = DS.DesignStagePredicates(phase=1, automated_research=route)
    assert "expert-review route" in phase1.research_resolved(C())[1] and len(calls) == 2
