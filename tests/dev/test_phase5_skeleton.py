"""Phase 5 skeleton (skeleton workstream S-2; candidates/skeletons/phase5/build-plan.md): every operation refuses,
record types are K5 schemas with valid baseline examples, nothing imports the skeletons, phase 5 is not enabled.
Proves no phase 5 behaviour; counts toward no acceptance criterion."""
from __future__ import annotations

import pytest

from tests.dev.skeleton_support import check_not_wired, check_phase_disabled, check_records, check_refuses

PHASE5 = ["asmh.sched.parallel.workers", "asmh.sched.parallel.integration", "asmh.sched.parallel.coordination",
          "asmh.sched.nversion", "asmh.router.escalation", "asmh.research.deep.plan", "asmh.research.deep.frontier",
          "asmh.research.deep.rubrics", "asmh.research.deep.claims", "asmh.research.deep.discovery",
          "asmh.research.deep.adr", "asmh.research.paper.generate",
          "asmh.research.paper.repair", "asmh.context.optional_strategies", "asmh.verify.scientific.replay", "asmh.evals.research_slice"]
# built, no skeleton any more: S5.3.5 (test_scientific_numeric.py), S5.4.2 and the freeze of S5.3.4 (test_paper_contract.py)
BUILT = {"S5.3.5", "S5.4.2"}
PACKAGES = ["asmh.sched.parallel", "asmh.research.deep"]
HELPERS = [f"asmh.{p}._skeleton" for p in ("sched", "router", "research", "context", "verify", "evals")]


@pytest.mark.parametrize("module", PHASE5)
def test_every_phase5_operation_refuses(module):
    check_refuses(module, 5)


@pytest.mark.parametrize("module", PHASE5)
def test_phase5_record_types_are_k5_schemas(module):
    check_records(module)


def test_phase5_skeletons_are_not_wired():
    check_not_wired(PHASE5 + PACKAGES + HELPERS)


def test_phase5_is_not_enabled():
    check_phase_disabled(5)


def test_phase5_story_coverage():
    """Every phase 5 backlog story has a skeleton module or is evaluation-only (S5.4.5/S5.4.6 in research_slice)."""
    import importlib
    stories = {s for m in PHASE5 for s in importlib.import_module(m).STORIES}
    expected = {"S5.1.1", "S5.1.2", "S5.1.3", "S5.1.4", "S5.1.5", "S5.2.1", "S5.2.2", "S5.2.3", "S5.2.4", "S5.3.1",
                "S5.3.2", "S5.3.3", "S5.3.4", "S5.3.5", "S5.3.6", "S5.4.1", "S5.4.2", "S5.4.3", "S5.4.4", "S5.4.5",
                "S5.4.6"}
    assert stories | BUILT == expected
