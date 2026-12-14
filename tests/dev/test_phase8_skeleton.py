"""Phase 8 skeleton (skeleton workstream S-2; candidates/skeletons/phase8/build-plan.md): every operation refuses,
record types are K5 schemas with valid baseline examples, nothing imports the skeletons, phase 8 is not enabled.
Proves no phase 8 behaviour; counts toward no acceptance criterion."""
from __future__ import annotations

import importlib

import pytest

from tests.dev.skeleton_support import check_not_wired, check_phase_disabled, check_records, check_refuses

PHASE8 = ["asmh.evals.optimiser.loop", "asmh.evals.optimiser.diff_checker", "asmh.evals.optimiser.manifest",
          "asmh.evals.optimiser.diagnosis", "asmh.evals.optimiser.variants"]


@pytest.mark.parametrize("module", PHASE8)
def test_every_phase8_operation_refuses(module):
    check_refuses(module, 8)


@pytest.mark.parametrize("module", PHASE8)
def test_phase8_record_types_are_k5_schemas(module):
    check_records(module)


def test_phase8_skeletons_are_not_wired():
    check_not_wired(PHASE8 + ["asmh.evals.optimiser", "asmh.evals._skeleton"])


def test_phase8_is_not_enabled():
    check_phase_disabled(8)


def test_phase8_story_coverage():
    stories = {s for m in PHASE8 for s in importlib.import_module(m).STORIES}
    assert stories == {"S8.1.1", "S8.1.2", "S8.2.1"}
