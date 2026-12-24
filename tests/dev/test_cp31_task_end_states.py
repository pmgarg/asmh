"""Checkpoint 31 (found by the phase 2 thread): code that asks whether a task has ENDED compared its state with
"FAILED" (a run state, no task state) instead of "FAILED_TERMINAL". So a stage task that failed terminally stayed
"live" for the design stage (no rework was ever opened for that kind again) and its rework never "ended"; and the
FR-TG-08 cycle facts counted FAILED_TERMINAL and INVALIDATED tasks as open defects for ever."""
from types import SimpleNamespace

import pytest

from asmh.schemas.models.entities.task_schema import State
from asmh.sched import design_stage as DS
from asmh.sched.composition import ControlPlane

ENDED = {"SUCCEEDED", "CANCELLED", "INVALIDATED", "FAILED_TERMINAL"}


class View:
    def __init__(self, **kinds):
        self.kinds = kinds

    def projections(self, name):
        return self.kinds.get(name, [])


def task(state, **data):
    return SimpleNamespace(state=state, data={"project_id": "prj_1", "kind": "DESIGN", **data})


def test_the_end_state_sets_are_exactly_the_task_machine_s_end_states():
    states = {s.value for s in State}
    assert set(DS.TASK_ENDED) == ENDED and ENDED <= states
    assert set(ControlPlane._DEFECT_CLOSED) == ENDED


@pytest.mark.parametrize("state", sorted(ENDED))
def test_an_ended_stage_task_is_not_live(state):
    assert not DS.DesignStageController._live_task(View(task=[task(state)]), "prj_1", "DESIGN")


@pytest.mark.parametrize("state", ["PENDING", "READY", "RUNNING", "FAILED_RETRYABLE", "VERIFYING"])
def test_a_stage_task_that_has_not_ended_is_live(state):
    assert DS.DesignStageController._live_task(View(task=[task(state)]), "prj_1", "DESIGN")


def test_a_rework_whose_task_failed_terminally_has_ended():
    rec = SimpleNamespace(data={"project_id": "prj_1", "kind": "DESIGN", "record": "rec_1", "digest": "sha256:d",
                                "generation": 0, "status": "OPEN"})
    reason = [{"record": "rec_1", "digest": "sha256:d"}]
    view = View(**{f"record:{DS.REWORK_RECORD}": [rec], "task": [task("FAILED_TERMINAL", reason=reason)]})
    assert DS.DesignStageController._rework_ended(view, "prj_1", "DESIGN", "rec_1", "sha256:d")
    running = View(**{f"record:{DS.REWORK_RECORD}": [rec], "task": [task("RUNNING", reason=reason)]})
    assert not DS.DesignStageController._rework_ended(running, "prj_1", "DESIGN", "rec_1", "sha256:d")
