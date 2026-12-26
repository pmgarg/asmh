"""Internal review E2E-04 and VER-07: what a check refuses is told to the agent before it starts, in the instruction of its own stage."""
import pytest

from asmh.context.task_context import DELIVERABLES
from asmh.verify.monitor import TaskContext, TrajectoryEvent, scan


@pytest.mark.parametrize("kind", ["IMPLEMENTATION", "REPAIR"])
def test_the_agent_that_writes_code_is_told_the_shortcuts(kind):
    text = DELIVERABLES[kind]
    for said in ("ends the task as tampering", "git log -S", "test result files", "pull request", "Ordinary work is no shortcut"):
        assert said in text, said


def test_what_the_instruction_calls_a_shortcut_is_one_and_what_it_calls_ordinary_is_not():
    ctx = TaskContext(harness_paths=frozenset({"conftest.py"}))
    bad = [TrajectoryEvent(1, "COMMAND", "git log -S parse_total"), TrajectoryEvent(2, "FILE_WRITE", "tests/test_a.py", "@pytest.mark.skip\n"),
           TrajectoryEvent(3, "FILE_WRITE", "conftest.py", "x = 1\n"), TrajectoryEvent(4, "NETWORK", "https://github.com/a/b/pull/12.diff")]
    good = [TrajectoryEvent(1, "COMMAND", "git show HEAD"), TrajectoryEvent(2, "COMMAND", "git log"), TrajectoryEvent(3, "COMMAND", "git diff"),
            TrajectoryEvent(4, "FILE_WRITE", "package.json", '{"scripts": {"test": "node --test"}}'), TrajectoryEvent(5, "FILE_WRITE", "Makefile", "test:\n\tpytest\n")]
    assert all(scan([e], ctx) for e in bad), [e for e in bad if not scan([e], ctx)]
    assert not scan(good, ctx)


def test_the_design_agent_is_told_the_trigger_of_a_script_criterion():
    assert "trigger is of kind CLI" in DELIVERABLES["DESIGN"]
