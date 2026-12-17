"""A's CP19-01 recovery drill: an agent run that FAILED (R13 -> T09 FAILED_RETRYABLE) left the task with no diagnosis,
so T14 (recovery_allows_retry) and T15 (attempts_exhausted) were refused for good and the trial stalled.

asmh.verify.api.diagnose_run_failure(s) records the failed run's failure as ``last_failure`` (source "run") and
diagnoses it with deterministic RULE labels in the persisted DiagnosisBook. On A's composed control plane with C's real
runtime path (RunPlatform), the composed T14/T15 guards then decide. Bounded: a class with no rule label is UNKNOWN
(one retry), the task's second UNKNOWN escalates (T15), never a loop. Replan classes stay with T16's own rule."""
from __future__ import annotations

import pytest

from asmh.adapters.api import run_result_of
from asmh.core.api import InMemoryStateStore, thaw
from asmh.core.transitions import Command
from asmh.verify.api import diagnose_run_failure, diagnose_run_failures
from tests.dev import test_runflow as R

SCHED = {"id": "asmh-scheduler", "kind": "service"}


@pytest.fixture
def plat(tmp_path):
    clock = R.Clock()
    s = InMemoryStateStore(clock=clock.dt)
    p = R.RunPlatform(s, clock, R._workspace(tmp_path))
    yield p
    p.close()
    s.close()


def fail(p, impl, run, cls):
    body = R.result(impl, status="FAILED", failure={"class": cls, "detail": "drill"})
    del body["commit"]
    assert R.post(p, run, "result", body).body["status"] == "ACCEPTED"
    assert p.state("task", impl) == "FAILED_RETRYABLE"


def refused(p, impl, tid):
    t = p.proj("task", impl)
    return p.eng.check(Command("task", impl, tid, t.version, SCHED, f"{tid}:probe", p.prj))


def diagnose(p):
    return diagnose_run_failures(p.eng, p.prj, clock=p.clock.iso, run_result_of=run_result_of)


def test_a_failed_run_without_a_diagnosis_was_stuck_and_is_retried_once_diagnosed(plat):
    impl, run, _ = R.started(plat)
    fail(plat, impl, run, "OUTPUT_INVALID")
    assert refused(plat, impl, "T14") and refused(plat, impl, "T15")      # the stall: nothing may move the task
    (out,) = diagnose(plat)
    assert out["recovery_class"] == "OUTPUT_INVALID" and out["recovery_action"] == "RETRY", out
    d = thaw(plat.proj("task", impl).data)
    assert d["last_failure"]["source"] == "run" and d["last_failure"]["observed"] == ["run:OUTPUT_INVALID"]
    assert d["last_failure"]["run_id"] == run and d["current_diagnosis"]["result"]["recovery_action"] == "RETRY"
    assert refused(plat, impl, "T14") == []
    assert diagnose(plat) == []                                              # idempotent: one diagnosis per failure


def test_an_unlabelled_failure_retries_once_and_the_second_escalates_never_loops(plat):
    impl, run, _ = R.started(plat)
    fail(plat, impl, run, "LOCAL_DEFECT")                                    # no rule label: UNKNOWN
    (out,) = diagnose(plat)
    assert (out["recovery_class"], out["recovery_action"]) == ("UNKNOWN", "DIAGNOSE")
    assert refused(plat, impl, "T14") == []
    plat.fire("task", impl, "T14", SCHED)
    for _ in range(3):
        plat.clock.advance(days=1)
        plat.tick()
        if plat.state("task", impl) == "LEASED":
            break
    run2 = plat.proj("task", impl).data["current_run_id"]
    assert run2 != run
    plat.launcher.launch(run2)
    plat.cp.dispatcher.drain()
    assert plat.state("execution_run", run2) == "RUNNING"
    plat.tokens["wl-" + run2] = run2                                        # the second run's workload identity
    fail(plat, impl, run2, "LOCAL_DEFECT")
    (out2,) = diagnose(plat)
    assert out2["recovery_action"] == "ESCALATE", out2
    assert refused(plat, impl, "T14") and refused(plat, impl, "T15") == []


def test_a_replan_class_is_left_to_t16_and_an_unknown_task_or_state_is_ignored(plat):
    impl, run, _ = R.started(plat)
    assert diagnose_run_failure(plat.eng, impl, clock=plat.clock.iso)["action"] == "NONE"      # RUNNING, not failed
    fail(plat, impl, run, "MISSING_INFORMATION")
    assert diagnose(plat) == []
    assert "last_failure" not in thaw(plat.proj("task", impl).data) or \
        thaw(plat.proj("task", impl).data)["last_failure"] is None
    assert diagnose_run_failure(plat.eng, "tsk_01J00000000000000000000000", clock=plat.clock.iso)["action"] == "NONE"
