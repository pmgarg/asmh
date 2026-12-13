"""CR-0009 (APPROVED): the reference kernel's resume and T19 guards, aligned with the normative K2 text through an
overlay (tools/asmh_ref_cr0009.py; the kernel under design/baseline is frozen). Positive and negative reference
fixtures for resume_supported / resume_not_supported and run_cancelled, and the lifecycle excursion run under the
overlay with a session-resumable runtime fixture."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "design" / "baseline" / "tools"))

import asmh_ref_cr0009 as CR  # noqa: E402
from asmh_ref import kernel as KM  # noqa: E402  (read-only executable specification)
from asmh_ref import lifecycle as L  # noqa: E402
from asmh_ref.kernel import Rejected  # noqa: E402
from asmh_ref.negatives import upto  # noqa: E402

BASE = str(ROOT / "design" / "baseline")


@pytest.fixture
def world():
    with CR.applied():
        s = upto(BASE, "design")
        yield s, s.K


def session_runtime(K, resume="session"):
    for rt in K.env.runtimes:
        rt["resume"] = resume


def suspended(s, K, state):
    t = L.impl_task(s)
    K.run_task(t)
    T = K.db["task"][t]
    run = T["run"]
    T["suspension"] = "human.pause"
    K.checkpoint(t, state, T.get("lease_token"))
    K.fire("task", t, "T07", couple=[("execution_run", run, "R05")])
    K.fire("task", t, "T11")
    return t, T, run


def test_resume_needs_a_session_runtime_and_a_resume_token(world):
    s, K = world
    session_runtime(K)
    t, T, run = suspended(s, K, {"step": 1, "adapter_resume_token": "rt-1"})
    K.fire("task", t, "T03", couple=[("execution_run", run, "R06")])
    assert K.db["execution_run"][run]["state"] == "RESUMING" and T["run"] == run


@pytest.mark.parametrize("resume, state", [
    ("session", {"step": 1}),                                    # no adapter_resume_token in the checkpoint
    ("none", {"step": 1, "adapter_resume_token": "rt-1"}),       # the adapter does not declare resume=session
    (None, {"step": 1, "adapter_resume_token": "rt-1"}),         # no declaration: never assumed resumable
])
def test_without_both_the_run_is_superseded_and_restarted(world, resume, state):
    s, K = world
    if resume is not None:
        session_runtime(K, resume)
    t, T, run = suspended(s, K, state)
    with pytest.raises(Rejected) as exc:
        K.fire("task", t, "T03", couple=[("execution_run", run, "R06")])
    assert "resume" in " ".join(exc.value.reasons)
    K.fire("task", t, "T03", couple=[("execution_run", run, "R08")])
    assert K.db["execution_run"][run]["state"] == "SUPERSEDED"
    assert T["run"] != run and K.db["execution_run"][T["run"]]["restart_of"] == run


def test_an_adapter_that_reported_it_cannot_resume_is_never_resumed(world):
    s, K = world
    session_runtime(K)
    t, T, run = suspended(s, K, {"step": 1, "adapter_resume_token": "rt-1"})
    K.db["execution_run"][run]["resumable"] = False
    with pytest.raises(Rejected):
        K.fire("task", t, "T03", couple=[("execution_run", run, "R06")])


def test_cancelling_is_not_a_cancellation(world):
    s, K = world
    t = L.impl_task(s)
    K.run_task(t)
    T = K.db["task"][t]
    K.fire("execution_run", T["run"], "R09")                      # CANCELLING: the adapter has not confirmed
    with pytest.raises(Rejected) as exc:
        K.fire("task", t, "T19")
    assert "CANCELLING" in " ".join(exc.value.reasons)
    K.fire("execution_run", T["run"], "R11", couple=[("task", t, "T19")])       # confirmation, coupled
    assert T["state"] == "CANCELLED" and K.db["execution_run"][T["run"]]["state"] == "CANCELLED"


def test_a_run_that_never_started_is_cancelled_with_the_task(world):
    s, K = world
    t = L.impl_task(s)
    K.fire("task", t, "T01")
    K.fire("task", t, "T03")
    T = K.db["task"][t]
    K.fire("execution_run", T["run"], "R16", couple=[("task", t, "T19")])
    assert T["state"] == "CANCELLED"


@pytest.mark.parametrize("stop, ok", [
    (None, False),                                                              # nothing stopped
    ({"by": CR.CONTROLLER, "run": "run_other"}, False),                         # another run's job
    ({"by": "builder", "run": "<run>"}, False),                                 # not the controller
    ({"by": CR.CONTROLLER, "run": "<run>"}, True),
])
def test_cancel_while_verifying_needs_the_controllers_stop_of_this_run(world, stop, ok):
    s, K = world
    t = L.impl_task(s)
    K.run_task(t)
    T = K.db["task"][t]
    K.complete_run(t, "cand-x", token=T["lease_token"])
    assert T["state"] == "VERIFYING"
    if stop is not None:
        T["verification_stop"] = {k: (T["run"] if v == "<run>" else v) for k, v in stop.items()}
    if ok:
        K.fire("task", t, "T19")
        assert T["state"] == "CANCELLED"
    else:
        with pytest.raises(Rejected):
            K.fire("task", t, "T19")


def test_lifecycle_excursion_passes_under_the_overlay_with_a_session_resumable_runtime(monkeypatch):
    """Fixture (disclosed): the reference runtime declares resume=session and presents a resume token with every
    checkpoint, as a session-resumable adapter does; nothing else is staged."""
    orig_init = KM.Kernel.__init__

    def init(self, *a, **kw):
        orig_init(self, *a, **kw)
        session_runtime(self)

    orig_cp = KM.Kernel.checkpoint

    def cp(self, tid, state, token):
        rec = orig_cp(self, tid, state, token)
        rec.setdefault("adapter_resume_token", f"rt-{tid}-{rec['seq']}")       # the adapter's session token
        return rec

    monkeypatch.setattr(KM.Kernel, "__init__", init)
    monkeypatch.setattr(KM.Kernel, "checkpoint", cp)
    with CR.applied():
        case = L.task_and_run(BASE)
    failed = [c for c in case.checks if not c["pass"]]
    assert not failed, failed
