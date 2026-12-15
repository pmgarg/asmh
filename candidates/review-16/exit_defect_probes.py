"""Checkpoint 16 review, EXIT findings: behavioural probes that show the original defect on the reviewed candidate
(main af97e7a) and its absence on the correction. Run with the worktree under test first on PYTHONPATH:

    PYTHONPATH=<worktree> python candidates/review-16/exit_defect_probes.py

Each probe prints DEFECT_PRESENT or DEFECT_ABSENT with what it observed. Synthetic data only; no keys, no model."""
from __future__ import annotations

import json
from types import SimpleNamespace

from asmh.core.api import TRIAL_RUNNER, InMemoryStateStore, PolicyDenied, TransitionEngine, new_id, thaw
from asmh.evals.conductor import Conductor


def _registered_project(eng):
    pid = new_id("prj")
    eng.create("project", pid, project_id=pid, actor=TRIAL_RUNNER, idempotency_key="c",
               data={"owner": "olivia", "risk_class": "LOW",
                     "evaluation": {"protocol_digest": "sha256:" + "1" * 64, "trial_id": "t1", "arm": "F",
                                    "registration": "sha256:" + "2" * 64}})
    return pid


def cp16_03_registered_trial_spends_without_authority() -> dict:
    """A registered (qualifiable) trial with no trial authorization: does the conductor reach the launcher?"""
    eng = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
    pid = _registered_project(eng)
    calls = []

    class Launcher:
        def launch_all(self, p):
            calls.append(p)
            return []
    c = Conductor(SimpleNamespace(engine=eng, store=eng.store), pid, human=None, launcher=Launcher(), max_rounds=1,
                  wait=lambda s: None)
    c.round = lambda rec: (c.launcher.launch_all(pid), 0)[1]
    c._project_state = lambda: "DISCOVERY"
    c.completion = lambda: {"project_in_verification": "no"}
    c.live_runs = lambda: []
    c.no_progress_reason = lambda rec: "STALLED"
    c.blockers = lambda: []
    try:
        c.run()
        refused = None
    except PolicyDenied as e:
        refused = str(e.detail)
    return {"verdict": "DEFECT_PRESENT" if calls else "DEFECT_ABSENT", "launcher_calls": len(calls),
            "refusal": refused}


def cp16_06_conductor_declares_caller_material() -> dict:
    """Does the conductor declare protected inputs from material a caller hands it?"""
    eng = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
    pid = _registered_project(eng)
    try:
        c = Conductor(SimpleNamespace(engine=eng, store=eng.store), pid, human=None,
                      protected_inputs=lambda p: (["any criterion the caller likes"], [b"any grader body"]))
        c._declare_protected_inputs()
    except TypeError as e:
        return {"verdict": "DEFECT_ABSENT", "refusal": f"TypeError: {e}"}
    with eng.store.read() as u:
        d = u.projections.get("record:protected_inputs", pid)
    return {"verdict": "DEFECT_PRESENT" if d is not None else "DEFECT_ABSENT",
            "declared": thaw(d.data) if d is not None else None}


if __name__ == "__main__":
    print(json.dumps({"cp16_03": cp16_03_registered_trial_spends_without_authority(),
                      "cp16_06": cp16_06_conductor_declares_caller_material()}, indent=1, default=str))
