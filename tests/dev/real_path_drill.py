"""One process of the free drill of kvm_real_path_trial.py, started by tests/dev/test_p36_real_path.py (never collected alone). The trial's own
driver, its real-model composition and its Pi containers, as in cp21_trial_drive_drill.py with ASMH_DRILL_PI=1, and on top of it the launcher's own
composition: the later phase, the code host, the runtime held to its qualification and its task budget, the path's steps.

STAND-INS, each counted for nothing: the path's scripts answer as the model at the provider's end; GitHub is the stand-in with its people in the
parent process; the qualification is a made-up file for this container runtime; phase 2's data profile stands for phase 5's (fixture phase6_data); the
proposed rules of CR-0112 and CR-0120 are signed by test keys (fixture signed_phase4)."""
import functools
import json
import os
from pathlib import Path

import pytest

from tests.dev import cp21_trial_drive_drill as D
from tests.dev import kvm_real_path_trial as L
from tests.dev import path_world as W
from tests.dev import test_integration_flow as F
from tests.dev.test_p5_parallel_pi import research
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's fixtures)

SHEET = os.environ.get("ASMH_DRILL_SHEET", "")


class Scripted(W.Containers, L.Runtime):
    """The path's scripts as the model. Its people are not played here: they sign in the parent process."""
    finished = True                                              # the containers' side ends with the trial, as in a paid run

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        decl = self.trial.adapter.declare()                      # STAND-IN: nobody qualified this container
        self.trial.qualification = {**self.trial.qualification, "adapter_digest": decl["adapter"]["digest"], "runtime": dict(decl["runtime"])}

    def persons(self) -> None:
        pass


@pytest.mark.usefixtures("phase6_data")
def test_generation(producer, verifier, policy_trust, signed_phase4, monkeypatch, tmp_path):  # noqa: F811
    s, rows = json.loads(Path(SHEET).read_text()), []
    host = L.AttendedHost(D.STATE, L.setup_of(s, D.STATE / "code-host"), say=lambda text: print(text, flush=True))
    phase = L.compose(monkeypatch, s, host, runtime=Scripted, after=lambda p, rec: rows.extend(L.steps(p, rec, host)))
    monkeypatch.setattr(F, "trial", functools.partial(F.trial, script={**W.SCRIPT, "DESIGN": F.TRIAL_SCRIPT["DESIGN"], "RESEARCH": research}))
    plane = D.plane
    monkeypatch.setattr(D, "plane", lambda *a: {**plane(*a), "plane_kw": phase})
    monkeypatch.setattr(D, "ROUNDS", 1500)
    monkeypatch.setattr(D, "WAIT", {**D.WAIT, "wall_limit_s": 72000.0})       # the plane's clock goes 31 s ahead in every round
    W.Agents.building = []
    try:
        D.test_generation(producer, verifier, policy_trust, signed_phase4, monkeypatch, tmp_path)
    finally:
        L.tell(D.STATE.parent / f"report-{D.LEDGER_RUN}.json", rows)
