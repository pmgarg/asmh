"""The body of the paid protected trial E07: the real-model trial's own driver (tests/dev/kvm_real_model_trial._drive, with every check
it makes before anything is spent) on the independent reviewer's task and acceptance checks, with the QA person's signed manifest
(independent review CP33-IR04). Started only by tests/dev/kvm_real_e07_trial.py: its log would show the task.

The owner and the QA person are present: the trial waits, alive, for their signed answers. Without limits of its own it had those of an
unattended run, 5 minutes for all answers together and a final end after 60 minutes, which no run with signing rounds can keep."""
from __future__ import annotations

import os

from tests.dev.acceptance_run import acceptance_for, require_private

require_private()

from tests.dev import kvm_real_model_trial as K  # noqa: E402  (takes the trial's lock and checks its owner at import)
from tests.dev.kvm_real_protected_e05 import e05_gate  # noqa: E402
from tests.dev.test_evidence import producer, signer, verifier  # noqa: E402, F401 (B's fixtures)
from tests.dev.test_pi_composed import pi_image  # noqa: E402, F401 (fixture)

HUMAN_WAIT_S = 7200.0                   # for all answers together, over every process of the trial; the data admission has its own 15 minutes before
# WALL_LIMIT is final and counts the waiting too. It lies beyond the 180 minutes of the workflow's job, whose end is an orderly stop that a
# resume continues, so a slow run is never lost to it. The budget, the round limit and the 15-minute stop of idle agents are unchanged.
WALL_S = 10800.0 + HUMAN_WAIT_S
CONDUCTOR_OPTS = {**K.CONDUCTOR_OPTS, "human_wait_s": HUMAN_WAIT_S, "wall_limit_s": WALL_S, "poll_s": 10.0}


def test_one_protected_real_model_trial(producer, verifier, policy_trust, signed_base, tmp_path, pi_image,  # noqa: F811
                                        monkeypatch):
    monkeypatch.setattr(K, "CONDUCTOR_OPTS", CONDUCTOR_OPTS)       # read by the environment's identity and by drive_trial
    acceptance = acceptance_for(K.base_reservation(os.environ["ASMH_LEDGER_RUN"]))
    print(f"E07 JOB: {K.require_job_clock()}", flush=True)     # the real start of this job, seen by this run itself, before anything is opened or spent
    report = K._drive(producer, verifier, policy_trust, signed_base, tmp_path, monkeypatch, pi_image, acceptance=acceptance)
    print(f"E07 GATE: {e05_gate(report)}", flush=True)
