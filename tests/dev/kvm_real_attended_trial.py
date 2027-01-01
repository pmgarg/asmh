"""The paid trial of kvm_real_model_trial.py while its owner is present (owner card 2026-12-25 13:08 UTC "Yes, wait for me
tonight"): the trial waits, alive, up to 120 minutes in total for the person's signed answers instead of
suspending after 5, so an answer needs no continuation, checkpoint or merge of its own.

Nothing else differs. Same driver, same checks before anything is spent, the dispatch's own budget, and the 15-minute stop of
a run with live agents and no milestone. The limits are part of the trial's identity: a continuation runs through this file
too. The person's steps while it waits: tools/owner_round.py."""
from __future__ import annotations

from tests.dev import kvm_real_model_trial as K   # first: its execution identity gate runs at import on the runner
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's fixtures)
from tests.dev.test_pi_composed import pi_image  # noqa: F401 (fixture)

HUMAN_WAIT_S = 7200.0                   # and up to 15 minutes before it for the data admission (K.DATA_ADMISSION_WAIT_S)
# WALL_LIMIT is final and counts the waiting too. It lies beyond the 180 minutes of the workflow's job, whose end is an orderly stop that a
# resume continues, so a slow run is never lost to it (as in E07, kvm_real_e07_body.py). The budget and the 15-minute stop are unchanged.
WALL_S = 10800.0 + HUMAN_WAIT_S
POLL_S = 12.0                           # every poll uses one of the trial's 1500 rounds: the whole wall time stays below it
CONDUCTOR_OPTS = {**K.CONDUCTOR_OPTS, "human_wait_s": HUMAN_WAIT_S, "wall_limit_s": WALL_S, "poll_s": POLL_S}


def test_one_real_model_trial_that_waits_for_its_owner(producer, verifier, policy_trust, signed_base, tmp_path,  # noqa: F811
                                                       pi_image, monkeypatch):  # noqa: F811
    monkeypatch.setattr(K, "CONDUCTOR_OPTS", CONDUCTOR_OPTS)       # read by the environment identity and by drive_trial
    K._drive(producer, verifier, policy_trust, signed_base, tmp_path, monkeypatch, pi_image,
             program="tests/dev/kvm_real_attended_trial.py")
