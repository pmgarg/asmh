"""E07 (tests/dev/kvm_real_e07_trial.py) while its owner and QA person are present: the same private launcher and the same trial, which
waits, alive, for the signed answers under the limits of kvm_real_attended_trial.py. The person's steps while it waits, the QA
manifest and the QA verdict included: tools/owner_round.py (`sign --qa-key --suite`). A continuation runs through this file too."""
from pathlib import Path

from tests.dev.acceptance_run import run_private


def test_the_paid_protected_trial_that_waits_runs_privately():
    done = run_private(Path(__file__).resolve(), "kvm_real_attended_e07_body.py")
    assert done["exit"] == 0, "the private trial did not pass; its log and report are on the runner"
