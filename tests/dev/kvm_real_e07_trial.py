"""E07, the paid protected trial (independent review CP33-IR04), dispatched through .github/workflows/real-model-trial.yml with
`test: tests/dev/kvm_real_e07_trial.py`. Its task and acceptance checks are the independent reviewer's and stay unknown to the
builder, so the trial itself (tests/dev/kvm_real_e07_body.py) runs in a process whose output only the owner reads, and this file
publishes a summary of ids, digests, states and numbers (tests/dev/acceptance_run.py)."""
from pathlib import Path

from tests.dev.acceptance_run import run_private


def test_the_paid_protected_trial_runs_privately():
    done = run_private(Path(__file__).resolve(), "kvm_real_e07_body.py")
    assert done["exit"] == 0, "the private trial did not pass; its log and report are on the runner"
