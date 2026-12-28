"""Slice 3, the paid run from a paper to code (S5.4.5, FR-EV-17), dispatched through .github/workflows/real-model-trial.yml with
`test: tests/dev/kvm_real_paper_slice_trial.py`. The independent reviewer's checks stay unknown to the builder, so the trial itself
(tests/dev/kvm_real_paper_slice_body.py) runs in a process whose output only the owner reads, as E07 does (kvm_real_e07_trial.py)."""
from pathlib import Path

from tests.dev.acceptance_run import run_private


def test_the_paid_paper_slice_runs_privately():
    done = run_private(Path(__file__).resolve(), "kvm_real_paper_slice_body.py")
    assert done["exit"] == 0, "the private trial did not pass; its log and report are on the runner"
