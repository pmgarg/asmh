"""The free rehearsal of E07's path: the protected free run (tests/dev/kvm_real_protected_e05.py) through the same private launcher
as the paid trial (tests/dev/kvm_real_e07_trial.py). Its suite is the independent reviewer's rehearsal suite, which is no secret, so the
whole report is published next to the summary."""
from pathlib import Path

from tests.dev.acceptance_run import run_private


def test_the_protected_free_run_goes_through_the_private_launcher():
    done = run_private(Path(__file__).resolve(), "kvm_real_protected_e05.py", publish_report=True)
    assert done["exit"] == 0, "the rehearsal did not pass; its log and report are on the runner"
