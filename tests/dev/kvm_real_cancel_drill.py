"""The free cancellation drill (owner decision 30 of 2026-12-27; CORE-02): one generation of a scripted trial through the paid driver,
to be cancelled while it verifies a candidate. No model, no key, USD 0. ASMH_DRILL_PRIVATE=1 runs it through the private launcher, as E07
is run; otherwise the trial is the step's own process, as every other trial. Started by tests/dev/test_ir_cancellation.py with the
workflow's own step script; the drill itself is tests/dev/cp21_trial_drive_drill.py."""
import os
from pathlib import Path

if os.environ.get("ASMH_DRILL_PRIVATE") == "1":
    from tests.dev.acceptance_run import run_private

    def test_the_trial_runs_privately():
        done = run_private(Path(__file__).resolve(), "cp21_trial_drive_drill.py")
        assert done["exit"] == 0, "the private trial did not pass; its log and report are on the runner"
else:
    from tests.dev.cp21_trial_drive_drill import producer, signer, test_generation, verifier  # noqa: F401 (fixtures)
