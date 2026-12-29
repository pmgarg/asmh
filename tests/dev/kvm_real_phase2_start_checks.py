"""Everything phase 2's paid run (tests/dev/kvm_real_attended_trial.py) asks before it opens, asked in one free job: no trial, no model, no
provider key, USD 0. The questions and the rules of the answers are those of tests/dev/kvm_real_start_checks.py, with this run's own program,
reservation and budget. Dispatch real-model-trial.yml with this file on a reservation of a FREE run: the paid one must stay unused, and with
the paid run's own model as the input `model`, which the owner's signature names. It is a
look, never evidence: the paid run asks everything again itself."""
from __future__ import annotations

from tests.dev import kvm_real_start_checks as S   # first: its execution identity gate runs at import on the runner
from tests.dev.test_pi_composed import pi_image  # noqa: F401 (fixture)

PROGRAM = "tests/dev/kvm_real_attended_trial.py"
RUN, BUDGET_USD = "reservation:phase2-repeat-5", 5.0


def checks(identity_keys) -> list[tuple]:
    return S.checks(RUN, BUDGET_USD, identity_keys, program=PROGRAM, model=S.K.MODEL_ID, independent_suite=False)


def test_everything_phase_2s_paid_run_asks_before_it_opens(pi_image, identity_keys, capfd):  # noqa: F811
    S.look(checks(identity_keys), capfd)
