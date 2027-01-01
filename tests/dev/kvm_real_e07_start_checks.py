"""The start checks (tests/dev/kvm_real_start_checks.py) for the paid acceptance run E07, asked on a FREE reservation: no trial, no provider call, USD 0.
Dispatch with the run's own model. It lies beside the frozen candidate on a branch of its own, so it changes nothing of it."""
from __future__ import annotations

from tests.dev import kvm_real_start_checks as S
from tests.dev.kvm_real_archive_head import test_the_archives_present_end  # noqa: F401 (the request for the owner's next archive signature, in the same look)
from tests.dev.kvm_real_once_only import test_every_timely_case_tried_once  # noqa: F401 (the run without repetition, on this computer)
from tests.dev.kvm_real_start_checks import pi_image  # noqa: F401 (fixture)

RUN, USD, MODEL, PROGRAM = "reservation:exit-cp31-e07-2", 10.0, "claude-sonnet-5-5", "tests/dev/kvm_real_e07_trial.py"


def test_everything_e07_asks_before_it_opens(pi_image, identity_keys, capfd):  # noqa: F811
    S.look(S.checks(RUN, USD, identity_keys, program=PROGRAM, model=MODEL), capfd)
