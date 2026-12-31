"""The start checks (tests/dev/kvm_real_start_checks.py) for the paid acceptance run E07, asked on a FREE reservation: no trial, no provider call, USD 0.
Dispatch with claude-haiku-5-5; the look itself asks for the run's own model. It lies beside the frozen candidate on a branch of its own, so it changes nothing of it."""
from __future__ import annotations

from tests.dev import kvm_real_start_checks as S
from tests.dev.kvm_real_start_checks import pi_image  # noqa: F401 (fixture)

RUN, USD, MODEL, PROGRAM = "reservation:exit-cp31-e07-1", 10.0, "claude-sonnet-5-5", "tests/dev/kvm_real_e07_trial.py"


def test_everything_e07_asks_before_it_opens(pi_image, identity_keys, capfd, monkeypatch):  # noqa: F811
    monkeypatch.setattr(S.K, "MODEL_ID", MODEL)           # the size check before it needs USD 3.41 for this model, more than the free reservation holds
    S.look(S.checks(RUN, USD, identity_keys, program=PROGRAM, model=MODEL), capfd)
