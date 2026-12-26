"""The body of the paid protected trial E07: the real-model trial's own driver (tests/dev/kvm_real_model_trial._drive, with every check
it makes before anything is spent) on the independent reviewer's task and acceptance checks, with the QA person's signed manifest
(independent review CP33-IR04). Started only by tests/dev/kvm_real_e07_trial.py: its log would show the task."""
from __future__ import annotations

import os

from tests.dev.acceptance_run import acceptance_for, require_private

require_private()

from tests.dev import kvm_real_model_trial as K  # noqa: E402  (takes the trial's lock and checks its owner at import)
from tests.dev.kvm_real_protected_e05 import e05_gate  # noqa: E402
from tests.dev.test_evidence import producer, signer, verifier  # noqa: E402, F401 (B's fixtures)
from tests.dev.test_pi_composed import pi_image  # noqa: E402, F401 (fixture)


def test_one_protected_real_model_trial(producer, verifier, policy_trust, signed_base, tmp_path, pi_image,  # noqa: F811
                                        monkeypatch):
    acceptance = acceptance_for(K.base_reservation(os.environ["ASMH_LEDGER_RUN"]))
    report = K._drive(producer, verifier, policy_trust, signed_base, tmp_path, monkeypatch, pi_image, acceptance=acceptance)
    print(f"E07 GATE: {e05_gate(report)}", flush=True)
