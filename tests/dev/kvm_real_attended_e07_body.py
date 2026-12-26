"""The body of the attended E07 trial: kvm_real_e07_body.py under the limits of kvm_real_attended_trial.py; nothing else differs. Started
only by tests/dev/kvm_real_attended_e07_trial.py: its log would show the task."""
from __future__ import annotations

from tests.dev.acceptance_run import require_private

require_private()

from tests.dev import kvm_real_model_trial as K  # noqa: E402  (takes the trial's lock and checks its owner at import)
from tests.dev import kvm_real_e07_body as E07  # noqa: E402
from tests.dev.kvm_real_attended_trial import CONDUCTOR_OPTS  # noqa: E402
from tests.dev.test_evidence import producer, signer, verifier  # noqa: E402, F401 (B's fixtures)
from tests.dev.test_pi_composed import pi_image  # noqa: E402, F401 (fixture)


def test_one_protected_real_model_trial_that_waits(producer, verifier, policy_trust, signed_base, tmp_path, pi_image,  # noqa: F811
                                                   monkeypatch):
    monkeypatch.setattr(K, "CONDUCTOR_OPTS", CONDUCTOR_OPTS)       # read by the environment identity and by drive_trial
    E07.test_one_protected_real_model_trial(producer, verifier, policy_trust, signed_base, tmp_path, pi_image, monkeypatch)
