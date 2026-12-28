"""The body of the paid run of slice 3: `research_slice start` with the control plane that tests/dev/paper_slice_launch.py composes. Started only by
tests/dev/kvm_real_paper_slice_trial.py: its log would show the reviewer's checks."""
from __future__ import annotations

import json
import os

from tests.dev.acceptance_run import require_private

require_private()

from tests.dev import kvm_real_model_trial as K  # noqa: E402  (takes the trial's lock and checks its owner at import)
from asmh.evals import research_slice as S  # noqa: E402
from tests.dev import paper_slice_launch as SL  # noqa: E402
from tests.dev.test_evidence import producer, signer, verifier  # noqa: E402, F401 (B's fixtures)
from tests.dev.test_pi_composed import pi_image  # noqa: E402, F401 (fixture)


def test_the_paper_slice_with_a_real_model(producer, verifier, policy_trust, signed_base, tmp_path, pi_image, monkeypatch):  # noqa: F811
    given = SL.require_arguments(json.loads(SL.SHEET.read_text()))

    def trial(**kw):
        return K._drive(producer, verifier, policy_trust, signed_base, tmp_path, monkeypatch, pi_image, **kw)
    code = S.main(["start", "--reservation", os.environ["ASMH_LEDGER_RUN"]], lambda: SL.compose(given, monkeypatch, tmp_path, trial))
    assert code in (0, 3), "the slice did not pass"                  # 3: it waits for its people, and says for whom
