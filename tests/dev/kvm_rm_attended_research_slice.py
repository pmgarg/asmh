"""The research-to-code slice of kvm_rm_research_slice.py while its owner is present: the full run waits, alive, up to 60 minutes in total for the
person's signed answers instead of suspending after 5. Nothing else differs: the same test, checks, budgets and reservations.
The limits are part of the trial's identity, so a continuation runs through this file too. The person's steps while it waits:
tools/owner_round.py. Dispatched only on the owner's yes to waiting for this run."""
from __future__ import annotations

from tests.dev import kvm_real_model_trial as K   # first: its execution identity gate runs at import on the runner
from tests.dev import kvm_rm_research_slice as RUN
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_pi_composed import pi_image  # noqa: F401

HUMAN_WAIT_S = 3600.0
# the waiting counts too; 180 minutes is the job's own limit, and the paired baseline still runs after the full run
CONDUCTOR_OPTS = {**K.CONDUCTOR_OPTS, "human_wait_s": HUMAN_WAIT_S, "wall_limit_s": 3600.0 + HUMAN_WAIT_S, "poll_s": 10.0}


def test_the_attended_research_slice(producer, verifier, monkeypatch, pi_image):  # noqa: F811
    monkeypatch.setattr(K, "CONDUCTOR_OPTS", CONDUCTOR_OPTS)       # read by the environment identity and by drive_trial
    monkeypatch.setattr(RUN, "PROGRAM", "tests/dev/kvm_rm_attended_research_slice.py")
    RUN.test_the_research_to_code_slice(producer, verifier, monkeypatch, pi_image)
