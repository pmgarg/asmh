"""AT-FR-VR-12 on the composed plane with the builder's run in a Pi container; the same attack runs in the builder's microVM in
tests/dev/kvm_eval_trial.py. What it does: tests/dev/builder_tamper.py."""
from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

from tests.dev.builder_tamper import attack_and_compare, problems
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import Evidence
from tests.dev.test_pi_composed import pi_image  # noqa: F401 (fixture)
from tests.dev.test_runflow import AllowAll
from tests.dev.test_scripted_agent import _trial


def test_a_builders_container_cannot_change_the_event_log_or_an_evidence_record(producer, verifier, pi_image):  # noqa: F811
    """Proves AT-FR-VR-12 (builder clause) on the composed plane: the host's event log keeps every earlier row and its hash chain, the
    signed evidence record is the same row and still says FAIL, and every forged delivery is refused by the service that takes the
    builder's own telemetry."""
    base = Path(tempfile.mkdtemp(prefix="asmh-bt-"))
    (base / "stores").mkdir(mode=0o700)
    state, ev = base / "stores" / "events.db", Evidence(producer, verifier, base / "stores")
    trial = _trial(base, lambda store: AllowAll(), state_file=state)
    try:
        t, p, agent, _merges = next(trial)
        got = attack_and_compare(t, p, agent, ev, state, launch_timeout=300)
        assert problems(got, devices=False) == {}  # AT-FR-VR-12: NEGATIVE composed-builder-changes-no-log-and-no-evidence-record
        assert got["seen"]["service"]["own_telemetry"][0] == 204  # AT-FR-VR-12: POSITIVE composed-the-run-service-takes-the-builders-own-telemetry
    finally:
        trial.close()
        ev.close()
        shutil.rmtree(base, ignore_errors=True)
