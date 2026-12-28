"""What a driver takes out of the plane when its trial has ended (drive_trial's `finish`, used by the launchers of phase 5): asked once the outcome stands
in the report and while the stores are open, and never in the way of the outcome, the spend or the kept state."""
from __future__ import annotations

from functools import partial

import pytest

from asmh.evals import trial_resume as TR
from tests.dev import kvm_real_model_trial as K
from tests.dev.test_cp20_trial_identity import runner_key_file  # noqa: F401 (autouse: the trial key per test)
from tests.dev.test_cp33_paid_preflight import HOLDS, ProbeReached, _drive, _route, policy  # noqa: F401 (fixture)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_owner_protocol import candidate  # noqa: F401 (autouse)


@pytest.mark.parametrize("breaks", [False, True])
def test_finish_is_asked_with_the_outcome_and_an_open_store_and_its_error_hides_nothing(tmp_path, producer, verifier, monkeypatch, policy, breaks):  # noqa: F811
    asked = []

    def finish(p, report):
        with p.store.read() as u:
            asked.append((report["outcome"], u.projections.get("project", p.prj).state, report["charged_usd"]))
        report["taken"] = p.prj
        if breaks:
            raise ValueError("the result cannot be read")
    monkeypatch.setattr(K, "drive_trial", partial(K.drive_trial, finish=finish))
    exc, _seen, report, rec = _drive(tmp_path, producer, verifier, monkeypatch, real_model=_route(tmp_path), status=HOLDS, policy=policy)
    assert isinstance(exc, ProbeReached) and len(asked) == 1 and asked[0][0] == "CRASHED" and asked[0][1], (exc, asked)
    assert report["taken"] == rec["project_id"] and report["outcome"] == "CRASHED" and report["charged_usd"] == 0.0 and rec["status"] == TR.STOPPED
    assert report.get("finish_error") == ("ValueError: the result cannot be read" if breaks else None)


def test_the_signed_protocol_names_the_file_of_the_driver_that_starts_the_trial(tmp_path, monkeypatch):
    """A launcher's own program, also with an independent suite: the owner's review for one program opens no other."""
    from asmh.evals import replay_gate as RG
    from tests.dev import acceptance_run, owner_policy, owner_protocol
    key = tmp_path / "key"
    key.write_text("none")
    for k, v in {"ASMH_MODEL_BUDGET_USD": "1", "ASMH_LEDGER_RUN": "reservation:x", "ASMH_MODEL_KEY_FILE": str(key), "ASMH_BENCH_ARTEFACTS": str(tmp_path),
                 "ASMH_TRIAL_ROOTFS": str(tmp_path / "r")}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(RG, "require_gate_pass", lambda **kw: None)
    monkeypatch.setattr(acceptance_run, "refuse_recorded_suite", lambda r: None)
    monkeypatch.setattr(owner_policy, "owner_signed_policy", lambda: (None, None, {}))
    monkeypatch.setattr(K, "_governance_register", lambda: None)

    class Asked(Exception):
        pass

    def signed(run, **_):
        raise Asked(run.program)
    monkeypatch.setattr(owner_protocol, "owner_signed_protocol", signed)
    for kw, program in (({}, "kvm_real_model_trial.py"), ({"acceptance": {"name": "E07"}}, "kvm_real_e07_trial.py"),
                        ({"program": "tests/dev/mine.py"}, "mine.py"), ({"program": "tests/dev/mine.py", "acceptance": {"name": "E07"}}, "mine.py")):
        with pytest.raises(Asked) as got:
            K._drive(None, None, None, None, tmp_path, monkeypatch, "pi", **kw)
        assert str(got.value) == f"tests/dev/{program}", kw
