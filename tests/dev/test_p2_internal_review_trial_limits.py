"""CORE-03: the protected free run used one of its 1500 rounds per half second of waiting, so after 12 minutes it ended ROUND_LIMIT for good
while the owner still had time to sign. Every driver's rounds outlast its wall time, and options that do not are refused before the trial
opens."""
from __future__ import annotations

import ast
import importlib

import pytest

from tests.dev import kvm_real_model_trial as K
from tests.dev.test_p2_internal_review_qa_drivers import NO_PRODUCT, QA_PERSON, STAND_IN

LAUNCHERS = {"kvm_real_e07_trial", "kvm_real_e07_rehearsal", "kvm_real_attended_e07_trial"}      # each starts one of the others


@pytest.mark.parametrize("name", sorted((set(STAND_IN) | QA_PERSON) - LAUNCHERS - NO_PRODUCT))
def test_the_rounds_of_every_driver_outlast_its_wall_time(name, monkeypatch):
    monkeypatch.setenv("ASMH_PRIVATE_RUN", "1")
    m = importlib.import_module(f"tests.dev.{name}")
    opts = getattr(m, "CONDUCTOR_OPTS", K.CONDUCTOR_OPTS)
    assert K.limits_problem(opts, provider=name != "kvm_real_protected_e05") is None
    if "human_wait_s" in opts:                     # what is left when the waiting is used up is the trial's own time
        assert opts["wall_limit_s"] - opts["human_wait_s"] >= 1500.0
    # no driver states its own rounds: only a $0 drill does, and it is not checked
    for call in (n for n in ast.walk(ast.parse((K.ROOT / f"tests/dev/{name}.py").read_text())) if isinstance(n, ast.Call)):
        assert getattr(call.func, "attr", getattr(call.func, "id", "")) not in ("drive", "drive_trial") or "rounds" not in {k.arg for k in call.keywords}


@pytest.mark.parametrize("opts, provider, ok", [
    ({"durable_limits": True}, False, False),                                              # the finding: 750 s of rounds, 1500 s of wall time
    ({"durable_limits": True}, True, True), ({"wall_limit_s": 7500.0}, True, True), ({"wall_limit_s": 7501.0}, True, False),
    ({"wall_limit_s": 9000.0, "human_wait_s": 5400.0}, True, False), ({"wall_limit_s": 9000.0, "human_wait_s": 5400.0, "poll_s": 10.0}, True, True)])
def test_options_whose_rounds_run_out_first_are_refused_before_the_trial_opens(opts, provider, ok, tmp_path, monkeypatch):
    opened = []
    monkeypatch.setattr(K.TR, "lock_state", lambda d, **_kw: opened.append(d) or (_ for _ in ()).throw(RuntimeError("opened")))
    with pytest.raises(RuntimeError if ok else ValueError, match="opened" if ok else "refused before the trial opens: 1500 rounds"):
        K.drive_trial(ledger_run="r", budget=1.0, state=tmp_path / "s", report_path=tmp_path / "r.json", producer=None, verifier=None,
                      policy_bundle=None, monkeypatch=None, environment=None, plane=None, carry_of=None, provider=provider, conductor_opts=opts)
    assert bool(opened) is ok
