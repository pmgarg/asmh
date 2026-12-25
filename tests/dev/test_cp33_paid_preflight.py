"""Phase 1 independent preflight review of 5438de11, P1 "Current paid dispatch must enforce protective controls before
spending": a paid generation (tests/dev/kvm_real_model_trial.drive_trial with a provider route) composes data
protection on its new plane and REFUSES (PolicyDenied) when it is not composed or does not hold, before any provider
call; the generation's one tiny first call (protocol_probe, itself a paid request) comes only after that check passed.
A driver's USD 0 pre-check (require_protected_runner) refuses before the trial opens, so it uses no reservation.

USD 0: no provider, no key and no gateway. The probe is replaced by a recorder and fails on purpose once reached, so a
generation never gets further than the first call in these tests."""
from __future__ import annotations

import json

import pytest

from asmh.core.api import PolicyDenied
from asmh.evals import deployment as D
from asmh.evals import trial_resume as TR
from tests.dev import kvm_real_model_trial as K
from tests.dev.test_cp20_trial_identity import RES, env
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)

FAKE_ROUTE = {"route": "no provider: never called", "ledger_run": RES}


class ProbeReached(Exception):
    pass


def _drive(tmp_path, producer, verifier, monkeypatch, *, real_model, status=None, required=False):  # noqa: F811
    """One generation; returns (what happened in order, the report, the trial record)."""
    seen: list = []
    gateways_seen: list = []

    def probe(rm, calls, **kw):
        seen.append(("probe", rm is real_model, len(calls)))
        raise ProbeReached("the first provider call would be made here")

    real_compose = D.compose_data_protection

    def compose(cp, config_path, **kw):
        seen.append(("data_protection", config_path))
        if status is None:
            return real_compose(cp, config_path, **kw)
        return D.DataProtectionStatus(qualified=False, composed=status[0], problems=list(status[1]), config="dp.json")

    monkeypatch.setattr(K, "protocol_probe", probe)
    monkeypatch.setattr(D, "compose_data_protection", compose)
    monkeypatch.delenv(D.DATA_PROTECTION_ENV, raising=False)

    def plane(allowance, trial_budget, gateways):
        gateways_seen.append(gateways)
        return {} if real_model is None else {"real_model": real_model}
    d = tmp_path / "s"
    with pytest.raises(BaseException) as got:
        K.drive_trial(ledger_run=RES, budget=2.0, state=d, report_path=tmp_path / "r.json", producer=producer,
                      verifier=verifier, policy_bundle=None, monkeypatch=monkeypatch, environment=lambda v: env(),
                      plane=plane, carry_of=lambda p, a: None, source_review=lambda report: None,
                      requirement_review=lambda report, state: None, data_protection_required=required)
    report = json.loads((tmp_path / "r.json").read_text())
    assert all(g == [] for g in gateways_seen), "no gateway was made: no provider call"
    return got.value, seen, report, TR.read_record(d)


def _refused_with_no_spend(exc, seen, report, rec):
    assert isinstance(exc, PolicyDenied) and "no provider call was made" in str(exc), exc
    assert not [s for s in seen if s[0] == "probe"], seen
    assert report["model_calls"] == 0 and report["charged_usd"] == 0 and report["charged_upper_usd"] == 0, report
    assert report["outcome"] == "CRASHED" and report["data_protection"]["holds"] is False
    assert rec["status"] == TR.STOPPED and rec["charged_usd"] == 0.0     # an orderly stop: never an abrupt loss


def test_a_paid_generation_without_the_data_protection_file_is_refused_before_any_call(tmp_path, producer,  # noqa: F811
                                                                                         verifier, monkeypatch):  # noqa: F811
    exc, seen, report, rec = _drive(tmp_path, producer, verifier, monkeypatch, real_model=dict(FAKE_ROUTE))
    _refused_with_no_spend(exc, seen, report, rec)
    assert seen == [("data_protection", None)]
    assert any("OWNER" in p for p in report["data_protection"]["problems"]), report["data_protection"]


def test_a_paid_generation_whose_protection_check_fails_is_refused_before_any_call(tmp_path, producer,  # noqa: F811
                                                                                     verifier, monkeypatch):  # noqa: F811
    problem = "temporary root (/srv/asmh/data/tmp): storage encryption not verified: not a dm-crypt mount"
    exc, seen, report, rec = _drive(tmp_path, producer, verifier, monkeypatch, real_model=dict(FAKE_ROUTE),
                                    status=(True, [problem]))
    _refused_with_no_spend(exc, seen, report, rec)
    assert problem in str(exc) and report["data_protection"]["composed"] is True


def test_when_protection_holds_the_probe_is_the_first_call_and_comes_after_the_check(tmp_path, producer,  # noqa: F811
                                                                                     verifier, monkeypatch):  # noqa: F811
    rm = dict(FAKE_ROUTE)
    exc, seen, report, rec = _drive(tmp_path, producer, verifier, monkeypatch, real_model=rm, status=(True, []))
    assert isinstance(exc, ProbeReached), exc
    assert [s[0] for s in seen] == ["data_protection", "probe"] and seen[1][1] is True, seen
    assert report["data_protection"]["holds"] is True and report["model_calls"] == 0


def test_the_protected_free_run_asks_for_the_same_refusal(tmp_path, producer, verifier, monkeypatch):  # noqa: F811
    """No provider route (the scripted double), but the driver requires protection (kvm_real_protected_e05)."""
    exc, seen, report, rec = _drive(tmp_path, producer, verifier, monkeypatch, real_model=None,
                                    status=(False, ["OWNER: data protection file"]), required=True)
    _refused_with_no_spend(exc, seen, report, rec)


def test_paid_means_a_provider_route():
    assert K.paid({"real_model": dict(FAKE_ROUTE)}) and not K.paid({}) and not K.paid({"real_model": None})


def test_the_drivers_pre_check_refuses_before_the_trial_opens(tmp_path, monkeypatch):
    """USD 0 and before TR.begin: a refusal uses no reservation (the trial state stays untouched)."""
    monkeypatch.delenv(D.DATA_PROTECTION_ENV, raising=False)
    with pytest.raises(PolicyDenied, match="nothing was opened or spent"):
        K.require_protected_runner()
    bad = tmp_path / "dp.json"
    bad.write_text(json.dumps({"data_root": "relative/path"}))
    monkeypatch.setenv(D.DATA_PROTECTION_ENV, str(bad))
    with pytest.raises(PolicyDenied, match="nothing was opened or spent") as got:
        K.require_protected_runner()
    assert got.value.extensions["issues"], got.value


def test_no_driver_probes_before_protection():
    """The probe is made by drive_trial only (after the check): no driver composes a probed route itself."""
    import inspect
    from tests.dev import kvm_real_protected_e05 as E
    assert not hasattr(K, "probed_real_model")
    src = inspect.getsource(K._drive) + inspect.getsource(E)
    assert "protocol_probe(" not in src and "require_protected_runner()" in inspect.getsource(K._drive)
    assert "require_protected_runner()" in inspect.getsource(E) and "data_protection_required=True" in inspect.getsource(E)
