"""A protected trial with the signer, the verification controller and data protection all deployed (HLD section 8; owner decisions 12, A and I
of 2026-12-27; SEC-09, NFR-PR-04): what tests of one service each, whose key service answered for every project, did not show. Found by
driving the protected free run with the three services under users of their own.

Trusts: the signer's session, which serves the projects it was opened for. Probe: the driver's own start and resume on a sealed store."""
from __future__ import annotations

import json

import pytest

from asmh.evals import deployment as D
from asmh.evals.api import RequirementReviewChannel
from tests.dev import kvm_real_model_trial as K
from tests.dev import protected_composition as PC
from tests.dev import zone_services as Z
from tests.dev.key_recovery_fixture import new_key
from tests.dev.owner_signing import owner_register
from tests.dev.test_cp20_trial_identity import RES, env, runner_key_file  # noqa: F401 (autouse: the trial key per test)
from tests.dev.test_cp33_paid_preflight import _carry, _owner_present, _protocol, candidate  # noqa: F401 (autouse)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (fixtures)
from tests.dev.test_ir_protected_composition import OPS, acceptance, services  # noqa: F401 (fixture)


@pytest.fixture
def deployed(tmp_path, services, monkeypatch):  # noqa: F811
    """The owner's data-protection file, whose two wrapping keys the signer service holds."""
    enc = tmp_path / "e"
    (enc / "tmp").mkdir(parents=True, mode=0o700)
    doc = {"format": D.DATA_PROTECTION_FORMAT, D.OPERATIONS_PROJECT: OPS, "temp_dir": str(enc / "tmp"), "kms_custody_root": str(tmp_path / "custody"),
           **{k: str(enc / k) for k in ("data_root", "backups_root", "drills_root", "evidence_root", "artifacts_root", "logs_dir")},
           **{k: str(new_key(tmp_path / k)) for k in (D.KEY_FILE, D.MASTER_KEY_FILE)}}
    (tmp_path / "dp.json").write_text(json.dumps(doc))
    monkeypatch.setenv(D.DATA_PROTECTION_ENV, str(tmp_path / "dp.json"))
    services.signer.close()
    services.signer = Z.start_signer(Z.with_key_files(services.path, doc))
    return services


class Stopped(KeyboardInterrupt):
    """The end of a generation in order: its agents are never started."""


@pytest.mark.parametrize("protected", [True, False], ids=["protected", "development"])
def test_a_trial_starts_and_goes_on_with_the_keys_of_the_signer_service(tmp_path, deployed, producer, verifier, policy_trust, signed_base,  # noqa: F811
                                                                         monkeypatch, caplog, protected):
    """The store's own first record is sealed under a key of the store, not of a project: the signer refused it, and no trial began. And the
    operations project has no protected tests, which its session with the verification controller does not serve: a job failed every minute.
    A development run on the same machine (phase 2's own paid run) has its wrapping keys from there too, and signs with labelled test keys."""
    log = deployed.log.with_name("key-log.jsonl")

    launched = []

    def launch(*_a):
        launched.append(1)
        if len(launched) % 2 == 0:                                       # one whole round of each generation, its jobs included
            raise Stopped("before the first agent")
        return []
    for n, run in enumerate((RES, f"{RES}-resume-1")):
        with monkeypatch.context() as m, pytest.raises(Stopped):
            _owner_present(m)
            m.setattr(K.F.ScriptedAgents, "launch_all", launch)
            K.drive_trial(ledger_run=run, budget=2.0, state=tmp_path / "s", report_path=tmp_path / f"r{n}.json", producer=producer,
                          verifier=verifier, policy_bundle=(policy_trust, signed_base), monkeypatch=m, environment=lambda v: env(),
                          plane=lambda *a: {}, carry_of=lambda p, a: _carry(p), source_review=lambda report: None, rounds=5,
                          requirement_review=lambda report, state: RequirementReviewChannel(state / "requirement-review", owner_register()),
                          protocol=_protocol(policy=(policy_trust, signed_base)), acceptance=acceptance(tmp_path) if protected else None)
        report = json.loads((tmp_path / f"r{n}.json").read_text())
        assert report["data_protection"]["composed"] and report["trial_status"] == K.TR.STOPPED, report
        assert report["evidence_signing"]["mode"] == (PC.DEPLOYED if protected else PC.TEST_KEYS)
    assert not [r.getMessage() for r in caplog.records if "maintenance job" in r.getMessage() and "failed" in r.getMessage()]
    asked = [json.loads(line) for line in log.read_text().splitlines()]
    store = K.TR.log_anchor_of(tmp_path / "s", RES).genesis_project
    assert {e["result"] for e in asked} == {"DONE"} and {f"wrap {store}", f"unwrap {store}"} <= {e["asked"] for e in asked}


def test_a_paid_pairs_baseline_asks_only_for_keys_its_session_serves(tmp_path, deployed, producer, policy_trust, signed_base, monkeypatch):  # noqa: F811
    """Phase 2's paired baseline (NFR-PR-04) has a plane and a session with the signer of its own: every key it asks for has to be one of them."""
    from tests.dev import kvm_rm_research_slice as KS
    from tests.dev.test_p2_real_trial_people import _paid_baseline
    whole = K._data_protection                                                     # what else holds on the paid machine is not asked here
    monkeypatch.setattr(K, "_data_protection", lambda *a, required, **kw: whole(*a, required=False, **kw))
    protect = KS.baseline_owner(None, None, producer).protect
    with _paid_baseline(tmp_path, monkeypatch, (policy_trust, signed_base), protect=protect) as base:
        assert base.protection.as_report()["composed"], base.protection.as_report()
        base.owner = None                                                         # who admits the data is another test
        base.admit()
    asked = [json.loads(line) for line in deployed.log.with_name("key-log.jsonl").read_text().splitlines()]
    assert asked and {e["result"] for e in asked} == {"DONE"}, [e for e in asked if e["result"] != "DONE"]
