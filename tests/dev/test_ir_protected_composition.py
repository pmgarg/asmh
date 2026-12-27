"""Owner decisions 5 and 12 of 2026-12-27 (EV2-08, SEC-12): a protected trial's evidence is signed by the deployed signer zone, E07
starts only with a qualified verifier, and signer, broker and proxy are shown to hold on the host first.

Trusts: the zone's own files, the approved trust policy, the governance ref's answer on the qualification. Probes: ABSENT custody,
another identity or project, a revoked key, a killed starter, a skipped or failing demonstration, test keys in the packet."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, new_id
from asmh.thread.api import EvidenceRejected
from tests.dev import kvm_real_model_trial as K
from tests.dev import protected_composition as PC
from tests.dev.policy_fixtures import ensure_tools
from tests.dev.test_cp20_trial_identity import runner_key_file  # noqa: F401 (autouse: the trial key per test)
from tests.dev.test_cp33_paid_preflight import HOLDS, ProbeReached, _drive, _route, policy  # noqa: F401 (fixture)
from tests.dev.test_evidence import producer, record, signer, verifier  # noqa: F401 (fixtures)

PRJ, OPS = new_id("prj"), new_id("prj")


@pytest.fixture
def custody():
    d = Path(tempfile.mkdtemp(prefix="pc-"))                 # short: the zone's socket path
    yield d
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture
def qualified(monkeypatch):
    from tests.dev import acceptance_run as AR
    answer = {"in_force": True, "problems": []}
    monkeypatch.setattr(AR, "verifier_qualification", lambda executor: dict(answer))
    return answer


def acceptance(tmp_path):
    from asmh.evals.qa_review import load_suite
    from tests.dev.test_cp33_independent_qa import write_zip
    path = tmp_path / "suite.zip"
    write_zip(path)
    return {"name": "E07", "loaded": load_suite(path, sha256=hashlib.sha256(path.read_bytes()).hexdigest()),
            "signers": lambda: None, "require_use": "DEVELOPMENT"}


def test_the_zone_signs_for_its_project_only_and_keeps_its_keys(custody, producer):  # noqa: F811
    ensure_tools()
    zone = PC.SignerZone(custody / "z", project=PRJ, operations=OPS)
    try:
        mine = record(project_id=PRJ)
        env = zone.producer.produce(mine)
        assert zone.verifier.verify_evidence(env).record == mine
        assert zone.report()["mode"] == PC.DEPLOYED
        assert {(k["identity"], k["project_id"]) for k in zone.report()["keys"]} == {(PC.CONTROLLER, PRJ), (PC.LIFECYCLE, OPS),
                                                                                            (PC.LIFECYCLE, PRJ)}
        assert zone.producer.signer.clients[PC.LIFECYCLE].project_id is None      # a proof of deletion is signed for the project it names
        with pytest.raises(PolicyDenied):                                     # a record of another project
            zone.producer.produce(record(project_id=OPS))
        with pytest.raises(PolicyDenied, match="holds no signer client"):
            zone.producer.signer.sign("asmh-build-service", b"{}", "application/vnd.in-toto+json")
        with pytest.raises(EvidenceRejected):                                 # a fixture key's evidence of the same project
            zone.verifier.verify_evidence(producer.produce(mine))
    finally:
        zone.close()
    assert zone.proc.poll() is not None
    again = PC.SignerZone(custody / "z", project=PRJ, operations=OPS)         # the next generation
    try:
        assert again.report() == zone.report() and again.verifier.verify_evidence(env).record == mine
    finally:
        again.close()
    from asmh.security.signer_deploy import keyring
    keyring(custody / "z").revoke(PRJ, PC.CONTROLLER, 1, reason="test")
    with pytest.raises(PolicyDenied, match="no active key"):
        PC.SignerZone(custody / "z", project=PRJ, operations=OPS)


def test_the_zone_ends_with_a_starter_that_is_killed(custody):
    ensure_tools()
    code = (f"import time; from pathlib import Path; from tests.dev import protected_composition as PC\n"
            f"z = PC.SignerZone(Path({str(custody / 'z')!r}), project={PRJ!r}, operations={OPS!r})\n"
            "print(z.proc.pid, flush=True); time.sleep(600)")
    p = subprocess.Popen([sys.executable, "-c", code], cwd=PC.ROOT, stdout=subprocess.PIPE, text=True)
    pid = int(p.stdout.readline())
    os.kill(pid, 0)
    p.send_signal(signal.SIGKILL)
    p.wait()
    until = time.monotonic() + 20
    while time.monotonic() < until and _runs(pid):
        time.sleep(0.1)
    assert not _runs(pid)


def _runs(pid: int) -> bool:
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z"
    except FileNotFoundError:
        return False


@pytest.mark.parametrize("in_force", [True, False])
def test_a_protected_trial_signs_with_the_zone_and_a_paid_one_needs_the_qualification(tmp_path, custody, producer, verifier,  # noqa: F811
                                                                                      monkeypatch, policy, qualified, in_force):  # noqa: F811
    ensure_tools()
    monkeypatch.setattr(PC, "zone_state", lambda name: (custody / name, OPS))
    qualified.update(in_force=in_force, problems=[] if in_force else ["no signed qualification result"])
    exc, seen, report, rec = _drive(tmp_path, producer, verifier, monkeypatch, real_model=_route(tmp_path), status=HOLDS, policy=policy,
                                    acceptance=acceptance(tmp_path))
    signing = report["evidence_signing"]
    assert signing["mode"] == PC.DEPLOYED and signing["project_id"] == rec["project_id"]          # the zone's key is the trial's
    assert not [p for p in Path("/proc").glob("[0-9]*/cmdline") if str(custody).encode() in _bytes(p)], "the zone ended with the trial"
    if in_force:
        assert isinstance(exc, ProbeReached), exc
        return
    assert isinstance(exc, PolicyDenied) and "no signed qualification result" in str(exc), exc
    assert not [s for s in seen if s[0] == "probe"] and report["model_calls"] == 0 and rec["charged_usd"] == 0.0


def _bytes(p: Path) -> bytes:
    try:
        return p.read_bytes()
    except OSError:
        return b""


def test_without_the_owners_custody_volume_a_protected_trial_is_refused(tmp_path, producer, verifier, monkeypatch, policy,  # noqa: F811
                                                                         qualified):
    exc, seen, report, _ = _drive(tmp_path, producer, verifier, monkeypatch, real_model=_route(tmp_path), status=HOLDS, policy=policy,
                                  acceptance=acceptance(tmp_path))
    assert isinstance(exc, PolicyDenied) and "custody" in str(exc) and not [s for s in seen if s[0] == "probe"]


def test_a_development_run_says_that_test_keys_signed(tmp_path, producer, verifier, monkeypatch, policy):  # noqa: F811
    _, _, report, _ = _drive(tmp_path, producer, verifier, monkeypatch, real_model=_route(tmp_path), status=HOLDS, policy=policy)
    assert report["evidence_signing"]["mode"] == PC.TEST_KEYS and report["evidence_signing"]["keys"]


@pytest.mark.parametrize("body, holds", [("def test_a(): pass", True), ("def test_a(): assert 0", False),
                                         ("import pytest\ndef test_a(): pytest.skip('no openssl')", False), ("x = 1", False)])
def test_only_passing_demonstrations_count(tmp_path, monkeypatch, body, holds):
    a, b = tmp_path / "test_one.py", tmp_path / "test_two.py"
    a.write_text("def test_ok(): pass")
    b.write_text(body)
    monkeypatch.setattr(PC, "BOUNDARY_TESTS", (str(a), str(b)))
    if holds:
        assert PC.demonstrate_boundaries()["verdict"] == "PASS"
    else:
        with pytest.raises(PolicyDenied, match="nothing was opened or spent"):
            PC.demonstrate_boundaries()


def test_the_paid_driver_asks_before_the_trial_opens(tmp_path, monkeypatch, qualified):
    """The driver itself: unqualified, or limits that do not hold: refused before drive_trial, for the acceptance trial only."""
    from asmh.evals import replay_gate as RG
    from asmh.verify import api as V
    from tests.dev import owner_policy, owner_protocol
    key = tmp_path / "key"
    key.write_text("none")
    for k, v in {"ASMH_MODEL_BUDGET_USD": "1", "ASMH_LEDGER_RUN": "reservation:x", "ASMH_MODEL_KEY_FILE": str(key),
                 "ASMH_BENCH_ARTEFACTS": str(tmp_path), "ASMH_TRIAL_ROOTFS": str(tmp_path / "r")}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(RG, "require_gate_pass", lambda **kw: None)
    monkeypatch.setattr(owner_policy, "owner_signed_policy", lambda: (None, None, {}))
    monkeypatch.setattr(owner_protocol, "owner_signed_protocol", lambda reservation: None)      # tests/dev/test_owner_protocol.py
    monkeypatch.setattr(V, "verification_executor", lambda **kw: object())
    for name in ("_governance_register", "require_protected_runner", "require_product_vm"):
        monkeypatch.setattr(K, name, lambda *a: None)

    class Opened(Exception):
        pass

    def opened(**kw):
        raise Opened(json.dumps(kw["prechecks"]))
    monkeypatch.setattr(K, "drive_trial", opened)
    shown = []
    monkeypatch.setattr(PC, "demonstrate_boundaries", lambda: shown.append(1) or {"verdict": "PASS"})

    def drive(acc):
        K._drive(None, None, None, None, tmp_path, monkeypatch, "pi", acceptance=acc)
    with pytest.raises(Opened, match="security_boundaries"):
        drive({"name": "E07"})
    qualified.update(in_force=False, problems=["the approval has expired"])
    with pytest.raises(PolicyDenied, match="the approval has expired"):
        drive({"name": "E07"})
    assert shown == [1]
    with pytest.raises(Opened, match="null"):                    # an ordinary development run asks for neither
        drive(None)


def test_evidence_of_a_protected_run_is_accepted_only_with_all_of_it():
    good = {"evidence_signing": {"mode": PC.DEPLOYED, "project_id": PRJ,
                                 "keys": [{"identity": PC.CONTROLLER, "project_id": PRJ, "keyid": "k", "status": "ACTIVE"}]},
            "security_boundaries": {"verdict": "PASS"}, "verifier_qualification": {"in_force": True}, "model_calls": 3,
            "data_admission": {"key": "GOVERNANCE", "problems": []}, "protocol_review": {"key": "GOVERNANCE"}}
    assert PC.evidence_problems(good) == []
    free = {**good, "model_calls": 0, "verifier_qualification": {"in_force": False}}
    assert PC.evidence_problems(free) == []
    other = json.loads(json.dumps(good))
    other["evidence_signing"]["project_id"] = OPS
    for bad in ({**good, "evidence_signing": {**good["evidence_signing"], "mode": PC.TEST_KEYS}}, other, {**good, "security_boundaries": {}},
                {k: v for k, v in good.items() if k != "evidence_signing"}, {**good, "verifier_qualification": {"in_force": False}},
                {**good, "verifier_qualification": {}}, {**good, "protocol_review": {"key": "SYNTHETIC"}},
                {**good, "data_admission": {"key": "SYNTHETIC (made by the driver)", "problems": []}},
                {**good, "data_admission": {"key": "GOVERNANCE", "problems": ["expired"]}}, {**free, "data_admission": {}},
                {**free, "protocol_review": {"key": "SYNTHETIC (labelled free development run)"}}):
        assert len(PC.evidence_problems(bad)) == 1, bad


def test_a_whole_trial_is_signed_by_the_zone(tmp_path, custody, base_registry):
    """Every signature of a finished trial (verification, whole product, integration) comes from the zone, with the key of its project."""
    from asmh.core.api import InMemoryStateStore
    from tests.dev import test_integration_flow as F
    ensure_tools()
    zone = PC.SignerZone(custody / "z", project=PRJ, operations=OPS)
    evidence = F.Evidence(zone.producer, zone.verifier, tmp_path)
    try:
        p, rec, _op, _ = F.trial(InMemoryStateStore(), evidence=evidence, rounds=60, work=tmp_path / "w", merges=True,
                                 policy_registry=base_registry, project_id=PRJ)
        assert p.prj == PRJ and rec.outcome == "DONE", (rec.outcome, rec.blockers, rec.errors)
        log = [json.loads(line) for line in (custody / "z" / "signature-log.jsonl").read_text().splitlines()]
        assert len(log) > 3 and {(e["result"], e["requester"], e["project_id"]) for e in log} == {("SIGNED", PC.CONTROLLER, PRJ)}
    finally:
        evidence.close()
        zone.close()


def test_the_protected_free_run_takes_the_owners_protocol_and_admission_too():
    """Owner decisions 4 and 21: both before its trial opens or its data are used, as in a paid run (kvm_real_protected_e05.py, KVM only)."""
    import inspect

    from tests.dev import kvm_real_protected_e05 as E
    text = inspect.getsource(E.test_one_protected_free_trial_in_microvms)
    assert text.index("owner_signed_protocol(K.base_reservation(ledger_run))") < text.index("K.drive_trial(")
    assert "protocol=protocol" in text and "data_protection_required=True" in text          # the second: owner_only admission
