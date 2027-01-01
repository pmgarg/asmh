"""SEC-09 (owner decision 10, 27 December 2026): the wrapping keys lie away from the protected data, the owner has a recovery copy, and
its use was shown before a deployment counts as protected. Synthetic keys and content only.

Probes: ABSENT (no demonstration, no attestation, no key), EMPTY, OLDER COPY (keys changed since), ALTERED (header, digest, signature),
ALTERNATE PATH (a key or the copy on the data volume, a copy of another deployment)."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, Unavailable, ValidationError, new_id
from asmh.evals import deployment as D
from asmh.evals import key_recovery as KR
from asmh.evals import standing_maintenance as SM
from tests.dev.key_recovery_fixture import SAID, attest, key_service, new_key, sign
from tests.dev.test_at_production_root import NOT_HERE, ROOT, SVC, Deployment, _project, compose, lifecycle_signer  # noqa: F401

PASS = "synthetic pass phrase 42"
LATER = datetime(2026, 12, 11, tzinfo=timezone.utc)             # the planes' clock starts on 12 December 2026


def _plane(dep, signer, qualified=True, **kw):
    cp = dep.plane()
    st = compose(cp, dep.config, signer=signer, qualified=qualified, checkout=ROOT, encryption_status=dep.status, **kw)
    return cp, st


def with_evidence(cp, project, signer):
    """One signed evidence record of the project, named by its state, and one artifact."""
    from asmh.security.api import SignerKeyRegister
    from asmh.thread.api import EvidenceProducer, EvidenceVerifier
    from tests.dev.test_evidence import TRUST
    from tests.dev.test_gates_composed import gate_evidence
    dp = cp.data_protection
    dp.artifact_store(project).put(b"SYNTHETIC-ARTIFACT", data_class="SPEC")
    evidence = dp.evidence_store(project, EvidenceVerifier(TRUST, SignerKeyRegister.from_records(signer.public_keys())))
    try:
        eid = evidence.append_evidence(EvidenceProducer(signer).produce(gate_evidence(project, "SEC-1")))
    finally:
        evidence.close()
    cp.engine.put_record("verification_attempt", new_id("art"), {"project_id": project, "evidence_ids": [eid]}, project_id=project, actor=SVC,
                         idempotency_key=f"names-{eid}")


@pytest.fixture
def dep(tmp_path, lifecycle_signer):  # noqa: F811
    """A deployment that worked for a while: content of one project and a backup."""
    dep = Deployment(tmp_path)
    cp, _st = _plane(dep, lifecycle_signer)
    _project(cp, dep.ops)
    dep.trial = new_id("prj")
    _project(cp, dep.trial)
    dep.note = new_id("art")
    cp.engine.put_record("spec_note", dep.note, {"project_id": dep.trial, "text": "SYNTHETIC-NOTE", "data_class": "SPEC"}, project_id=dep.trial, actor=SVC,
                         idempotency_key="note")
    with_evidence(cp, dep.trial, lifecycle_signer)
    cp.data_protection.backups.backup()
    cp.data_protection.custody.export(cp.data_protection.kms)
    cp.store.close()
    dep.copy = dep.etc / "recovery.json"
    dep.drive = tmp_path / "drive"
    dep.drive.mkdir()
    for f in (KR.DEMONSTRATION_FILE, KR.ATTESTATION_FILE):
        (dep.etc / f).unlink()
    return dep


def _copy(dep, **kw):
    return KR.make_copy(dep.config, dep.copy, PASS, checkout=ROOT, encryption_status=dep.status, **kw)


def _away(dep, at=LATER):
    return Path(KR.make_away_backup(dep.config, dep.drive, checkout=ROOT, encryption_status=dep.status, now=lambda: at)["written"])


def _demo(dep, away=None):
    return KR.demonstrate(dep.config, dep.copy, PASS, away or _away(dep), checkout=ROOT, encryption_status=dep.status, now=lambda: LATER)


def _attest(dep, **kw):
    ops, target = KR.attestation_target(dep.etc / KR.DEMONSTRATION_FILE, SAID)
    return sign(dep.config, ops, target, **{"at": LATER + timedelta(hours=1), **kw})


def _problems(dep, trust_of=None, now=LATER + timedelta(days=6), max_age_s=KR.away_backup.MAX_AGE_S, key_readable=NOT_HERE["key_readable"], **kw):
    """What refuses a run, and what is only said of the recovery (CR-0106)."""
    from tests.dev.test_approvals import owner_trust
    keys = kw.get("keys", key_service(dep.doc, dep.status))
    return [*KR.problems(dep.doc, encryption_status=dep.status, keys=keys, key_readable=key_readable),
            *KR.recovery_problems(dep.config, dep.doc, trust_of=trust_of or owner_trust, now=now, keys=keys, max_age_s=max_age_s)]


def test_a_run_needs_no_recovery_and_its_report_says_whether_one_was_tried(dep, lifecycle_signer):  # noqa: F811
    """CR-0106, clauses 1 and 2."""
    from tests.dev.test_approvals import owner_trust

    def said():
        cp, st = _plane(dep, lifecycle_signer)                                                         # qualified: refused if it were a condition
        cp.store.close()
        assert st.composed and st.problems == [] and st.as_report()["holds"]
        return st.as_report()["recovery"]
    assert said() == "no recovery was tried: what a loss of this computer or its disk takes cannot be brought back"
    _copy(dep)
    raw = dep.copy.read_bytes()
    assert oct(dep.copy.stat().st_mode & 0o777) == "0o600"
    for key in (dep.key.read_bytes(), dep.wrapping_key.read_bytes()):
        assert key not in raw and key.hex().encode() not in raw
    demo = _demo(dep)
    assert demo["events"] >= 3 and list((dep.enc / "drills").glob("key-recovery-*")) == []            # nothing restored is left
    tried = f"a recovery was tried at {datetime.fromtimestamp(demo['at'], timezone.utc):%Y-%m-%d %H:%M} UTC"
    assert said().startswith(f"{tried}, but it does not count for the state now: ") and "no attestation of the key recovery" in said()
    _attest(dep)
    assert _problems(dep) == [] and KR.recovery_said(dep.config, dep.doc, trust_of=owner_trust, now=LATER + timedelta(days=6),
                                                     keys=key_service(dep.doc, dep.status)) == f"{tried}, and the owner signed it"
    late = KR.recovery_said(dep.config, dep.doc, trust_of=owner_trust, now=LATER + timedelta(days=60), keys=key_service(dep.doc, dep.status))
    assert late.startswith(f"{tried}, but it does not count") and "make a new one" in late


def test_an_outage_of_the_register_is_not_the_owners_fault_and_has_time_to_pass(dep, monkeypatch):
    """V-UD-02: one attempt of three seconds, and its failure read as an attestation that does not count."""
    from tests.dev import kvm_real_model_trial as K
    from tests.dev import owner_policy as OP
    from tests.dev.test_approvals import owner_trust
    _copy(dep), _demo(dep), _attest(dep)

    def gone():
        raise Unavailable("the protected governance ref could not be fetched")
    (said,) = _problems(dep, trust_of=gone)
    assert "cannot be read now" in said and "OWNER" not in said and "does not count" not in said
    assert _problems(dep, trust_of=owner_trust) == []
    asked = []

    def register(root=None, path="", *, patient=True):
        asked.append(patient)
        raise OP.OwnerPolicyRefused("not reached")
    monkeypatch.setattr(OP, "protected_register", register)
    seen = {}
    monkeypatch.setattr(D, "compose_data_protection", lambda *a, **kw: seen.update(kw) or SimpleNamespace(as_report=lambda: {"holds": True}))
    K._data_protection({}, SimpleNamespace(cp=None), None)
    for trust in (seen["recovery_trust_of"], seen["owner_trust_of"]):
        with pytest.raises(Unavailable):
            trust()
    assert asked == [True, False]                                         # the last one is asked inside a turn too


def test_the_demonstration_uses_the_keys_of_the_copy_and_not_the_files(dep, monkeypatch):
    _copy(dep)
    used = []
    real = SM.restore_in

    def restore(doc, *a, keys, **kw):
        used.append(keys)
        assert not {doc[k] for k in ("backups_root", "kms_custody_root")} & {dep.doc["backups_root"], dep.doc["kms_custody_root"]}
        return real(doc, *a, keys=keys, **kw)
    away = _away(dep)
    monkeypatch.setattr(SM, "restore_in", restore)
    monkeypatch.setattr(SM, "key_bytes", lambda doc: pytest.fail("the deployment's key files were used"))
    shutil.rmtree(dep.doc["backups_root"])                                       # nor its backups and KMS copies
    shutil.rmtree(dep.doc["kms_custody_root"])
    assert _demo(dep, away)["evidence"] == 1
    assert used == [(dep.key.read_bytes(), dep.wrapping_key.read_bytes())]


@pytest.mark.parametrize("what", ["other demonstration", "no place", "no place of the backup", "shared passphrase", "earlier", "future", "other project", "other key", "other capability",
                                  "empty", "altered", "register without the key"])
def test_an_attestation_that_does_not_fit_does_not_count(dep, what):
    from asmh.security.api import generate_key_pair
    from tests.dev.test_approvals import owner_trust
    _copy(dep), _demo(dep)
    _attest(dep)
    assert _problems(dep) == []
    f, trust = dep.etc / KR.ATTESTATION_FILE, owner_trust
    ops, target = KR.attestation_target(dep.etc / KR.DEMONSTRATION_FILE, SAID)
    at = {"at": LATER + timedelta(hours=1)}
    if what == "other demonstration":
        sign(dep.config, ops, {**target, "demonstration": "sha256:" + "0" * 64}, **at)
    elif what == "no place":
        sign(dep.config, ops, {**target, "kept": " "}, **at)
    elif what == "no place of the backup":
        sign(dep.config, ops, {k: v for k, v in target.items() if k != "backup_kept"}, **at)
    elif what == "shared passphrase":
        sign(dep.config, ops, {**target, "custody_passphrase": "same"}, **at)
    elif what == "earlier":
        sign(dep.config, ops, target, at=LATER - timedelta(hours=2))
    elif what == "future":
        sign(dep.config, ops, target, at=LATER + timedelta(days=60))
    elif what == "other project":
        sign(dep.config, new_id("prj"), target, **at)
    elif what == "other key":
        sign(dep.config, ops, target, key=generate_key_pair(dep.etc / "other", "pw-other"), **at)
    elif what == "other capability":
        sign(dep.config, ops, target, capability="LEGAL_HOLD", **at)
    elif what == "empty":
        f.write_text("")
    elif what == "altered":
        demo = json.loads((dep.etc / KR.DEMONSTRATION_FILE).read_text())
        (dep.etc / KR.DEMONSTRATION_FILE).write_text(json.dumps({**demo, "events": 10 ** 6}))
    else:
        def trust():
            return owner_trust(roles=("author",))
    (said,) = _problems(dep, trust)
    assert "attestation of the key recovery" in said, said


def test_a_changed_key_ends_the_recovery_and_an_older_copy_is_refused(dep):
    away = _away(dep)
    _copy(dep), _demo(dep, away), _attest(dep)
    dep.wrapping_key.unlink()
    new_key(dep.wrapping_key)
    (said,) = _problems(dep)
    assert "other keys than the ones in use" in said
    with pytest.raises(PolicyDenied, match="an older copy"):
        _demo(dep, away)
    with pytest.raises(PolicyDenied, match="another master key"):                  # and nobody makes a backup that the KMS file cannot note
        _away(dep, LATER + timedelta(hours=1))


def test_a_copy_that_opens_the_keys_but_not_the_backup_is_no_demonstration(dep):
    """The two key files were replaced together, and the copy was made of the new ones."""
    for k in (dep.wrapping_key, dep.key):
        k.unlink()
        new_key(k)
    from asmh.evals import away_backup as AB                                      # opens with the new keys, but its KMS copies do not
    away = Path(AB.make(dep.doc, dep.drive, dep.key.read_bytes(), backups=SM.backups(dep.config, checkout=ROOT), now=LATER)["written"])
    _copy(dep)
    with pytest.raises(PolicyDenied):
        _demo(dep, away)
    assert not (dep.etc / KR.DEMONSTRATION_FILE).exists() and list((dep.enc / "drills").glob("key-recovery-*")) == []


def test_no_demonstration_without_a_backup(tmp_path):
    dep = Deployment(tmp_path)
    dep.drive = tmp_path / "drive"
    dep.drive.mkdir()
    with pytest.raises(ValidationError, match="is the volume open"):
        _away(dep)
    Path(dep.doc["backups_root"]).mkdir()
    with pytest.raises(PolicyDenied, match="no backup to copy yet"):
        _away(dep)
    assert list(dep.drive.iterdir()) == []


def test_the_copy_opens_with_its_passphrase_only_and_not_when_altered(dep):
    _copy(dep)
    raw = dep.copy.read_bytes()
    doc = json.loads(raw)
    from asmh.security.api import open_recovery_copy, seal_recovery_copy
    assert set(open_recovery_copy(raw, PASS)) == set(KR.KEY_FILES)
    for bad, why in ((raw, "wrong"), (json.dumps({**doc, "made_at": "2030-01-01T00:00:00Z"}).encode(), "altered")):
        with pytest.raises(PolicyDenied, match=why):
            open_recovery_copy(bad, PASS if why == "altered" else PASS + "x")
    for bad in (b"", b"[]", json.dumps({**doc, "scrypt": {"n": 2, "r": 8, "p": 1}}).encode(), json.dumps({**doc, "x": 1}).encode()):
        with pytest.raises(ValidationError, match="not a asmh-key-recovery-copy"):
            open_recovery_copy(bad, PASS)
    for weak in ("", "short", "a" * 40):
        with pytest.raises(ValidationError, match="passphrase"):
            seal_recovery_copy({"k": os.urandom(32)}, weak, made_at="now")
    with pytest.raises(ValidationError, match="exists: nothing was written"):
        _copy(dep)
    assert dep.copy.read_bytes() == raw


@pytest.mark.parametrize("name", KR.KEY_FILES)
def test_a_key_on_the_data_volume_or_on_no_encrypted_volume_is_no_custody(tmp_path, lifecycle_signer, name):  # noqa: F811
    dep = Deployment(tmp_path)
    for where, why in ((dep.enc / "keys", "is on the volume of artifacts_root, backups_root, data_root"), (dep.etc, "not verified")):
        where.mkdir(exist_ok=True)
        moved = where / "moved.key"
        shutil.copy2(dep.doc[name], moved)
        doc = {**dep.doc, name: str(moved)}
        cfg = dep.write(doc)
        attest(cfg, doc)
        with pytest.raises(PolicyDenied, match=why):
            _plane(dep, lifecycle_signer)
        report = SM.maintain(dep.enc / "state", cfg, signer=None, keys=key_service(doc, dep.status), owner_trust_of=None, checkout=ROOT, encryption_status=dep.status)
        assert why in report[SM.DEPLOYMENT]["refused"]                         # the standing job neither


@pytest.mark.parametrize("where", ["enc", "custody"])
def test_the_copy_is_not_written_beside_what_it_is_for(dep, where):
    dep.copy = getattr(dep, where) / "recovery.json"
    with pytest.raises(PolicyDenied, match="would be lost with what it is for"):
        _copy(dep)
    assert not dep.copy.exists()


def test_after_the_loss_of_the_custody_volume_the_copy_brings_the_content_back_but_no_shredded_project(dep, lifecycle_signer):  # noqa: F811
    _copy(dep), _demo(dep), _attest(dep)
    cp, _st = _plane(dep, lifecycle_signer)
    gone = new_id("prj")
    _project(cp, gone)
    cp.data_protection.kms.shred_project(gone, reason="synthetic")
    cp.store.close()
    shutil.rmtree(dep.custody)
    dep.custody.mkdir()
    assert KR.recover_keys(dep.config, dep.copy, PASS, checkout=ROOT, encryption_status=dep.status) == dict.fromkeys(KR.KEY_FILES, "written")
    assert KR.recover_keys(dep.config, dep.copy, PASS, checkout=ROOT, encryption_status=dep.status) == dict.fromkeys(KR.KEY_FILES, "kept")
    cp, _st = _plane(dep, lifecycle_signer, qualified=False)
    with cp.store.read() as u:
        assert u.projections.get("record:spec_note", dep.note).data["text"] == "SYNTHETIC-NOTE"
    assert cp.data_protection.kms.project_status(gone) != "ACTIVE"
    assert cp.maintenance(dep.ops).run_due()["kms_backup"] == "RAN" and cp.data_protection.custody.backups()     # copies again
    cp.store.close()


def test_recover_keys_replaces_no_key_and_writes_to_no_closed_volume(dep):
    _copy(dep)
    before = dep.wrapping_key.read_bytes()
    dep.key.unlink()
    new_key(dep.key)
    with pytest.raises(PolicyDenied, match="is another key"):
        KR.recover_keys(dep.config, dep.copy, PASS, checkout=ROOT, encryption_status=dep.status)
    dep.key.unlink()
    with pytest.raises(PolicyDenied, match="nothing was written"):             # the volume is closed: its mount point is a plain folder
        KR.recover_keys(dep.config, dep.copy, PASS, checkout=ROOT, encryption_status=lambda p: {"encrypted": False, "reason": "closed"})
    assert not dep.key.exists() and dep.wrapping_key.read_bytes() == before


def test_a_paid_trial_is_refused_before_anything_is_opened(dep, monkeypatch):
    import functools
    from asmh.security import api as security
    from tests.dev import kvm_real_model_trial as T
    monkeypatch.setenv(D.DATA_PROTECTION_ENV, str(dep.config))
    monkeypatch.setenv("TMPDIR", str(dep.enc / "tmp"))
    monkeypatch.setattr(T.tempfile, "gettempdir", lambda: str(dep.enc / "tmp"))
    monkeypatch.setattr(T, "run_state", lambda _r: dep.enc / "state" / "x")
    monkeypatch.setattr(security, "encryption_status", dep.status)
    monkeypatch.setattr(security, "unencrypted_paths", functools.partial(security.unencrypted_paths, status=dep.status))
    monkeypatch.setattr(KR, "problems", functools.partial(KR.problems, key_readable=NOT_HERE["key_readable"]))
    monkeypatch.setattr(security, "clock_problem", lambda: None)
    keys = key_service(dep.doc, dep.status)
    T.require_protected_runner(keys)                                                         # CR-0106: without any recovery
    with pytest.raises(PolicyDenied, match="nothing was opened or spent.*storage encryption not verified"):
        T.require_protected_runner(key_service(dep.doc, lambda p: {**dep.status(p), "encrypted": False, "reason": "no dm-crypt"}))
    monkeypatch.setattr(KR, "problems", functools.partial(KR.problems, key_readable=lambda _p: True))
    with pytest.raises(PolicyDenied, match="nothing was opened or spent.*the runner can read or replace"):
        T.require_protected_runner(keys)
    monkeypatch.setattr(KR, "problems", functools.partial(KR.problems, key_readable=NOT_HERE["key_readable"]))
    with pytest.raises(PolicyDenied, match="nothing was opened or spent.*the runner reads the wrapping keys itself"):
        T.require_protected_runner()
    monkeypatch.setattr(security, "clock_problem", lambda: "the clock is not synchronised")                  # V-ZB-03
    with pytest.raises(PolicyDenied, match="nothing was opened or spent: the clock is not synchronised"):
        T.require_protected_runner(keys)


@pytest.mark.parametrize("cmd", [["recovery-copy", "--to", "x"], ["recovery-demo", "--copy", "x", "--away", "y"], ["recover-keys", "--copy", "x"]])
def test_the_passphrase_is_never_read_from_a_pipe(tmp_path, cmd):
    (tmp_path / "config.json").write_text("{}")
    r = subprocess.run([sys.executable, str(ROOT / "tools" / "data_protection_job.py"), *cmd, "--config", str(tmp_path / "config.json")],
                       input=PASS + "\n" + PASS + "\n", capture_output=True, text=True, timeout=60, cwd=tmp_path)
    first = "not root's alone" if cmd[0] == "recover-keys" and os.geteuid() == 0 else "typed on a terminal"      # it stays root to its end
    assert r.returncode == 1 and first in r.stderr and os.listdir(tmp_path) == ["config.json"]


def test_the_owner_signs_what_the_demonstration_says(dep, tmp_path):
    """Through the owner's own command and a register key (OWNER_APPROVER), as on the deployment."""
    from tests.dev.owner_signing import new_credential, owner_register
    from tools import reviewer_cli
    _copy(dep), _demo(dep)
    owner = new_credential(tmp_path / "credential", "synthetic-owner")
    demo, out = dep.etc / KR.DEMONSTRATION_FILE, dep.etc / KR.ATTESTATION_FILE

    def cli(*extra, project=dep.ops):
        return reviewer_cli.main(["owner-operation", "--project", project, "--capability", "KEY_RECOVERY", "--operation", "attest", "--ref",
                                  "test", "--credential-file", str(tmp_path / "credential"), "--out", str(out), *extra],
                                 confirm=lambda s: s.split("Type exactly: ")[1])

    def said(**kw):
        return [x for n, v in {**SAID, **kw}.items() for x in ("--target", f"{n}={v}")]
    for bad in (said(), ["--status", str(demo), "--target", "kept=x"], ["--status", str(demo), *said(place="x")], ["--status", str(demo), *said(kept=" ")],
                ["--status", str(demo), *said(custody_passphrase="same")]):
        assert cli(*bad) != 0 and not out.exists()
    assert cli("--status", str(demo), *said(), project=new_id("prj")) != 0 and not out.exists()
    assert cli("--status", str(demo), *said(kept="USB stick in a safe")) == 0
    said = _problems(dep, lambda: owner_register(owner), datetime.now(timezone.utc) + timedelta(seconds=5), max_age_s=1e12)
    assert said == [], said
