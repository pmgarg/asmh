"""cp22d Fpolicy-05 / Fpolicy-08: owner decision 2026-12-18 ("Modified Option A", temporary development measure).

NFR-PR-01/02/04/07 stay mandatory phase 1 requirements; S1.13.1 and AT-NFR-PR-01/02/04/07 stay OPEN. Implemented and
tested here:
* data-class tagging at the write boundary of the plane's stores: the state store refuses unclassified writes and every
  event carries its class; the artifact and evidence stores refuse untagged writes (NFR-PR-01, fail closed);
* a real at-rest encryption check (the kernel's mount table and the dm-crypt device below the mount: a flag never
  counts) over every path of the data-protection boundary;
* ControlPlane.data_protection_problems(): the qualified-trial entry refuses while it is non-empty; a development run
  reports it and continues;
* the KMS's key backup at a separate custodian target under its own key, restored by the drill, with crypto-shredding
  preserved across every backup.
"""
from __future__ import annotations

import os

import pytest

from asmh.core.api import RUNTIME_PHASE, PolicyDenied, ValidationError, new_id
from tests.dev.conftest import *  # noqa: F401,F403
from tests.dev.test_integration_flow import Clock, Platform, store  # noqa: F401 (fixture)
from tests.dev.test_production_runner import conducted  # noqa: F401 (fixture)
from tests.dev.test_trial_results import p  # noqa: F401 (fixture: the protocol)
from tests.dev.k5_fixtures import k5_project

CUSTODIAN_KEY = bytes(range(32))           # synthetic test key (never a deployment key)


@pytest.fixture
def plane(tmp_path, identity_keys):
    from asmh.core.api import SqliteStateStore
    from asmh.security.api import SigningService
    from tests.dev.test_evidence import TRUST
    from tests.dev.test_integration_flow import SVC
    store = SqliteStateStore(tmp_path / "state.db")
    p = Platform(store, Clock())
    pid = new_id("prj")
    p.eng.create("project", pid, project_id=pid, actor=SVC, idempotency_key="c",
                 data=k5_project(**{"project_id": pid, "request_accepted": True, "owner": "olivia", "risk_class": "LOW",
                       "budget": {"tokens": 1000, "cost_usd": 5.0, "wall_seconds": 3600}}))
    signer = SigningService({k: v for k, v in identity_keys.items() if k != "run-identity"}, trust_policy=TRUST)
    return p, pid, signer, tmp_path


def _compose(plane, **kw):
    p, pid, signer, tmp = plane
    args = dict(data_root=tmp / "data", signer=signer, operations_project=pid, backups_root=tmp / "backups",
                drills_root=tmp / "drills", kms_custody_root=tmp / "custodian" / "kms",
                kms_custodian_key=CUSTODIAN_KEY, evidence_root=tmp / "evidence", artifacts_root=tmp / "artifacts",
                temp_dir=tmp / "tmp", logs_dir=tmp / "logs")
    args.update(kw)
    return p.cp.compose_data_protection(**args)


# ------------------------------------------------------------------------------------- (1) data-class tagging
def test_the_state_store_refuses_an_unclassified_write_once_data_protection_is_composed(plane):
    """Pre-fix: the plane's state store accepted any record type without a data class (no error raised).

    Proves AT-NFR-PR-01 on the composed plane: a write with no data class, with a tag that is not a K5 data class, or
    of the SECRET class is rejected by the plane's state store and nothing is stored."""
    from tests.dev.test_integration_flow import SVC
    p, pid, _, _ = plane
    _compose(plane)
    with pytest.raises(ValidationError, match="unclassified write refused"):
        p.eng.put_record("unregistered_thing", x := new_id("art"), {"text": "a prompt"}, project_id=pid, actor=SVC,
                         idempotency_key="u")
    with p.store.read() as u:
        assert u.projections.get("record:unregistered_thing", x) is None             # rolled back, nothing stored
    with pytest.raises(ValidationError, match="not a K5 data class"):
        p.eng.put_record("note", new_id("art"), {"data_class": "INTERNAL"}, project_id=pid, actor=SVC,
                         idempotency_key="i")
    with pytest.raises(PolicyDenied, match="vault"):
        p.eng.put_record("note", new_id("art"), {"data_class": "SECRET"}, project_id=pid, actor=SVC,
                         idempotency_key="s")


def test_every_event_carries_its_data_class_inside_the_hash_chain(plane):
    """Pre-fix: no event or record of the state store carried a data-class tag (KeyError 'data_class')."""
    from tests.dev.test_integration_flow import SVC
    p, pid, _, _ = plane
    _compose(plane)
    b, n = new_id("art"), new_id("art")
    p.eng.put_record("backup", b, {"dir": "x"}, project_id=pid, actor=SVC, idempotency_key="b")
    p.eng.put_record("note", n, {"data_class": "PROJECT_MEMORY", "text": "n"}, project_id=pid, actor=SVC,
                     idempotency_key="n")
    tags = {ev.envelope["subject"]["id"]: ev.envelope["payload"]["data_class"] for ev in p.store.iter_events()
            if ev.envelope["subject"]["id"] in (b, n)}
    assert tags == {b: "EVIDENCE_AUDIT", n: "PROJECT_MEMORY"}
    assert p.store.verify_chain().ok


def test_the_artifact_store_refuses_an_untagged_or_secret_write(tmp_path):
    """Pre-fix: ArtifactStore.put stored plaintext bytes with no data class (no error)."""
    from asmh.thread.api import ArtifactStore
    s = ArtifactStore(tmp_path / "a")
    with pytest.raises(ValidationError, match="data-class tag"):
        s.put(b"source")
    with pytest.raises(PolicyDenied, match="vault"):
        s.put(b"token", data_class="SECRET")
    d = s.put(b"source", data_class="SOURCE_CODE")
    assert s.data_class(d) == "SOURCE_CODE"
    with pytest.raises(Exception, match="stored as SOURCE_CODE"):
        s.put(b"source", data_class="TEST_DATA")              # CR-0029 R3-a: a synthetic class tag
    with pytest.raises(PolicyDenied, match=f"phase {RUNTIME_PHASE}"):         # CR-0029 R3-a: refused whatever the store holds
        s.put(b"source", data_class="CUSTOMER_DATA")


def test_the_evidence_store_refuses_evidence_without_a_valid_data_class(tmp_path):
    """Pre-fix: EvidenceStore.append_evidence stored whatever its verifier returned, tag or not (no error)."""
    from types import SimpleNamespace
    from asmh.thread.api import EvidenceStore
    pid = "prj_01J00000000000000000000001"
    rec = {"id": "evd_01J00000000000000000000001", "project_id": pid, "scope": "UNIT", "result": {"outcome": "PASS"},
           "subject": {"source_commit": "a" * 40}}

    class V:
        def verify_evidence(self, env):
            return SimpleNamespace(record=env["rec"], signer_identity="x", payload_digest="d")
    s = EvidenceStore(tmp_path / "e.db", V(), project_id=pid)
    with pytest.raises(ValidationError, match="data-class tag"):
        s.append_evidence({"rec": rec})
    assert s.append_evidence({"rec": {**rec, "data_class": "EVIDENCE_AUDIT"}}) == rec["id"]


# ------------------------------------------------------------------------------- (2) verified at-rest encryption
def _fake_host(tmp_path, entries):
    """A mount table and /sys tree: entries = [(mount point, maj:min, dm uuid or None, slaves {name: maj:min})]."""
    mi = tmp_path / "mountinfo"
    lines = []
    for i, (mp, mm, uuid, slaves) in enumerate(entries):
        lines.append(f"{30 + i} 1 {mm} / {mp} rw,relatime - ext4 /dev/x{i} rw")
        dev = tmp_path / "sys" / "dev" / "block" / mm
        dev.mkdir(parents=True, exist_ok=True)
        if uuid is not None:
            (dev / "dm").mkdir(exist_ok=True)
            (dev / "dm" / "uuid").write_text(uuid + "\n")
        for name, below in (slaves or {}).items():
            (dev / "slaves" / name).mkdir(parents=True, exist_ok=True)
            (dev / "slaves" / name / "dev").write_text(below + "\n")
    mi.write_text("\n".join(lines) + "\n")
    return {"mountinfo": str(mi), "sys_root": str(tmp_path / "sys")}


def test_encryption_is_read_from_the_mount_table_and_the_dm_crypt_device_never_from_a_flag(tmp_path, monkeypatch):
    """Pre-fix: nothing verified storage encryption (ImportError: asmh.security.data_protection)."""
    from asmh.security.data_protection import encryption_status
    v = tmp_path / "srv"
    for d in ("asmh/state", "lvm/backups", "lvm-plain/backups", "logs"):
        (v / d).mkdir(parents=True)
    host = _fake_host(tmp_path, [("/", "8:1", None, None),
                                 (f"{v}/asmh", "253:0", "CRYPT-LUKS2-0123abcd-asmh", None),
                                 (f"{v}/lvm", "253:2", "LVM-abc", {"dm-1": "253:1"}),
                                 (f"{v}/lvm-plain", "253:3", "LVM-def", {"sda2": "8:2"})])
    (tmp_path / "sys" / "dev" / "block" / "253:1" / "dm").mkdir(parents=True)
    (tmp_path / "sys" / "dev" / "block" / "253:1" / "dm" / "uuid").write_text("CRYPT-PLAIN-x\n")
    st = encryption_status(v / "asmh" / "state" / "state.db", **host)           # a file not created yet
    assert st["encrypted"] is True and st["mount"] == f"{v}/asmh" and st["mechanism"].startswith("dm-crypt")
    assert encryption_status(v / "lvm" / "backups", **host)["encrypted"] is True           # LVM on LUKS
    assert encryption_status(v / "lvm-plain" / "backups", **host)["encrypted"] is False
    monkeypatch.setenv("ASMH_STORAGE_ENCRYPTED", "1")                                     # a flag never counts
    st = encryption_status(v / "logs", **host)
    assert st["encrypted"] is False and "not on a dm-crypt device" in st["reason"]
    (v / "asmh" / "link").symlink_to(v / "logs")                   # a symlink into an encrypted mount is resolved
    assert encryption_status(v / "asmh" / "link" / "x.log", **host)["encrypted"] is False
    assert encryption_status(v / "asmh", mountinfo=str(tmp_path / "missing"), sys_root=host["sys_root"])[
        "encrypted"] is False                                       # unreadable mount table: not verified


def test_data_protection_problems_name_every_unencrypted_or_undeclared_boundary_path(plane):
    """Pre-fix: ControlPlane had no data_protection_problems (AttributeError)."""
    p, pid, _, tmp = plane
    assert p.cp.data_protection_problems() == [
        "data protection is not composed on this plane (ControlPlane.compose_data_protection: data classes, KMS, "
        "retention, backups; S1.13.1, S1.13.4)"]
    _compose(plane, logs_dir=None)
    real = p.cp.data_protection_problems()
    expected_encrypted = os.path.realpath(tmp).startswith("/srv/crypt")       # never true in CI or this container
    roles = ("state store", "data root", "evidence", "artifacts", "temporary files", "backups", "restore drills",
             "KMS custody")
    if not expected_encrypted:
        for role in roles:
            assert any(x.startswith(role) and "storage encryption not verified" in x for x in real), (role, real)
    assert "logs: no path declared in the data-protection boundary" in real
    seen = []

    def all_encrypted(path, **kw):
        seen.append(os.fspath(path))
        return {"encrypted": True, "reason": None}
    assert p.cp.data_protection_problems(encryption_status=all_encrypted) == [
        # cp23 B1: the fixture's project was created BEFORE data protection was composed, so its event and projection
        # hold content that is not sealed per project; the check reads the store and reports it (stricter, not weaker)
        "state store: 1 events and 1 projections hold content that is not sealed per project (written before "
        "per-project encryption; the log is append-only, so a new store is required)",
        "logs: no path declared in the data-protection boundary"]
    assert os.fspath(p.store.path) in seen and os.fspath(tmp / "custodian" / "kms") in seen


def test_without_a_custodian_target_or_a_classifier_the_plane_has_problems(plane):
    p, pid, _, tmp = plane
    _compose(plane, kms_custody_root=None, kms_custodian_key=None)
    probs = p.cp.data_protection_problems(encryption_status=lambda path, **kw: {"encrypted": True})
    assert any("separate custodian target" in x for x in probs)
    p.store.write_classifier = None
    assert any("unclassified writes" in x for x in p.cp.data_protection_problems(
        encryption_status=lambda path, **kw: {"encrypted": True}))


# ------------------------------------------------------------------------------------ (3) qualified-trial entry
def test_the_qualified_runner_refuses_a_plane_with_data_protection_problems(p, conducted):  # noqa: F811
    """Pre-fix: QualifiedTrialRunner.run never asked about data protection: the trial started (no PolicyDenied)."""
    from tests.dev.test_production_runner import World, _f
    w = World(p)
    trial = _f(w)["trial_id"]
    w.cp.data_protection_problems = lambda: ["backups (/b): storage encryption not verified"]
    with pytest.raises(PolicyDenied, match="data protection: backups"):
        w.runner.run(trial)
    assert w.created == [] and trial not in w.reg.entries and w.runtime.launches == 0
    del w.cp.data_protection_problems                       # a plane that cannot say is refused too (fail closed)
    with pytest.raises(PolicyDenied, match="no data-protection check"):
        w.runner.run(trial)
    assert w.created == [] and trial not in w.reg.entries


def test_a_development_trial_reports_missing_data_protection_and_continues(store):  # noqa: F811
    """Pre-fix: a development trial said nothing about data protection (KeyError 'data_protection' in labels)."""
    from tests.dev.test_integration_flow import trial
    _, rec, _, _ = trial(store)
    assert rec.outcome not in ("AUTHORITY_WITHDRAWN",) and rec.rounds >= 1                # it ran
    dp = rec.labels["data_protection"]
    assert dp["mode"].startswith("development only") and any("not composed" in x for x in dp["problems"])


# --------------------------------------------------------------------------------- (4) KMS custody and shredding
def test_the_kms_key_backup_goes_to_the_separate_custodian_and_the_drill_restores_from_it(plane):
    """Pre-fix: the KMS's keys were backed up only inside kms.sqlite; losing that file lost every key and the drill
    could not prove recovery (TypeError: unexpected keyword kms_custody_root)."""
    p, pid, _, tmp = plane
    dp = _compose(plane)
    rid = dp.store.write(pid, "SPEC", b"managers approve expenses")
    rec = dp.backups.backup()
    custody_dir = tmp / "custodian" / "kms"
    assert rec["kms_custody"] in os.listdir(custody_dir)
    assert not any("kms" in n for n in os.listdir(tmp / "backups" / rec["dir"]))     # never beside the data
    raw = (custody_dir / rec["kms_custody"]).read_bytes()
    kek = dp.kms._kek(pid)
    assert kek not in raw and kek.hex().encode() not in raw                           # encrypted, custodian's key
    assert oct(os.stat(custody_dir).st_mode & 0o777) == "0o700"
    with dp.kms._lock:
        dp.kms._c.execute("DELETE FROM dek")                  # the live KMS is lost
        dp.kms._c.execute("DELETE FROM kek")
    assert dp.backups.drill()["verdict"] == "PASS"            # recovered from the custodian's backup
    restored = dp.custody.restore(rec["kms_custody"], tmp / "recovered-kms.sqlite")
    assert restored.data_key(pid, rid) is not None
    from asmh.security.api import KmsCustody
    with pytest.raises(PolicyDenied, match="custodian key"):
        KmsCustody(custody_dir, bytes(32)).restore(rec["kms_custody"], tmp / "other.sqlite")


def test_the_custodian_target_must_be_separate_from_the_data_and_backups(plane):
    _, _, _, tmp = plane
    with pytest.raises(PolicyDenied, match="separate"):
        _compose(plane, kms_custody_root=tmp / "backups" / "kms")
    with pytest.raises(ValidationError, match="both"):
        _compose(plane, kms_custodian_key=None)


def test_a_shredded_record_is_unrecoverable_from_every_backup_on_this_computer_at_once(plane):
    """Crypto-shredding is preserved with the custodian backup: no custodian copy and no KMS snapshot holds the key when the proof is
    signed (DEC28-05: they kept it for the KMS backup window), and no data backup decrypts."""
    import sqlite3
    from asmh.security.api import restored_sample_problems
    p, pid, signer, tmp = plane
    dp = _compose(plane, kms_backup_window_s=86400.0)
    with pytest.raises(PolicyDenied, match=f"phase {RUNTIME_PHASE}"):       # CR-0029 R3-a: refused in phase 1, proved or not
        dp.store.write(pid, "CUSTOMER_DATA", b"customer: Jane Roe, 1 Main St")
    with pytest.raises(PolicyDenied, match="not proved"):    # checkpoint 23 fix Fpolicy-08: this plane is unproven
        dp.cipher.sensitive_gate("CUSTOMER_DATA")
    gone = dp.store.write(pid, "TEST_DATA", b"synthetic customer: Jane Roe, 1 Main St")
    keep = dp.store.write(pid, "SPEC", b"managers approve expenses")
    first = dp.backups.backup()
    dp.kms.backup()
    assert dp.custody.backups_containing(gone) == 1 and dp.kms.backups_containing(gone) == 1         # the control
    assert dp.store.delete(pid, [gone], reason="erasure request", signer=signer)["proof"] is not None
    assert dp.custody.backups_containing(gone) == 0 and dp.kms.backups_containing(gone) == 0
    p.clock.advance(days=2)
    second = dp.backups.backup()
    dp.lifecycle.run()                                                    # rotates KMS snapshots and custody
    assert dp.custody.backups_containing(gone) == 0 and dp.kms.backups_containing(gone) == 0
    assert dp.custody.backups() == [second["kms_custody"]]
    data_old = tmp / "backups" / first["dir"] / "data.db"
    c = sqlite3.connect(data_old)
    assert c.execute("SELECT ct IS NOT NULL FROM rec WHERE id=?", (gone,)).fetchone()[0] == 1   # ciphertext remains
    c.close()
    for i, name in enumerate(dp.custody.backups()):
        k = dp.custody.restore(name, tmp / f"r{i}.sqlite")
        assert k.data_key(pid, gone) is None and k.data_key(pid, keep) is not None
        assert restored_sample_problems(k, data_old, live=dp.store) == []   # keep decrypts; gone is shredded
    assert dp.backups.drill()["verdict"] == "PASS"
