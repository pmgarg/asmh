"""SEC-09: what the local KMS file gives away. With a master key kept elsewhere a copy of the data volume opens nothing; a destroyed
key is in no page the file system still holds under the KMS's name; a KMS restored from the custodian knows what was destroyed."""
from __future__ import annotations

import os
import shutil
import sqlite3
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, new_id
from asmh.security.api import Kms, KmsCustody, ProjectCipher
from asmh.security.privacy import KeyUnavailable
from tests.dev.key_recovery_fixture import nothing_since
from tests.dev.as_root import needs_root
from tests.dev.test_at_production_root import Deployment, _project, compose, lifecycle_signer  # noqa: F401

M, C = os.urandom(32), os.urandom(32)


def _files(tmp_path, name="kms.sqlite") -> bytes:
    return b"".join(p.read_bytes() for p in sorted(tmp_path.glob(f"{name}*")))


def _keys(path, prj) -> tuple[bytes, bytes]:
    """(the project key as the file holds it, the wrapped content key)."""
    c = sqlite3.connect(path)
    try:
        return (c.execute("SELECT key FROM kek WHERE project=?", (prj,)).fetchone()[0],
                c.execute("SELECT wrapped FROM dek WHERE project=?", (prj,)).fetchone()[0])
    finally:
        c.close()


def test_a_copy_of_a_wrapped_kms_file_opens_nothing(tmp_path):
    prj = new_id("prj")
    sealed = ProjectCipher(Kms(tmp_path / "kms.sqlite", master=M)).seal(prj, {"a": 1}, b"content")
    assert len(_keys(tmp_path / "kms.sqlite", prj)[0]) == 61                                    # wrapped, not the 32-byte key
    shutil.copyfile(tmp_path / "kms.sqlite", tmp_path / "copy.sqlite")
    for wrong in (None, os.urandom(32)):                                                        # ABSENT, another key
        with pytest.raises(KeyUnavailable, match="master key"):
            Kms(tmp_path / "copy.sqlite", master=wrong)
    assert ProjectCipher(Kms(tmp_path / "copy.sqlite", master=M)).open(prj, {"a": 1}, sealed) == b"content"


def test_a_file_from_before_is_wrapped_once_and_a_plain_key_written_into_it_is_refused(tmp_path):
    prj = new_id("prj")
    sealed = ProjectCipher(Kms(tmp_path / "kms.sqlite")).seal(prj, {}, b"content")
    plain, _ = _keys(tmp_path / "kms.sqlite", prj)
    assert len(plain) == 32
    k = Kms(tmp_path / "kms.sqlite", master=M)
    assert ProjectCipher(k).open(prj, {}, sealed) == b"content"
    assert plain not in _files(tmp_path)                                                        # nor in its rollback journal
    c = sqlite3.connect(tmp_path / "kms.sqlite", isolation_level=None)
    c.execute("UPDATE kek SET key=? WHERE project=?", (os.urandom(32), prj))                     # ALTERED: a key the writer knows
    c.close()
    with pytest.raises(KeyUnavailable, match="not wrapped under its master key"):
        k.data_key(prj, f"pck:{prj}")


@pytest.mark.parametrize("master", [None, M])
def test_a_destroyed_key_is_in_neither_the_file_nor_its_journal(tmp_path, master):
    kms, prj, other = Kms(tmp_path / "kms.sqlite", master=master), new_id("prj"), new_id("prj")
    ProjectCipher(kms).seal(prj, {}, b"x")
    ProjectCipher(kms).seal(other, {}, b"x")
    kek, dek = _keys(tmp_path / "kms.sqlite", prj)
    kms.new_data_key(prj, "art_1")
    c = sqlite3.connect(tmp_path / "kms.sqlite")
    rec = c.execute("SELECT wrapped FROM dek WHERE record='art_1'").fetchone()[0]
    c.close()
    assert rec in _files(tmp_path)
    assert kms.destroy("art_1") and rec not in _files(tmp_path)
    kms.shred_project(prj, reason="t")
    left = _files(tmp_path)
    assert (tmp_path / "kms.sqlite-journal").is_file() and kek not in left and dek not in left
    assert ProjectCipher(Kms(tmp_path / "kms.sqlite", master=master)).seal(other, {}, b"y")      # the file is whole


def test_a_kms_restored_from_the_custodian_knows_the_destroyed_records(tmp_path):
    prj = new_id("prj")
    kms = Kms(tmp_path / "kms.sqlite", master=M)
    custody = KmsCustody(tmp_path / "custody", C, master=M)
    kms.new_data_key(prj, "art_1")
    kms.new_data_key(prj, "art_2")
    kms.destroy("art_1")
    back = custody.restore(custody.export(kms), tmp_path / "back.sqlite")
    assert back.was_destroyed("art_1") and not back.was_destroyed("art_2")
    assert back.data_key(prj, "art_1") is None and back.data_key(prj, "art_2") == kms.data_key(prj, "art_2")
    assert len(sqlite3.connect(tmp_path / "back.sqlite").execute("SELECT key FROM kek").fetchone()[0]) == 61


def test_the_deployment_file_names_the_master_key(tmp_path, lifecycle_signer):  # noqa: F811
    dep = Deployment(tmp_path)
    key, cfg = dep.wrapping_key, dep.config

    def plane(config):
        cp = dep.plane()
        compose(cp, config, signer=lifecycle_signer, qualified=True, checkout=None, encryption_status=dep.status)
        return cp
    cp = plane(cfg)
    _project(cp, dep.ops)
    assert cp.data_protection.backups.backup() and cp.data_protection.backups.drill()["verdict"] == "PASS"
    cp.store.close()
    from asmh.evals import standing_maintenance as SM
    (b,) = SM.backups(cfg)
    assert SM.restore(cfg, b["backup"], dep.enc / "back", **nothing_since(cfg, b["backup"]))["events"] > 0
    assert len(sqlite3.connect(dep.enc / "back" / "data" / "kms.sqlite").execute("SELECT key FROM kek").fetchone()[0]) == 61
    with pytest.raises(PolicyDenied, match="OWNER: kms_master_key_file"):                        # the setting was dropped
        plane(dep.write({k: v for k, v in dep.doc.items() if k != "kms_master_key_file"}, "n.json"))
    for bad in (str(dep.enc / "data" / "m.key"), str(dep.key), str(dep.custody / "none")):
        if "data" in bad:
            shutil.copyfile(key, bad)
            os.chmod(bad, 0o600)
        with pytest.raises(PolicyDenied, match="inside data_root|two keys|does not exist"):
            plane(dep.write({**dep.doc, "kms_master_key_file": bad}, "b.json"))
    # V-SB-08: a store from the time before the master key (its keys plain, no mark) put back over the wrapped one
    kms = dep.enc / "data" / "kms.sqlite"
    for f in dep.enc.glob("data/kms.sqlite*"):
        f.unlink()
    ProjectCipher(Kms(kms)).seal(dep.ops, {}, b"x")
    with pytest.raises(PolicyDenied, match="custodian copy says it was"):
        plane(cfg)


def test_a_wrapped_file_whose_mark_was_removed_is_refused(tmp_path):
    """V-SB-08: without the mark the next open wrapped whatever key lay there, also one its writer knows."""
    ProjectCipher(Kms(tmp_path / "kms.sqlite", master=M)).seal(new_id("prj"), {}, b"x")
    c = sqlite3.connect(tmp_path / "kms.sqlite", isolation_level=None)
    c.execute("DELETE FROM master_check")
    c.execute("INSERT INTO kek VALUES (?, ?)", (new_id("prj"), os.urandom(32)))
    c.close()
    with pytest.raises(KeyUnavailable, match="altered"):
        Kms(tmp_path / "kms.sqlite", master=M)


def test_a_stop_between_a_commit_and_its_scrub_is_made_good_at_the_next_open(tmp_path, monkeypatch):
    """V-SB-07: the deleted key stayed in the rollback journal for good."""
    kms, prj = Kms(tmp_path / "kms.sqlite"), new_id("prj")
    kms.new_data_key(prj, "art_1")
    rec = sqlite3.connect(tmp_path / "kms.sqlite").execute("SELECT wrapped FROM dek WHERE record='art_1'").fetchone()[0]
    real = Kms._scrub_journal

    def killed(self):
        raise KeyboardInterrupt
    monkeypatch.setattr(Kms, "_scrub_journal", killed)
    with pytest.raises(KeyboardInterrupt):
        kms.destroy("art_1")
    monkeypatch.setattr(Kms, "_scrub_journal", real)
    assert rec in _files(tmp_path)
    Kms(tmp_path / "kms.sqlite")
    assert rec not in _files(tmp_path)


def test_a_snapshot_rotated_out_leaves_no_key_in_the_journal(tmp_path):
    now = [0.0]
    kms, prj = Kms(tmp_path / "kms.sqlite", clock=lambda: now[0], backup_window_s=10), new_id("prj")
    kms.new_data_key(prj, "art_1")
    rec = sqlite3.connect(tmp_path / "kms.sqlite").execute("SELECT wrapped FROM dek WHERE record='art_1'").fetchone()[0]
    kms.new_data_key(prj, "art_2")
    kms.backup()
    kms.destroy("art_1")                                             # DEC28-05: the snapshots lose it at once
    assert rec.hex().encode() not in _files(tmp_path) and kms.copies("art_1") == [] and "the KMS" in kms.copies("art_2")
    rec = sqlite3.connect(tmp_path / "kms.sqlite").execute("SELECT wrapped FROM dek WHERE record='art_2'").fetchone()[0]
    kms._c.execute("DELETE FROM dek WHERE record='art_2'")           # so that only the snapshot holds it
    assert rec.hex().encode() in _files(tmp_path)
    now[0] = 11
    assert kms.rotate_backups() == 1 and rec.hex().encode() not in _files(tmp_path)


@pytest.mark.parametrize("where", ["evidence_root", "artifacts_root", "backups_root", "drills_root", "kms_custody_root"])
@pytest.mark.parametrize("name", ["kms_master_key_file", "kms_custodian_key_file"])
def test_a_key_is_not_kept_where_it_is_copied_with_what_it_protects(tmp_path, where, name):
    from asmh.evals import deployment as D
    dep = Deployment(tmp_path)
    key = Path(dep.doc[where]) / "k"
    key.parent.mkdir(parents=True, exist_ok=True)
    key.write_bytes(M)
    os.chmod(key, 0o600)
    _doc, problems = D.data_protection_config_problems(dep.write({**dep.doc, name: str(key)}, "k.json"), checkout=None)
    assert problems == [f"{name} lies inside {where}: it must not be copied with what it protects"]


@needs_root
def test_a_key_file_of_another_user_is_refused(tmp_path):
    from asmh.evals import deployment as D
    dep = Deployment(tmp_path)
    os.chown(dep.key, 12345, 12345)
    assert any("belongs to another user" in p for p in D.data_protection_config_problems(dep.config, checkout=None)[1])
