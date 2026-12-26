"""SEC-09: what the local KMS file gives away. With a master key kept elsewhere a copy of the data volume opens nothing; a destroyed
key is in no page the file system still holds under the KMS's name; a KMS restored from the custodian knows what was destroyed."""
from __future__ import annotations

import os
import shutil
import sqlite3

import pytest

from asmh.core.api import PolicyDenied, new_id
from asmh.security.api import Kms, KmsCustody, ProjectCipher
from asmh.security.privacy import KeyUnavailable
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
    assert len(_keys(tmp_path / "kms.sqlite", prj)[0]) == 40                                    # wrapped, not the 32-byte key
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
    assert len(sqlite3.connect(tmp_path / "back.sqlite").execute("SELECT key FROM kek").fetchone()[0]) == 40


def test_the_deployment_file_names_the_master_key(tmp_path, lifecycle_signer):  # noqa: F811
    dep = Deployment(tmp_path)
    key = dep.custody / "kms-master.key"
    key.write_bytes(M)
    os.chmod(key, 0o600)
    cfg = dep.write({**dep.doc, "kms_master_key_file": str(key)}, "m.json")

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
    assert SM.restore(cfg, b["backup"], dep.enc / "back")["events"] > 0
    assert len(sqlite3.connect(dep.enc / "back" / "data" / "kms.sqlite").execute("SELECT key FROM kek").fetchone()[0]) == 40
    with pytest.raises(KeyUnavailable, match="master key that was not given"):                   # the setting was dropped
        plane(dep.config)
    for bad in (str(dep.enc / "data" / "m.key"), str(dep.key), str(dep.custody / "none")):
        if "data" in bad:
            shutil.copyfile(key, bad)
            os.chmod(bad, 0o600)
        with pytest.raises(PolicyDenied, match="inside data_root|two keys|does not exist"):
            plane(dep.write({**dep.doc, "kms_master_key_file": bad}, "b.json"))
