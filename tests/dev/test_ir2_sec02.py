"""SEC-02 (NFR-PR-07, S1.13.4): the backup holds every evidence and artifact file, and the restore drill proves that what the restored
state names is there. Before, only the state store and the (empty) protected store were copied: the drill passed after all evidence was lost."""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
from pathlib import Path

import pytest

from asmh.core.api import new_id
from asmh.evals import deployment as D
from asmh.security.api import DrillFailed
from asmh.security import restore
from tests.dev.test_at_production_root import (ROOT, SVC, Deployment, _project, lifecycle_signer,  # noqa: F401 - fixture
                                               signed_evidence_and_artifact)


@pytest.fixture
def world(tmp_path, lifecycle_signer):  # noqa: F811
    dep = Deployment(tmp_path)
    cp = dep.plane()
    D.compose_data_protection(cp, dep.config, signer=lifecycle_signer, qualified=True, checkout=ROOT, encryption_status=dep.status)
    trial = new_id("prj")
    _project(cp, dep.ops)
    _project(cp, trial)
    eid, art = signed_evidence_and_artifact(cp, trial, lifecycle_signer)
    return dep, cp, trial, eid, art


def test_the_backup_survives_the_loss_of_every_evidence_and_artifact_file(world):
    dep, cp, trial, eid, art = world
    b = cp.data_protection.backups.backup()
    for root in ("evidence_root", "artifacts_root"):
        shutil.rmtree(dep.doc[root])
    assert cp.data_protection.backups.drill()["verdict"] == "PASS"            # restored from the backup alone
    held = Path(dep.doc["backups_root"]) / b["dir"]
    c = sqlite3.connect(held / "evidence" / f"{trial}.sqlite")
    assert [r[0] for r in c.execute("SELECT evidence_id FROM evidence")] == [eid]
    c.close()
    assert (held / "artifacts" / trial / art[7:9] / art[7:]).is_file()


def test_a_loss_fails_every_later_drill_and_keeps_the_backup_that_holds_the_files(world):
    dep, cp, trial, eid, art = world
    dp = cp.data_protection.backups
    dp.keep = 1
    first = dp.backup()
    shutil.rmtree(dep.doc["evidence_root"])
    for _ in range(2):                                             # the alarm does not end with the next backup
        dp.backup()
        with pytest.raises(DrillFailed, match=f"evidence.*{trial}.sqlite.*lost from the live store.*{eid}"):
            dp.drill()
    old = Path(dep.doc["backups_root"]) / first["dir"]
    assert old.is_dir()                                            # not rotated away while something is lost
    shutil.copytree(old / "evidence", dep.doc["evidence_root"])
    last = dp.backup()
    assert dp.drill()["verdict"] == "PASS" and [p.name for p in Path(dep.doc["backups_root"]).glob("backup-*")] == [last["dir"]]


def test_evidence_the_state_names_and_no_store_holds_fails_the_drill(world):
    _dep, cp, trial, _eid, _art = world
    ghost = new_id("evd")
    cp.engine.put_record("note", new_id("art"), {"project_id": trial, "text": "x", "consultation_id": new_id("evd")}, project_id=trial,
                         actor=SVC, idempotency_key="own-id")             # another record's own id is no evidence reference
    cp.data_protection.backups.backup()
    assert cp.data_protection.backups.drill()["problems"] == []
    cp.engine.put_record("note", new_id("art"), {"project_id": trial, "text": "x", "evidence": {"req.AC1": ghost}}, project_id=trial,
                         actor=SVC, idempotency_key="ghost")
    cp.data_protection.backups.backup()
    with pytest.raises(DrillFailed, match=f"1 evidence record.*{ghost}"):
        cp.data_protection.backups.drill()


@pytest.mark.parametrize("spoil", ["artifact", "evidence", "missing"])
def test_a_damaged_backup_file_fails_the_drill(world, spoil):
    dep, cp, trial, _eid, art = world
    b = Path(dep.doc["backups_root"]) / cp.data_protection.backups.backup()["dir"]
    obj, ev = b / "artifacts" / trial / art[7:9] / art[7:], b / "evidence" / f"{trial}.sqlite"
    if spoil == "missing":
        obj.unlink()
    else:
        with open(obj if spoil == "artifact" else ev, "r+b") as f:
            f.seek(-1, os.SEEK_END)
            f.write(b"\x01")
    with pytest.raises(DrillFailed, match="missing or its digest differs"):
        cp.data_protection.backups.drill()


def test_an_artifact_whose_sealed_body_does_not_open_fails_the_drill(world):
    """The copy is right, the live file was not: the drill opens every object with the restored keys."""
    dep, cp, trial, _eid, art = world
    obj = Path(dep.doc["artifacts_root"]) / trial / art[7:9] / art[7:]
    os.chmod(obj, 0o600)
    with open(obj, "r+b") as f:
        f.seek(-1, os.SEEK_END)
        last = f.read(1)
        f.seek(-1, os.SEEK_END)
        f.write(bytes([last[0] ^ 1]))
    cp.data_protection.backups.backup()
    with pytest.raises(DrillFailed, match="restored artifact .* does not open"):
        cp.data_protection.backups.drill()


def test_the_state_store_is_copied_before_what_it_names(world, monkeypatch):
    _dep, cp, _trial, _eid, _art = world
    order, real = [], restore._copy
    monkeypatch.setattr(restore, "_copy", lambda s, d: (order.append(Path(d).name), real(s, d))[1])
    b = cp.data_protection.backups.backup()
    assert order[0] == "state.db" and len(order) == 3
    m = json.loads((Path(cp.data_protection.backups.backups_root) / b["dir"] / "manifest.json").read_text())
    assert m["lost"] == {} and set(m["trees"]) == {"artifacts", "evidence"}
