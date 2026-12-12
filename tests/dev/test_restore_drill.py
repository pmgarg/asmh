"""S1.13.4 backups and restore drill (NFR-PR-07). AT-NFR-PR-07: the restore test restores state, event log and
evidence into a clean environment and reports measured RPO and RTO against targets."""
from __future__ import annotations

import sqlite3
from datetime import datetime

import pytest

from asmh.core.interfaces import ValidationError, new_id
from asmh.core.store import SqliteStateStore
from asmh.core.transitions import TransitionEngine
from asmh.security.restore import backup_all, restore_drill

PRJ = new_id("prj")
ACTOR = {"id": "asmh-cp", "kind": "service"}


def ts(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ").timestamp()


@pytest.fixture
def stores(tmp_path):
    state = tmp_path / "live" / "state.db"
    state.parent.mkdir()
    eng = TransitionEngine(SqliteStateStore(state), guards={}, effects={})
    for i in range(5):
        eng.put_record("note", new_id("art"), {"i": i}, project_id=PRJ, actor=ACTOR, idempotency_key=f"k{i}")
    ev = tmp_path / "live" / "evidence.db"
    with sqlite3.connect(ev) as c:
        c.execute("CREATE TABLE evidence (id TEXT PRIMARY KEY, envelope TEXT)")
        c.executemany("INSERT INTO evidence VALUES (?, ?)", [(new_id("evd"), "{}") for _ in range(3)])
    return {"state": str(state), "evidence": str(ev)}, eng, tmp_path


def test_at_nfr_pr_07_restore_into_clean_environment_reports_rpo_and_rto(stores):
    paths, eng, tmp = stores
    m = backup_all(paths, tmp / "backup-1")
    assert m["events"] == 5 and m["stores"]["evidence"]["counts"] == {"evidence": 3}
    r = restore_drill(tmp / "backup-1", tmp / "clean", live_state=paths["state"], rpo_target_s=86400,
                      rto_target_s=300, parse_ts=ts)
    assert r["verdict"] == "PASS" and r["problems"] == [] and r["events_restored"] == 5
    assert r["rpo_s"] == 0.0 and 0 <= r["rto_s"] <= 300 and r["events_after_backup"] == 0


def test_events_after_the_backup_count_against_rpo(stores):
    paths, eng, tmp = stores
    backup_all(paths, tmp / "b")
    eng.put_record("note", new_id("art"), {"i": 9}, project_id=PRJ, actor=ACTOR, idempotency_key="late")
    r = restore_drill(tmp / "b", tmp / "clean", live_state=paths["state"], rpo_target_s=0, rto_target_s=300,
                      parse_ts=ts)
    assert r["events_after_backup"] == 1
    assert (r["verdict"] == "FAIL") == (r["rpo_s"] > 0)


def test_corrupt_backup_fails_the_drill(stores):
    paths, eng, tmp = stores
    backup_all(paths, tmp / "b")
    with sqlite3.connect(tmp / "b" / "evidence.db") as c:
        c.execute("DELETE FROM evidence")
    r = restore_drill(tmp / "b", tmp / "clean", live_state=paths["state"], rpo_target_s=86400, rto_target_s=300,
                      parse_ts=ts)
    assert r["verdict"] == "FAIL" and any("digest" in p for p in r["problems"])


def test_restore_target_must_be_clean(stores):
    paths, eng, tmp = stores
    backup_all(paths, tmp / "b")
    (tmp / "dirty").mkdir()
    (tmp / "dirty" / "x").write_text("x")
    with pytest.raises(ValidationError):
        restore_drill(tmp / "b", tmp / "dirty", live_state=paths["state"], rpo_target_s=1, rto_target_s=1,
                      parse_ts=ts)
    with pytest.raises(ValidationError):
        backup_all({"evidence": paths["evidence"]}, tmp / "b2")
