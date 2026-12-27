"""CP19-07 S1.13.4 (NFR-PR-07, AT-NFR-PR-07) on the composed plane: B's BackupSchedule runs as the plane's own
maintenance jobs (ControlPlane.maintenance(restore=) for the monthly drill; the daily backup registered on the same
MaintenanceJobs) over the plane's durable SqliteStateStore and an evidence store. The drill restores the newest
recorded backup into a clean directory, records its RPO/RTO report and fails (job FAILED, retried) when there is no
backup, the backup is corrupt or older than a day."""
from __future__ import annotations

import shutil
import sqlite3

import pytest

from asmh.core.api import InMemoryStateStore, SqliteStateStore, ValidationError, new_id, thaw
from asmh.security.api import BackupSchedule
from asmh.security.restore import BACKUP_RECORD, DAY_S, DRILL_RECORD
from tests.dev.test_integration_flow import SVC, Clock, Platform
from tests.dev.k5_fixtures import k5_project


@pytest.fixture
def plane(tmp_path):
    clock = Clock()
    (tmp_path / "live").mkdir()
    store = SqliteStateStore(tmp_path / "live" / "state.db")
    p = Platform(store, clock)
    pid = new_id("prj")
    p.eng.create("project", pid, project_id=pid, actor=SVC, idempotency_key="c",
                 data=k5_project(**{"project_id": pid, "request_accepted": True, "owner": "olivia", "risk_class": "LOW",
                       "budget": {"tokens": 1000, "cost_usd": 5.0, "wall_seconds": 3600}}))
    ev = tmp_path / "live" / "evidence.db"
    with sqlite3.connect(ev) as c:
        c.execute("CREATE TABLE evidence (id TEXT PRIMARY KEY, envelope TEXT)")
        c.executemany("INSERT INTO evidence VALUES (?, ?)", [(new_id("evd"), "{}") for _ in range(3)])
    sched = BackupSchedule(p.eng, pid, stores={"evidence": ev}, backups_root=tmp_path / "backups",
                           drills_root=tmp_path / "drills", clock=clock.ts, keep=2)
    jobs = p.cp.maintenance(pid, restore=sched.drill)
    jobs.register("backup", DAY_S, sched.backup)
    return p, pid, sched, jobs, clock, tmp_path


def records(p, kind):
    with p.store.read() as u:
        return sorted((thaw(x.data) for x in u.projections.list(f"record:{kind}")), key=lambda r: r["drill_at"]
                      if kind == DRILL_RECORD else r["taken_at"])


def test_the_planes_jobs_back_up_and_the_monthly_drill_restores_into_a_clean_directory(plane):
    """Proves AT-NFR-PR-07: the plane's monthly restore_drill job restores the state store (with its event log) and the
    evidence store from the daily backup into a clean directory and records the measured RPO and RTO against their
    targets (the encrypted variant with the KMS restored from its separate custodian is
    test_cp22d_data_protection.py::test_the_kms_key_backup_goes_to_the_separate_custodian_and_the_drill_restores_from_it)."""
    p, pid, sched, jobs, clock, tmp = plane
    out = jobs.run_due()
    assert out["backup"] == "RAN" and out["restore_drill"] == "RAN", out
    (b,) = records(p, BACKUP_RECORD)
    assert b["stores"] == ["evidence", "state"] and b["events"] > 0
    (d,) = records(p, DRILL_RECORD)
    assert d["verdict"] == "PASS" and d["problems"] == [] and d["backup"] == b["dir"]
    assert d["events_restored"] == b["events"] and d["rto_s"] <= d["rto_target_s"] and d["rpo_s"] <= DAY_S
    assert not any((tmp / "drills").iterdir())                    # the clean restore is proved, then discarded
    # a day later another backup; retention keeps the newest two on disk
    for _ in range(3):
        clock.advance(days=1)
        assert jobs.run_due().get("backup") == "RAN"
    assert len(records(p, BACKUP_RECORD)) == 4 and len(list((tmp / "backups").glob("backup-*"))) == 2
    clock.advance(days=27)
    out = jobs.run_due()
    assert out["restore_drill"] == "RAN", out
    assert records(p, DRILL_RECORD)[-1]["verdict"] == "PASS"


def test_a_drill_with_no_backup_a_corrupt_one_or_a_stale_one_fails_and_is_recorded(plane):
    p, pid, sched, jobs, clock, tmp = plane
    with pytest.raises(Exception, match="no recorded backup"):
        sched.drill()
    assert records(p, DRILL_RECORD)[-1]["verdict"] == "FAIL"
    b = sched.backup()
    with sqlite3.connect(tmp / "backups" / b["dir"] / "evidence.db") as c:
        c.execute("DELETE FROM evidence")
    with pytest.raises(Exception, match="digest differs"):
        sched.drill()
    assert records(p, DRILL_RECORD)[-1]["verdict"] == "FAIL"
    sched.backup()
    clock.advance(days=2)                                          # no daily backup ran: older than a day
    with pytest.raises(Exception, match="newest full backup is"):
        sched.drill()
    # through the plane's jobs: the backup target is gone, so the backup fails and the drill has nothing to restore
    shutil.rmtree(tmp / "backups")
    (tmp / "backups").write_text("not a directory")
    out = jobs.run_due()
    assert out["backup"].startswith("FAILED") and out["restore_drill"].startswith("FAILED: DrillFailed"), out
    assert jobs.state("restore_drill")[1]["last_error"].startswith("DrillFailed")


def test_a_backup_dated_ahead_is_told_and_the_next_one_puts_it_right(plane):
    """Before: a backup made while the clock was ahead looked new until that date had come."""
    p, _, sched, jobs, clock, _ = plane
    right = sched.clock
    sched.clock = lambda: right() + 40 * DAY_S
    sched.backup()
    sched.clock = right
    with pytest.raises(Exception, match="the clock was ahead"):
        sched.drill()
    sched.backup()
    assert sched.drill()["verdict"] == "PASS"


def test_backups_need_the_planes_durable_store():
    p = Platform(InMemoryStateStore(), Clock())
    with pytest.raises(ValidationError, match="SqliteStateStore"):
        BackupSchedule(p.eng, new_id("prj"), stores={}, backups_root="b", drills_root="d")
