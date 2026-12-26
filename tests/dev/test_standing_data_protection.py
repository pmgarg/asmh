"""SEC-07 (NFR-PR-07, NFR-PR-02): the event log is shipped as it is committed, the drill restores what was shipped and measures the
loss from it, every trial and every idle store has its data-protection jobs, and an operator can restore."""
from __future__ import annotations

import os
import shutil
import sqlite3
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import Conflict, PolicyDenied, SqliteStateStore, new_id, thaw
from asmh.evals import deployment as D
from asmh.evals import standing_maintenance as SM
from asmh.evals import trial_resume as TR
from asmh.evals.conductor import Conductor
from asmh.sched.composition import ControlPlane
from asmh.security import event_shipping as ES
from asmh.security.api import shipped_events, shipped_path
from tests.dev.test_approvals import owner_trust
from tests.dev.test_at_production_root import (Deployment, _project, _records, compose, lifecycle_signer,  # noqa: F401
                                               lived_in)
from tests.dev.test_cp20_trial_identity import RES, runner_key_file  # noqa: F401 (autouse: the trial key per test)
from tests.dev.test_cp20_trial_identity import env
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_integration_flow import DIRECTORY, SVC, Clock


def _shipped(b) -> int:
    for _ in range(50):
        if b.shipper.lag()[0] == 0:
            break
        time.sleep(0.05)
    return shipped_events(b.shipper.path())


def _note(cp, pid, text="x"):
    rid = new_id("art")
    cp.engine.put_record("verification_attempt", rid, {"project_id": pid, "text": text}, project_id=pid, actor=SVC, idempotency_key=rid)
    return rid


# ------------------------------------------------------------------------------------------------ shipping
def test_every_commit_is_shipped_sealed_and_restored_by_the_drill(lived_in):  # noqa: F811
    w = lived_in
    b = w.b.backup()
    late = new_id("prj")
    _project(w.cp, late)                                       # a project, and its key, begun after the backup
    rid = _note(w.cp, late, "written after the backup")
    n = _shipped(w.b)
    assert n == w.cp.store.verify_chain().events > b["events"]
    raw = b"".join(p.read_bytes() for p in Path(w.b.backups_root).rglob("*") if p.is_file())
    assert b"written after the backup" not in raw
    d = w.b.drill()
    assert d["verdict"] == "PASS" and d["events_restored"] == b["events"] and d["events_unshipped"] == 0
    assert d["events_shipped"] >= 3 and d["rpo_s"] == 0.0 and d["rpo_target_s"] == 5.0
    # the operator's restore: a new machine that has the volumes and the owner's file only
    out = SM.restore(w.dep.config, b["dir"], w.dep.enc / "restored")
    assert out["events_shipped"] >= d["events_shipped"] and out["trees"]["evidence"] == 1
    root = w.dep.enc / "restored"
    from asmh.security.api import Kms, ProjectCipher
    st = SqliteStateStore(root / "state.db")
    st.content_cipher = ProjectCipher(Kms(root / "data" / "kms.sqlite"))
    with st.read() as u:
        assert thaw(u.projections.get("record:verification_attempt", rid).data)["text"] == "written after the backup"
    assert (root / "data" / "protected.sqlite").is_file() and (root / "trees" / "evidence" / f"{w.trial}.sqlite").is_file()
    (listed,) = SM.backups(w.dep.config)
    assert listed["backup"] == b["dir"] and listed["shipped_events"] >= n


def test_unshipped_events_are_a_problem_and_fail_the_drill(lived_in, monkeypatch):  # noqa: F811
    """ABSENT target and a failing one: the commit stands, and the check, the drill and the lag say what a loss would cost."""
    w = lived_in
    w.b.backup()
    _shipped(w.b)

    def broken(*a, **k):
        raise OSError("no space left on the backup volume")
    monkeypatch.setattr(ES, "_insert", broken)
    _note(w.cp, w.trial)
    time.sleep(0.3)
    w.b.rpo_target_s = 0.1
    assert w.b.shipper.lag()[0] >= 1
    assert any("event-log shipping fails" in p and "no space left" in p for p in w.cp.data_protection_problems())
    with pytest.raises(Exception, match="FAIL"):
        w.b.drill()
    d = max(_records(w.cp, "restore_drill"), key=lambda r: r["drill_at"])
    assert d["verdict"] == "FAIL" and d["events_unshipped"] >= 1 and d["rpo_s"] > d["rpo_target_s"]
    monkeypatch.undo()
    w.b.shipper.ship()                                                     # the volume has room again: it catches up
    assert w.b.shipper.lag() == (0, 0.0) and w.b.shipping_problems() == []


def test_a_log_cut_after_shipping_is_reported_and_the_shipped_copy_kept(lived_in):  # noqa: F811
    """ALTERED: a store whose newest events were removed is not shipped over what was saved; a shipped file of another log, or one
    altered, does not restore."""
    w = lived_in
    b = w.b.backup()
    n = _shipped(w.b)
    c = sqlite3.connect(w.cp.store.path, isolation_level=None)
    c.execute("DROP TRIGGER events_no_delete")
    c.execute("DELETE FROM events WHERE seq > ?", (n - 1,))
    c.close()
    assert w.b.shipper.ship() == 0 and "cut or rewritten" in w.b.shipper.problem
    path = w.b.shipper.path()
    assert shipped_events(path) == n
    s = sqlite3.connect(path, isolation_level=None)
    s.execute("DROP TRIGGER events_no_update")
    s.execute("UPDATE events SET payload='{}' WHERE seq=?", (n,))
    s.close()
    with pytest.raises(PolicyDenied, match="does not verify"):
        SM.restore(w.dep.config, b["dir"], w.dep.enc / "altered")
    s = sqlite3.connect(path, isolation_level=None)
    s.execute("UPDATE events SET hash='sha256:00' WHERE seq=?", (b["events"],))
    s.close()
    with pytest.raises(PolicyDenied, match="not copies of one log"):
        SM.restore(w.dep.config, b["dir"], w.dep.enc / "foreign")


def test_a_process_that_died_before_shipping_is_caught_up_by_the_next(tmp_path):
    store = SqliteStateStore(tmp_path / "s.db")
    from asmh.core.api import TransitionEngine
    eng, pid = TransitionEngine(store, guards={}, effects={}), new_id("prj")
    for i in range(3):
        eng.put_record("note", new_id("art"), {"i": i}, project_id=pid, actor=SVC, idempotency_key=str(i))
    again = SqliteStateStore(tmp_path / "s.db")
    ES.EventShipper(again, tmp_path / "b").ship()
    path = shipped_path(tmp_path / "b", tmp_path / "s.db")
    assert shipped_events(path) == 3 and path.stat().st_mode & 0o077 == 0
    with pytest.raises(Conflict):
        with again.transaction():
            raise Conflict("rolled back")
    eng.put_record("note", new_id("art"), {"i": 4}, project_id=pid, actor=SVC, idempotency_key="4")     # by the other process
    again.close()                                                                                        # ships before it closes
    assert shipped_events(path) == 4
    store.close()


# ------------------------------------------------------------------------------------------------ who runs the jobs
def test_every_trial_on_a_protected_plane_runs_the_data_protection_jobs(lived_in):  # noqa: F811
    """A paid development trial made no backup: its conductor had the project's own jobs only."""
    w = lived_in
    c = Conductor(w.cp, w.trial, human=SimpleNamespace())
    assert isinstance(c.jobs, D.OperationsJobs)
    ran = c.jobs.run_due()
    assert ran["operations.backup"] == ran["operations.restore_drill"] == "RAN", ran


@pytest.fixture
def idle(tmp_path, lifecycle_signer):  # noqa: F811
    """A finished trial's state directory, as the driver leaves it."""
    dep = Deployment(tmp_path)
    state = TR.state_dir_of(RES, dep.enc / "run-state")
    with TR.lock_state(state):
        TR.begin(state, reservation=RES, env=env(), budget_usd=2.0, process={"pid": 1})
    store = SqliteStateStore(state / "trial.db")
    cp = ControlPlane(store, DIRECTORY, Clock(), log_anchor=TR.log_anchor_of(state, RES))
    compose(cp, dep.config, signer=lifecycle_signer, qualified=False, checkout=None, encryption_status=dep.status)
    cp.start()
    trial = new_id("prj")
    _project(cp, trial)
    cp.anchor_due(force=True)
    store.close()
    kw = dict(signer=None, owner_trust_of=owner_trust, checkout=None, encryption_status=dep.status)
    return SimpleNamespace(dep=dep, state=state, root=state.parent, trial=trial, kw=kw,
                           run=lambda **k: SM.maintain(state.parent, dep.config, **{**kw, **k}))


def test_an_idle_trial_gets_its_backup_drill_and_retention(idle):
    before = TR.log_anchor_of(idle.state, RES).state().generation
    ((name, ran),) = idle.run().items()
    assert name == idle.state.name and set(ran) == set(SM.JOBS) and set(ran.values()) == {"RAN"}, ran
    assert SM.problems({name: ran}) == []
    assert idle.run()[name] == {"owner_operations": "RAN"} or idle.run()[name] == {}         # the rest is not due again
    assert len(SM.backups(idle.dep.config)) == 1
    assert TR.log_anchor_of(idle.state, RES).state().generation == before                     # a resume compares it (CR-0070)


def test_a_trial_that_runs_is_left_alone_and_a_store_that_does_not_verify_is_refused(idle):
    import subprocess
    import sys
    code = ("import sys,time; from asmh.evals import trial_resume as T; from pathlib import Path\n"
            "l=T.lock_state(Path(sys.argv[1])); print('held', flush=True); time.sleep(60)")
    p = subprocess.Popen([sys.executable, "-c", code, str(idle.state)], stdout=subprocess.PIPE, text=True,
                         cwd=Path(__file__).resolve().parents[2], env=dict(os.environ))
    try:
        assert p.stdout.readline().strip() == "held"
        assert "held by another process" in idle.run()[idle.state.name]["skipped"]
    finally:
        p.kill()
        p.wait()
    c = sqlite3.connect(idle.state / "trial.db", isolation_level=None)
    c.execute("DROP TRIGGER events_no_delete")
    c.execute("DELETE FROM events WHERE seq = (SELECT MAX(seq) FROM events)")
    c.close()
    out = idle.run()
    assert "refused" in out[idle.state.name] and SM.problems(out) and not list(Path(idle.dep.doc["backups_root"]).glob("backup-*"))


def test_one_refused_store_does_not_keep_the_others_from_their_backup(idle):
    bad = idle.root / "aaaaaa"
    bad.mkdir(mode=0o700)
    shutil.copyfile(idle.state / "trial.db", bad / "trial.db")                                # a copy: no record, no anchor
    out = idle.run()
    assert "refused" in out["aaaaaa"] and out[idle.state.name]["backup"] == "RAN"


def test_the_command_lists_restores_and_says_why_it_refuses(idle, capsys):
    from tools import data_protection_job as T
    idle.run()
    (b,) = SM.backups(idle.dep.config)
    assert T.main(["backups", "--config", str(idle.dep.config)]) == 0 and b["backup"] in capsys.readouterr().out
    to = idle.dep.enc / "back"
    assert T.main(["restore", "--config", str(idle.dep.config), "--backup", b["backup"], "--to", str(to)]) == 0
    assert (to / "restore.json").is_file() and (to / "state.db").is_file()
    capsys.readouterr()
    assert T.main(["restore", "--config", str(idle.dep.config), "--backup", b["backup"], "--to", str(to)]) == 1
    assert "empty" in capsys.readouterr().err
    assert T.main(["restore", "--config", str(idle.dep.config), "--backup", "../data", "--to", str(to)]) == 1
    os.replace(idle.dep.key, str(idle.dep.key) + ".lost")
    assert T.main(["backups", "--config", str(idle.dep.config)]) == 1


# ------------------------------------------------------------------------------------------------ SEC-01
def _late(cp):
    return {(r["store"], r["data_class"]) for r in cp.overdue_records()}


def test_the_lifecycle_job_fails_while_a_store_keeps_what_is_past_its_period(lived_in):  # noqa: F811
    """400 days after the writes the job said RAN with no proof, and the run's prompt trace was still there."""
    w = lived_in
    jobs = w.cp.maintenance(w.dep.ops)
    assert jobs.run_due()["data_lifecycle"] == "RAN" and w.cp.overdue_records() == []
    w.cp.engine.put_record("run_context", new_id("art"), {"project_id": w.trial, "prompt": "TEXT"}, project_id=w.trial,
                           actor=SVC, idempotency_key="trace")
    now = time.time()
    w.cp.clock.at = w.cp.clock.at.fromtimestamp(now + 100 * 86400, tz=w.cp.clock.at.tzinfo)
    assert _late(w.cp) == {("state", "PROMPT_TRACE")}
    said = jobs.run_due()["data_lifecycle"]
    assert said.startswith("FAILED: RetentionIncomplete") and "1 PROMPT_TRACE in state" in said and w.trial in said
    w.cp.clock.advance(days=365 * 10 + 5)
    assert _late(w.cp) >= {("state", "SPEC"), ("artifacts", "SPEC"), ("evidence", "EVIDENCE_AUDIT")}


def test_retention_periods_come_from_the_deployment_file_and_a_hold_keeps(tmp_path, lifecycle_signer):  # noqa: F811
    dep = Deployment(tmp_path)
    a, b = new_id("prj"), new_id("prj")
    config = dep.write({**dep.doc, "retention_days": {"*": {"PROMPT_TRACE": 10}, b: {"PROMPT_TRACE": 200}}}, "r.json")
    cp = dep.plane()
    compose(cp, config, signer=lifecycle_signer, qualified=True, checkout=None, encryption_status=dep.status)
    for pid in (a, b):
        _project(cp, pid)
        cp.engine.put_record("run_context", new_id("art"), {"project_id": pid}, project_id=pid, actor=SVC, idempotency_key=pid)
    cp.clock.at = cp.clock.at.fromtimestamp(time.time() + 11 * 86400, tz=cp.clock.at.tzinfo)
    assert [(r["project_id"], r["data_class"], r["days"]) for r in cp.overdue_records()] == [(a, "PROMPT_TRACE", 10)]
    cp._data_protection.store.recorded_holds = lambda p: [{"scope": "class:PROMPT_TRACE"}] if p == a else []
    assert cp.overdue_records() == []


@pytest.mark.parametrize("bad", [[], {"*": 5}, {"*": {"PROMPT_TRACE": 0}}, {"*": {"PROMPT_TRACE": 1.5}}, {"*": {"PROMPT_TRACE": True}},
                                 {"*": {"SECRET": 5}}, {"all": {"SPEC": 5}}])
def test_a_wrong_retention_setting_is_a_problem_of_the_file(tmp_path, bad):
    dep = Deployment(tmp_path)
    _doc, problems = D.data_protection_config_problems(dep.write({**dep.doc, "retention_days": bad}, "r.json"), checkout=None)
    assert problems and "retention_days" in problems[0]
