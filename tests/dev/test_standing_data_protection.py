"""SEC-07 (NFR-PR-07, NFR-PR-02): the event log is shipped as it is committed, the drill restores what was shipped and measures the
loss from it, every trial and every idle store has its data-protection jobs, and an operator can restore."""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import time
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import Conflict, PolicyDenied, SqliteStateStore, Unavailable, ValidationError, new_id, thaw
from asmh.evals import deployment as D
from asmh.evals import current_deletions as CD
from asmh.evals import standing_maintenance as SM
from asmh.evals import trial_resume as TR
from asmh.evals.conductor import Conductor
from asmh.sched.composition import ControlPlane
from asmh.security import event_shipping as ES
from asmh.security.api import shipped_events, shipped_path
from tests.dev.key_recovery_fixture import nothing_since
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
    out = SM.restore(w.dep.config, b["dir"], w.dep.enc / "restored", **nothing_since(w.dep.config, b["dir"]))
    assert out["events_shipped"] >= d["events_shipped"] and out["trees"]["evidence"] == 1
    root = w.dep.enc / "restored"
    from asmh.security.api import Kms, ProjectCipher
    st = SqliteStateStore(root / "state.db")
    st.content_cipher = ProjectCipher(Kms(root / "data" / "kms.sqlite", master=w.dep.wrapping_key.read_bytes()))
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
        SM.restore(w.dep.config, b["dir"], w.dep.enc / "altered", **nothing_since(w.dep.config, b["dir"]))
    s = sqlite3.connect(path, isolation_level=None)
    s.execute("UPDATE events SET hash='sha256:00' WHERE seq=?", (b["events"],))
    s.close()
    with pytest.raises(PolicyDenied, match="not copies of one log"):
        SM.restore(w.dep.config, b["dir"], w.dep.enc / "foreign", **nothing_since(w.dep.config, b["dir"]))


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


def _trial(dep, signer, *, outcome, reservation=RES, use=lambda cp, trial: None, now=None):  # noqa: F811
    """A trial's state directory as the driver leaves it at the end of a generation with `outcome`."""
    state = TR.state_dir_of(reservation, dep.enc / "run-state")
    with TR.lock_state(state):
        TR.begin(state, reservation=reservation, env=env(), budget_usd=2.0, process={"pid": 1})
    protected = state / TR.PROTECTED_DIR
    protected.mkdir()
    store = SqliteStateStore(state / "trial.db")
    cp = ControlPlane(store, DIRECTORY, Clock(), log_anchor=TR.log_anchor_of(state, reservation), protected_root=protected)
    compose(cp, dep.config, signer=signer, qualified=False, checkout=None, encryption_status=dep.status)
    cp.start()
    trial = new_id("prj")
    _project(cp, trial)
    (protected / f"{trial}.note").write_bytes(b"a protected test store's file")
    use(cp, trial)
    cp.anchor_due(force=True)
    store.close()
    with TR.lock_state(state):
        TR.finalize(state, reservation=reservation, outcome=outcome, charged_usd=0.0, project_id=trial, now=now or Clock().dt())
    kw = dict(signer=None, owner_trust_of=owner_trust, checkout=None, encryption_status=dep.status, clock_check=lambda: None)
    return SimpleNamespace(dep=dep, state=state, root=state.parent, trial=trial, kw=kw,
                           run=lambda **k: SM.maintain(state.parent, dep.config, **{**kw, **k}))


@pytest.fixture
def idle(tmp_path, lifecycle_signer):  # noqa: F811
    return _trial(Deployment(tmp_path), lifecycle_signer, outcome="DONE")


@pytest.fixture
def waiting(tmp_path, lifecycle_signer):  # noqa: F811
    return _trial(Deployment(tmp_path), lifecycle_signer, outcome="AWAITING_HUMAN")


def _log(state):
    with closing(SqliteStateStore(state / "trial.db")) as s:
        return s.verify_chain().events, TR.latest_event_time(s)


def test_a_trial_that_waits_is_copied_and_never_written_to(waiting):
    """V-SA-02: the job's events, with today's time, moved the resumed trial's clock past its wall limit. What is past its period is
    deleted all the same (owner choice G: test_retention_of_waiting_trials.py), but not without a signing service."""
    before, name = _log(waiting.state), waiting.state.name
    anchored = TR.log_anchor_of(waiting.state, RES).state().generation
    assert waiting.run()[name] == {"backup": "RAN"}
    assert waiting.run()[name] == {"backup": "nothing new since the last copy"}
    assert _log(waiting.state) == before
    (b,) = SM.backups(waiting.dep.config)
    out = SM.restore(waiting.dep.config, b["backup"], waiting.dep.enc / "back", **nothing_since(waiting.dep.config, b["backup"]))
    assert out["events"] == before[0] and out["trees"]["protected_tests"] == 1
    box = waiting.state / "owner-operations" / waiting.trial
    box.mkdir(parents=True)
    (box / "revoke.json").write_text("{}")
    ran = waiting.run()
    assert "revoke.json" in ran[name]["owner_operations"] and SM.problems(ran) and (box / "revoke.json").exists()
    late = waiting.run(now=lambda: datetime.now(timezone.utc) + timedelta(days=4000))
    assert "no signing service" in late[name]["data_lifecycle"] and SM.problems(late) and _log(waiting.state) == before
    assert TR.log_anchor_of(waiting.state, RES).state().generation == anchored                 # a resume compares it (CR-0070)


def test_the_copy_of_a_waiting_trial_gives_way_to_its_next_own_backup(waiting, lifecycle_signer):  # noqa: F811
    waiting.run()
    (copy,) = SM.backups(waiting.dep.config)
    with closing(SqliteStateStore(waiting.state / "trial.db")) as store:
        cp = ControlPlane(store, DIRECTORY, Clock())
        compose(cp, waiting.dep.config, signer=lifecycle_signer, qualified=False, checkout=None, encryption_status=waiting.dep.status)
        own = cp.data_protection.backups.backup()                                  # by the trial's clock, days older
        assert own["taken_at"] < copy["taken_at"]
        assert cp.data_protection.backups.drill()["verdict"] == "PASS"
    assert [b["backup"] for b in SM.backups(waiting.dep.config)] == [own["dir"]]


def test_the_job_leaves_a_new_trials_key_where_its_drill_and_restore_find_it(idle, lifecycle_signer, monkeypatch):  # noqa: F811
    """V-SA-03: the job's custodian copy has the later time in its name and was taken before the new trial had a key."""
    idle.run()
    drills = []

    def own_jobs(cp, trial):
        cp.data_protection.backups.backup()
        _note(cp, trial, "after its backup")
        drills.append(cp.data_protection.backups.drill()["verdict"])
        cp.data_protection.lifecycle.run()
    new = _trial(idle.dep, lifecycle_signer, outcome="DONE", reservation="rm-2026-12-20-b", use=own_jobs)
    assert drills == ["PASS"]
    # the job again, when the new trial's copies are past the custodian's window by its clock: the key stays at the custodian
    new.run(now=lambda: datetime.now(timezone.utc) + timedelta(days=30))
    got = {b["log"] for b in SM.backups(idle.dep.config)}
    assert len(got) == 2
    monkeypatch.setattr(CD, "now", lambda: (datetime.now(timezone.utc) + timedelta(days=30, minutes=5)).timestamp())
    for i, b in enumerate(SM.backups(idle.dep.config)):
        SM.restore(idle.dep.config, b["backup"], idle.dep.enc / f"back{i}", **nothing_since(idle.dep.config, b["backup"]))


def test_a_standing_backup_holds_the_protected_tests(idle):
    """V-SA-04; and a file keeps its time through a backup and a restore, which the retention check reads."""
    note = idle.state / TR.PROTECTED_DIR / f"{idle.trial}.note"
    os.utime(note, (10**9, 10**9))
    idle.run()
    (b,) = SM.backups(idle.dep.config)
    SM.restore(idle.dep.config, b["backup"], idle.dep.enc / "back", **nothing_since(idle.dep.config, b["backup"]))
    back = idle.dep.enc / "back" / "trees" / "protected_tests" / note.name
    assert back.read_bytes() == note.read_bytes() and back.stat().st_mtime == 10**9


def test_a_damaged_store_and_a_file_for_a_finished_trial_are_said_and_stop_nothing(idle):
    """V-SA-07, V-SB-03."""
    bad = idle.root / "aaaaaa"
    shutil.copytree(idle.state, bad)
    for f in bad.glob("trial.db*"):
        f.unlink()
    (bad / "trial.db").write_bytes(b"no database at all " * 100)
    box = idle.state / "owner-operations" / idle.trial
    box.mkdir(parents=True)
    (box / "op.json").write_text("{}")
    left = idle.state / TR.WORK_DIR / "verify" / "run-x" / "prot-h1"                        # V-SA-06: of a killed verification
    left.mkdir(parents=True)
    (left / "test_h1.py").write_text("SECRET TEST")
    out = idle.run()
    assert "refused" in out["aaaaaa"] and out[idle.state.name]["backup"] == "RAN"
    assert "refused" in out[idle.state.name][f"owner_operations of {idle.trial}"] and not (box / "op.json").exists()
    assert left.parent.is_dir() and not left.exists()


def _hold(idle, who, name="op.json", **body):
    """An owner operation on the finished trial, signed by `who`, in its inbox: a legal hold, or what `body` says."""
    from tests.dev.owner_signing import owner_key, signed_operation
    box, now = idle.state / "owner-operations" / idle.dep.ops, datetime.now(timezone.utc)
    box.mkdir(parents=True, exist_ok=True)
    (box / name).write_text(json.dumps(signed_operation(
        {"capability": "LEGAL_HOLD", "operation": "place", "projects": [idle.trial], "decision_ref": "d", "nonce": new_id("evt"),
         "target": {"plane": idle.dep.ops, "scope": "project", "reason": "litigation"},
         "granted_at": now.isoformat(), "expires_at": (now + timedelta(hours=1)).isoformat(), **body}, key=owner_key(who))))
    return box / name


def _holds(idle, record="legal_hold"):
    with closing(sqlite3.connect(idle.state / "trial.db")) as db:
        return db.execute("select count(*) from projections where entity_type = ?", (f"record:{record}",)).fetchone()[0]


@pytest.mark.parametrize("who, expected", [("olivia-owner", 1), ("other-owner", 0)])
def test_a_finished_trial_obeys_only_the_owners_it_was_started_with(idle, who, expected):
    """P0B-01, V-VD-01: the register names both, so the key check passes for both; the project was created with one of them. The
    other's file is refused and holds no deletion back."""
    from asmh.evals.requirement_review import register_owners
    from tests.dev.owner_signing import owner_key, owner_register

    assert register_owners(owner_register(owner_key()[0])) == {"olivia-owner": {"kind": "human", "roles": ["owner"]}}
    assert register_owners(None) == {}
    revoked = owner_register(owner_key()[0])
    revoked.register.entries[0]["status"] = "REVOKED"
    assert register_owners(revoked) == {}
    f = _hold(idle, who)
    ran = idle.run(owner_trust_of=lambda: owner_register(owner_key("olivia-owner")[0], owner_key("other-owner")[0]))[idle.state.name]
    assert ran["backup"] == "RAN" and ran["data_lifecycle"] == "RAN" and _holds(idle) == expected and not f.exists(), ran
    if not expected:
        assert "other-owner is not one of the owners" in (f.parent / "refused.txt").read_text()


@pytest.mark.parametrize("fails", [OSError, ValueError, Unavailable, ValidationError, PolicyDenied, None])
def test_a_register_that_cannot_be_read_once_loses_no_file_of_the_owner(idle, fails):
    """V-VD-03: the first read of the round fails and the next would work (None: a register that is not there).
    V-XB-07: a key revocation, because a round reads the register for the holds of its inbox as well, before the directory."""
    from tests.dev.owner_signing import owner_key, owner_register
    f, reads = _hold(idle, "olivia-owner", capability="PROJECT_KEY_CONTROL", operation="revoke", target={"reason": "x"}, plane=idle.dep.ops,
                     prior=None), []

    def flicker():
        reads.append(1)
        if len(reads) > 1:
            return owner_register(owner_key("olivia-owner")[0])
        if fails is None:
            return None
        raise fails("no register")
    idle.run(owner_trust_of=flicker)
    assert f.exists() and _holds(idle, "project_key_status") == 0
    idle.run(owner_trust_of=flicker, now=lambda: datetime.now(timezone.utc) + timedelta(minutes=30))
    assert not f.exists() and _holds(idle, "project_key_status") == 1


def test_a_backup_keeps_the_locks_of_a_live_evidence_store(lived_in, producer):  # noqa: F811
    """V-SA-05: a plain open and close of the live file ended SQLite's locks; the next process then removed the write-ahead log, and
    what was committed after it was seen by nobody."""
    import subprocess
    import sys

    from tests.dev.test_gates_composed import gate_evidence
    w = lived_in
    f = w.root("evidence_root") / f"{w.trial}.sqlite"
    code = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); print(c.execute('select count(*) from evidence').fetchone()[0]); c.close()"

    def count():                                                                       # as another process reads it
        return int(subprocess.run([sys.executable, "-c", code, str(f)], check=True, capture_output=True, text=True).stdout)
    w.b.backup()
    assert count() == 1
    w.store.append_evidence(producer.produce(gate_evidence(w.trial, "SEC-2")))
    assert count() == 2


def test_an_idle_trial_gets_its_backup_drill_and_retention(idle):
    ((name, ran),) = idle.run().items()
    assert name == idle.state.name and set(ran) == set(SM.JOBS) and set(ran.values()) == {"RAN"}, ran
    assert SM.problems({name: ran}) == []
    assert idle.run()[name] == {"owner_operations": "RAN"} or idle.run()[name] == {}         # the rest is not due again
    assert len(SM.backups(idle.dep.config)) == 1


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


def test_the_command_lists_restores_and_says_why_it_refuses(idle, capsys, tmp_path, monkeypatch):
    from tools import data_protection_job as T
    idle.run()
    (b,) = SM.backups(idle.dep.config)
    assert T.main(["backups", "--config", str(idle.dep.config)]) == 0 and b["backup"] in capsys.readouterr().out
    to = idle.dep.enc / "back"
    line = ["restore", "--config", str(idle.dep.config), "--backup", b["backup"], "--to", str(to)]
    capsys.readouterr()
    assert T.main(line) == 1 and "--operation reconcile" in capsys.readouterr().err and not to.exists()          # DEC28-05: no words, no old record
    said = nothing_since(idle.dep.config, b["backup"])
    file = tmp_path / "reconciliation.signed.json"
    file.write_text(json.dumps(said["statement"]))
    monkeypatch.setattr(T, "_owners", said["trust_of"])
    line += ["--reconciliation", str(file)]
    assert T.main(line) == 0
    assert (to / "restore.json").is_file() and (to / "state.db").is_file()
    capsys.readouterr()
    assert T.main(line) == 1
    assert "empty" in capsys.readouterr().err
    assert T.main(["restore", "--config", str(idle.dep.config), "--backup", "../data", "--to", str(to)]) == 1
    os.replace(idle.dep.key, str(idle.dep.key) + ".lost")
    assert T.main(["backups", "--config", str(idle.dep.config)]) == 0            # a list needs no key ...
    assert T.main(["restore", "--config", str(idle.dep.config), "--backup", b["backup"], "--to", str(idle.dep.enc / "back2")]) == 1
    os.replace(idle.dep.doc["backups_root"], idle.dep.enc / "closed")            # ... but the volume: a closed one is no empty list
    capsys.readouterr()
    assert T.main(["backups", "--config", str(idle.dep.config)]) == 1 and "is the volume open" in capsys.readouterr().err


# ------------------------------------------------------------------------------------------------ SEC-01
def _late(cp):
    return {(r["store"], r["data_class"]) for r in cp.overdue_records()}


def test_the_lifecycle_job_deletes_what_is_past_its_period_in_every_store(lived_in):  # noqa: F811
    """400 days after the writes the job said RAN with no proof, and the run's prompt trace was still there. What the job does, and
    what stops it: test_sec01_content_expiry.py."""
    w = lived_in
    jobs = w.cp.maintenance(w.dep.ops)
    assert jobs.run_due()["data_lifecycle"] == "RAN" and w.cp.overdue_records() == []
    w.cp.engine.put_record("run_context", new_id("art"), {"project_id": w.trial, "prompt": "TEXT"}, project_id=w.trial,
                           actor=SVC, idempotency_key="trace")
    now = time.time()
    w.cp.clock.at = w.cp.clock.at.fromtimestamp(now + 100 * 86400, tz=w.cp.clock.at.tzinfo)
    assert _late(w.cp) == {("state", "PROMPT_TRACE")}
    assert jobs.run_due()["data_lifecycle"] == "RAN" and _late(w.cp) == set()
    w.cp.clock.advance(days=365 * 10 + 5)
    assert _late(w.cp) >= {("state", "SPEC"), ("artifacts", "SPEC"), ("evidence", "EVIDENCE_AUDIT")}
    assert jobs.run_due()["data_lifecycle"] == "RAN" and _late(w.cp) == set()


def test_an_old_run_archive_is_reported(tmp_path, lifecycle_signer):  # noqa: F811
    """SEC-01: the archive was in the checked boundary, but a file of 2001 in it was reported by nobody."""
    dep = Deployment(tmp_path)
    archives = dep.enc / "archives"
    (archives / "run-1").mkdir(parents=True)
    (archives / "run-1" / "store.json").write_text("{}")
    cp = dep.plane()
    compose(cp, dep.write({**dep.doc, "archive_root": str(archives)}, "a.json"), signer=lifecycle_signer, qualified=True, checkout=None,
            encryption_status=dep.status)
    _project(cp, dep.ops)
    cp.clock.at = cp.clock.at.fromtimestamp(time.time(), tz=cp.clock.at.tzinfo)
    assert cp.overdue_records() == []
    os.utime(archives / "run-1" / "store.json", (10 ** 9, 10 ** 9))
    assert [(r["store"], r["project_id"], r["data_class"]) for r in cp.overdue_records()] == [("run archive", dep.ops, "TEST_DATA")]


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


# ------------------------------------------------------------------------------------------------ the third verification (V-RB)
def test_the_unit_and_the_commands_of_restore_md_run_in_a_checkout_of_their_own():
    """V-RB-01: the unit ran the last dispatched commit with a Python that lacks the dependencies."""
    import re
    text = (Path(__file__).resolve().parents[2] / "tools" / "restore.md").read_text()
    unit = re.search(r"\[Service\](.*?)```", text, re.S)[1]
    home = re.search(r"WorkingDirectory=(\S+)", unit)[1]
    assert "_work" not in unit and f"ExecStart={home}/.venv/bin/python tools/data_protection_job.py run" in unit
    assert f"git clone https://github.com/pmgarg/asmh.git {home.replace('%h', '~')}" in text and "git checkout --detach COMMIT" in text
    assert set(re.findall(r"(\S+) tools/data_protection_job\.py (?:run|backups|restore)", text)) <= {
        ".venv/bin/python", f"ExecStart={home}/.venv/bin/python", "`.venv/bin/python"}


def test_a_backup_and_a_restore_are_readable_for_their_owner_only(idle):
    """V-RB-02: restored protected tests were 0755/0644, so the store refused them."""
    from asmh.verify.protected_persist import persistent_protected_store
    old = os.umask(0o022)
    try:
        sub = idle.state / TR.PROTECTED_DIR / "p"
        sub.mkdir(mode=0o700)
        (sub / "test_a.py").write_text("x")
        idle.run()
        (b,) = SM.backups(idle.dep.config)
        SM.restore(idle.dep.config, b["backup"], idle.dep.enc / "back", **nothing_since(idle.dep.config, b["backup"]))
    finally:
        os.umask(old)
    for root in (idle.dep.enc / "back", Path(idle.dep.doc["backups_root"]) / b["backup"]):
        seen = [root, *root.rglob("*")]
        assert len(seen) > 8 and not [p for p in seen if p.stat().st_mode & 0o077]
    persistent_protected_store(idle.dep.enc / "back" / "trees" / "protected_tests", new_id("prj"), Clock().iso)      # not refused


def test_nothing_is_written_and_the_job_fails_while_a_volume_or_the_configuration_is_absent(idle, tmp_path):
    """V-RB-03: a closed data volume, an absent configuration and an unencrypted directory all ended green."""
    before = _log(idle.state)

    def refused(out, why):
        assert set(out) == {SM.DEPLOYMENT} and why in out[SM.DEPLOYMENT]["refused"] and SM.problems(out)
    refused(SM.maintain(tmp_path / "closed", idle.dep.config, **idle.kw), "does not exist: is the data volume open?")
    refused(SM.maintain(idle.root, None, **idle.kw), "no data-protection deployment file")
    refused(SM.maintain(idle.root, tmp_path / "none.json", **idle.kw), "does not exist")
    bare = idle.dep.write({**idle.dep.doc, "backups_root": str(tmp_path / "bare")}, "bare.json")
    refused(SM.maintain(idle.root, bare, **idle.kw), "backups_root")
    assert _log(idle.state) == before and not (tmp_path / "bare").exists()


def test_a_store_on_no_encrypted_volume_is_a_problem_of_its_own(idle, tmp_path):
    """V-RB-03: the volumes of the configuration are there, the trial's own directory lies beside them."""
    out = tmp_path / "outside"
    shutil.copytree(idle.state, out / idle.state.name)
    os.chmod(out, 0o700)
    ran = SM.maintain(out, idle.dep.config, **idle.kw)
    assert "storage encryption not verified" in ran[idle.state.name].get("data_protection", ran[idle.state.name].get("refused", "")), ran
    assert SM.problems(ran)


def test_a_drill_finds_the_keys_after_its_custodian_copy_was_rotated_away(lived_in):  # noqa: F811
    """V-RB-04: the standing job's daily rotation fell between a new trial's backup and its drill."""
    w = lived_in
    b = w.b.backup()
    custody = w.cp.data_protection.custody
    kept = custody.backups()
    custody.export(w.cp.data_protection.kms)
    for name in kept:
        (custody.root / name).unlink()
    assert b["kms_custody"] in kept
    assert w.b.drill()["verdict"] == "PASS"
    for name in custody.backups():                                                      # no copy at all: it still fails
        (custody.root / name).unlink()
    with pytest.raises(Exception, match="FAIL|custodian"):
        w.b.drill()


def test_a_resume_waits_for_the_standing_job_and_for_nobody_else(idle):
    """V-RB-07."""
    import subprocess
    import sys
    code = ("import sys,time; from asmh.evals import trial_resume as T; from pathlib import Path\n"
            "l=T.lock_state(Path(sys.argv[1]), purpose=sys.argv[2]); print('held', flush=True); time.sleep(float(sys.argv[3]))")

    def held(purpose, s):
        p = subprocess.Popen([sys.executable, "-c", code, str(idle.state), purpose, str(s)], stdout=subprocess.PIPE, text=True,
                             cwd=Path(__file__).resolve().parents[2], env=dict(os.environ))
        assert p.stdout.readline().strip() == "held"
        return p
    p = held(TR.STANDING_JOB, 1.5)
    with pytest.raises(TR.TrialStateError, match="standing data-protection job"):
        TR.lock_state(idle.state)                                                       # the default never waits
    TR.lock_state(idle.state, wait_s=30).release()
    p.wait()
    for purpose, s, wait in (("", 20, 30), (TR.STANDING_JOB, 20, 1)):                    # another trial process; a job that hangs
        p, t = held(purpose, s), time.monotonic()
        with pytest.raises(TR.TrialStateError, match="held by another process"):
            TR.lock_state(idle.state, wait_s=wait)
        assert time.monotonic() - t < 10
        p.kill()
        p.wait()


def test_the_paid_driver_judges_the_owners_files_by_the_machines_time_and_waits_for_the_standing_job(tmp_path, monkeypatch):
    """V-RB-06: a trial's plane stands on 12 December; without these two clocks every file the owner signs is refused."""
    from tests.dev import kvm_real_model_trial as K
    cp = SimpleNamespace(clock=Clock())
    ops = K.owner_operations(cp, tmp_path)
    assert abs((ops.now() - datetime.now(timezone.utc)).total_seconds()) < 60
    got = {}

    def compose_data_protection(_cp, _config, **kw):
        got.update(kw)
        return SimpleNamespace(composed=False, problems=[], as_report=lambda: {"holds": True})
    monkeypatch.delenv(D.DATA_PROTECTION_ENV, raising=False)
    monkeypatch.setattr(D, "compose_data_protection", compose_data_protection)
    K._data_protection({}, SimpleNamespace(cp=cp), SimpleNamespace(signer=None))
    assert abs((got["owner_clock"]() - datetime.now(timezone.utc)).total_seconds()) < 60 and got["owner_trust_of"] is K.owner_trust
    from asmh.security.api import clock_problem
    assert got["clock_check"] is clock_problem                                       # V-XE-03
    assert K.STANDING_JOB_WAIT_S == 60
