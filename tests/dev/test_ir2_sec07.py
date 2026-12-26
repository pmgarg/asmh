"""SEC-07 (NFR-PR-07, NFR-RE-01, S1.13.4): the event log is shipped to the backup volume as it is committed, the drill's RPO is the
measured lag, a trial driven by the plane's own jobs makes backups, a command run by a timer maintains idle trials, and a backup can be
restored. Before, only a qualified trial's conductor made a backup, nothing shipped the log, the RPO was the age of a backup made a moment
before, and no restore command existed."""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import time
from pathlib import Path

import pytest

from asmh.core.api import Conflict, EventLogShipper, SqliteStateStore, ValidationError, new_id, replay_shipped, store_id, thaw
from asmh.evals import data_protection_ops as O
from asmh.evals import deployment as D
from asmh.security.api import DrillFailed
from tests.dev.test_at_production_root import (ROOT, SVC, Deployment, _project, _records, lifecycle_signer,  # noqa: F401 - fixture
                                               signed_evidence_and_artifact)


def composed(dep, signer):
    cp = dep.plane()
    D.compose_data_protection(cp, dep.config, signer=signer, qualified=True, checkout=ROOT, encryption_status=dep.status)
    return cp


def note(cp, pid, text="x"):
    n = new_id("art")
    cp.engine.put_record("note", n, {"project_id": pid, "text": text}, project_id=pid, actor=SVC, idempotency_key=n)
    return n


def wait_shipped(cp, seconds=10.0):
    """Until the background thread (never asked by this test) has copied every committed event."""
    s, end = cp.store.shipper, time.monotonic() + seconds
    while time.monotonic() < end:
        with cp.store.read() as u:
            last = u.events.last_seq()
        if s.path is not None and s.path.exists() and any(x["k"] == "s" and x["seq"] == last for x in map(json.loads, open(s.path))):
            return
        time.sleep(0.02)
    raise AssertionError(f"not shipped in {seconds} s: {s.problem}")


@pytest.fixture
def world(tmp_path, lifecycle_signer):  # noqa: F811
    dep = Deployment(tmp_path)
    cp = composed(dep, lifecycle_signer)
    trial = new_id("prj")
    _project(cp, dep.ops)
    _project(cp, trial)
    return dep, cp, trial


# --------------------------------------------------------------------------------------------------- shipping
def test_a_commit_reaches_the_backup_volume_and_a_restore_brings_it_back(world):
    dep, cp, trial = world
    cp.data_protection.backups.backup()
    other = new_id("prj")
    _project(cp, other)                                           # keyed AFTER the backup and its key copy
    last = note(cp, other, "after the backup")
    with cp.store.read() as u:
        ev = u.events.of_subject("record:note", last)[-1]
    with cp.store.transaction() as u:
        u.outbox.add(ev.id, "notify(owner)", {"x": 1})            # this item's event is shipped already: a later change is not
    wait_shipped(cp)
    log = cp.store.shipper.path.read_bytes()
    assert b"after the backup" not in log and cp.store.shipper.root == Path(dep.doc["backups_root"]) / "event-log"
    with cp.store.read() as u:
        live, seq = u.projections.digest(), u.events.last_seq()
    cp.store.close()
    shutil.rmtree(dep.enc / "state")                              # the disaster: the live state and the live keys are gone
    shutil.rmtree(dep.doc["data_root"])
    out = O.restore(dep.enc / "restored", dep.config)
    assert out["status"] == "RESTORED" and out["problems"] == [], out
    assert out["states"]["state"]["events"] == seq and out["states"]["state"]["shipped"]["events"] >= 3
    assert out["put_back"]["state.db"] == str(dep.enc / "state" / "state.db") and out["put_back"]["kms.db"].endswith("data/kms.sqlite")
    for part, home in out["put_back"].items():                    # what the owner does by hand
        Path(home).parent.mkdir(parents=True, exist_ok=True)
        if not Path(home).exists():
            shutil.move(dep.enc / "restored" / part, home)
    again = composed(dep, cp.data_protection.lifecycle.signer)
    with again.store.read() as u:
        assert u.projections.digest() == live and u.projections.get("record:note", last).data["text"] == "after the backup"


def test_effects_and_answers_of_a_shipped_event_are_restored_with_it(tmp_path):
    from asmh.core.api import TransitionEngine
    s = SqliteStateStore(tmp_path / "s.db")
    eng = TransitionEngine(s, guards={}, effects={})
    p = new_id("prj")

    def put(k):
        eng.put_record("note", new_id("art"), {"k": k}, project_id=p, actor=SVC, idempotency_key=k)
    put("a")
    ship = EventLogShipper(tmp_path / "s.db", tmp_path / "ship")
    assert ship.ship() == 1
    old = sqlite3.connect(tmp_path / "old.db")
    src = sqlite3.connect(tmp_path / "s.db")
    src.backup(old)
    old.close()
    src.close()
    with s.transaction() as u:
        u.idempotency.put("k4:x", "answer", "sha256:" + "0" * 64, {"status": 201})
    put("b")
    assert ship.ship() == 1 and ship.ship() == 0
    n = replay_shipped(tmp_path / "old.db", ship.path)
    assert n["events"] == 1 and n["answers"] >= 1
    r = SqliteStateStore(tmp_path / "old.db")
    with r.read() as u:
        assert u.idempotency.get("k4:x", "answer").response["status"] == 201 and u.events.last_seq() == 2
    assert r.verify_chain().ok and replay_shipped(tmp_path / "old.db", ship.path) == {"events": 0, "effects": 0, "answers": 0}


def test_an_interrupted_append_is_completed_and_a_cut_live_log_never_overwrites_the_copy(world):
    dep, cp, trial = world
    note(cp, trial)
    wait_shipped(cp)
    cp.store.shipper.ship()
    path = cp.store.shipper.path
    with open(path, "ab") as f:
        f.write(b'{"k":"e","row":[99')                            # the process died in the append
    note(cp, trial)
    assert EventLogShipper(cp.store.path, path.parent).ship() in (0, 1)
    with cp.store.read() as u:
        seqs = [x["row"][0] for x in map(json.loads, open(path)) if x["k"] == "e"]
        assert seqs == list(range(1, u.events.last_seq() + 1))
    # a live store cut back to an older state (its first events are the same): refused and reported, the copy is untouched
    c = sqlite3.connect(cp.store.path, isolation_level=None)
    c.execute("DROP TRIGGER events_no_delete")
    c.execute("DELETE FROM events WHERE seq > 1")
    c.close()
    before = path.read_bytes()
    with pytest.raises(Conflict, match="cut, rewritten or replaced"):
        cp.store.shipper.ship()
    assert path.read_bytes() == before
    assert any("event-log shipping failed" in p for p in cp.data_protection.backups.shipper.problem.splitlines())


def test_a_shipped_log_of_another_store_or_with_a_gap_is_never_replayed(tmp_path):
    from asmh.core.api import TransitionEngine
    paths = []
    for n in ("a", "b"):
        s = SqliteStateStore(tmp_path / f"{n}.db")
        eng = TransitionEngine(s, guards={}, effects={})
        for i in range(3):
            eng.put_record("note", new_id("art"), {"i": i}, project_id=new_id("prj"), actor=SVC, idempotency_key=f"{i}")
        ship = EventLogShipper(tmp_path / f"{n}.db", tmp_path / "ship")
        ship.ship()
        s.close()
        paths.append(ship.path)
    assert paths[0] != paths[1] and paths[0].stem == store_id(tmp_path / "a.db")
    with pytest.raises(ValidationError, match="does not continue"):
        replay_shipped(tmp_path / "a.db", _without(paths[1], None))
    SqliteStateStore(tmp_path / "empty.db").close()
    with pytest.raises(ValidationError, match="does not continue"):
        replay_shipped(tmp_path / "empty.db", _without(paths[0], 2))
    assert store_id(tmp_path / "empty.db") is None                  # nothing half-applied


def _without(path, seq):
    out = path.with_suffix(".cut")
    out.write_text("".join(x for x in open(path) if not (json.loads(x)["k"] == "e" and json.loads(x)["row"][0] == seq))
                   + ("" if seq else json.dumps({"k": "e", "row": [4] + ["x"] * 17}) + "\n"))
    return out


# --------------------------------------------------------------------------------------------------- the honest RPO
def test_the_drill_reports_the_worst_lag_since_the_last_drill_not_the_age_of_its_own_backup(world, monkeypatch):
    _dep, cp, trial = world
    b, ship = cp.data_protection.backups, cp.store.shipper
    b.backup()
    first = b.drill()
    assert first["verdict"] == "PASS" and first["events_lost"] == 0 and first["rpo_s"] < 60 and first["separate_volume"] is False
    real = ship._ship
    monkeypatch.setattr(ship, "_ship", lambda since: (_ for _ in ()).throw(OSError("the backup volume is full")))
    note(cp, trial)
    end = time.monotonic() + 10
    while ship.problem is None and time.monotonic() < end:
        time.sleep(0.02)
    assert any("the backup volume is full" in p for p in cp.data_protection_problems())
    monkeypatch.setattr(ship, "_ship", real)
    ship._dirty_since = time.monotonic() - 300.0                   # five minutes without a second copy
    ship.ship()
    b.backup()                                                     # a fresh backup does not hide it
    with pytest.raises(DrillFailed):
        b.drill()
    bad = _records(cp, "restore_drill")
    assert sorted(r["verdict"] for r in bad) == ["FAIL", "PASS"] and max(r["rpo_s"] for r in bad) >= 300
    assert b.drill()["rpo_s"] < 60                                 # each drill measures its own period


# --------------------------------------------------------------------------------------------------- the trial's plane
def test_the_paid_drivers_plane_runs_the_operations_jobs_with_the_trials_own(world, tmp_path, lifecycle_signer):  # noqa: F811
    """What tests/dev/kvm_real_model_trial.py calls once: its conductor takes cp.maintenance(trial) and had no data-protection job."""
    from types import SimpleNamespace
    dep, cp, trial = world
    assert not set(D.DATA_PROTECTION_JOBS) & {j.split(".")[-1] for j in cp.maintenance(trial).jobs}
    evidence = tmp_path / "enc" / "run-state" / "abc123" / "evidence"
    evidence.mkdir(parents=True)
    c = sqlite3.connect(evidence / f"{trial}.sqlite")
    c.execute("CREATE TABLE evidence (seq INTEGER PRIMARY KEY, x TEXT)")
    c.execute("INSERT INTO evidence VALUES (1, 'x')")
    c.commit()
    c.close()
    assert D.run_operations_with_trial(cp, evidence_root=evidence) is True
    jobs = cp.maintenance(trial)
    assert {f"operations.{j}" for j in D.DATA_PROTECTION_JOBS} <= set(jobs.jobs) and "lease_reap" in jobs.jobs
    ran = jobs.run_due()
    assert all(ran[f"operations.{j}"] == "RAN" for j in D.DATA_PROTECTION_JOBS), ran
    (b,), (d,) = _records(cp, "backup"), _records(cp, "restore_drill")
    assert b["files"]["trial-evidence"] == 1 and d["verdict"] == "PASS"
    assert D.trial_maintenance(cp, trial).jobs.keys() == jobs.jobs.keys()          # the qualified runner's path is not doubled
    assert D.run_operations_with_trial(SimpleNamespace(data_protection=None)) is False


# --------------------------------------------------------------------------------------------------- the standing command
def test_the_standing_command_maintains_idle_trials_and_reports_what_is_wrong(world, lifecycle_signer, monkeypatch):  # noqa: F811
    dep, cp, trial = world
    states = dep.enc / "run-state"
    kept = states / "abc123"
    kept.mkdir(parents=True)
    signed_evidence_and_artifact(cp, trial, lifecycle_signer)
    cp.store.shipper = None                                        # the process died: its last commits are not shipped
    note(cp, trial)
    cp.store.close()
    shutil.move(dep.enc / "state" / "state.db", kept / "trial.db")
    kw = dict(states=states, checkout=ROOT, encryption_status=dep.status)
    r = O.run(dep.config, **kw)
    assert r["status"] == "OK" and r["problems"] == [] and r["trials"] == ["trial-abc123"], r
    assert set(r["ran"]) == set(D.DATA_PROTECTION_JOBS) and r["shipped"]["trial-abc123"] >= 1
    assert "one volume" in r["shipped"]["warning"]                 # the backups do not survive the loss of the volume: said every time
    assert r["last_drill"]["verdict"] == "PASS" and "trial-abc123" in r["last_backup"]["stores"]
    assert O.run(dep.config, **kw)["ran"] == {}                    # nothing is due
    out = O.restore(dep.enc / "restored", dep.config)
    assert out["status"] == "RESTORED" and out["states"]["trial-abc123"]["events"] > 0, out
    assert [b["backup"] for b in O.backups(dep.doc)] == [r["last_backup"]["dir"]]
    # a trial that vanished is said once, and an unshippable log is a problem of the round, not an exception
    os.rename(kept, states / "zzz")
    r = O.run(dep.config, **kw)
    assert r["status"] == "PROBLEMS" and any("no longer under the trial states: trial-abc123" in p for p in r["problems"])
    (Path(dep.doc["data_root"]) / ".maintenance.lock").touch()
    import fcntl
    with open(Path(dep.doc["data_root"]) / ".maintenance.lock") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        assert O.run(dep.config, **kw)["status"] == "BUSY"


def test_a_deletion_that_falls_due_without_a_signing_service_fails_by_name(world):
    from tests.dev.test_integration_flow import Clock
    dep, cp, _trial = world
    rid = cp.data_protection.store.write(dep.ops, "PROMPT_TRACE", b"synthetic")
    cp.store.close()
    later = Clock()
    later.advance(days=400)
    r = O.run(dep.config, states=dep.enc / "none", checkout=ROOT, encryption_status=dep.status, clock=later)
    assert r["status"] == "PROBLEMS" and any(p.startswith("data_lifecycle: PolicyDenied: OWNER: no signing service") for p in r["problems"])
    assert cp.data_protection.store.pending_deletions() and cp.data_protection.store.proofs() == [] and rid


def test_the_command_refuses_without_the_owners_file_and_restores_only_into_a_new_directory(world, capsys, monkeypatch):
    dep, cp, _trial = world
    monkeypatch.delenv(D.DATA_PROTECTION_ENV, raising=False)
    assert O.main(["run"]) == 1 and "OWNER: no data-protection deployment file" in capsys.readouterr().out
    cp.data_protection.backups.backup()
    cp.store.close()
    (dep.enc / "used").mkdir()
    (dep.enc / "used" / "x").write_text("x")
    assert O.main(["--config", str(dep.config), "restore", "--to", str(dep.enc / "used")]) == 1
    assert "clean (empty) directory" in capsys.readouterr().out
    assert O.main(["--config", str(dep.config), "restore", "--to", str(dep.enc / "new"), "--backup", "backup-none"]) == 1
    assert O.main(["--config", str(dep.config), "list"]) == 0
    capsys.readouterr()
    assert O.main(["--config", str(dep.config), "restore", "--to", str(dep.enc / "new")]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "RESTORED" and thaw({}) == {}
