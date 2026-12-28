"""DEC28-05 (NFR-PR-02, NFR-PR-03; owner choice G; CR-0086 clauses 7, 10, 13, 14; CR-0087 clause 6): no proof of a deletion while a backup away from
the computer may still hold the key, and nothing that was deleted, shredded, revoked or is past its period comes back from an older backup.
That use renews no period is in test_sec01_content_expiry.py and test_vub_data_protection.py. Synthetic keys and content only.

Probes: ABSENT (no key record left, no words of the owner), EMPTY (no backup away), OLDER COPY (key records older than the backup, a KMS file from
before it), ALTERED (a key that came back between the end and the proof), ALTERNATE PATH (the KMS file, the custodian's copies, the services' part)."""
from __future__ import annotations

import json
import shutil
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, SqliteStateStore, ValidationError, new_id
from asmh.evals import current_deletions as CD
from asmh.evals import key_recovery as KR
from asmh.evals import service_backup as SB
from asmh.evals import standing_maintenance as SM
from asmh.security.api import Kms, KmsCustody, ProjectCipher
from tests.dev import zone_services as Z
from tests.dev.key_recovery_fixture import SAID, sign
from tests.dev.test_at_production_root import ROOT, _project, lifecycle_signer, lived_in  # noqa: F401
from tests.dev.test_controller_retention import Session
from tests.dev.test_cp20_trial_identity import runner_key_file  # noqa: F401
from tests.dev.test_cp23_fix_data import key_authorization
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_sec01_content_expiry import NOW, TEXT, TRACE, _states, hold, w  # noqa: F401
from tests.dev.test_sec09_key_recovery import PASS, with_evidence
from tests.dev.test_service_backup import KEY, OPEN, OPS, _away as _services_away, _lose, _mine, host  # noqa: F401

DELETED = CD.Records(source="test")


@pytest.fixture
def d(w, monkeypatch, tmp_path, lifecycle_signer):  # noqa: F811
    """The plane at work, the owner's drive and copy of the keys; the machine's time is the plane's."""
    with_evidence(w.cp, w.trial, lifecycle_signer)
    w.b.backup()
    w.dp.custody.export(w.dp.kms)
    w.copy, w.drive = w.dep.etc / "recovery.json", tmp_path / "drive"
    w.drive.mkdir()
    w.kw = {"checkout": ROOT, "encryption_status": w.dep.status}
    KR.make_copy(w.dep.config, w.copy, PASS, **w.kw)
    monkeypatch.setattr(CD, "now", w.cp.clock.ts)
    return w


def _away(d):
    return Path(KR.make_away_backup(d.dep.config, d.drive, now=d.cp.clock.dt, **d.kw)["written"])


def _day(d, days):
    d.cp.clock.advance(days=days)
    return d.jobs.run_due()["data_lifecycle"]


def _signed(d, older):
    """The owner tried the newest backup and signs, with `older` for the ones before it; the plane reads it as at its start."""
    (newest,) = d.drive.glob("*.bin")
    KR.demonstrate(d.dep.config, d.copy, PASS, newest, now=d.cp.clock.dt, **d.kw)
    ops, target = KR.attestation_target(d.dep.etc / KR.DEMONSTRATION_FILE, {**SAID, "older_backups": older})
    sign(d.dep.config, ops, target, at=d.cp.clock.dt() + timedelta(seconds=1))
    from tests.dev.test_approvals import owner_trust
    return KR.older_backups_destroyed(d.dep.config, d.dep.doc, d.dp.kms, trust_of=owner_trust, now=d.cp.clock.dt() + timedelta(minutes=1))


def _proofs(d):
    return {p["proof"]["proof_id"] for p in d.dp.store.proofs()}


def _keys(d):
    return d.dep.key.read_bytes(), d.dep.wrapping_key.read_bytes()


# ------------------------------------------------------------------------------------------------ the proof waits
def test_no_deletion_is_called_proved_while_a_backup_away_may_hold_its_key(d):
    old = _away(d)
    assert set(d.dp.kms.away_copies()) == {old.name}
    assert _day(d, 100) == "RAN"
    assert _states(d)[(d.trial, TRACE)] == "KEY_DESTROYED_HERE" and d.dp.kms.scope_copies(d.trial, TRACE) == [] and _proofs(d) == set()
    (rec,) = [r for r in d.cp._security_rows("content_expiry", "x") if r["status"] == "KEY_DESTROYED_HERE"]
    assert rec["may_still_hold_the_key"] == [old.name] and not any("proof" in k for k in rec)
    (said,) = [p for p in d.cp.data_protection_problems() if p.startswith("OWNER")]                 # older than it may be: only the owner can end that
    assert old.name in said and "older_backups=destroyed" in said
    n = len(d.cp._security_rows("content_expiry", "x"))
    assert _day(d, 1) == "RAN" and len(d.cp._security_rows("content_expiry", "x")) == n                 # looked again, nothing new to record
    new = _away(d)                                                                                     # `old` is gone from this drive; a copy may exist
    assert not old.exists() and _day(d, 1) == "RAN" and _proofs(d) == set()
    assert _signed(d, KR.SOME_KEPT) == [] and _day(d, 1) == "RAN" and _proofs(d) == set()
    assert _signed(d, KR.DESTROYED) == [old.name]
    assert _day(d, 1) == "RAN" and _states(d)[(d.trial, TRACE)] == "DONE" and len(_proofs(d)) == 1    # `new` was begun after the end: not waited for
    assert d.dp.kms.away_copies()[new.name][1] is None and d.cp.data_protection_problems() == [] and d.dp.store.proofs_withheld() == {}


def test_a_waiting_proof_is_said_and_is_no_failure_while_the_backup_counts(d):
    d.cp.clock.advance(days=88)
    away = _away(d)
    assert _day(d, 3) == "RAN" and _states(d)[(d.trial, TRACE)] == "KEY_DESTROYED_HERE"
    assert d.cp.data_protection_problems() == [] and away.name in SM._proofs_waiting(d.cp)["proofs_waiting"]
    assert list(d.cp.data_protection_status()["proofs_waiting"].values()) == [[away.name]]


def test_a_key_that_came_back_before_the_proof_is_destroyed_again(d):
    _away(d)
    older = d.dp.kms.export_state()
    assert _day(d, 100) == "RAN" and _states(d)[(d.trial, TRACE)] == "KEY_DESTROYED_HERE"
    record = f"scope:{d.trial}:{TRACE}"
    (row,) = [r for r in older["dek"] if r[0] == record]
    d.dp.kms._c.execute("INSERT INTO dek VALUES (?, ?, ?)", (row[0], row[1], bytes.fromhex(row[2])))
    d.dp.kms.away_copies_gone(d.dp.kms.away_copies(), "destroyed")
    assert any("is back in the KMS" in p for p in d.cp.data_protection_problems())
    assert _day(d, 1) == "RAN" and d.dp.kms.scope_copies(d.trial, TRACE) == [] and _states(d)[(d.trial, TRACE)] == "DONE"


def test_a_deleted_record_and_a_shredded_project_wait_too(d):
    record = d.dp.store.write(d.trial, "TEST_DATA", b"synthetic")
    gone = new_id("prj")
    _project(d.cp, gone)
    away = _away(d)
    out = d.dp.store.delete(d.trial, [record], reason="erasure", signer=d.dp.lifecycle.signer)
    assert out["proof"] is None and out["withheld"] == [away.name] and d.dp.kms.copies(record) == []
    shred = d.cp.shred_project(gone, reason="erasure", authorization=key_authorization(d, "shred", gone))
    assert shred["status"] == "SHRED_PENDING" and shred["proof_withheld"] == [away.name] and d.dp.kms.project_status(gone) == "SHREDDED"
    assert _day(d, 1) == "RAN" and _proofs(d) == set() and d.cp.data_protection_problems() == []
    d.dp.kms.away_copies_gone([away.name], "destroyed")
    assert _day(d, 1) == "RAN" and len(_proofs(d)) == 2 and d.cp._recorded_shred_status(gone) == "SHREDDED"


def test_an_older_kms_file_forgets_no_backup(d, tmp_path):
    d.dp.kms.backup()
    before = d.dp.kms.export_state()
    away = _away(d)
    fresh = Kms(tmp_path / "older.sqlite", master=_keys(d)[1])
    fresh.import_state({**before, "away_copy": []})
    assert fresh.away_copies() == {}
    fresh.custody = d.dp.custody                                                     # the custodian's copies carry the list
    assert set(fresh.away_copies()) == {away.name}


def test_a_backup_that_was_never_written_is_not_waited_for(d, monkeypatch):
    from asmh.evals import away_backup

    def full(*_a, **_k):
        raise OSError("no space left on device")
    monkeypatch.setattr(away_backup, "make", full)
    with pytest.raises(OSError):
        _away(d)
    assert [how for _at, how in d.dp.kms.away_copies().values()] == ["never written"]


# ------------------------------------------------------------------------------------------------ the way back
def _back(d, away, since=(), restore=()):
    to = d.dep.enc / f"back-{new_id('art')[-6:]}"
    out = KR.unpack_away(d.dep.config, d.copy, PASS, away, to, since=since, **d.kw)
    there = {**d.dep.doc, "backups_root": str(to / "backups"), "kms_custody_root": str(to / "kms")}
    name = sorted(b["backup"] for b in SM.backups_in(there) if b["files"].get("evidence"))[-1]
    got = SM.restore_in(there, name, to / "restored", keys=_keys(d), records=CD.stated(restore) or CD.Records())
    kms = Kms(to / "restored" / "data" / "kms.sqlite", master=_keys(d)[1])
    return out, got, kms, to


def _text(d, to, kms, kind, rid):
    store = SqliteStateStore(to / "restored" / "state.db", verify_on_open=False)
    store.content_cipher = ProjectCipher(kms, trust_destroyed=True)
    try:
        with store.read() as u:
            return u.projections.get(f"record:{kind}", rid).data
    finally:
        store.close()


def _in_copies(d, to):
    custody = KmsCustody(to / "kms", _keys(d)[0], master=_keys(d)[1])
    return {e[0] for _n, body in custody.bodies() for e in body["dek"]}, {e[0] for _n, body in custody.bodies() for e in body["kek"]}


def test_what_was_deleted_after_the_backup_does_not_come_back(d):
    gone, asleep = new_id("prj"), new_id("prj")
    for p in (gone, asleep):
        _project(d.cp, p)
    away = _away(d)
    _out, _got, kms, to = _back(d, away)
    assert _text(d, to, kms, "run_context", d.run)["prompt"] == TEXT                                  # the control: nothing was deleted yet
    assert _day(d, 100) == "RAN"
    d.cp.shred_project(gone, reason="erasure", authorization=key_authorization(d, "shred", gone))
    d.dp.kms.revoke_project(asleep, reason="synthetic")
    out, got, kms, to = _back(d, away)
    records, projects = _in_copies(d, to)
    assert f"scope:{d.trial}:{TRACE}" in out["left_out"] and f"scope:{d.trial}:{TRACE}" not in records and gone not in projects
    assert kms.scope_copies(d.trial, TRACE) == [] and kms.project_status(gone) == "SHREDDED" and kms.project_status(asleep) == "REVOKED"
    with pytest.raises(PolicyDenied):
        _text(d, to, kms, "run_context", d.run)
    assert _text(d, to, kms, "note", d.note)["text"] == "SYNTHETIC-NOTE" and got["content_problems"] == []
    demo = KR.demonstrate(d.dep.config, d.copy, PASS, _away(d), now=d.cp.clock.dt, **d.kw)                  # and the owner's try-out says so
    assert demo["deletions_applied"]["destroyed_keys_known"] >= 1 and demo["deletions_applied"]["projects_shredded"] == 1
    assert demo["deletions_applied"]["projects_revoked"] == 1


@pytest.mark.parametrize("left", ["nothing", "older records"])
def test_after_the_loss_of_the_key_records_only_the_owners_words_bring_something_back(d, left):
    gone = new_id("prj")
    _project(d.cp, gone)
    older = d.dp.kms.export_state()
    away = _away(d)
    for f in d.dp.custody.root.glob("*.bin"):
        f.unlink()
    d.dp.kms._c.close()
    live = Path(d.dep.doc["data_root"]) / "kms.sqlite"
    live.unlink()
    if left == "older records":
        Kms(live, master=_keys(d)[1]).import_state(older)
    to = d.dep.enc / "refused"
    with pytest.raises(PolicyDenied, match="nobody but you knows what was deleted since"):
        KR.unpack_away(d.dep.config, d.copy, PASS, away, to, **d.kw)
    assert not to.exists()
    out, got, kms, to = _back(d, away, since=[f"deleted:{gone}"])
    assert out["deleted_since_by"] == "the owner's words" and kms.project_status(gone) == "SHREDDED" and gone not in _in_copies(d, to)[1]
    assert _text(d, to, kms, "run_context", d.run)["prompt"] == TEXT and got["ended"] == []


def test_what_is_past_its_period_does_not_come_back_although_no_record_says_so(d, monkeypatch):
    """The job did not run since: nothing here knows that the period is over but the clock."""
    away = _away(d)
    d.cp.clock.advance(days=100)
    _out, got, kms, to = _back(d, away)
    assert f"{TRACE} of {d.trial}" in got["ended"]
    with pytest.raises(PolicyDenied):
        _text(d, to, kms, "run_context", d.run)
    assert _text(d, to, kms, "note", d.note)["text"] == "SYNTHETIC-NOTE" and got["content_problems"] == []
    _out, got, kms, to = _back(d, away, restore=[f"held:{d.trial}"])                                  # signed after the backup: the owner says it
    assert f"{TRACE} of {d.trial}" in got["kept_by_a_legal_hold"] and _text(d, to, kms, "run_context", d.run)["prompt"] == TEXT
    monkeypatch.undo()
    monkeypatch.setattr(CD, "clock_check", lambda: "the clock is not synchronised")
    with pytest.raises(PolicyDenied, match="nobody can say what is past its retention period"):
        _back(d, away)


@pytest.mark.parametrize("on", ["project", "class:PROMPT_TRACE", "run"])
def test_what_a_legal_hold_in_the_backup_keeps_comes_back(d, on):
    hold(d, "place", d.trial, d.run if on == "run" else on, reason="incident 7")
    d.b.backup()
    away = _away(d)
    d.cp.clock.advance(days=100)
    _out, got, kms, to = _back(d, away)
    assert f"{TRACE} of {d.trial}" in got["kept_by_a_legal_hold"] and _text(d, to, kms, "run_context", d.run)["prompt"] == TEXT


def test_a_restored_plane_goes_on_with_the_next_job(d, lifecycle_signer):  # noqa: F811
    """What the restoration left out is in no record of the restored log; the plane ends it there and takes nothing for a loss."""
    from tests.dev.test_at_production_root import compose
    away = _away(d)
    d.cp.clock.advance(days=100)
    _out, _got, kms, to = _back(d, away)
    clock = d.cp.clock
    d.cp.store.close(), kms._c.close()
    for src, dest in ((to / "restored" / "data", d.dep.doc["data_root"]), (to / "restored" / "trees" / "evidence", d.dep.doc["evidence_root"]),
                      (to / "restored" / "trees" / "artifacts", d.dep.doc["artifacts_root"]), (to / "kms", d.dep.doc["kms_custody_root"])):
        shutil.rmtree(dest, ignore_errors=True)
        shutil.copytree(src, dest)
    (to / "restored" / "state.db").replace(d.dep.enc / "state" / "state.db")
    for x in ("-wal", "-shm"):
        (d.dep.enc / "state" / f"state.db{x}").unlink(missing_ok=True)
    cp = d.dep.plane()
    cp.clock = clock
    compose(cp, d.dep.config, signer=lifecycle_signer, qualified=False, checkout=ROOT, encryption_status=d.dep.status)
    done = cp.maintenance(d.dep.ops).run_due()                                          # also the drill and the check of the state against the log
    assert set(done.values()) == {"RAN"} and "data_lifecycle" in done, done
    dp = cp.data_protection
    assert dp.kms.scope_copies(d.trial, TRACE) == [] and dp.expiry.records()[(d.trial, TRACE)]["status"] == "KEY_DESTROYED_HERE"      # `away` still exists
    assert [p for p in cp.data_protection_problems() if not p.startswith("OWNER")] == []
    cp.store.close()


@pytest.mark.parametrize("words", [["none", "deleted:prj_01ARZ3NDEKTSV4RRFFQ69G5FAV"], ["gone:prj_01ARZ3NDEKTSV4RRFFQ69G5FAV"], ["deleted:x"], [""],
                                   ["held:prj_01ARZ3NDEKTSV4RRFFQ69G5FAV", "deleted:prj_01ARZ3NDEKTSV4RRFFQ69G5FAV"]])
def test_words_that_say_nothing_clear_are_refused(words):
    with pytest.raises(ValidationError):
        CD.stated(words)


# ------------------------------------------------------------------------------------------------ what the verification controller keeps
def _scope_of(h):
    return next(s for s in _controller_scopes(h) if s.startswith("TEST_DATA"))


def _controller_scopes(h):
    with closing(sqlite3.connect(h.root / "c" / "kms" / "kms.sqlite")) as c:
        return {r.split(":", 2)[2] for (r,) in c.execute("SELECT record FROM dek") if r.startswith("scope:")}


def _put_back(h, away, records=DELETED, **kw):
    return SB.put_back(h.doc, KEY, away, project=OPS, spent_since=0.0, records=records, encryption_status=OPEN, **kw)["controller"]


def test_the_services_part_loses_what_was_deleted_before_the_service_can_open_it(host, tmp_path):  # noqa: F811
    from types import SimpleNamespace
    scope = _scope_of(host)
    away, _ = _services_away(host, tmp_path)
    ended = DELETED._replace(destroyed=frozenset({f"scope:{host.prj}:{scope}"}))
    tried = SB.try_out(host.doc, KEY, away, project=OPS, records=ended, encryption_status=OPEN)
    assert tried["controller"]["left_out"]["ended"] == [f"{scope} of {host.prj}"] and tried["controller"]["protected_tests"] == 0
    _lose(host, "c")
    assert _put_back(host, away, ended)["left_out"]["ended"] == [f"{scope} of {host.prj}"]
    assert scope not in _controller_scopes(host) and not (host.root / "c" / "restored.tmp").exists()
    _mine(host, "c", "k")
    c = Z.start_controller(host.path, executor=SimpleNamespace(identity=dict))
    try:
        assert Session(c, host.prj).store._tests == {} and [r["run"] for r in c.details.read(host.prj)] == ["vrun_1"]     # its ledger says why
        assert [e["kind"] for e in c.entries(host.prj) if e.get("scope") == scope] == ["RETENTION_INTENT", "RETENTION"]
    finally:
        c.close()


def test_the_services_part_of_a_shredded_or_revoked_project_stays_closed(host, tmp_path):  # noqa: F811
    away, _ = _services_away(host, tmp_path)
    for records, said in ((DELETED._replace(shredded=frozenset({host.prj})), "projects_shredded"), (DELETED._replace(revoked=frozenset({host.prj})), "projects_revoked")):
        _lose(host, "c")
        assert _put_back(host, away, records)["left_out"][said] == 1
        assert (_controller_scopes(host) == set()) is (said == "projects_shredded")
        status = Kms.records_in(host.root / "c" / "kms" / "kms.sqlite")["project_key"]
        assert [(p, s) for p, s, *_ in status] == [(host.prj, "SHREDDED" if said == "projects_shredded" else "REVOKED")]


def test_what_is_past_its_period_in_the_services_part_needs_the_owners_word(host, tmp_path, monkeypatch):  # noqa: F811
    scope = _scope_of(host)
    with closing(sqlite3.connect(host.root / "c" / "kms" / "kms.sqlite", isolation_level=None)) as c:
        c.execute("UPDATE undated SET since=?", (NOW.timestamp(),))                # no container has a synchronised clock: it was written undated
    away, _ = _services_away(host, tmp_path)
    monkeypatch.setattr(CD, "now", lambda: (datetime.now(timezone.utc) + timedelta(days=400)).timestamp())
    _lose(host, "c")
    with pytest.raises(PolicyDenied, match=f"--since-backup expired:{host.prj}"):
        _put_back(host, away)
    assert (host.root / "c" / SB.S.RESTORING).exists() and not (host.root / "c" / "stores").exists()     # the service does not start on it
    assert _put_back(host, away, DELETED._replace(held=frozenset({host.prj})))["left_out"]["ended"] == [] and scope in _controller_scopes(host)
    _lose(host, "c")
    assert f"{scope} of {host.prj}" in _put_back(host, away, DELETED._replace(expired=frozenset({host.prj})))["left_out"]["ended"]
    assert scope not in _controller_scopes(host)


def test_the_records_of_this_computer_reach_the_services_part(d):
    """What `restore-services` passes on, read as the runner's user; and the owner's words where there is no record."""
    away = _away(d)
    assert _day(d, 100) == "RAN"
    d.cp.store.close()                                      # its thread ships events: a process forked at that moment would wait for a lock for ever
    keys = dict(zip(KR.KEY_FILES, _keys(d)))
    assert f"scope:{d.trial}:{TRACE}" in KR._records(d.dep.config, d.dep.doc, keys, away, ()).destroyed
    json.dumps(KR._records(d.dep.config, d.dep.doc, keys, away, [f"held:{d.trial}"]).plain())
    d.dp.kms._c.execute("DELETE FROM away_copy")
    for f in d.dp.custody.root.glob("*.bin"):
        f.unlink()
    with pytest.raises(PolicyDenied, match="--since-backup"):
        KR._records(d.dep.config, d.dep.doc, keys, away, ())
    assert KR._records(d.dep.config, d.dep.doc, keys, away, ["none"]).destroyed == frozenset()
