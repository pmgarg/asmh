"""SEC-01 (NFR-PR-02, NFR-PR-03; owner decision 27 December 2026): content past its retention period is deleted from every store and
backup by destroying the key of its scope, legal holds keep it, and a signed proof is written only when no copy of the key is
left. Synthetic data on a composed plane.

What the checks trust: the plane's hash-chained log alone says that something was deleted; the custodian's copies are sealed under the
custodian's key; the KMS file and the store files may be written by whoever writes the data volume. Probed: ABSENT (a key that is
missing without a recorded deletion, a custodian volume without copies), EMPTY and unreadable copies, OLDER COPY (a backup from
before the deletion, an older KMS file), ALTERED WITH ITS OWN METADATA (the scope in a sealed header, a tombstone in the
KMS file), ALTERNATE PATH (direct reads, lists, history, rebuild, the operator's restore, the drill)."""
from __future__ import annotations

import base64
import json
import shutil
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from asmh.core.api import NotFound, PolicyDenied, SqliteStateStore, new_id, rebuild, thaw
from asmh.security.api import (Kms, KeyUnavailable, KmsCustody, ProjectCipher, RetentionIncomplete, SealRefused, SignerKeyRegister,
                               content_items, verify_envelope)
from tests.dev.test_at_production_root import lifecycle_signer, lived_in  # noqa: F401
from tests.dev.test_cp23_fix_data import _install_owner_authorizer, hold
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_integration_flow import SVC

NOW = datetime.now(timezone.utc)
TRACE = f"PROMPT_TRACE/d{NOW:%Y-%m-%d}"                        # the traces of the day the tests begin on
TEXT = "SYNTHETIC-PROMPT approve expense 42"


@pytest.fixture
def w(lived_in):  # noqa: F811
    """The lived-in plane, whose trial also has a prompt trace in its state, one as an artifact, and a note of another class."""
    w = lived_in
    w.cp.clock.at = NOW
    w.cp.store._clock = w.cp.clock.dt                              # the events are stamped by the plane's clock
    w.p = SimpleNamespace(cp=w.cp, store=w.cp.store)
    _install_owner_authorizer(w)
    w.run = _put(w, "run_context", {"prompt": TEXT})
    w.note = _put(w, "note", {"text": "SYNTHETIC-NOTE"})
    w.shot = w.dp.artifact_store(w.trial).put(TEXT.encode(), data_class="PROMPT_TRACE")
    w.day = w.dp.cipher.day_scope("PROMPT_TRACE", w.trial)
    w.jobs = w.cp.maintenance(w.dep.ops)
    assert w.jobs.run_due()["data_lifecycle"] == "RAN" and _records(w) == []
    (w.old,) = [thaw(p.data) for p in _list(w, "record:backup")]            # a full backup from before every deletion
    return w


def _put(w, kind, data):
    rid = new_id("art")
    w.cp.engine.put_record(kind, rid, {"project_id": w.trial, **data}, project_id=w.trial, actor=SVC, idempotency_key=rid)
    return rid


def _list(w, kind):
    with w.cp.store.read() as u:
        return u.projections.list(kind)


def _get(w, kind, rid):
    with w.cp.store.read() as u:
        return u.projections.get(f"record:{kind}", rid)


def _records(w):
    return [r for r in w.cp._security_rows("content_expiry", "x")]


def _states(w):
    return {k: r["status"] for k, r in w.dp.expiry.records().items()}


def _run(w):
    """The daily job as the plane runs it."""
    w.jobs.run_due()                                                   # nothing else is due when it is asked directly below
    w.cp.clock.advance(days=1)
    return w.jobs.run_due()["data_lifecycle"]


def _open_of_backup(w, name, tmp, project, kind, rid):
    """What a copy of the backup `name` gives for one record with the best keys the custodian has: the operator's own way."""
    from asmh.security.api import restore_backup
    shutil.rmtree(tmp, ignore_errors=True)
    custody = KmsCustody(w.root("kms_custody_root"), w.dep.key.read_bytes(), clock=w.cp.clock.ts, master=w.dep.wrapping_key.read_bytes())
    opener = lambda clean, m: ProjectCipher(custody.restore(custody.holding([project]), clean / "kms.sqlite"), trust_destroyed=True)  # noqa: E731
    restore_backup(w.root("backups_root") / name, tmp, cipher=opener)
    store = SqliteStateStore(tmp / "state.db", verify_on_open=False)
    store.content_cipher = ProjectCipher(custody.restore(custody.holding([project]), tmp / "again.sqlite"), trust_destroyed=True)
    try:
        with store.read() as u:
            return u.projections.get(f"record:{kind}", rid).data
    finally:
        store.close()


# ------------------------------------------------------------------------------------------------ the deletion
def test_an_expired_class_is_gone_from_the_stores_and_from_an_older_backup_with_a_signed_proof(w, tmp_path, lifecycle_signer):  # noqa: F811
    assert _open_of_backup(w, w.old["dir"], tmp_path / "r1", w.trial, "run_context", w.run)["prompt"] == TEXT      # the control
    w.cp.clock.advance(days=100)
    assert w.jobs.run_due()["data_lifecycle"] == "RAN"
    assert {k for k, s in _states(w).items() if s == "DONE"} == {(w.trial, TRACE)} and w.day == TRACE
    # the stores: a direct read says what happened, a list leaves it out, the other classes are as they were
    with pytest.raises(KeyUnavailable, match="deleted at the end of its retention period") as e:
        _get(w, "run_context", w.run)
    assert e.value.key_status == "EXPIRED" and _list(w, "record:run_context") == []
    assert _get(w, "note", w.note).data["text"] == "SYNTHETIC-NOTE"
    with pytest.raises(PolicyDenied, match="deleted at the end of its retention period"):
        w.cp.store.entity_history("record:run_context", w.run)
    artifacts = w.dp.artifact_store(w.trial)
    with pytest.raises(NotFound, match="deleted at the end of its retention period"):
        artifacts.get(w.shot)
    assert artifacts.get(w.artifact) == b"artifact body" and artifacts.data_class(w.shot) == "PROMPT_TRACE"      # its metadata stays
    # the log still verifies, and the state rebuilt from it is the state
    with w.cp.store.read() as u:
        before = u.projections.digest()
    assert w.cp.store.verify_chain().ok and rebuild(w.cp.store) == before
    # the proof: signed by the lifecycle manager, bound in the log, and it names what was deleted
    rec = next(r for r in _records(w) if r["scope"] == TRACE and r["status"] == "DONE")
    env = next(p["envelope"] for p in w.dp.store.proofs() if p["proof"]["proof_id"] == rec["proof_id"])
    keys = SignerKeyRegister.from_records(lifecycle_signer.public_keys())
    ver = verify_envelope(env, keys.keys())
    said = json.loads(ver.payload)["predicate"]["records"][0]
    assert {keys.identity(k) for k in ver.keyids} == {"asmh-lifecycle-manager"}
    assert said["outcome"] == "CONTENT_CRYPTO_SHREDDED" and said["records_by_store"] == {"artifacts": 1, "state": 1} and said["keys_left"]["kms"] == 0
    # the backups: the older one still holds the ciphertext, and nothing opens it any more
    assert w.dp.kms.scope_copies(w.trial, TRACE) == []
    with pytest.raises(KeyUnavailable, match="deleted at the end of its retention period"):
        _open_of_backup(w, w.old["dir"], tmp_path / "r2", w.trial, "run_context", w.run)
    assert _open_of_backup(w, w.old["dir"], tmp_path / "r3", w.trial, "note", w.note)["text"] == "SYNTHETIC-NOTE"
    assert w.b.drill()["verdict"] == "PASS" and w.b.backup().get("lost") is None        # a recorded deletion is no loss
    assert w.b.drill()["verdict"] == "PASS" and w.cp.data_protection_problems() == []
    n = len(_records(w))
    assert _run(w) == "RAN" and len(_records(w)) == n                                     # done once


def test_a_trace_ends_with_its_period_while_the_project_is_in_use(w, tmp_path):
    """V-UB-01: a project written to every 60 days kept every prompt trace for good, and nothing said so."""
    seen, old = {}, shutil.copytree(w.root("backups_root") / w.old["dir"], tmp_path / "old")         # a copy nobody told the plane of
    for i in range(1, 12):
        w.cp.clock.advance(days=60)
        seen[i] = _put(w, "run_context", {"prompt": f"prompt {i}"}), w.dp.artifact_store(w.trial).put(f"trace {i}".encode(), data_class="PROMPT_TRACE")
        memory = _put(w, "note", {"text": f"lesson {i}"})
        assert w.jobs.run_due()["data_lifecycle"] == "RAN" and w.cp.overdue_records() == []
        for j, (rid, digest) in seen.items():                # the period is 90 days: this one and the one before are left
            if j >= i - 1:
                assert _get(w, "run_context", rid).data["prompt"] == f"prompt {j}" and w.dp.artifact_store(w.trial).get(digest)
            else:
                with pytest.raises(KeyUnavailable, match="deleted at the end of its retention period"):
                    _get(w, "run_context", rid)
                assert not w.dp.artifact_store(w.trial).exists(digest)
    assert _get(w, "note", w.note).data["text"] == "SYNTHETIC-NOTE"                                 # memory: 730 days
    w.cp.clock.advance(days=71)                                                                      # 731 after it was written
    assert w.jobs.run_due()["data_lifecycle"] == "RAN" and _get(w, "note", memory).data["text"] == "lesson 11"
    with pytest.raises(KeyUnavailable):
        _get(w, "note", w.note)
    with w.cp.store.read() as u:
        before = u.projections.digest()
    assert w.cp.store.verify_chain().ok and rebuild(w.cp.store) == before
    assert w.b.backup() and w.b.drill()["verdict"] == "PASS" and w.cp.data_protection_problems() == []
    with pytest.raises(KeyUnavailable):
        _open_of_backup(w, old, tmp_path / "r", w.trial, "run_context", w.run)


def test_a_period_is_never_exceeded(w):
    """V-UB-08: content of a 90 day class was destroyed up to two days late. Now: before any of it is 90 days old, with the job daily."""
    for day in range(1, 90):
        w.cp.clock.at = NOW.replace(hour=0, minute=0, second=1) + timedelta(days=day)
        due = (w.trial, TRACE) in w.dp.expiry.due()
        assert due == (day >= 89), day
    assert _get(w, "run_context", w.run).data["prompt"] == TEXT and w.cp.overdue_records() == []
    w.dp.expiry.run()                                          # the first run of day 89, or any other time of that day
    assert _states(w) == {(w.trial, TRACE): "DONE"}


@pytest.mark.parametrize("tag", ["SPEC", "EVIDENCE_AUDIT", "PROMPT_TRACE"])
def test_a_project_at_work_does_not_make_an_older_period_longer(w, tag):
    """DEC28-05: whatever the class, what was written on a day ends with the period of that day, however much is written later."""
    first = _put(w, "early_note", {"text": "of the first day", "data_class": tag})
    period = w.dp.store._days(w.trial, tag)
    day = f"{tag}/d{NOW:%Y-%m-%d}"
    for _ in range(3):
        w.cp.clock.advance(days=(period - 10) // 3)
        _put(w, "note", {"text": "at work"})
        assert w.jobs.run_due()["data_lifecycle"] == "RAN" and _get(w, "early_note", first).data["text"] == "of the first day"
    if tag != "PROMPT_TRACE":
        assert (w.trial, day) in {(p, s) for p, s, _at in w.dp.expiry.ends_soon()}        # said while a legal hold can still be signed
    w.cp.clock.advance(days=12)
    late = _put(w, "early_note", {"text": "of the last day", "data_class": tag})
    assert w.jobs.run_due()["data_lifecycle"] == "RAN" and _states(w)[(w.trial, day)] == "DONE"
    with pytest.raises(KeyUnavailable):
        _get(w, "early_note", first)
    assert _get(w, "early_note", late).data["text"] == "of the last day" and w.cp.data_protection_problems() == [] and w.cp.overdue_records() == []


@pytest.mark.parametrize("kind", ["run_context", "run_context_strategy", "run_result", "run_trajectory", "arm_session_history", "loop_warning",
                                  "memory_entry"])
def test_every_record_with_what_a_model_saw_or_said_is_sealed_by_its_day(w, kind):
    rid = _put(w, kind, {"text": "x"})
    with closing(sqlite3.connect(w.cp.store.path)) as c:
        (text,) = c.execute("SELECT data FROM projections WHERE entity_id=?", (rid,)).fetchone()
    assert w.dp.cipher.scope_of(json.loads(text)["sealed"]).endswith(f"/d{NOW:%Y-%m-%d}")


def test_state_sealed_without_a_day_ends_once_its_period_counted_from_the_first_look(w, monkeypatch):
    """From before DEC28-05: nobody noted the day. The use of the project does not begin the period again."""
    monkeypatch.setattr(w.dp.cipher, "state_scope", lambda project, tag: f"{tag}/state-1")
    old = _put(w, "run_context", {"prompt": "older"})
    monkeypatch.undo()
    assert _run(w) == "RAN"
    for _ in range(2):
        w.cp.clock.advance(days=44)
        _put(w, "note", {"text": "at work"})
        assert w.jobs.run_due()["data_lifecycle"] == "RAN" and _get(w, "run_context", old).data["prompt"] == "older"
    w.cp.clock.advance(days=2)
    assert w.jobs.run_due()["data_lifecycle"] == "RAN" and _states(w)[(w.trial, "PROMPT_TRACE/state-1")] == "DONE"


def test_an_artifact_written_again_is_kept_from_then_on(w):
    w.cp.clock.advance(days=80)
    _put(w, "note", {"text": "still at work"})
    assert w.dp.artifact_store(w.trial).put(TEXT.encode(), data_class="PROMPT_TRACE") == w.shot           # written again today
    w.cp.clock.advance(days=20)
    assert w.jobs.run_due()["data_lifecycle"] == "RAN"
    assert {s for (_p, s) in _states(w)} == {w.day} and w.dp.artifact_store(w.trial).get(w.shot) == TEXT.encode()
    for _ in range(4):
        w.cp.clock.advance(days=20)
        assert w.jobs.run_due()["data_lifecycle"] == "RAN"
    assert not w.dp.artifact_store(w.trial).exists(w.shot)


def test_the_holds_and_the_proofs_outlive_every_period(w):
    hold(w, "place", w.trial, w.note, reason="incident 7")
    w.cp.clock.advance(days=365 * 11)
    assert w.jobs.run_due()["data_lifecycle"] == "RAN" and w.cp.overdue_records() == []
    assert {p for p, _s in _states(w)} == {w.trial} and w.cp.legal_holds(w.trial)[0]["scope"] == w.note
    assert _get(w, "note", w.note).data["text"] == "SYNTHETIC-NOTE"
    assert _states(w)[(w.trial, "SPEC/d2026-12-12")] == "DONE"                                    # its state, of the day it began
    assert w.cp.data_protection_problems() == []


def test_a_project_that_goes_on_writes_under_a_new_key(w):
    w.cp.clock.advance(days=100)
    assert _run(w) == "RAN"
    new = _put(w, "run_context", {"prompt": "after the pause"})
    assert _get(w, "run_context", new).data["prompt"] == "after the pause"
    assert w.dp.cipher.day_scope("PROMPT_TRACE", w.trial) in w.dp.kms.scopes(w.trial) and TRACE not in w.dp.kms.scopes(w.trial)
    assert w.cp.data_protection_problems() == [] and w.b.backup() and w.b.drill()["verdict"] == "PASS"


def test_a_stored_answer_and_an_effect_of_an_expired_class_are_gone_and_never_performed_again(w):
    with w.cp.store.transaction() as u:
        u.idempotency.put("b2:synthetic", "k1", "sha256:" + "0" * 64, {"answer": TEXT}, project_id=w.trial)
        ev = next(e for e in u.events.since(0, project_id=w.trial) if e.subject_id == w.run)
        u.outbox.add(ev.id, "synthetic", {"text": TEXT})
    w.cp.clock.advance(days=100)
    assert _run(w) == "RAN"
    with w.cp.store.read() as u:
        with pytest.raises(KeyUnavailable):
            u.idempotency.get("b2:synthetic", "k1")
        assert all(i.effect != "synthetic" for i in u.outbox.items()) and all(
            i.effect != "synthetic" for i in u.outbox.due(w.cp.clock.ts() + 1e9))
    with closing(sqlite3.connect(w.cp.store.path)) as c:                              # header only: the ciphertext is deleted too
        (text,) = c.execute("SELECT args FROM outbox WHERE effect='synthetic'").fetchone()
    blob = base64.b64decode(json.loads(text)["sealed"]["blob"])
    assert ProjectCipher.header(blob)["_end"] == len(blob)


def test_protected_tests_out_of_use_expire_and_their_audit_stays(w, tmp_path):
    from tests.dev.test_at_production_root import _project
    from tests.dev.test_protected_store_persistent import PROJECT, populated
    root = tmp_path / "protected"
    _project(w.cp, PROJECT)
    populated(root, cipher=w.dp.cipher)
    w.cp.protected_root = root
    path = root / f"{PROJECT}.protected-tests.sqlite"
    assert {x.scope for x in content_items({"protected tests": root}, operations_project=w.dep.ops)} == {f"TEST_DATA/d{NOW:%Y-%m-%d}"}
    w.cp.clock.advance(days=370)
    assert _run(w) == "RAN" and not list(root.glob("*.expired-tests.*"))
    with closing(sqlite3.connect(path)) as c:
        assert all(ProjectCipher.header(v)["_end"] == len(v) for row in c.execute("SELECT record, body, authored_by FROM tests") for v in row if v is not None)
        assert c.execute("SELECT COUNT(*) FROM access_log").fetchone()[0] > 0
    assert w.cp.overdue_records() == [] and w.cp.data_protection_problems() == []


# ------------------------------------------------------------------------------------------------ legal holds
@pytest.mark.parametrize("on", ["project", "class:PROMPT_TRACE", "run", "event"])
def test_a_legal_hold_keeps_the_content_until_it_is_released(w, on):
    with w.cp.store.read() as u:
        event = next(e.id for e in u.events.since(0, project_id=w.trial) if e.subject_id == w.run)
    scope = {"run": w.run, "event": event}.get(on, on)
    w.cp.clock.advance(days=1)
    other = w.dp.cipher.day_scope("PROMPT_TRACE", w.trial)
    _put(w, "run_context", {"prompt": "of another day"})
    hold(w, "place", w.trial, scope, reason="incident 7")
    w.cp.clock.advance(days=100)
    assert w.jobs.run_due()["data_lifecycle"] == "RAN"
    assert _get(w, "run_context", w.run).data["prompt"] == TEXT and (w.trial, TRACE) not in _states(w)
    assert [e["hold"] for e in w.dp.log.read(w.trial) if e.get("record") == f"content:{TRACE}"] == [scope]      # the conflict is logged
    assert w.cp.overdue_records() == []
    if on in ("run", "event"):                                              # a hold on one record keeps its key, not the others
        assert _states(w)[(w.trial, other)] == "DONE"
    hold(w, "release", w.trial, scope, reason="closed")
    assert _run(w) == "RAN" and _states(w)[(w.trial, TRACE)] == "DONE"


def test_a_hold_names_an_artifact_or_an_evidence_record_and_nothing_unknown(w):
    for item in (w.shot, w.eid):
        hold(w, "place", w.trial, item, reason="incident 7")
    with pytest.raises(NotFound):
        hold(w, "place", w.trial, "sha256:" + "0" * 64, reason="no such artifact")
    w.cp.clock.advance(days=100)
    assert _run(w) == "RAN" and w.dp.artifact_store(w.trial).get(w.shot) == TEXT.encode()


def test_a_hold_placed_after_the_intent_stops_the_destruction(w, monkeypatch):
    real = w.dp.expiry._record

    def record(project, scope, status, data):
        rid = real(project, scope, status, data)
        if (scope, status) == (TRACE, "PENDING"):
            hold(w, "place", w.trial, "class:PROMPT_TRACE", reason="incident 8")
        return rid
    monkeypatch.setattr(w.dp.expiry, "_record", record)
    w.cp.clock.advance(days=100)
    assert w.jobs.run_due()["data_lifecycle"] == "RAN"
    assert _states(w)[(w.trial, TRACE)] == "RETAINED_LEGAL_HOLD"
    assert _get(w, "run_context", w.run).data["prompt"] == TEXT and w.cp.data_protection_problems() == []


def test_a_hold_during_an_unfinished_destruction_brings_back_what_a_copy_still_holds(w, monkeypatch):
    """The process stopped after the KMS's own key was destroyed and before the custodian's: the hold keeps the rest."""
    monkeypatch.setattr(w.dp.custody, "purge_record", lambda record: (_ for _ in ()).throw(OSError("stopped here")))
    w.cp.clock.advance(days=100)
    assert "stopped here" in w.jobs.run_due()["data_lifecycle"]
    monkeypatch.undo()
    hold(w, "place", w.trial, "project", reason="incident 9")
    assert _run(w) == "RAN" and _get(w, "run_context", w.run).data["prompt"] == TEXT


# ------------------------------------------------------------------------------------------------ no proof before it is true
def _proofs(w):
    return [p for p in w.dp.store.proofs() if p["proof"]["records"][0].get("scope") == TRACE]


def test_no_proof_while_a_custodian_copy_cannot_be_read(w):
    bad = w.dp.custody.root / "kms-custody-000000000000001-BROKEN.bin"
    bad.write_bytes(b"")
    w.cp.clock.advance(days=100)
    said = w.jobs.run_due()["data_lifecycle"]
    assert said.startswith("FAILED") and "BROKEN" in said and _proofs(w) == [] and _states(w)[(w.trial, TRACE)] == "PENDING"
    assert any("not finished" in p for p in w.cp.data_protection_problems())
    with pytest.raises(KeyUnavailable):                              # withheld meanwhile
        _get(w, "run_context", w.run)
    bad.unlink()
    assert _run(w) == "RAN" and len(_proofs(w)) == 1 and _states(w)[(w.trial, TRACE)] == "DONE"


def test_no_proof_while_the_custody_volume_shows_no_copy(w, tmp_path):
    shutil.move(w.dp.custody.root, tmp_path / "away")
    w.dp.custody.root.mkdir()
    w.cp.clock.advance(days=100)
    with pytest.raises(RetentionIncomplete, match="custody volume"):
        w.dp.expiry.run()
    assert _proofs(w) == []
    shutil.rmtree(w.dp.custody.root)
    shutil.move(tmp_path / "away", w.dp.custody.root)
    w.dp.expiry.run()
    assert len(_proofs(w)) == 1 and w.dp.kms.scope_copies(w.trial, TRACE) == []


@pytest.mark.parametrize("step", ["_delete", "scope_proof", "signer", "done"])
def test_a_run_that_stops_halfway_is_finished_by_the_next_with_one_proof(w, monkeypatch, step):
    def stop(*_a, **_kw):
        raise OSError("stopped here")
    if step == "signer":
        monkeypatch.setattr(w.dp.lifecycle.signer, "sign", stop)
    elif step == "scope_proof":
        monkeypatch.setattr(w.dp.store, "scope_proof", stop)
    elif step == "_delete":
        monkeypatch.setattr(w.dp.expiry, "_delete", stop)
    else:
        real = w.dp.expiry._record
        monkeypatch.setattr(w.dp.expiry, "_record", lambda p, s, status, d: stop() if status == "DONE" else real(p, s, status, d))
    w.cp.clock.advance(days=100)
    with pytest.raises(RetentionIncomplete, match="stopped here"):
        w.dp.expiry.run()
    assert _states(w)[(w.trial, TRACE)] == "PENDING"
    with pytest.raises(KeyUnavailable):
        _get(w, "run_context", w.run)
    monkeypatch.undo()
    w.dp.expiry.run()
    assert len(_proofs(w)) == 1 and set(_states(w).values()) == {"DONE"}
    assert not w.dp.artifact_store(w.trial).exists(w.shot)


# ------------------------------------------------------------------------------------------------ altered, older, missing
def test_the_scope_of_a_sealed_value_can_be_neither_changed_nor_removed(w):
    c, aad = w.dp.cipher, {"store": "x"}
    c.kms.scope_key(w.trial, "SPEC/state-1", create=True)
    blob = c.seal(w.trial, aad, b"x", scope=TRACE)
    head = c.header(blob)
    for new in ({"scope": "SPEC/state-1"}, {}):
        fields = {**{k: v for k, v in head.items() if k in ("v", "alg", "project", "kid")}, **new}
        raw = json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()
        with pytest.raises(PolicyDenied):
            c.open(w.trial, aad, b"ASMHPE1\0" + len(raw).to_bytes(4, "big") + raw + blob[head["_end"]:])
        fields["kid"] = c.kms.scope_key(w.trial, "SPEC/state-1", create=False)[1]      # with the other key's own id
        raw = json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()
        with pytest.raises(PolicyDenied):
            c.open(w.trial, aad, b"ASMHPE1\0" + len(raw).to_bytes(4, "big") + raw + blob[head["_end"]:])
    assert c.open(w.trial, aad, blob) == b"x"
    with pytest.raises(SealRefused):
        c.scope_of(c.seal(w.trial, aad, b"x", scope="SPEC/state-1").replace(b"SPEC/state-1", b"NOPE/state-1"))


def test_the_class_in_clear_beside_a_sealed_value_must_be_the_one_it_was_sealed_as(w):
    with closing(sqlite3.connect(w.cp.store.path, isolation_level=None)) as c:
        c.execute("UPDATE projections SET data=json_set(data, '$.data_class', 'SPEC') WHERE entity_id=?", (w.run,))
    with pytest.raises(PolicyDenied, match="its row says 'SPEC'"):
        _get(w, "run_context", w.run)


def test_a_missing_key_without_a_recorded_deletion_is_a_loss_and_never_expired(w):
    kms = w.dp.kms
    for f in w.dp.custody.root.glob("*.bin"):
        f.unlink()
    kms._c.execute("DELETE FROM dek WHERE record=?", (f"scope:{w.trial}:{TRACE}",))
    with pytest.raises(KeyUnavailable, match="is lost") as e:
        _get(w, "run_context", w.run)
    assert e.value.key_status == "LOST" and any("cannot" in p and w.trial in p for p in w.cp.data_protection_problems())
    kms._c.execute("INSERT INTO dek_destroyed VALUES (?, 0)", (f"scope:{w.trial}:{TRACE}",))        # the file says so; the log does not
    with pytest.raises(KeyUnavailable, match="records no such deletion") as e:
        _get(w, "run_context", w.run)
    assert e.value.key_status == "LOST"
    assert any("no deletion of it is recorded" in p for p in w.cp.data_protection_problems())
    with pytest.raises(Exception, match="FAIL"):                                                # nor does the drill accept it
        w.b.drill()


def test_a_key_that_an_older_kms_file_brings_back_opens_nothing_and_is_destroyed_again(w):
    kms = w.dp.kms
    old = kms._c.execute("SELECT record, project, wrapped FROM dek WHERE record=?", (f"scope:{w.trial}:{TRACE}",)).fetchone()
    w.cp.clock.advance(days=100)
    assert _run(w) == "RAN"
    kms._c.execute("INSERT INTO dek VALUES (?, ?, ?)", old)
    kms._c.execute("DELETE FROM dek_destroyed")
    with pytest.raises(KeyUnavailable) as e:
        _get(w, "run_context", w.run)
    assert e.value.key_status == "EXPIRED" and any("is back in the KMS" in p for p in w.cp.data_protection_problems())
    assert _run(w) == "RAN" and kms.scope_copies(w.trial, TRACE) == [] and len(_proofs(w)) == 1


def test_a_record_of_a_deletion_that_is_not_sealed_deletes_nothing(w):
    """A forged row in the state file: refused, and nothing is taken as deleted on its word."""
    with closing(sqlite3.connect(w.cp.store.path, isolation_level=None)) as c:
        c.execute("INSERT INTO projections(entity_type, entity_id, state, version, data, last_seq) VALUES (?,?,?,?,?,?)",
                  ("record:content_expiry", new_id("art"), "RECORDED", 1, json.dumps(
                      {"subject_project": w.trial, "scope": TRACE, "status": "DONE"}), 1))
    with pytest.raises(PolicyDenied):
        w.dp.expiry.run()
    assert any("content expiry records" in p for p in w.cp.data_protection_problems())
    assert _get(w, "run_context", w.run).data["prompt"] == TEXT


def test_what_was_sealed_before_there_were_scopes_is_said_and_never_reported_as_deleted(w, monkeypatch):
    monkeypatch.setattr(w.dp.cipher, "state_scope", lambda project, tag: None)                 # as the plane sealed it before
    old = _put(w, "run_context", {"prompt": "older"})
    monkeypatch.undo()
    assert _get(w, "run_context", old).data["prompt"] == "older"
    w.cp.clock.advance(days=100)
    said = w.jobs.run_due()["data_lifecycle"]
    assert said.startswith("FAILED: RetentionIncomplete") and "1 PROMPT_TRACE in state" in said and w.trial in said
    assert _states(w)[(w.trial, TRACE)] == "DONE" and _get(w, "run_context", old).data["prompt"] == "older"


def test_a_scope_key_is_unwrapped_once_and_a_revocation_still_counts_at_once(w, monkeypatch):
    kms = w.dp.kms
    _get(w, "run_context", w.run)
    monkeypatch.setattr("asmh.security.privacy.aes_key_unwrap", lambda *_a: pytest.fail("unwrapped again"))
    assert _get(w, "run_context", w.run).data["prompt"] == TEXT
    monkeypatch.undo()
    with closing(Kms(w.root("data_root") / "kms.sqlite", clock=w.cp.clock.ts, master=w.dep.wrapping_key.read_bytes())._c) as other:  # another process
        other.execute("UPDATE project_key SET status='REVOKED' WHERE project=?", (w.trial,))
    with pytest.raises(KeyUnavailable) as e:
        kms.scope_key(w.trial, TRACE, create=False)
    assert e.value.key_status == "REVOKED"


def test_without_a_signing_service_nothing_is_destroyed(w):
    """The standing job without --signer: a key that is destroyed cannot be proven destroyed without a signature."""
    from asmh.evals.standing_maintenance import NoSigner
    w.cp.clock.advance(days=100)
    signer, w.dp.lifecycle.signer = w.dp.lifecycle.signer, NoSigner()
    assert "nothing was deleted" in w.jobs.run_due()["data_lifecycle"]
    assert _states(w) == {} and TRACE in w.dp.kms.scopes(w.trial)
    w.dp.lifecycle.signer = signer
    w.cp.clock.advance(days=1)
    assert w.jobs.run_due()["data_lifecycle"] == "RAN" and _states(w)[(w.trial, TRACE)] == "DONE"
