"""V-UB-01 to 09 (verify/r6-data.md, 27 December 2026): what the third verification of decisions 9 and 10 found. Synthetic data only.

Every correction has a case that fails without it and one that shows that the right work still passes. What the checks trust: the
plane's hash-chained log (which scopes ended, and the digest of the list of what each held), the owner's signature on a hold, the
seal of the protected test store, and for a recovery copy the KMS file and the custodian's copies it is for. Not trusted: a scope
named in clear in a file on the data volume, the inbox directory a file lies in, a recovery copy's own word."""
from __future__ import annotations

import base64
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

from asmh.core.api import PolicyDenied, SqliteStateStore, new_id
from asmh.evals import key_recovery as KR
from asmh.evals import trial_resume as TR
from asmh.security.api import KeyUnavailable, ProjectCipher, RetentionIncomplete, SealRefused, seal_recovery_copy
from tests.dev.test_at_production_root import ROOT, SVC, Deployment, lifecycle_signer, lived_in  # noqa: F401
from tests.dev.test_cp20_trial_identity import runner_key_file  # noqa: F401 (autouse: the trial key per test)
from tests.dev.owner_signing import owner_key, owner_register, signed_operation
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_sec01_content_expiry import NOW, TEXT, TRACE, _get, _put, _run, _states, hold, w  # noqa: F401
from tests.dev.test_sec09_key_recovery import PASS, _copy, _demo, _plane, dep  # noqa: F401
from tests.dev.test_standing_data_protection import _trial


# ------------------------------------------------------------------------------------------------ V-UB-02: the hold in the inbox
def _hold_file(cp, project, *, hours, operation="place", capability="LEGAL_HOLD", scope="project", **kw):
    now, key = datetime.now(timezone.utc), kw.pop("key", None)
    what = {"target": {"plane": cp.data_protection.project, "scope": scope, "reason": "incident 7"}} if capability == "LEGAL_HOLD" else cp.project_key_binding(project)
    return signed_operation({"capability": capability, "operation": operation, "projects": [project], "decision_ref": "d", "nonce": new_id("evt"),
                             "granted_at": f"{now + timedelta(hours=hours[0]):%Y-%m-%dT%H:%M:%SZ}",
                             "expires_at": f"{now + timedelta(hours=hours[1]):%Y-%m-%dT%H:%M:%SZ}", **what, **kw}, key=key)


def _signed_trial(tmp_path, signer, *, hours=(100 * 24 - 1, 100 * 24 + 1), **kw):  # noqa: F811
    """A finished trial with a prompt trace, and a hold that the owner signs 100 days later."""
    seen = {}

    def use(cp, trial):
        seen["rid"] = new_id("art")
        cp.engine.put_record("run_context", seen["rid"], {"project_id": trial, "prompt": TEXT}, project_id=trial, actor=SVC, idempotency_key="t")
        seen["env"] = _hold_file(cp, trial, hours=hours, **kw)
    t = _trial(Deployment(tmp_path), signer, outcome="DONE", use=use)
    with closing(SqliteStateStore(t.state / "trial.db")) as s:
        last = TR.latest_event_time(s)
    last = datetime.fromisoformat(last.replace("Z", "+00:00")) if isinstance(last, str) else last
    t.later = lambda days=100: (last if isinstance(last, datetime) else datetime.fromtimestamp(last, timezone.utc)) + timedelta(days=days)
    t.rid, t.env, run = seen["rid"], seen["env"], t.run
    t.run = lambda **k: run(**{"owner_trust_of": owner_register, **k})
    return t


def _box(t, project, raw, name="hold.json"):
    d = t.state / "owner-operations" / project
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_bytes(raw if isinstance(raw, bytes) else json.dumps(raw).encode())
    return d / name


def _counts(t):
    with closing(SqliteStateStore(t.state / "trial.db")) as s, s.read() as u:
        return {k: len(u.projections.list(f"record:{k}")) for k in ("legal_hold", "content_expiry")}


@pytest.mark.parametrize("box", ["trial", "ops"])
def test_a_signed_hold_in_the_inbox_is_applied_before_anything_is_destroyed(tmp_path, lifecycle_signer, box):  # noqa: F811
    t = _signed_trial(tmp_path, lifecycle_signer)
    f = _box(t, t.trial if box == "trial" else t.dep.ops, t.env)
    ran = t.run(now=t.later, signer=lifecycle_signer)[t.state.name]
    assert ran["data_lifecycle"] == "RAN" and _counts(t) == {"legal_hold": 1, "content_expiry": 0} and not f.exists()


def test_the_same_trial_without_a_hold_loses_the_trace(tmp_path, lifecycle_signer):  # noqa: F811
    t = _signed_trial(tmp_path, lifecycle_signer)
    assert t.run(now=t.later, signer=lifecycle_signer)[t.state.name]["data_lifecycle"] == "RAN"
    assert _counts(t) == {"legal_hold": 0, "content_expiry": 2}


@pytest.mark.parametrize("hours", [(-1, 1), (100 * 24 + 1, 100 * 24 + 2)])
def test_nothing_is_destroyed_while_a_hold_of_the_owner_cannot_be_applied(tmp_path, lifecycle_signer, hours):  # noqa: F811
    """Its hours ended while the machine was off, or the owner's clock is ahead: put aside as refused, the content it is for was destroyed next."""
    t = _signed_trial(tmp_path, lifecycle_signer, hours=hours)
    f = _box(t, t.dep.ops, t.env)
    said = t.run(now=t.later, signer=lifecycle_signer)[t.state.name]["data_lifecycle"]
    assert said.startswith("FAILED") and "Sign it again" in said and "hold.json" in said
    assert _counts(t) == {"legal_hold": 0, "content_expiry": 0} and f.exists()
    f.unlink()                                                                         # the owner takes it away
    assert t.run(now=lambda: t.later(101), signer=lifecycle_signer)[t.state.name]["data_lifecycle"] == "RAN"
    assert _counts(t)["content_expiry"] == 2


@pytest.mark.parametrize("what", ["another key", "altered", "no operation", "a copy of an applied one"])
def test_a_file_that_is_no_hold_of_the_owner_stops_no_deletion(tmp_path, lifecycle_signer, what):  # noqa: F811
    key = owner_key("other-owner") if what == "another key" else None
    t = _signed_trial(tmp_path, lifecycle_signer, key=key, **({"hours": (-1, 1)} if what == "altered" else {}))
    if what == "a copy of an applied one":
        _box(t, t.dep.ops, t.env)
        assert t.run(now=t.later, signer=lifecycle_signer)[t.state.name]["data_lifecycle"] == "RAN"
        _box(t, t.dep.ops, t.env, "again.json")
        ran = t.run(now=lambda: t.later(102), signer=lifecycle_signer)[t.state.name]
        assert ran["data_lifecycle"] == "RAN" and not (t.state / "owner-operations" / t.dep.ops / "again.json").exists()
        return
    env = dict(t.env)
    if what == "altered":
        env["body"] = {**env["body"], "target": {**env["body"]["target"], "reason": "forged"}}
    _box(t, t.dep.ops, b'{"a": 1}' if what == "no operation" else env)
    assert t.run(now=t.later, signer=lifecycle_signer)[t.state.name]["data_lifecycle"] == "RAN"
    assert _counts(t) == {"legal_hold": 0, "content_expiry": 2}


def test_a_hold_that_names_a_missing_record_or_meets_an_unreadable_register_stops_the_deletion(tmp_path, lifecycle_signer):  # noqa: F811
    t = _signed_trial(tmp_path, lifecycle_signer, scope=new_id("art"))
    f = _box(t, t.dep.ops, t.env)
    said = t.run(now=t.later, signer=lifecycle_signer)[t.state.name]["data_lifecycle"]
    assert said.startswith("FAILED") and "no record" in said and f.exists() and _counts(t)["content_expiry"] == 0
    f.unlink()
    f = _box(t, t.dep.ops, json.loads(json.dumps(t.env)))
    calls = []

    def register():                                                     # the first look at the register fails, the next ones work
        calls.append(1)
        if len(calls) == 1:
            raise OSError("no network")
        return owner_register()
    said = t.run(now=lambda: t.later(101), signer=lifecycle_signer, owner_trust_of=register)[t.state.name]["data_lifecycle"]
    assert said.startswith("FAILED") and f.exists() and _counts(t)["content_expiry"] == 0


def test_a_projects_shred_waits_for_a_hold_in_the_inbox(w, tmp_path):  # noqa: F811
    from asmh.sched.api import OwnerOperations
    from asmh.policy.api import data_protection_authorizer
    w.dp.owner_authorizer = data_protection_authorizer(owner_register)
    ops = w.cp.owner_operations = OwnerOperations(w.cp, tmp_path / "box", trust_of=owner_register, clock=lambda: datetime.now(timezone.utc))
    d = tmp_path / "box" / w.dep.ops
    d.mkdir(parents=True)
    (d / "a-shred.json").write_text(json.dumps(_hold_file(w.cp, w.trial, hours=(-1, 1), operation="shred", capability="PROJECT_KEY_CONTROL",
                                                          target={"reason": "end of the project"})))
    (d / "b-hold.json").write_text(json.dumps(_hold_file(w.cp, w.trial, hours=(-1, 1))))
    said = ops.step(w.dep.ops)
    assert w.cp.legal_holds(w.trial) and _get(w, "run_context", w.run).data["prompt"] == TEXT, said


# ------------------------------------------------------------------------------------------------ V-UB-03: a scope is only a word
def _relabelled(blob: bytes, scope: str) -> bytes:
    h = ProjectCipher.header(blob)
    raw = json.dumps({**{k: h[k] for k in ("v", "alg", "project", "kid")}, "scope": scope}, sort_keys=True, separators=(",", ":")).encode()
    return b"ASMHPE1\0" + len(raw).to_bytes(4, "big") + raw + blob[h["_end"]:]


def _relabel(db, table, column, where, scope, wrap=None):
    with closing(sqlite3.connect(db, isolation_level=None)) as c:
        for (n,) in c.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall():
            c.execute(f"DROP TRIGGER {n}")
        (text,) = c.execute(f"SELECT {column} FROM {table} WHERE {where}").fetchone()
        doc = json.loads(text)
        at = doc if "blob" in doc else doc["sealed"]
        at["blob"] = base64.b64encode(_relabelled(base64.b64decode(at["blob"]), scope)).decode()
        c.execute(f"UPDATE {table} SET {column}=? WHERE {where}", (json.dumps(doc),))


@pytest.fixture
def ended(w):  # noqa: F811
    w.cp.clock.advance(days=100)
    assert _run(w) == "RAN" and _states(w) == {(w.trial, TRACE): "DONE"}
    return w


def test_an_evidence_row_relabelled_to_a_deleted_scope_is_refused(ended):
    w = ended
    f = w.root("evidence_root") / f"{w.trial}.sqlite"
    assert w.store._envelopes("1=1") and w.cp.data_protection_problems() == []
    _relabel(f, "evidence", "envelope", "seq=1", TRACE)
    with pytest.raises(SealRefused, match="other records than the ones the log lists"):
        w.store._envelopes("1=1")
    with pytest.raises(SealRefused):
        w.store.revoked_ids() if w.store._conn.execute("SELECT 1 FROM evidence WHERE kind='REVOCATION'").fetchone() else w.store._envelopes("kind='EVIDENCE'")
    assert any("altered" in p for p in w.cp.data_protection_problems())


def test_a_record_and_an_effect_relabelled_to_a_deleted_scope_are_refused(ended):
    w = ended
    with w.cp.store.transaction() as u:
        ev = next(e for e in u.events.since(0, project_id=w.trial) if e.subject_id == w.note)
        u.outbox.add(ev.id, "synthetic", {"text": "do it"})
    _relabel(w.cp.store.path, "projections", "data", f"entity_id='{w.note}'", TRACE)
    with pytest.raises(PolicyDenied):
        _get(w, "note", w.note)
    with pytest.raises(PolicyDenied), w.cp.store.read() as u:
        u.projections.list("record:note")
    _relabel(w.cp.store.path, "outbox", "args", "effect='synthetic'", TRACE)
    with pytest.raises(PolicyDenied), w.cp.store.read() as u:
        list(u.outbox.items())


def test_evidence_that_did_expire_is_left_out_and_the_rest_is_read(w):  # noqa: F811
    """The right work: the evidence of one day ended with its period, that of a later day is served, and nothing is called altered."""
    first = len(w.store._envelopes("1=1"))
    assert first
    w.cp.clock.advance(days=3651)
    assert w.jobs.run_due()["data_lifecycle"] == "RAN" and w.cp.data_protection_problems() == []
    assert w.store._envelopes("1=1") == []


# ------------------------------------------------------------------------------------------------ V-UB-09
def test_the_same_bytes_can_be_written_while_a_deletion_is_unfinished(w, monkeypatch):  # noqa: F811
    monkeypatch.setattr(w.dp.expiry, "_delete", lambda *_a: (_ for _ in ()).throw(OSError("stopped here")))
    w.cp.clock.advance(days=100)
    with pytest.raises(RetentionIncomplete):
        w.dp.expiry.run()
    monkeypatch.undo()
    a = w.dp.artifact_store(w.trial)
    with pytest.raises(KeyUnavailable):
        a.get(w.shot)
    assert a.put(TEXT.encode(), data_class="PROMPT_TRACE") == w.shot and a.get(w.shot) == TEXT.encode()
    w.dp.expiry.run()                                                 # finishes the old deletion and leaves the new object
    assert a.get(w.shot) == TEXT.encode() and _states(w)[(w.trial, TRACE)] == "DONE"


# ------------------------------------------------------------------------------------------------ V-UB-01: tests and memory
def _store(w, tmp_path):  # noqa: F811
    from tests.dev.test_at_production_root import _project
    from tests.dev.test_protected_store_persistent import PROJECT, populated
    _project(w.cp, PROJECT)
    w.cp.protected_root = tmp_path / "protected"
    s, active, stale, _ref = populated(w.cp.protected_root, cipher=w.dp.cipher)
    assert s.status(stale) == "STALE"
    return s, active, stale, PROJECT, w.cp.protected_root / f"{PROJECT}.protected-tests.sqlite"


def _again(w):  # noqa: F811
    from tests.dev.test_protected_store_persistent import open_store
    return open_store(w.cp.protected_root, cipher=w.dp.cipher)


def _cells(path, handle):
    with closing(sqlite3.connect(path)) as c:
        return c.execute("SELECT record, body FROM tests WHERE handle=?", (handle,)).fetchone()


def test_a_protected_test_ends_with_its_period_however_often_it_is_used(w, tmp_path):  # noqa: F811
    """DEC28-05: every use sealed the usable tests under a new day, so a test in use never ended."""
    from asmh.core.api import NotFound
    from asmh.verify.protected_store import CONTROLLER, _Entry
    from tests.dev import test_verify_protected_store as T
    s, active, stale, pid, path = _store(w, tmp_path)
    before = _cells(path, active)
    for _ in range(3):                                                              # in use every 100 days; the period is 365
        w.cp.clock.advance(days=100)
        s = _again(w)
        assert s.read_body(CONTROLLER, active, purpose="run level-2 suite") == T.BODY and _cells(path, active) == before
        assert w.jobs.run_due()["data_lifecycle"] == "RAN"
    record, late = dict(s._tests[active].record), _cells(path, stale)
    w.cp.clock.advance(days=65)
    assert w.jobs.run_due()["data_lifecycle"] == "RAN" and late is not None
    for handle in (active, stale):
        for cell in _cells(path, handle):
            assert ProjectCipher.header(cell)["_end"] == len(cell)                  # only the header is left
    assert _states(w)[(pid, f"TEST_DATA/d{NOW:%Y-%m-%d}")] == "DONE" and w.cp.data_protection_problems() == []
    s = _again(w)
    with pytest.raises(NotFound, match="deleted at the end of its retention period: QA registers it again"):
        s.read_body(CONTROLLER, active, purpose="run level-2 suite")
    assert s.verify_log() == []
    s._tests[active] = _Entry(record, T.BODY, active)                               # QA registers the same test again
    s._flush()
    again = _again(w)
    assert again.read_body(CONTROLLER, active, purpose="run level-2 suite") == T.BODY
    assert _cells(path, active) != before
    s = _again(w)
    s._tests[stale] = _Entry(record, T.BODY, stale)                                 # one that was out of use does not come back this way
    with pytest.raises(Exception, match="not registered again"):
        s._flush_or_reload()
    assert _again(w).read_body(CONTROLLER, active, purpose="run level-2 suite") == T.BODY


@pytest.mark.parametrize("lost", [True, False])
def test_a_kms_that_lost_a_project_is_reported_by_the_first_write_of_another_day(w, lost):  # noqa: F811
    """Each day has a key of its own, so the write of a new day meets no key that it could miss."""
    w.cp.clock.at += timedelta(days=1)
    if lost:
        with w.dp.kms._lock:
            for t in ("dek", "kek", "project_key"):
                w.dp.kms._c.execute(f"DELETE FROM {t} WHERE project=?", (w.trial,))
        w.dp.kms.custody = None
    before = w.dp.kms.key_losses()
    _put(w, "run_context", {"prompt": "of the next day"})
    assert before == [] and {x[0] for x in w.dp.kms.key_losses()} == ({w.trial} if lost else set())


def test_the_class_a_memory_entry_is_about_is_still_admitted_or_refused(w):  # noqa: F811
    entry = {"data_class": "PROJECT_MEMORY", "text": "a row (synthetic)"}
    with pytest.raises(PolicyDenied, match="CUSTOMER_DATA"):
        _put(w, "memory_entry", {**entry, "content_class": "CUSTOMER_DATA"})
    _put(w, "memory_entry", {**entry, "content_class": "SOURCE_CODE"})


@pytest.mark.parametrize("sealed", [True, False])
def test_a_store_of_the_format_before_is_read_and_written_on(w, tmp_path, sealed):  # noqa: F811
    from asmh.verify import protected_persist as P
    from asmh.verify.protected_store import CONTROLLER
    from tests.dev import test_verify_protected_store as T
    from tests.dev.test_protected_store_persistent import PROJECT, open_store, populated
    cipher = {"cipher": w.dp.cipher} if sealed else {}
    if sealed:
        s, active, _stale, _pid, path = _store(w, tmp_path)
    else:
        s, active, _stale, _ref = populated(tmp_path / "protected")
        path = tmp_path / "protected" / f"{PROJECT}.protected-tests.sqlite"
    with closing(sqlite3.connect(path, isolation_level=None)) as c:
        c.execute("UPDATE meta SET value=? WHERE key='format'", (P.OLD_FORMAT,))
        c.execute("UPDATE meta SET value=? WHERE key='seal'", (s._seal(P.OLD_FORMAT),))
        c.execute("DROP TABLE contents")
    again = open_store(tmp_path / "protected", **cipher)
    assert again.read_body(CONTROLLER, active, purpose="run level-2 suite") == T.BODY and again.suite_digest() == s.suite_digest()
    with closing(sqlite3.connect(path)) as c:
        assert dict(c.execute("SELECT key, value FROM meta"))["format"] == P.FORMAT
    assert open_store(tmp_path / "protected", **cipher).suite_digest() == s.suite_digest()


@pytest.mark.parametrize("how", ["relabelled", "emptied", "deleted", "digest", "flag"])
def test_a_test_in_use_cannot_be_passed_off_as_expired(w, tmp_path, how):  # noqa: F811
    from asmh.verify.protected_store import CONTROLLER
    from asmh.verify.protected_store import _Entry
    from tests.dev import test_verify_protected_store as T
    s, active, stale, pid, path = _store(w, tmp_path)
    record = dict(s._tests[active].record)
    w.cp.clock.advance(days=364)
    s = _again(w)
    s._tests["pt_later"] = _Entry({**record, "handle": "pt_later"}, T.BODY, "pt_later")        # registered on a later day
    s._flush()
    ended = f"TEST_DATA/d{NOW:%Y-%m-%d}"
    assert _run(w) == "RAN" and _states(w)[(pid, ended)] == "DONE"
    active = "pt_later"
    _again(w).read_body(CONTROLLER, active, purpose="run level-2 suite")            # the control
    rec, body = _cells(path, active)
    with closing(sqlite3.connect(path, isolation_level=None)) as c:
        if how in ("relabelled", "emptied"):
            cut = (lambda v: _relabelled(v, ended)) if how == "relabelled" else (lambda v: _relabelled(v[:ProjectCipher.header(v)["_end"]], ended))
            c.execute("UPDATE tests SET record=?, body=?, stale=1 WHERE handle=?", (cut(rec), cut(body), active))
        elif how == "deleted":
            c.execute("DELETE FROM tests WHERE handle=?", (stale,))
        elif how == "digest":
            c.execute("UPDATE contents SET digest='sha256:0' WHERE handle=?", (stale,))
        else:
            c.execute("UPDATE tests SET stale=0 WHERE handle=?", (stale,))
    with pytest.raises((PolicyDenied, KeyUnavailable, ValueError)):
        _again(w).read_body(CONTROLLER, active, purpose="run level-2 suite")


def test_a_memory_entry_has_the_period_of_memory_whatever_it_is_about(w):  # noqa: F811
    from asmh.thread.api import ProjectMemory
    run = new_id("run")
    w.cp.engine.put_record("execution_run_note", run, {"project_id": w.trial, "data_class": "EVIDENCE_AUDIT"}, project_id=w.trial, actor=SVC, idempotency_key=run)
    m = ProjectMemory(w.cp.engine, lambda rid: {"project_id": w.trial} if rid == run else None, clock=w.cp.clock.iso)
    token = SimpleNamespace(project_id=w.trial, run_id=run)
    rec = m.propose(token, {"entry_kind": "DECISION", "text": "amounts are integer cents", "data_class": "SPEC", "origin_run": run})
    assert [e["data_class"] for e in m.read(token, w.trial)] == ["SPEC"]              # what the model gateway asks about
    with w.cp.store.read() as u:
        assert u.projections.get("record:memory_entry", rec["entry_id"]).data["data_class"] == "PROJECT_MEMORY"
    for _ in range(8):
        w.cp.clock.advance(days=91)
        _put(w, "note", {"text": "at work"})
        assert w.jobs.run_due()["data_lifecycle"] == "RAN"
        assert len(m.read(token, w.trial)) == 1
    w.cp.clock.advance(days=1)
    assert _run(w) == "RAN" and m.read(token, w.trial) == []


# ------------------------------------------------------------------------------------------------ V-UB-06, V-UB-07: the recovery copy
def test_a_demonstration_whose_artifacts_do_not_open_does_not_pass(dep, lifecycle_signer):  # noqa: F811
    cp, _st = _plane(dep, lifecycle_signer, qualified=False)
    cp.data_protection.artifact_store(dep.trial).put(b"artifact body", data_class="TEST_DATA")
    cp.data_protection.backups.backup()
    cu = cp.data_protection.custody
    _copy(dep)
    assert _demo(dep)["backup"]                                                     # the control
    (dep.etc / KR.DEMONSTRATION_FILE).unlink()
    [f.unlink() for f in dep.drive.iterdir()]                                        # a backup of the same second is not written over
    for n in cu.backups():
        b = cu._open(n)
        cu._rewrite(n, {**b, "dek": [e for e in b["dek"] if "TEST_DATA/d2" not in e[0]]})
    cp.store.close()
    with closing(sqlite3.connect(Path(dep.doc["data_root"]) / "kms.sqlite")) as c, c:     # nor in the KMS, whose copy each new backup begins with
        c.execute("DELETE FROM dek WHERE record LIKE '%TEST_DATA/d2%'")
    with pytest.raises(PolicyDenied, match="not everything it needs.*artifact"):
        _demo(dep)
    assert not (dep.etc / KR.DEMONSTRATION_FILE).exists() and not list((dep.enc / "drills").glob("key-recovery-*"))


@pytest.mark.parametrize("left", ["kms file", "custodian copies", "demonstration", "nothing"])
def test_keys_of_another_deployment_are_never_written(dep, left):  # noqa: F811
    _copy(dep), _demo(dep)
    right = dep.copy.read_bytes()
    foreign = seal_recovery_copy({n: os.urandom(32) for n in KR.KEY_FILES}, PASS, made_at="x")
    dep.key.unlink(), dep.wrapping_key.unlink()
    if left != "kms file":
        shutil.move(Path(dep.doc["data_root"]) / "kms.sqlite", dep.etc / "gone")
    if left in ("demonstration", "nothing"):
        shutil.rmtree(dep.doc["kms_custody_root"])
    if left == "nothing":
        (dep.etc / KR.DEMONSTRATION_FILE).unlink()
    if left == "kms file":
        shutil.rmtree(dep.doc["kms_custody_root"])
    recover = lambda: KR.recover_keys(dep.config, dep.copy, PASS, checkout=ROOT, encryption_status=dep.status)  # noqa: E731
    dep.copy.write_bytes(foreign)
    if left != "nothing":                                                           # nothing to compare with: the owner's word
        with pytest.raises(PolicyDenied, match="nothing was written"):
            recover()
        assert not dep.key.exists() and not dep.wrapping_key.exists()
        dep.copy.write_bytes(right)
    assert set(recover().values()) == {"written"}


# ------------------------------------------------------------------------------------------------ the signing service of the job
def test_the_job_starts_the_signing_service_it_is_given_a_directory_for(tmp_path, monkeypatch):
    """The documented unit named no signing service, so nothing was ever deleted; and the client directory that the signer zone
    writes was not the one the job read."""
    from asmh.security.api import LIFECYCLE
    from tests.dev.policy_fixtures import ensure_tools
    from tools import data_protection_job as T
    ensure_tools()
    ops = new_id("prj")
    (tmp_path / "c.json").write_text(json.dumps({"operations_project": ops}))
    monkeypatch.setattr(T.SM, "deployment_problems", lambda *a, **kw: [])
    monkeypatch.setattr("asmh.security.api.unencrypted_paths", lambda *a, **kw: [])
    a = SimpleNamespace(signer=None, signer_zone=str(tmp_path / "zone"), state_root=str(tmp_path), config=str(tmp_path / "c.json"))
    keys = []
    for _ in range(2):
        with T._signer(a) as (s, _keys, bad):
            assert s.identity == LIFECYCLE and bad == []
            client = SimpleNamespace(**{**vars(a), "signer": str(tmp_path / "zone" / "clients" / LIFECYCLE), "signer_zone": None})
            with T._signer(client) as (other, _keys, _bad):
                assert other.address == s.address
            keys.append(json.loads((tmp_path / "zone" / "ready.json").read_text())["keys"])
            pid = json.loads((tmp_path / "zone" / "ready.json").read_text())["pid"]
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)                                                         # it ends with the job
    assert keys[0] == keys[1]                                                       # and the next run has the same key
    monkeypatch.setattr(T.SM, "deployment_problems", lambda *a, **kw: ["the volume is closed"])
    with T._signer(SimpleNamespace(**{**vars(a), "signer_zone": str(tmp_path / "never")})) as (s, _keys, bad):
        assert s is None and bad == [] and not (tmp_path / "never").exists()                      # nothing under the mount point of a closed volume


def test_the_signing_service_of_the_job_signs_the_proofs_of_deletion(tmp_path, lifecycle_signer):  # noqa: F811
    from asmh.security.api import LIFECYCLE
    from asmh.security.signer_deploy import LocalZone
    t = _signed_trial(tmp_path, lifecycle_signer)
    said = t.run(now=t.later, signer=None)[t.state.name]["data_lifecycle"]                           # the unit as it was documented
    assert said.startswith("FAILED") and _counts(t)["content_expiry"] == 0
    zone = LocalZone(tmp_path / "zone", {LIFECYCLE: [t.dep.ops, t.trial]})
    try:
        assert t.run(now=lambda: t.later(101), signer=zone.client(LIFECYCLE))[t.state.name]["data_lifecycle"] == "RAN"
    finally:
        zone.close()
    assert _counts(t)["content_expiry"] == 2
    zone = LocalZone(tmp_path / "zone", {LIFECYCLE: [t.dep.ops, new_id("prj")]})
    try:                                                                            # a project it was not certified for
        with pytest.raises(PolicyDenied):
            zone.client(LIFECYCLE).sign(LIFECYCLE, json.dumps({"predicate": {"project_id": t.trial}}).encode(), "application/vnd.in-toto+json")
        with pytest.raises(PolicyDenied, match="names no project"):
            zone.client(LIFECYCLE).sign(LIFECYCLE, b"{}", "application/vnd.in-toto+json")
    finally:
        zone.close()


def test_the_documented_unit_can_delete():
    text = (ROOT / "tools" / "restore.md").read_text()
    (line,) = [x for x in text.splitlines() if x.startswith("ExecStart=")]
    assert line.endswith("run --signer-zone /srv/asmh/custody/signer")
    assert "fetch_policy_tools.py" in text and "delete the old directories, the old `data_root` with its `kms.sqlite` before all others" in text


def test_the_job_uses_this_hosts_signer_service_when_it_is_given_no_directory(tmp_path, monkeypatch, lifecycle_signer):  # noqa: F811
    """Owner decision 12 of 2026-12-27: the proofs come from the signer under its own user, for every project of the deployment."""
    import tempfile

    from asmh.security import zones
    from asmh.security.api import LIFECYCLE
    from tests.dev import zone_services as Z
    from tests.dev.policy_fixtures import ensure_tools
    from tools import data_protection_job as T
    ensure_tools()
    t = _signed_trial(tmp_path, lifecycle_signer)
    monkeypatch.setattr(T.SM, "deployment_problems", lambda *a, **kw: [])
    a = SimpleNamespace(signer=None, signer_zone=None, state_root=str(t.state.parent), config=str(t.dep.config))
    with T._signer(a) as got:
        assert got == (None, None, [])                                                            # no service on this host: as before
    with tempfile.TemporaryDirectory(prefix="dj-") as d:                            # short: Unix sockets
        path = Z.deployment(Path(d))
        monkeypatch.setattr(zones, "DEPLOYMENT", path)
        with T._signer(a) as (s, _keys, bad):
            assert s is None and "does not run" in bad[0]                           # said; the job goes on, and deletes nothing
        service = Z.start_signer(path)
        try:
            with T._signer(a) as (s, keys, bad):
                assert s.identity == LIFECYCLE and service._live and keys is None and bad == []
                assert t.run(now=t.later, signer=s)[t.state.name]["data_lifecycle"] == "RAN"
            until = time.monotonic() + 10
            while service._live and time.monotonic() < until:
                time.sleep(0.05)
            assert not service._live and _counts(t)["content_expiry"] > 0
        finally:
            service.close()
