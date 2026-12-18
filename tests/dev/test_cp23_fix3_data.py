"""Checkpoint 23 pass 3, area policy-core (report /mnt/project-files/sdlc-harness/impl/phase1-ws-a/cp23/
pass3-policy-core.md; probes /tmp/w23-p3-probe/policy-core/test_p3_*.py, adapted here; in the probes a PASSING test
reproduced the defect, here every negative test asserts the refusal).

* P3-PC-01 (P2): the store's anchor mark (Fpolicy-07 fix wave 2) failed open when ABSENT (read as "a store from before
  the mark") and accepted an OLDER COPY, so the restore / adopt replays worked again with one extra meta-row edit.
  Pre-fix evidence (probe test_p3_mark_absent_older.py on af93bcc): `ABSENT mark replay: ACCEPTED | restart started:
  True | lost events: 9`, `OLDER mark replay: ACCEPTED`, `adopt replay, mark deleted: ACCEPTED`. Now (asmh/core/
  log_anchor.py) the MACed inventory and the witness record the generation of the store's mark present when they were
  written (`mark_floor`): the mark is refused when it is missing or below that floor; and the store's genesis (its
  first event, hash-chained, bound by the anchor's first_event and by every owner authorization's head) is written with
  the idempotency key `store-genesis/anchor-mark`, so a mark-era store without a mark is refused even when the anchor
  and the witness are gone too (the adopt replay).
* P3-PC-02 (P3): one refused SHRED_PENDING intent made the data_lifecycle job raise before `lifecycle.run()`, so
  retention stopped for every project and the job was only retried (FAILED, no escalation). Pre-fix evidence (probe
  test_p3_pending_shred_blocks_lifecycle.py): `job results: ['FAILED: PolicyDenied: shred intent ...: project ... is
  under legal hold ...'] | lifecycle.run calls: 0`. Now the job is `ControlPlane.run_data_lifecycle`: retention always
  runs; a refused intent is ONE owner ESCALATION (WaitBounds, operations project, key shred-intent:<id>), held until
  the owner decides; an unexpected failure is re-raised after retention.
* P3-PC-03 (P3): the P2-04 fix trusted the KMS file's own `dek_destroyed` table: a KMS-file writer who deleted a data
  key and inserted its tombstone made an ACTIVE record read as "crypto-shredded" with no proof and no problem. Pre-fix
  evidence (probe test_p3_kms_tombstone_forgery.py): `record status: ACTIVE | proofs naming it: 0 | problems: [] |
  key_losses: [] | read: NotFound: record ... was crypto-shredded`. Now a missing data key is a shred only when this
  store's deletion intent names the record or the plane's hash-chained log records the project's shred; anything else
  is a recorded KEY LOSS (data-protection problem). The same class at project level (the KMS file's project status
  SHREDDED with no shred in the log) is now a problem too.
* Note n-3: `_nothing_to_tag` now also requires the settlement's `by` to be the verification controller.

TRUST ANCHORS (owner standing rule). What each check trusts and who can write it:
* P3-PC-01: the checkpoint MAC key (control plane credential); the anchor file and the witness (control plane, MACed:
  their `mark_floor` cannot be edited without the key); the store's mark row (MACed: a store-file writer can delete it
  or write back an older copy, not forge it); the store's genesis event envelope (hash-chained; bound by the anchor's
  first_event and the owner authorization's head, so it cannot be swapped without breaking both).
* P3-PC-02: the SHRED_PENDING intent re-verification (unchanged, wave 2) and the WaitBounds record + ESCALATION approval
  (control plane service writes, owner's A01 decides).
* P3-PC-03: the protected store's own pending-deletion rows (same file and same writer as the record status it already
  trusts) and the plane's sealed, hash-chained key-status records (needs the operations content key and the owner's
  verified decision); NOT the KMS file's dek_destroyed or project_key tables.
Probes: ABSENT (mark row deleted under the current inventory; under replayed inspected bytes; with anchor+witness
deleted too), EMPTY (store with only its own genesis and no mark: the crash inside the first bootstrap, still started),
OLDER COPY (mark two generations back under the current inventory; older mark + older witness with the current anchor;
older mark + damaged anchor with the current witness), ALTERED TOGETHER WITH ITS OWN METADATA (KMS dek deleted + its
tombstone inserted; KMS project status SHREDDED + its keys deleted), ALTERNATE PATH/ROUTE (adopt instead of restore;
the maintenance job instead of the direct call; read() and missing_data_keys(); the KMS's project status instead of the
record tombstone).
RESIDUAL (stated in CR-DRAFT-CP22-03.md, not closable inside the deployment): an actor who can write the store file AND
the anchor file AND the witness location together can put back a consistent older triple (store tail cut + the mark
row + the inspected anchor and witness bytes) and replay, within its 24 h validity, an owner authorization consumed
after it. Each pair alone is refused (test_older_copy_needs_all_three_locations). Closing it needs the external
owner/governance-held register proposed in CR-DRAFT-CP22-03. A pre-mark store (legacy genesis or none, never marked)
whose anchor, witness and later events are all removed is byte-identical to its own state before adopt (same writer set).
"""
from __future__ import annotations

import os
import sqlite3
import uuid
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, SqliteStateStore, Unavailable, ValidationError, new_id, store_head
from tests.dev.conftest import *  # noqa: F401,F403
from tests.dev.test_checkpoints import repo  # noqa: F401 (fixture)
from tests.dev.test_cp23_anchor_inventory import (_anchor, _anchored_twice, _cut, _doc, _proc, _put, authorizer,
                                                  recovery_authorization)
from tests.dev.test_cp23_fix_data import HUMAN, OK_ENC, key_authorization, w  # noqa: F401
from tests.dev.test_cp23_project_encryption import world  # noqa: F401

REFUSED = (PolicyDenied, Unavailable, ValidationError)


# ------------------------------------------------------------------------------------------------- P3-PC-01 helpers
def _mark(lay):
    c = sqlite3.connect(lay["db"])
    r = c.execute("SELECT value FROM meta WHERE key='log_anchor_mark'").fetchone()
    c.close()
    return r[0] if r else None


def _set_mark(lay, value):
    c = sqlite3.connect(lay["db"])
    if value is None:
        c.execute("DELETE FROM meta WHERE key='log_anchor_mark'")
    else:
        c.execute("INSERT INTO meta(key, value) VALUES ('log_anchor_mark', ?) ON CONFLICT(key) DO UPDATE SET "
                  "value=excluded.value", (value,))
    c.commit()
    c.close()


def _try(fn):
    try:
        fn()
        return "ACCEPTED"
    except REFUSED as e:
        return f"REFUSED {type(e).__name__}: {e}"


def _restore_once(lay):
    doc = _doc(lay)
    doc["checkpoints"] = []
    _put(lay, doc)                                                      # genuine incident: inventory INVALID
    damaged = (Path(lay["anchor"]).read_bytes(), Path(lay["witness"]).read_bytes())
    mark_before = _mark(lay)
    s = SqliteStateStore(lay["db"], verify_on_open=False)
    head = store_head(s)
    auth = recovery_authorization("restore", head, expires_in_h=20, replaces=_anchor(lay).recovery_binding(),
                                  nonce=uuid.uuid4().hex)
    _anchor(lay, authorize=authorizer()).restore(s, authorization=auth)
    s.close()
    later = _proc(lay, more=1, anchor=True)
    assert later["started"] and later["head"]["seq"] > head["seq"]
    return damaged, mark_before, head, auth


def _replay_restore(lay, auth):
    s = SqliteStateStore(lay["db"], verify_on_open=False)
    try:
        return _try(lambda: _anchor(lay, authorize=authorizer()).restore(s, authorization=auth))
    finally:
        s.close()


# ------------------------------------------------------------------------------------------------- P3-PC-01 tests
def test_p3_pc01_restore_replay_with_the_mark_deleted_is_refused(tmp_path):
    """ABSENT. Probe test_restore_replay_with_mark_row_deleted; pre-fix 'ABSENT mark replay: ACCEPTED | restart started:
    True | lost events: 9'."""
    lay, *_ = _anchored_twice(tmp_path)
    damaged, _mb, head, auth = _restore_once(lay)
    _cut(lay, head["seq"])                                              # attacker: cut back ...
    Path(lay["anchor"]).write_bytes(damaged[0])
    Path(lay["witness"]).write_bytes(damaged[1])
    _set_mark(lay, None)                                                # ... and delete ONE meta row
    res = _replay_restore(lay, auth)
    assert res.startswith("REFUSED PolicyDenied") and "mark is MISSING" in res, res
    out = _proc(lay)
    assert out["started"] is False and out["read_only"] is True, out


def test_p3_pc01_restore_replay_with_another_stores_mark_copied_in_is_refused(tmp_path):
    """ALTERNATE ROOT: the mark row replaced by a MAC-valid mark of ANOTHER store id (same checkpoint key, copied from
    its file) stands for nothing of this store's: as good as absent."""
    from tests.dev.test_cp23_anchor_inventory import _lay
    lay, *_ = _anchored_twice(tmp_path / "this")
    other = _lay(tmp_path / "other")
    s2 = SqliteStateStore(other["db"])
    _anchor(other, store_id="another-store").open_for_start(s2)
    s2.close()
    damaged, _mb, head, auth = _restore_once(lay)
    _cut(lay, head["seq"])
    Path(lay["anchor"]).write_bytes(damaged[0])
    Path(lay["witness"]).write_bytes(damaged[1])
    _set_mark(lay, _mark(other))
    res = _replay_restore(lay, auth)
    assert res.startswith("REFUSED PolicyDenied") and "another-store" in res, res


def test_p3_pc01_adopt_replay_with_anchor_witness_and_mark_deleted_is_refused(tmp_path):
    """ABSENT + ALTERNATE ROUTE (adopt). Probe test_adopt_replay_with_mark_row_deleted; pre-fix 'adopt replay, mark
    deleted: ACCEPTED | restart started: True'. Nothing of the inventory is left, so the store's own genesis (written
    with the mark-era idempotency key, bound by the authorization's head hash) says a mark must exist."""
    lay, *_ = _anchored_twice(tmp_path)
    os.unlink(lay["anchor"])
    os.unlink(lay["witness"])
    s = SqliteStateStore(lay["db"], verify_on_open=False)
    head = store_head(s)
    auth = recovery_authorization("adopt", head, expires_in_h=20, nonce=uuid.uuid4().hex)
    _anchor(lay, authorize=authorizer()).adopt(s, authorization=auth)
    s.close()
    assert _proc(lay, more=1, anchor=True)["started"]
    _cut(lay, head["seq"])
    os.unlink(lay["anchor"])
    os.unlink(lay["witness"])
    _set_mark(lay, None)
    s = SqliteStateStore(lay["db"], verify_on_open=False)
    res = _try(lambda: _anchor(lay, authorize=authorizer()).adopt(s, authorization=auth))
    s.close()
    assert res.startswith("REFUSED PolicyDenied") and "genesis" in res and "MISSING" in res, res
    assert _proc(lay)["started"] is False


def test_p3_pc01_mark_deleted_under_the_current_inventory_is_refused_at_start(tmp_path):
    """ABSENT without any recovery: before, anchor() silently wrote a new mark ('a store from before marks')."""
    lay, *_ = _anchored_twice(tmp_path)
    _set_mark(lay, None)
    out = _proc(lay, anchor=True)
    assert out["started"] is False and out["read_only"] is True and "mark is MISSING" in out["refused"], out
    assert _mark(lay) is None                                           # never re-created automatically


def test_p3_pc01_older_mark_under_the_current_inventory_is_refused(tmp_path):
    """OLDER COPY of the mark alone (two generations back; one generation back is the crash window between the
    witness's and the mark's write, covered by test_cp23_anchor_inventory's crash tests)."""
    lay, *_ = _anchored_twice(tmp_path)
    old = _mark(lay)
    assert _proc(lay, more=1, anchor=True)["started"]
    assert _proc(lay, more=1, anchor=True)["started"]
    _set_mark(lay, old)
    out = _proc(lay)
    assert out["started"] is False and "older copy of the mark" in out["refused"], out


@pytest.mark.parametrize("keep", ["anchor", "witness"])
def test_p3_pc01_older_copy_needs_all_three_locations(tmp_path, keep):
    """OLDER COPY: the replay with the older mark (probe test_restore_replay_with_older_mark_written_back) writes back
    the mark AND the inspected anchor AND witness bytes. Leaving either file current refuses it: the residual's writer
    set is exactly store file + anchor file + witness location together (CR-DRAFT-CP22-03)."""
    lay, *_ = _anchored_twice(tmp_path)
    damaged, mark_before, head, auth = _restore_once(lay)
    _cut(lay, head["seq"])
    if keep != "anchor":
        Path(lay["anchor"]).write_bytes(damaged[0])
    if keep != "witness":
        Path(lay["witness"]).write_bytes(damaged[1])
    _set_mark(lay, mark_before)
    res = _replay_restore(lay, auth)
    assert res.startswith("REFUSED"), res
    assert _proc(lay)["started"] is False


def test_p3_pc01_genesis_carries_the_mark_era_key_and_a_bootstrap_crash_still_starts(tmp_path):
    """EMPTY: a store holding only its own genesis and no mark (the crash between the genesis commit and the first
    inventory write) is still the first bootstrap; the genesis envelope carries the mark-era idempotency key."""
    from asmh.core import log_anchor as LA
    from tests.dev.test_cp23_anchor_inventory import _lay
    lay = _lay(tmp_path)
    s = SqliteStateStore(lay["db"])
    LA._write_genesis(s, "cp23-test-store")
    first = next(iter(s.iter_events())).envelope
    assert first["idempotency_key"] == LA.GENESIS_MARKED_KEY and LA._genesis_requires_mark(s)
    s.close()
    assert _mark(lay) is None
    out = _proc(lay, anchor=True)
    assert out["started"] and out["state"]["status"] == "VALID", out
    assert _mark(lay) is not None


# ------------------------------------------------------------------------------------------------- P3-PC-02
def _interrupted_held_shred(w, monkeypatch):
    rid = w.dp.store.write(w.a, "SPEC", b"A protected")
    real = w.dp.kms.shred_project
    monkeypatch.setattr(w.dp.kms, "shred_project", lambda *a, **k: (_ for _ in ()).throw(OSError("crash")))
    with pytest.raises(OSError):
        w.p.cp.shred_project(w.a, reason="erasure", authorization=key_authorization(w, "shred", w.a))
    monkeypatch.setattr(w.dp.kms, "shred_project", real)
    w.dp.store.place_hold(w.a, rid, by=HUMAN, reason="litigation hold placed after the intent")
    return rid


def _escalations(w):
    with w.p.store.read() as u:
        return [a for a in u.projections.list("approval") if a.data.get("project_id") == w.ops
                and a.data.get("kind") == "ESCALATION"]


def test_p3_pc02_a_refused_shred_intent_never_stops_retention_and_is_escalated_once(w, monkeypatch):
    """Probe test_held_pending_shred_of_A_stops_lifecycle_for_all_projects; pre-fix 'job results: ['FAILED:
    PolicyDenied: shred intent ...: project ... is under legal hold ...'] | lifecycle.run calls: 0'."""
    rid = _interrupted_held_shred(w, monkeypatch)
    calls = []
    monkeypatch.setattr(w.dp.lifecycle, "run", lambda *a, **k: calls.append(1) or {"ran": True})
    jobs = w.p.cp.maintenance(w.dp.project)
    assert jobs.run_due()["data_lifecycle"] == "RAN"
    assert len(calls) == 1 and jobs.state("data_lifecycle")[1]["status"] == "OK"
    esc = _escalations(w)
    assert len(esc) == 1, esc
    wait = w.p.proj("record:persistent_wait", esc[0].data["subject"]["id"]).data
    assert wait["status"] == "ESCALATED" and wait["key"].startswith("shred-intent:") \
        and "legal hold" in wait["escalation"]["reason"], wait
    assert w.p.proj("project", w.ops).data.get("on_hold") is True
    for _ in range(3):                                                  # later rounds: held, never re-asked, no error
        out = w.p.cp.run_data_lifecycle()
        assert [s["wait"] for s in out["shreds"]] == ["HELD"] and out["retention"] == {"ran": True}
    assert len(calls) == 4 and len(_escalations(w)) == 1
    assert w.dp.kms.project_status(w.a) == "ACTIVE" and w.dp.store.get(rid).status == "ACTIVE"
    # the owner releases the legal hold, GRANTS the escalation and releases the operations project's hold
    w.dp.store.release_hold(w.a, rid, by=HUMAN)
    from tests.dev.test_integration_flow import OWNER as owner
    w.p.approvals.grant(esc[0].entity_id, owner, esc[0].data["binds_digest"])
    w.p.cp.lifecycle.release_hold(w.ops, actor={"id": "asmh-control-plane", "kind": "service"},   # the K4 hold API
                                  expected_version=w.p.proj("project", w.ops).version)
    out = w.p.cp.run_data_lifecycle()
    assert [s.get("status") for s in out["shreds"]] == ["SHREDDED"] and w.dp.kms.project_status(w.a) == "SHREDDED"
    assert w.p.cp.run_data_lifecycle()["shreds"] == [] and len(calls) == 6


def test_p3_pc02_an_unexpected_shred_failure_still_runs_retention_then_fails_the_job(w, monkeypatch):
    """ALTERNATE PATH: a KMS that keeps failing is a job error (retried), but retention for every project runs first."""
    w.dp.store.write(w.a, "SPEC", b"A protected")
    monkeypatch.setattr(w.dp.kms, "shred_project", lambda *a, **k: (_ for _ in ()).throw(OSError("kms down")))
    with pytest.raises(OSError):
        w.p.cp.shred_project(w.a, reason="erasure", authorization=key_authorization(w, "shred", w.a))
    calls = []
    monkeypatch.setattr(w.dp.lifecycle, "run", lambda *a, **k: calls.append(1) or {})
    jobs = w.p.cp.maintenance(w.dp.project)
    res = jobs.run_due()["data_lifecycle"]
    assert res.startswith("FAILED: OSError") and calls == [1], res
    assert _escalations(w) == []                                       # a transient failure is not an owner item


def test_p3_pc02_the_direct_call_still_raises_for_a_refused_intent(w, monkeypatch):
    _interrupted_held_shred(w, monkeypatch)
    with pytest.raises(PolicyDenied, match="legal hold"):
        w.p.cp.complete_project_shreds()
    assert _escalations(w) == []


# ------------------------------------------------------------------------------------------------- P3-PC-03
def test_p3_pc03_a_forged_kms_tombstone_is_a_key_loss_not_a_shred(w):
    """ALTERED TOGETHER WITH ITS OWN METADATA. Probe test_forged_tombstone_hides_a_key_loss; pre-fix 'record status:
    ACTIVE | proofs naming it: 0 | problems: [] | key_losses: [] | read: NotFound: ... was crypto-shredded'."""
    from asmh.security.api import KeyUnavailable
    rid = w.dp.store.write(w.a, "SPEC", b"protected spec body")
    assert w.p.cp.data_protection_problems(encryption_status=OK_ENC) == []
    with w.dp.kms._lock:
        w.dp.kms._c.execute("DELETE FROM dek WHERE record=?", (rid,))
        w.dp.kms._c.execute("INSERT INTO dek_destroyed VALUES (?, 0)", (rid,))
    probs = w.p.cp.data_protection_problems(encryption_status=OK_ENC)
    assert any(rid in p and "lost" in p for p in probs), probs
    with pytest.raises(KeyUnavailable, match="tombstone") as e:
        w.dp.store.read(w.a, rid)
    assert e.value.key_status == "LOST"
    assert any(rid in what for _p, what, _at in w.dp.kms.key_losses())
    assert w.dp.store.missing_data_keys() == [(w.a, rid)]


def test_p3_pc03_a_forged_kms_project_shred_is_a_problem_and_a_key_loss(w):
    """ALTERNATE ROUTE of the same class: the KMS file's project status SHREDDED (its keys deleted) with no shred in the
    log. Before: missing_data_keys and the content-key check skipped the project, read() said 'crypto-shredded'."""
    from asmh.security.api import KeyUnavailable
    rid = w.dp.store.write(w.a, "SPEC", b"protected spec body")
    assert w.p.cp.data_protection_problems(encryption_status=OK_ENC) == []
    with w.dp.kms._lock:
        w.dp.kms._c.execute("DELETE FROM dek WHERE project=?", (w.a,))
        w.dp.kms._c.execute("DELETE FROM kek WHERE project=?", (w.a,))
        w.dp.kms._c.execute("INSERT INTO project_key VALUES (?, 'SHREDDED', 0, 'forged', NULL) ON CONFLICT(project) "
                            "DO UPDATE SET status='SHREDDED'", (w.a,))
    probs = w.p.cp.data_protection_problems(encryption_status=OK_ENC)
    assert any(w.a in p and "no crypto-shred of it is recorded" in p for p in probs), probs
    assert any(rid in p and "lost" in p for p in probs), probs
    with pytest.raises(KeyUnavailable) as e:
        w.dp.store.read(w.a, rid)
    assert e.value.key_status == "LOST"


def test_p3_pc03_genuine_shreds_and_deletions_still_read_as_such(w, monkeypatch):
    """Controls: an interrupted shred (log SHRED_PENDING, KMS shredded, records still ACTIVE), a completed shred and a
    deletion in flight (the key destroyed, the record not updated yet) are destructions, not losses."""
    rid_a = w.dp.store.write(w.a, "SPEC", b"A")
    real = w.dp.store.mark_project_shredded
    monkeypatch.setattr(w.dp.store, "mark_project_shredded", lambda *a, **k: (_ for _ in ()).throw(OSError("crash")))
    with pytest.raises(OSError):
        w.p.cp.shred_project(w.a, reason="erasure", authorization=key_authorization(w, "shred", w.a))
    assert w.dp.store.get(rid_a).status == "ACTIVE" and w.dp.kms.project_status(w.a) == "SHREDDED"
    assert w.dp.store.missing_data_keys() == []
    with pytest.raises(Exception, match="crypto-shredded"):
        w.dp.store.read(w.a, rid_a)
    monkeypatch.setattr(w.dp.store, "mark_project_shredded", real)
    assert [s["status"] for s in w.p.cp.complete_project_shreds()] == ["SHREDDED"]
    rid_b = w.dp.store.write(w.b, "TEST_DATA", b"B")
    w.dp.store._c.execute("INSERT INTO pending VALUES (?,?,?,?,?)",
                          (new_id("evd"), w.b, "request", 0.0, '{"ids": ["%s"], "done": {}}' % rid_b))
    w.dp.kms.destroy(rid_b)                                             # the crash right after the key's destruction
    assert w.dp.store.missing_data_keys() == []
    with pytest.raises(Exception, match="crypto-shredded"):
        w.dp.store.read(w.b, rid_b)
    w.dp.store.complete_pending(signer=w.signer)
    assert w.p.cp.data_protection_problems(encryption_status=OK_ENC) == []


# ------------------------------------------------------------------------------------------------- note n-3
def test_n3_nothing_to_tag_needs_the_verification_controllers_settlement(repo):  # noqa: F811
    """Note n-3: an empty, candidate-less settlement of the current run that does NOT name the verification controller
    as its writer is refused (fail closed) like an absent one."""
    from asmh.core.api import Conflict, InMemoryStateStore
    from tests.dev.test_checkpoints import world as cp_world
    from tests.dev.test_cp23_last_good_no_tree import _settled, _verified
    for by in (None, "asmh-control-plane", "builder-1"):
        wd, cps = cp_world(InMemoryStateStore(), repo)
        t, r = _verified(wd, cps, "RESEARCH", bundle_only=True, obligation_set=None)
        obs = _settled(r)
        obs = {k: v for k, v in obs.items() if k != "by"} if by is None else {**obs, "by": by}
        wd.put("task", t, "SUCCEEDED", {"obligation_set": obs})
        with pytest.raises(Conflict, match="verification controller"):
            cps.tag_last_good(t)
        assert cps.last_good(t) is None
    wd, cps = cp_world(InMemoryStateStore(), repo)
    t, r = _verified(wd, cps, "RESEARCH", bundle_only=True)
    assert cps.tag_last_good(t)["outcome"] == "NO_WORK_TREE"           # control: the controller's settlement
