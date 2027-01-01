"""Checkpoint 23 fix wave 2, data protection and owner-decision trust paths (pass-2 review
/mnt/project-files/sdlc-harness/impl/phase1-ws-a/cp23/pass2-policy-core.md; probes /tmp/w23-p2-probe/policy-core/).

* P2-POLICY-CORE-01 (P1): `complete_project_shreds` (the data_lifecycle job) completed ANY latest SHRED_PENDING row:
  no owner check, no legal-hold check, and a signed proof naming whoever the row named. Now the SHRED_PENDING intent
  keeps the owner's signed envelope and completion re-verifies it (owner key of the signer register, plane, project,
  operation, the `prior` status the owner saw, in force when the intent was recorded, nonce and digest used by this
  intent only), re-checks every legal hold, and the proof names the decider from the verified envelope. Under a
  cipher a key-status record is accepted only from a sealed row.
* Fpolicy-09 (PARTIAL): a consistent forgery (a plaintext event appended with the public code plus the row it "wrote")
  was served as "legacy". Now the protected store fixes the point from which everything must be sealed (the first
  sealed event, or the sequence at which the cipher was installed, whichever is lower): a plaintext event at or after
  it fails chain verification (the store goes read-only), its payload is refused, and a plaintext row it names is
  refused.
* Fpolicy-07 (PARTIAL): the restore replays that wrote the inspected anchor/witness bytes back (or deleted the witness
  again) after a store cut, and the adopt replay (no 24 h cap, no nonce). Now every anchor write also records a MACed
  mark IN THE STORE FILE (generation, highest anchored seq, consumed owner authorizations), outside the event rows a
  cut removes; restore and adopt refuse a consumed nonce/envelope and a head below the marked seq, start refuses an
  anchor older than the store's mark, and adopt has the 24 h cap and needs a nonce.
* Fpolicy-08 (PARTIAL) / P2-POLICY-CORE-03: the plane's artifact and evidence stores (and any store built with the
  plane's cipher) apply the sensitive-class gate; the gate reads only the composed status check, never a caller's
  stand-in status.
* P2-POLICY-CORE-02: the EventDraft static scan resolves f-string subject types built from module constants.
* P2-POLICY-CORE-04: a protected record whose data key the KMS lacks (an older KMS copy) is a recorded KEY LOSS and a
  data-protection problem, never "crypto-shredded" (a shred changes the record's status and has a proof).
* P2-POLICY-CORE-05: the F-core-01 genesis carries only the store's identity: it is the one allowed plaintext record
  of a store protected after its first start (exact shape checked); anything else plaintext is still counted.

TRUST ANCHORS (owner standing rule). What each check trusts and who can write it:
* the owner's signer register (governance; human `owner` keys) and the owner's DSSE envelope, now stored inside the
  sealed SHRED_PENDING record and re-verified at completion;
* the state store's sealed rows (needs the project's content key from the KMS; a store-file writer alone cannot forge
  one) and the protection start point derived from the log (first sealed event) and the cipher installation;
* the protected store's hold table (humans) re-read at completion;
* the anchor mark in the store's meta table (MAC under the checkpoint key; the plane holds the key, a store-file
  writer can delete the mark but not forge it), next to the anchor file and the witness;
* the composed encryption-status port (set by whoever composes the plane), never a per-call argument;
* the protected store's record status + deletion proofs vs the KMS's data-key rows.
Probes: ABSENT (no envelope in the intent; witness deleted; anchor+witness deleted; data key deleted), EMPTY (adopt
with no nonce), OLDER COPY (inspected anchor/witness bytes written back after a cut; an older KMS copy; an older valid
anchor+witness pair over a longer store), ALTERED TOGETHER WITH ITS OWN METADATA (plaintext event + its row; a sealed
SHRED_PENDING written with a fake decision; a genesis with extra content), ALTERNATE PATH/ROUTE (the data_lifecycle
job instead of shred_project; adopt instead of restore; artifact/evidence store instead of the protected store; an
evidence store built directly with the plane's cipher; a stand-in status call).
Residual (stated, not fixed; CR-DRAFT-CP22-03.md, restated at pass 3 in test_cp23_fix3_data.py): an actor who writes
the store file (tail cut + an older mark row), the anchor file and the witness together can put back an older
consistent triple and, within 24 h, replay an authorization consumed after it; closing that needs an external,
owner/governance-held monotonic anchor.
"""
from __future__ import annotations

import json
import os
import sqlite3
import uuid
from pathlib import Path

import pytest

from asmh.core.api import RUNTIME_PHASE, PolicyDenied, SqliteStateStore, Unavailable, ValidationError, new_id, store_head
from tests.dev.conftest import *  # noqa: F401,F403
from tests.dev.test_cp23_fix_data import OK_ENC, hold, key_authorization, w  # noqa: F401
from tests.dev.test_cp23_project_encryption import _evidence, _svc, _V, world  # noqa: F401

REFUSED = (PolicyDenied, Unavailable, ValidationError)


def _attacker_put(w, rtype, rid, data, project_id):
    """A second connection with NO cipher and NO classifier: a plaintext event chained correctly + its matching row
    (what a writer of the state-store FILE can do with the public code; no KMS, no owner key)."""
    from tests.dev.test_integration_flow import Clock, Platform
    s2 = SqliteStateStore(w.p.store.path)
    Platform(s2, Clock()).eng.put_record(rtype, rid, data, project_id=project_id, actor=_svc(),
                                         idempotency_key="atk-" + rid)
    s2.close()


def _status(w, pid):
    return [r["status"] for r in w.p.cp._key_status_records() if r["subject_project"] == pid]


# ------------------------------------------------------------------------------------------- P2-POLICY-CORE-01
def test_p2_01_forged_plaintext_shred_pending_is_never_completed(w):
    """Probe test_p2_forged_key_status.py. Pre-fix: statuses seen [(True, 'SHRED_PENDING')], completed
    [{'status': 'SHREDDED', ...}], KMS status of A SHREDDED and the held record SHREDDED."""
    rid_held = w.dp.store.write(w.a, "SPEC", b"HELD CONTENT")
    hold(w, "place", w.a, rid_held, "litigation")
    _attacker_put(w, "project_key_status", new_id("art"),
                  {"project_id": w.ops, "subject_project": w.a, "status": "SHRED_PENDING", "reason": "forged",
                   "at": 0, "by": {"kind": "human", "id": "olivia-owner"}}, w.ops)
    with pytest.raises(PolicyDenied, match="not sealed"):              # fail closed: the forged row is refused
        w.p.cp.complete_project_shreds()
    assert any("not sealed" in p for p in w.p.cp.data_protection_problems(encryption_status=OK_ENC))
    assert w.dp.kms.project_status(w.a) == "ACTIVE"
    assert w.dp.store.get(rid_held).status == "ACTIVE" and w.dp.store.read(w.a, rid_held) == b"HELD CONTENT"


def _sealed_pending(w, project, decision, extra=None):
    """A SEALED SHRED_PENDING row written through the plane's own (cipher-holding) engine: what an actor with the KMS
    and the store could write. Completion must still need the owner's envelope."""
    return w.p.cp._record_key_status(project, "SHRED_PENDING", "forged", decision, extra)


def test_p2_01_sealed_shred_pending_without_a_valid_owner_envelope_is_refused(w):
    cp = w.p.cp
    fake = {"by": {"kind": "human", "id": "olivia-owner"}, "authorization": "sha256:" + "0" * 64, "nonce": "n"}
    _sealed_pending(w, w.a, fake)                                       # ABSENT envelope
    with pytest.raises(PolicyDenied, match="owner"):
        cp.complete_project_shreds()
    assert w.dp.kms.project_status(w.a) == "ACTIVE"
    env_b = key_authorization(w, "shred", w.b)                          # a genuine envelope for ANOTHER project
    _sealed_pending(w, w.a, fake, {"envelope": env_b})
    with pytest.raises(REFUSED):
        cp.complete_project_shreds()
    assert w.dp.kms.project_status(w.a) == "ACTIVE" and w.dp.kms.project_status(w.b) == "ACTIVE"


def test_p2_01_genuine_envelope_reused_in_a_forged_intent_is_refused_hold_and_single_use(w):
    """ALTERNATE ROUTE: an owner envelope the direct path refused (legal hold) placed into a sealed intent; then an
    envelope already consumed by a completed shred placed into another intent."""
    cp = w.p.cp
    rid = w.dp.store.write(w.a, "SPEC", b"HELD")
    hold(w, "place", w.a, "class:SPEC", "litigation")
    env = key_authorization(w, "shred", w.a)
    with pytest.raises(PolicyDenied, match="legal hold"):
        cp.shred_project(w.a, reason="erasure", authorization=env)
    grant = w.dp.owner_authorizer(env, {"capability": "PROJECT_KEY_CONTROL", "operation": "shred", "project": w.a,
                                        **cp.project_key_binding(w.a)})
    decision = {"by": {"kind": "human", "id": grant["decided_by"]}, "authorization": grant["authorization"],
                "nonce": grant["nonce"]}
    _sealed_pending(w, w.a, decision, {"envelope": env, "prior": None})
    with pytest.raises(PolicyDenied, match="legal hold"):
        cp.complete_project_shreds()                                    # the hold is re-checked at completion
    assert w.dp.kms.project_status(w.a) == "ACTIVE" and w.dp.store.get(rid).status == "ACTIVE"


def test_p2_01_interrupted_genuine_shred_completes_from_the_verified_envelope(w, monkeypatch):
    rid = w.dp.store.write(w.a, "SPEC", b"A protected")
    real = w.dp.kms.shred_project
    monkeypatch.setattr(w.dp.kms, "shred_project", lambda *a, **k: (_ for _ in ()).throw(OSError("crash")))
    with pytest.raises(OSError):
        w.p.cp.shred_project(w.a, reason="erasure", authorization=key_authorization(w, "shred", w.a))
    assert _status(w, w.a) == ["SHRED_PENDING"]
    monkeypatch.setattr(w.dp.kms, "shred_project", real)
    hold(w, "place", w.a, rid, "placed after the intent")
    with pytest.raises(PolicyDenied, match="legal hold"):
        w.p.cp.complete_project_shreds()
    assert w.dp.kms.project_status(w.a) == "ACTIVE" and w.dp.store.get(rid).status == "ACTIVE"
    hold(w, "release", w.a, rid)
    out = w.p.cp.complete_project_shreds()
    assert [o["status"] for o in out] == ["SHREDDED"] and w.dp.kms.project_status(w.a) == "SHREDDED"
    proof = [p for p in w.dp.store.proofs() if p["proof"]["project_id"] == w.a][-1]
    assert proof["proof"]["authorized_by"]["id"] == "olivia-owner" and proof["proof"]["authorized_by"]["keyid"]
    assert w.p.cp.complete_project_shreds() == []


# ------------------------------------------------------------------------------------------- Fpolicy-09
def test_fpolicy09_consistent_plaintext_forgery_on_a_protected_store_is_refused(w):
    """Probe test_forged_plaintext_record_is_served_as_legacy. Pre-fix: 'served: FORGED CONSISTENT PLAINTEXT | chain
    ok: True'."""
    rid = new_id("art")
    _attacker_put(w, "note", rid, {"project_id": w.a, "text": "FORGED CONSISTENT PLAINTEXT"}, w.a)
    with pytest.raises(PolicyDenied, match="not sealed"):
        with w.p.store.read() as u:
            u.projections.get("record:note", rid)
    report = w.p.store.verify_chain()
    assert not report.ok and any("plaintext" in p.reason for p in report.problems), report.problems
    with w.p.store.read() as u:
        ev = [e for e in u.events.since(0) if e.subject_id == rid][0]
    with pytest.raises(PolicyDenied):
        ev.payload                                                      # noqa: B018 - the payload is refused
    assert any("not sealed" in p for p in w.p.cp.data_protection_problems(encryption_status=OK_ENC))


def test_fpolicy09_a_fresh_handle_with_the_cipher_refuses_the_forgery_too(w):
    """OLDER COPY / ALTERNATE ROOT of the start point: a process that installs the cipher AFTER the forgery was
    appended still refuses it (the point comes from the first sealed event in the log, not from install time)."""
    rid = new_id("art")
    _attacker_put(w, "note", rid, {"project_id": w.a, "text": "FORGED"}, w.a)
    s3 = SqliteStateStore(w.p.store.path, verify_on_open=False)
    s3.content_cipher = w.dp.cipher
    try:
        with pytest.raises(PolicyDenied):
            with s3.read() as u:
                u.projections.get("record:note", rid)
        assert not s3.verify_chain().ok
    finally:
        s3.close()


# ------------------------------------------------------------------------------------------- Fpolicy-07
def _replay(lay, op, auth):
    from tests.dev.test_cp23_anchor_inventory import _anchor, authorizer
    s = SqliteStateStore(lay["db"], verify_on_open=False)
    try:
        getattr(_anchor(lay, authorize=authorizer()), op)(s, authorization=auth)
        return "ACCEPTED"
    except REFUSED as e:
        return f"REFUSED {type(e).__name__}: {e}"
    finally:
        s.close()


def test_fpolicy07_restore_replay_by_writing_back_the_inspected_bytes_is_refused(tmp_path):
    """Probe (a). Pre-fix: 'ACCEPTED, restart started, lost events: 9'."""
    from tests.dev.test_cp23_anchor_inventory import (_anchor, _anchored_twice, _cut, _doc, _proc, _put, authorizer,
                                                      recovery_authorization)
    lay, h1, h2, _ = _anchored_twice(tmp_path)
    doc = _doc(lay)
    doc["checkpoints"] = []
    _put(lay, doc)
    damaged = (Path(lay["anchor"]).read_bytes(), Path(lay["witness"]).read_bytes())
    s = SqliteStateStore(lay["db"], verify_on_open=False)
    head = store_head(s)
    auth = recovery_authorization("restore", head, expires_in_h=20, replaces=_anchor(lay).recovery_binding(),
                                  nonce=uuid.uuid4().hex)
    _anchor(lay, authorize=authorizer()).restore(s, authorization=auth)
    s.close()
    later = _proc(lay, more=1, anchor=True)
    assert later["started"] and later["head"]["seq"] > head["seq"]
    _cut(lay, head["seq"])
    Path(lay["anchor"]).write_bytes(damaged[0])
    Path(lay["witness"]).write_bytes(damaged[1])
    res = _replay(lay, "restore", auth)
    assert res.startswith("REFUSED") and ("already used" in res or "below seq" in res), res
    assert _proc(lay)["started"] is False


def test_fpolicy07_restore_replay_with_the_witness_deleted_again_is_refused(tmp_path):
    """Probe (b). Pre-fix: 'witness-loss replay: ACCEPTED ... lost events: 9'."""
    from tests.dev.test_cp23_anchor_inventory import (_anchor, _anchored_twice, _cut, _proc, authorizer,
                                                      recovery_authorization)
    lay, h1, h2, _ = _anchored_twice(tmp_path)
    os.unlink(lay["witness"])
    damaged_anchor = Path(lay["anchor"]).read_bytes()
    s = SqliteStateStore(lay["db"], verify_on_open=False)
    head = store_head(s)
    auth = recovery_authorization("restore", head, expires_in_h=20, replaces=_anchor(lay).recovery_binding(),
                                  nonce=uuid.uuid4().hex)
    _anchor(lay, authorize=authorizer()).restore(s, authorization=auth)
    s.close()
    assert _proc(lay, more=1, anchor=True)["started"]
    _cut(lay, head["seq"])
    Path(lay["anchor"]).write_bytes(damaged_anchor)
    os.unlink(lay["witness"])
    res = _replay(lay, "restore", auth)
    assert res.startswith("REFUSED") and ("already used" in res or "below seq" in res), res
    assert _proc(lay)["started"] is False


def test_fpolicy07_adopt_needs_the_24h_cap_and_a_nonce_and_is_single_use(tmp_path):
    """Probe (c). Pre-fix: 'adopt replay: ACCEPTED ... lost events: 9' with a 30-day envelope without a nonce."""
    from tests.dev.test_cp23_anchor_inventory import (_anchored_twice, _cut, _proc, recovery_authorization)
    lay, h1, h2, _ = _anchored_twice(tmp_path)
    os.unlink(lay["anchor"])
    os.unlink(lay["witness"])
    s = SqliteStateStore(lay["db"], verify_on_open=False)
    head = store_head(s)
    s.close()
    long_ = recovery_authorization("adopt", head, expires_in_h=24 * 30, nonce=uuid.uuid4().hex)
    assert "longer than" in _replay(lay, "adopt", long_)                                  # > 24 h
    assert "nonce" in _replay(lay, "adopt", recovery_authorization("adopt", head))         # EMPTY nonce
    auth = recovery_authorization("adopt", head, expires_in_h=20, nonce=uuid.uuid4().hex)
    assert _replay(lay, "adopt", auth) == "ACCEPTED"
    later = _proc(lay, more=1, anchor=True)
    assert later["started"] and later["head"]["seq"] > head["seq"]
    _cut(lay, head["seq"])
    os.unlink(lay["anchor"])
    os.unlink(lay["witness"])
    res = _replay(lay, "adopt", auth)
    assert res.startswith("REFUSED") and ("already used" in res or "below seq" in res), res
    assert _proc(lay)["started"] is False


def test_fpolicy07_older_valid_anchor_and_witness_over_the_store_are_a_rollback(tmp_path):
    """OLDER COPY of anchor AND witness together (store untouched): pre-fix the older consistent pair verified (the
    store's chain is longer than its checkpoints) and later history became cuttable. The store's mark refuses it."""
    from tests.dev.test_cp23_anchor_inventory import _anchored_twice, _proc
    lay = None
    lay, h1, h2, old = _anchored_twice(tmp_path)
    old_witness_gen = json.loads(old[1])["generation"]
    Path(lay["anchor"]).write_bytes(old[0])
    Path(lay["witness"]).write_bytes(old[1])
    out = _proc(lay)
    assert out["started"] is False and "rolled back" in out["refused"], (old_witness_gen, out)


def test_fpolicy07_store_mark_is_mac_protected(tmp_path):
    """ALTERED: a store-file writer cannot forge the mark (it would only refuse things, but it is checked)."""
    from tests.dev.test_cp23_anchor_inventory import _anchored_twice, _proc
    lay, h1, h2, _ = _anchored_twice(tmp_path)
    c = sqlite3.connect(lay["db"])
    raw = c.execute("SELECT value FROM meta WHERE key='log_anchor_mark'").fetchone()[0]
    doc = json.loads(raw)
    doc["generation"] = 1
    c.execute("UPDATE meta SET value=? WHERE key='log_anchor_mark'", (json.dumps(doc),))
    c.commit()
    c.close()
    out = _proc(lay)
    assert out["started"] is False and "mark" in out["refused"], out


# ------------------------------------------------------------------------------------------- Fpolicy-08
def test_fpolicy08_artifact_and_evidence_stores_refuse_customer_data_while_unproved(w):
    """Probe test_customer_data_into_plane_artifact_and_evidence_stores. Pre-fix: 'artifact store accepted
    CUSTOMER_DATA', 'evidence store accepted a CUSTOMER_DATA record'."""
    from asmh.thread.api import EvidenceStore
    assert w.p.cp.data_protection_problems()                           # real check: not proved on this volume
    arts = w.dp.artifact_store(w.a)
    # CR-0029 R3-a: in phase 1 every store refuses CUSTOMER_DATA before the data-protection gate is consulted (whatever
    # the protection status); the gate itself still refuses the class while protection is not proved
    with pytest.raises(PolicyDenied, match=f"phase {RUNTIME_PHASE}"):
        arts.put(b"customer row jane@example.com", data_class="CUSTOMER_DATA")
    ev = _evidence(w.a, 7)
    ev["rec"]["data_class"] = "CUSTOMER_DATA"
    with pytest.raises(PolicyDenied, match=f"phase {RUNTIME_PHASE}"):
        w.dp.evidence_store(w.a, _V()).append_evidence(ev)
    direct = EvidenceStore(w.tmp / "evidence" / "direct.sqlite", _V(), project_id=w.a, cipher=w.dp.cipher)
    with pytest.raises(PolicyDenied, match=f"phase {RUNTIME_PHASE}"):                 # ALTERNATE: built directly with the cipher
        direct.append_evidence(ev)
    direct.close()
    with pytest.raises(PolicyDenied, match="not proved"):              # the cipher's gate every such store applies
        w.dp.cipher.sensitive_gate("CUSTOMER_DATA")
    assert arts.put(b"synthetic", data_class="TEST_DATA")              # other classes go on


def test_fpolicy08_a_stand_in_status_call_never_opens_the_gate(w):
    """Probe test_gate_cache_opened_by_a_caller_supplied_status. Pre-fix: 'after a stand-in status call,
    CUSTOMER_DATA accepted: True | real problems now: 9'."""
    assert w.p.cp.data_protection_problems()
    assert w.p.cp.data_protection_problems(encryption_status=OK_ENC) == []
    # CR-0029 R3-a: the gate is observed directly (the stores refuse CUSTOMER_DATA in phase 1 before consulting it)
    with pytest.raises(PolicyDenied, match="not proved"):
        w.dp.store.sensitive_gate("CUSTOMER_DATA")
    with pytest.raises(PolicyDenied, match="not proved"):
        w.dp.cipher.sensitive_gate("CUSTOMER_DATA")
    w.dp.encryption_status = OK_ENC                                    # the COMPOSED check port (deployment's)
    assert w.p.cp.data_protection_problems() == []
    w.dp.store.sensitive_gate("CUSTOMER_DATA")                         # the gate opens only on the composed check
    with pytest.raises(PolicyDenied, match=f"phase {RUNTIME_PHASE}"):                 # CR-0029: still refused in phase 1 (stronger)
        w.dp.store.write(w.a, "CUSTOMER_DATA", b"customer row")
    with pytest.raises(PolicyDenied, match=f"phase {RUNTIME_PHASE}"):
        w.dp.artifact_store(w.a).put(b"customer", data_class="CUSTOMER_DATA")
    rid = w.dp.store.write(w.a, "TEST_DATA", b"synthetic customer row")
    assert w.dp.store.read(w.a, rid) == b"synthetic customer row"


# ------------------------------------------------------------------------------------------- P2-POLICY-CORE-02
def test_p2_02_event_subject_scan_resolves_fstrings_of_module_constants(tmp_path):
    from tests.dev.test_cp23_fix_data import event_subjects_written
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "m.py").write_text(
        "K = 'thing'\n"
        "def f(EventDraft, x):\n"
        "    t = f'record:{K}'\n"
        "    EventDraft('p', 'CREATED', t, 'i')\n"
        "    u = f'record:{x}'\n"
        "    EventDraft('p', 'CREATED', u, 'i')\n")
    found, unresolved = event_subjects_written(pkg)
    assert "record:thing" in found                                     # resolved from the module constant
    assert [v for _w, v in unresolved] == ["u"]                       # a runtime value stays unresolved
    from tests.dev.test_cp23_fix_data import REPO
    from asmh.security.data_protection import classify_write
    found, unresolved = event_subjects_written(REPO / "asmh")
    assert not [w_ for w_, _ in unresolved if w_.startswith("asmh.core.log_anchor")], unresolved
    assert "record:store_genesis" in found and classify_write("record:store_genesis", {}) == "EVIDENCE_AUDIT"


# ------------------------------------------------------------------------------------------- P2-POLICY-CORE-04
def test_p2_04_a_lost_record_data_key_is_a_key_loss_not_a_shred(w):
    """Probe test_p2_kms_dek_rollback.py. Pre-fix: 'problems: [] | key_losses: [] | read: NotFound: record art_...
    was crypto-shredded'."""
    from asmh.security.api import KeyUnavailable
    rid = w.dp.store.write(w.a, "SPEC", b"protected spec body")
    w.dp.encryption_status = OK_ENC
    assert w.p.cp.data_protection_problems() == []
    with w.dp.kms._lock:                                               # an older KMS copy predating this record
        w.dp.kms._c.execute("DELETE FROM dek WHERE record=?", (rid,))
    probs = w.p.cp.data_protection_problems()
    assert any(rid in p and "lost" in p for p in probs), probs
    with pytest.raises(KeyUnavailable, match="lost"):
        w.dp.store.read(w.a, rid)
    assert any(rid in what for _p, what, _at in w.dp.kms.key_losses())
    with pytest.raises(PolicyDenied, match="not proved"):              # the gate closes on it
        w.dp.store.sensitive_gate("CUSTOMER_DATA")
    with pytest.raises(PolicyDenied, match=f"phase {RUNTIME_PHASE}"):                 # CR-0029 R3-a: and phase 1 refuses the class
        w.dp.store.write(w.a, "CUSTOMER_DATA", b"x")


def test_p2_04_a_genuine_record_deletion_is_not_reported_as_loss(w):
    rid = w.dp.store.write(w.a, "TEST_DATA", b"to delete")
    w.dp.store.delete(w.a, [rid], reason="request", signer=w.signer)
    w.dp.encryption_status = OK_ENC
    assert w.p.cp.data_protection_problems() == []
    with pytest.raises(Exception, match="deleted"):
        w.dp.store.read(w.a, rid)


# ------------------------------------------------------------------------------------------- P2-POLICY-CORE-05
KEY = b"k" * 32
OPS = "prj_01J00000000000000000000OPS"


def _plane(tmp, identity_keys, *, dp_first):
    from asmh.core.api import LogAnchor
    from asmh.security.api import SigningService
    from tests.dev import test_integration_flow as IF
    from tests.dev.test_evidence import TRUST
    (tmp / "state").mkdir(mode=0o700, exist_ok=True)
    s = SqliteStateStore(tmp / "state" / "s.db")
    p = IF.Platform(s, IF.Clock(), log_anchor=LogAnchor(tmp / "anchor" / "a.json", KEY,
                                                         witness=tmp / "witness" / "w.json"))
    sgn = SigningService({k: v for k, v in identity_keys.items() if k != "run-identity"}, trust_policy=TRUST)

    def compose():
        return p.cp.compose_data_protection(
            data_root=tmp / "data", signer=sgn, operations_project=OPS, backups_root=tmp / "b",
            drills_root=tmp / "d", kms_custody_root=tmp / "c" / "kms", kms_custodian_key=bytes(range(32)),
            evidence_root=tmp / "e", artifacts_root=tmp / "a", temp_dir=tmp / "t", logs_dir=tmp / "l")
    if dp_first:
        compose()
    p.cp.start()
    if not dp_first:
        compose()
    return p, s


def test_p2_05_identity_only_genesis_is_the_allowed_plaintext_record(tmp_path, identity_keys):
    """Probe test_genesis_dp_composed_after_first_start. Pre-fix: 'state store: 1 events and 1 projections hold
    content that is not sealed per project ... a new store is required'."""
    from tests.dev import test_integration_flow as IF
    p, s = _plane(tmp_path, identity_keys, dp_first=False)
    p.cp._data_protection.encryption_status = OK_ENC
    assert p.cp.data_protection_problems() == []
    IF.to_requirements(p)                                              # later writes are sealed
    assert p.cp.data_protection_problems() == []
    assert p.cp.store.verify_chain().ok
    s.close()


def test_p2_05_a_genesis_shaped_record_with_content_is_not_exempt(tmp_path, identity_keys):
    """ALTERED: a first event that looks like a genesis but carries more than the identity stays a problem."""
    from asmh.core.eventlog import EventDraft
    from asmh.core.log_anchor import GENESIS_FORMAT
    from asmh.core.store import projection
    from asmh.core.transitions import CREATED_TYPE
    from asmh.security.api import SigningService
    from tests.dev import test_integration_flow as IF
    from tests.dev.test_evidence import TRUST
    s = SqliteStateStore(tmp_path / "s.db")
    rid, gp = new_id("art"), new_id("prj")
    data = {"format": GENESIS_FORMAT, "store_id": "x", "nonce": "00", "at": "2026-01-01T00:00:00Z",
            "project_id": gp, "customer": "Jane Roe"}
    after = {"entity_type": "record:store_genesis", "entity_id": rid, "state": "RECORDED", "version": 1, "data": data}
    with s.transaction() as u:
        ev = u.events.append(EventDraft(gp, CREATED_TYPE, "record:store_genesis", rid,
                                        {"id": "asmh-control-plane", "kind": "service"}, {"projection": after},
                                        subject_version=1, idempotency_key="store-genesis"))
        u.projections.put(projection("record:store_genesis", rid, "RECORDED", 1, data, ev.seq), expected_version=0)
    p = IF.Platform(s, IF.Clock())
    sgn = SigningService({k: v for k, v in identity_keys.items() if k != "run-identity"}, trust_policy=TRUST)
    dp = p.cp.compose_data_protection(
        data_root=tmp_path / "data", signer=sgn, operations_project=OPS, backups_root=tmp_path / "b",
        drills_root=tmp_path / "d", kms_custody_root=tmp_path / "c" / "kms", kms_custodian_key=bytes(range(32)),
        evidence_root=tmp_path / "e", artifacts_root=tmp_path / "a", temp_dir=tmp_path / "t", logs_dir=tmp_path / "l")
    dp.encryption_status = OK_ENC
    probs = p.cp.data_protection_problems()
    assert any("not sealed" in x for x in probs), probs
    s.close()


def test_p7_ir07_a_project_that_changes_hands_during_its_shred_keeps_its_keys(w, monkeypatch):
    """Fourth review of phase 7: the signer is its owner in the transaction in which the keys go. What was destroyed is recorded, whoever owns it next."""
    from asmh.core.api import quotas
    w.dp.store.write(w.a, "SPEC", b"A protected")
    lost, real = [], w.p.cp._ordered_there
    monkeypatch.setattr(quotas, "_standing", lambda v, p, who: (frozenset({"owner"} if lost else ()), True))
    monkeypatch.setattr(w.p.cp, "_ordered_there", lambda *a, **k: (lost.append(1), real(*a, **k))[1])
    with pytest.raises(PolicyDenied, match="lost a right"):
        w.p.cp.shred_project(w.a, reason="erasure", authorization=key_authorization(w, "shred", w.a))
    assert w.dp.kms.project_status(w.a) == "ACTIVE" and _status(w, w.a) == ["SHRED_PENDING"]
    lost.clear()
    monkeypatch.setattr(w.p.cp, "_ordered_there", real)
    gone = w.dp.kms.shred_project
    monkeypatch.setattr(w.dp.kms, "shred_project", lambda *a, **k: (gone(*a, **k), lost.append(1))[0])
    assert [o["status"] for o in w.p.cp.complete_project_shreds()] == ["SHREDDED"]


@pytest.mark.parametrize("operation, before, now", [("revoke", "ACTIVE", "REVOKED"), ("reinstate", "REVOKED", "ACTIVE")])
def test_p7_ir07_a_project_that_changes_hands_during_a_key_order_keeps_its_key_as_it_was(w, monkeypatch, operation, before, now):
    from asmh.core.api import quotas
    order = {"revoke": w.p.cp.revoke_project_key, "reinstate": w.p.cp.reinstate_project_key}[operation]
    if before == "REVOKED":
        w.p.cp.revoke_project_key(w.a, reason="r", authorization=key_authorization(w, "revoke", w.a))
    signed, said, asked = key_authorization(w, operation, w.a), _status(w, w.a), []
    with monkeypatch.context() as m:
        m.setattr(quotas, "_standing", lambda v, p, who: (asked.append(1), (frozenset({"owner"} if len(asked) > 1 else ()), True))[1])
        with pytest.raises(PolicyDenied, match="lost a right"):
            order(w.a, reason="r", authorization=signed)
    assert w.dp.kms.project_status(w.a) == before and _status(w, w.a) == said
    order(w.a, reason="r", authorization=key_authorization(w, operation, w.a))
    assert w.dp.kms.project_status(w.a) == now and _status(w, w.a)[-1] == now
