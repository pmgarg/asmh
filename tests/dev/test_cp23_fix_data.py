"""Checkpoint 23 fix wave, data protection and owner-decision trust paths: full-review-policy Fpolicy-01..09 and
full-review-cold Fcold-01 / Fcold-05 (probes /tmp/w23-full-probe/policy/, /tmp/w23-full-probe/cold/).

* Fpolicy-01/02: revoke, reinstate and shred of a project key are owner decisions: each needs the owner's signed
  PROJECT_KEY_CONTROL authorization (human `owner` key of the signer register, the same verifier as the waiver and
  log-anchor recovery authorizations), bound to the plane, the project, the operation, the project's latest recorded
  key status (`prior`) and a nonce, used once, at most 24 h long. A caller-supplied actor is never an authority. A
  shred is refused while any legal hold exists on the project, and it ends with a signed deletion proof (C19.4).
* Fpolicy-03: reinstate verifies the chain and the projections against the log (recover()) before it rebuilds: a cut
  log sends the store read-only and the key stays revoked.
* Fpolicy-04: a shred writes its durable intent (SHRED_PENDING, hash-chained) before anything is destroyed; every step
  is idempotent and `complete_project_shreds()` (also the data_lifecycle job) finishes it; an unopenable custodian file
  does not stop the purge of the others and is reported by data_protection_problems().
* Fpolicy-05: a KMS rolled back to before a project was keyed: the gate reads the key ids of the sealed content in the
  state store and reports every one the KMS cannot produce; a write that re-mints records the key loss.
* Fpolicy-06: the deployment evidence entry point needs the cipher (no plaintext default) and a store path under the
  plane's evidence root; the gate counts unsealed evidence rows structurally.
* Fpolicy-07: the LOG_ANCHOR_RECOVERY restore authorization is bound to the exact damaged anchor and witness bytes the
  owner inspected and a nonce; the witness records consumed authorizations and the anchored high-water sequence, so the
  same envelope cannot restore a log cut back to the old head.
* Fpolicy-08: CUSTOMER_DATA is refused (state store and protected store) while data protection is not proved.
* Fpolicy-09: an unsealed projection row is served under a cipher only when the event it names exists, is unsealed
  (written before per-project encryption) and recorded exactly this row.
* Fcold-01: every record type written in asmh/ has a data class (static scan); the composed scripted trial reaches DONE
  on a data-protected plane; a parked-effect escalation that fails is logged, never swallowed.
* Fcold-05: the run archive (opened project content) is refused on a data-protected plane, and an archive root given to
  the composition is in the checked boundary.

TRUST ANCHORS (owner standing rule). What each check trusts and who can write it:
* the owner's signer register (PolicyTrust, governance; human `owner` keys; the builder holds none) and the owner's
  DSSE authorization envelope: verified per use; replay refused by the hash-chained log (consumed nonces and the
  `prior` binding) for key control, and by the witness (consumed digests, high-water seq, bound file digests) for
  anchor restore;
* the hash-chained event log (state store; plane service user) as the record of key status and shred intent, checked
  against the signed log anchor before a reinstate rebuild;
* the KMS file (KMS service user): never its own witness for which keys existed: the sealed headers in the state store
  name the key ids that must exist;
* the protected store's hold table (and the owner's signed holds in the log, SEC-04);
* the custodian directory (custodian key): files that do not open are reported, never silently skipped.
Probes: ABSENT (no authorization / no verifier composed / KMS rows deleted / witness consumed list absent on an old
witness), EMPTY (empty nonce, empty projects), OLDER COPY (the same authorization replayed after the state moved on;
an older KMS copy; an older log head after a cut), ALTERED TOGETHER WITH ITS OWN METADATA (authorization re-signed by a
non-owner key; projection row with last_seq 0 / unknown seq), ALTERNATE PATH/ROUTE (agent actor; the reinstate rebuild
route; the deployment evidence entry; the protected store's own write; the run archive).
Residuals (stated, not fixed here): an attacker who can roll back the state store, the KMS and (for anchors) both anchor
and witness together to an older consistent copy is indistinguishable from that older state (no external monotonic
counter in phase 1); an evidence or artifact store built directly from the low-level class (EvidenceStore /
ArtifactStore default cipher=None; only tests do: no asmh/ construction omits the cipher, scanned below) or with an
explicit development `cipher=None` outside the evidence root is not scanned (probe P6 still reproduces that route).
"""
from __future__ import annotations

import logging
import os
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from asmh.core.api import RUNTIME_PHASE, PolicyDenied, Unavailable, ValidationError, new_id
from tests.dev.conftest import *  # noqa: F401,F403
from tests.dev.test_cp23_project_encryption import world, _svc, _note, _V, _evidence  # noqa: F401

OK_ENC = lambda path, **kw: {"encrypted": True}                      # noqa: E731
AGENT = {"kind": "agent_role", "id": "coder"}
REPO = Path(__file__).resolve().parents[2]


# ------------------------------------------------------------------------------------------- owner authorization
def _iso(d):
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


def key_authorization(w, operation, project, *, nonce=None, decided_by="olivia-owner", hours=(-1, 1), key=None,
                      **override):
    """The owner's signed PROJECT_KEY_CONTROL authorization for `operation` on `project`, bound to what
    ControlPlane.project_key_binding shows the owner (test owner key; production keys come from the key ceremony)."""
    from asmh.core.api import canonical_json
    from asmh.security.api import IN_TOTO_PAYLOAD_TYPE, sign_envelope
    from tests.dev.test_approvals import owner_key
    now = datetime.now(timezone.utc)
    pred = {"capability": "PROJECT_KEY_CONTROL", "projects": [project], "decided_by": decided_by,
            "decision_ref": f"owner decision ({operation} {project}, contract test)",
            "granted_at": _iso(now + timedelta(hours=hours[0])), "expires_at": _iso(now + timedelta(hours=hours[1])),
            "operation": operation, **w.p.cp.project_key_binding(project),
            "nonce": nonce if nonce is not None else uuid.uuid4().hex}
    pred.update(override)
    st = {"_type": "https://in-toto.io/Statement/v1", "subject": [],
          "predicateType": "urn:asmh:predicate:owner-authorization:v1", "predicate": pred}
    return sign_envelope(canonical_json(st), IN_TOTO_PAYLOAD_TYPE, [key or owner_key()])


def _install_owner_authorizer(w, **trust_kw):
    """The composition's owner-authorization verifier, as a deployment composes it (SEC-04)."""
    from asmh.policy.api import data_protection_authorizer
    from tests.dev.test_approvals import owner_trust
    trust = owner_trust(**trust_kw)
    w.dp.owner_authorizer = data_protection_authorizer(lambda: trust)
    who = w.p.cp.directory                                                    # P0B-01: the signer is also an owner of this plane
    w.p.cp.directory = type(who)({**who.principals, "olivia-owner": {"kind": "human", "roles": ["owner"]}})
    return w


def hold(w, operation, project, scope, reason="litigation", **override):
    """The owner places or releases a legal hold with their own signature (SEC-04)."""
    cp = w.p.cp
    env = key_authorization(w, operation, project, capability="LEGAL_HOLD",
                            **{"target": {"plane": w.dp.project, "scope": scope, "reason": reason}, **override})
    return {"place": cp.place_legal_hold, "release": cp.release_legal_hold}[operation](
        project, scope, reason=reason, authorization=env)


@pytest.fixture
def w(world):
    return _install_owner_authorizer(world)


def _status(w, pid):
    return [r["status"] for r in w.p.cp._key_status_records() if r["subject_project"] == pid]


# ------------------------------------------------------------------------------------------- Fpolicy-01 / -02
def test_fpolicy01_shred_refuses_a_caller_actor_and_a_project_under_legal_hold(w):
    """Probe P1. Pre-fix: an agent_role actor shred the whole project, the held record became SHREDDED."""
    rid = w.dp.store.write(w.a, "SPEC", b"HELD CONTENT")
    hold(w, "place", w.a, rid, "litigation")
    with pytest.raises(PolicyDenied):
        w.p.cp.shred_project(w.a, reason="agent says so", actor=AGENT)
    with pytest.raises(PolicyDenied):                            # a human-looking caller dict is no authority either
        w.p.cp.shred_project(w.a, reason="x", actor={"kind": "human", "id": "the-owner"})
    with pytest.raises(PolicyDenied, match="legal hold"):        # even the owner's authorization: held records stay
        w.p.cp.shred_project(w.a, reason="erasure", authorization=key_authorization(w, "shred", w.a))
    assert w.dp.store.get(rid).status == "ACTIVE" and w.dp.store.read(w.a, rid) == b"HELD CONTENT"
    assert w.dp.kms.project_status(w.a) == "ACTIVE" and _status(w, w.a) == []
    hold(w, "release", w.a, rid)
    hold(w, "place", w.a, "class:SPEC", "litigation")    # a class-scope hold also blocks
    with pytest.raises(PolicyDenied, match="legal hold"):
        w.p.cp.shred_project(w.a, reason="erasure", authorization=key_authorization(w, "shred", w.a))
    hold(w, "release", w.a, "class:SPEC")
    out = w.p.cp.shred_project(w.a, reason="erasure", authorization=key_authorization(w, "shred", w.a))
    assert out["status"] == "SHREDDED" and w.dp.store.get(rid).status == "SHREDDED"


def test_fpolicy02_shred_writes_a_signed_deletion_proof_naming_the_owner_from_the_key(w):
    """Probe P2. Pre-fix: no proof in store.proofs(); the status record's `by` was the caller's dict, unsigned."""
    from asmh.security.api import verify_envelope
    before = len(w.dp.store.proofs())
    out = w.p.cp.shred_project(w.a, reason="erasure request", authorization=key_authorization(w, "shred", w.a))
    proofs = w.dp.store.proofs()
    assert len(proofs) == before + 1
    proof = proofs[-1]
    assert proof["proof"]["project_id"] == w.a and proof["proof"]["proof_id"] == out["proof_id"]
    assert proof["proof"]["records"][0]["outcome"] == "PROJECT_CRYPTO_SHREDDED"
    assert proof["proof"]["authorized_by"]["id"] == "olivia-owner"
    from asmh.security.privacy import LIFECYCLE
    keys = {k["keyid"]: k["public_key_pem"] for k in w.signer.public_keys() if k["identity"] == LIFECYCLE}
    assert verify_envelope(proof["envelope"], keys).keyids                    # signed by the lifecycle signer
    rec = [r for r in w.p.cp._key_status_records() if r["subject_project"] == w.a][-1]
    assert rec["status"] == "SHREDDED" and rec["by"]["kind"] == "human" and rec["by"]["id"] == "olivia-owner"
    assert rec["authorization"].startswith("sha256:") and rec["proof_id"] == out["proof_id"]
    assert rec["proof_envelope_sha256"]


def test_fpolicy02_key_control_authorization_is_owner_only_bound_and_single_use(w):
    from tests.dev.test_approvals import owner_key
    cp = w.p.cp
    with pytest.raises(PolicyDenied):
        cp.revoke_project_key(w.a, reason="r", actor=_svc())                  # no authorization: refused
    bad = [key_authorization(w, "reinstate", w.a),                            # another operation
           key_authorization(w, "revoke", w.b),                               # another project (signed for b)
           key_authorization(w, "revoke", w.a, plane="prj_other"),            # another plane
           key_authorization(w, "revoke", w.a, prior="art_somethingelse"),    # another prior status
           key_authorization(w, "revoke", w.a, nonce=""),                     # EMPTY nonce
           key_authorization(w, "revoke", w.a, projects=[]),                  # EMPTY projects
           key_authorization(w, "revoke", w.a, hours=(-3, -1)),               # expired
           key_authorization(w, "revoke", w.a, hours=(-1, 30)),               # too long (> 24 h)
           key_authorization(w, "revoke", w.a, capability="WAIVERS")]         # another capability
    for env in bad:
        with pytest.raises((PolicyDenied, ValidationError)):
            cp.revoke_project_key(w.a, reason="r", authorization=env)
    assert w.dp.kms.project_status(w.a) == "ACTIVE"
    _install_owner_authorizer(w, roles=("security_approver",))               # signer is not an owner
    with pytest.raises(PolicyDenied):
        cp.revoke_project_key(w.a, reason="r", authorization=key_authorization(w, "revoke", w.a))
    w.dp.owner_authorizer = None                                              # ABSENT verifier
    with pytest.raises(PolicyDenied, match="verifier"):
        cp.revoke_project_key(w.a, reason="r", authorization=key_authorization(w, "revoke", w.a))
    _install_owner_authorizer(w)
    env = key_authorization(w, "revoke", w.a)
    cp.revoke_project_key(w.a, reason="incident", authorization=env)
    assert w.dp.kms.project_status(w.a) == "REVOKED"
    reinstate = key_authorization(w, "reinstate", w.a)
    cp.reinstate_project_key(w.a, reason="resolved", authorization=reinstate)
    with pytest.raises(PolicyDenied):                                         # OLDER COPY: the same revoke replayed
        cp.revoke_project_key(w.a, reason="replay", authorization=env)
    nonce = uuid.uuid4().hex
    cp.revoke_project_key(w.a, reason="again", authorization=key_authorization(w, "revoke", w.a, nonce=nonce))
    with pytest.raises(PolicyDenied, match="used"):                           # a nonce is single use, any binding
        cp.reinstate_project_key(w.a, reason="x", authorization=key_authorization(w, "reinstate", w.a, nonce=nonce))
    assert w.dp.kms.project_status(w.a) == "REVOKED"
    recs = [r for r in cp._key_status_records() if r["subject_project"] == w.a]
    assert recs[-1]["by"] == {"kind": "human", "id": "olivia-owner", "keyid": owner_key().keyid,
                              "decision_ref": recs[-1]["by"]["decision_ref"]}


# ------------------------------------------------------------------------------------------- Fpolicy-03
def test_fpolicy03_reinstate_never_rebuilds_over_a_cut_log(w):
    """Probe P3. Pre-fix: reinstate's unconditional rebuild adopted the truncated log (later record gone, not
    read-only)."""
    from asmh.core.api import projection_divergence
    extra = new_id("art")
    w.p.eng.put_record("note", extra, {"project_id": w.b, "text": "LATER COMMITTED"}, project_id=w.b, actor=_svc(),
                       idempotency_key="later")
    w.p.cp.revoke_project_key(w.a, reason="r", **_auth(w, "revoke", w.a))
    reinstate = _auth(w, "reinstate", w.a)
    head = max(e.seq for e in w.p.store.iter_events())
    c = sqlite3.connect(os.fspath(w.p.store.path))
    c.execute("DROP TRIGGER IF EXISTS events_no_delete")
    c.execute("DELETE FROM events WHERE seq=?", (head,))           # tail truncation (attacker with the file)
    c.commit()
    c.close()
    with pytest.raises(Unavailable):
        w.p.cp.reinstate_project_key(w.a, reason="r", **reinstate)
    with w.p.store.read() as u:
        assert u.projections.get("record:note", extra) is not None        # nothing rebuilt away
    assert w.p.store.read_only and projection_divergence(w.p.store).ahead
    assert w.dp.kms.project_status(w.a) == "REVOKED" and not w.dp.cipher.readable(w.a)


def _auth(w, op, pid):
    """The owner's authorization when the fix is present; the pre-fix source takes only a caller actor."""
    if getattr(w.dp, "owner_authorizer", None) is None:
        return {"actor": _svc()}
    return {"authorization": key_authorization(w, op, pid)}


def test_fpolicy03_reinstate_on_a_sound_log_rebuilds_and_reopens(w):
    w.p.cp.revoke_project_key(w.a, reason="r", authorization=key_authorization(w, "revoke", w.a))
    w.p.cp.reinstate_project_key(w.a, reason="ok", authorization=key_authorization(w, "reinstate", w.a))
    assert _note(w, w.a).data["text"].startswith("REQ-TEXT") and not w.p.store.read_only


# ------------------------------------------------------------------------------------------- Fpolicy-04
def test_fpolicy04_shred_completes_past_an_unopenable_custodian_file_and_reports_it(w):
    """Probe P4. Pre-fix: PolicyDenied from the custody purge after the KMS keys were gone; no log record, protected
    record ACTIVE, a good custodian copy still holding A's keys, data_protection_problems() empty, retry fails."""
    rid = w.dp.store.write(w.a, "SPEC", b"A protected")
    w.dp.backups.backup()                                          # custody copy holding A's keys
    bad = w.dp.custody.root / "kms-custody-000000000000000-zzzzzz.bin"
    bad.write_bytes(b"\0" * 64)                                    # unreadable copy
    out = w.p.cp.shred_project(w.a, reason="erasure", **_auth(w, "shred", w.a))
    good = [n for n in w.dp.custody.backups() if n != bad.name]
    still = sum(1 for n in good if any(e[1] == w.a for e in w.dp.custody._open(n)["dek"]))
    assert still == 0
    assert w.dp.kms.project_status(w.a) == "SHREDDED" and w.dp.store.get(rid).status == "SHREDDED"
    assert out["custody_unreadable"] == [bad.name]
    assert _status(w, w.a)[-1] == "SHRED_PENDING" and "proof_id" not in out                    # DEC28-05: that file may hold the key
    assert any(bad.name in x for x in out["proof_withheld"])
    probs = w.p.cp.data_protection_problems(encryption_status=OK_ENC)
    assert any(bad.name in p and "custodian" in p for p in probs), probs
    bad.unlink()                                                   # owner action: the unusable copy is removed
    w.p.cp.maintenance(w.ops).jobs["data_lifecycle"].fn()          # and the daily job signs the proof
    assert _status(w, w.a)[-1] == "SHREDDED"
    assert w.p.cp.data_protection_problems(encryption_status=OK_ENC) == []


def test_fpolicy04_an_interrupted_shred_is_recorded_first_reported_and_completed(w, monkeypatch):
    rid = w.dp.store.write(w.a, "SPEC", b"A protected")
    real = w.dp.store.mark_project_shredded
    monkeypatch.setattr(w.dp.store, "mark_project_shredded", lambda pid: (_ for _ in ()).throw(OSError("crash")))
    with pytest.raises(OSError):
        w.p.cp.shred_project(w.a, reason="erasure", authorization=key_authorization(w, "shred", w.a))
    assert _status(w, w.a) == ["SHRED_PENDING"]                    # the durable intent came before the destruction
    assert w.dp.kms.project_status(w.a) == "SHREDDED" and not w.dp.cipher.readable(w.a)
    probs = w.p.cp.data_protection_problems(encryption_status=OK_ENC)
    assert any("shred" in p and w.a in p for p in probs), probs
    monkeypatch.setattr(w.dp.store, "mark_project_shredded", real)
    w.p.cp.maintenance(w.ops).jobs["data_lifecycle"].fn()          # the daily job completes it
    assert _status(w, w.a)[-1] == "SHREDDED" and w.dp.store.get(rid).status == "SHREDDED"
    assert any(p["proof"]["project_id"] == w.a for p in w.dp.store.proofs())
    assert w.p.cp.data_protection_problems(encryption_status=OK_ENC) == []
    assert w.p.cp.complete_project_shreds() == []                  # idempotent


# ------------------------------------------------------------------------------------------- Fpolicy-05
def test_fpolicy05_kms_rolled_back_to_before_a_project_was_keyed_is_reported(w):
    """Probe P5. Pre-fix: key_losses() == [] and data_protection_problems() == [] although A's content is sealed under
    a key the KMS no longer has (and a write silently minted a new one)."""
    with w.dp.kms._lock:                                           # = kms.sqlite replaced by a copy predating A
        for t, col in (("dek", "project"), ("kek", "project"), ("project_key", "project")):
            w.dp.kms._c.execute(f"DELETE FROM {t} WHERE {col}=?", (w.a,))
    probs = w.p.cp.data_protection_problems(encryption_status=OK_ENC)
    assert any(w.a in p and "cannot produce" in p for p in probs), probs        # before any write: the gate sees it
    w.p.eng.put_record("note", new_id("art"), {"project_id": w.a, "text": "new"}, project_id=w.a, actor=_svc(),
                       idempotency_key="n9")
    assert [x[0] for x in w.dp.kms.key_losses()] == [w.a]          # the re-mint is a recorded loss, never silent
    assert w.p.cp.data_protection_problems(encryption_status=OK_ENC)


# ------------------------------------------------------------------------------------------- Fpolicy-06
def test_fpolicy06_deployment_evidence_entry_has_no_plaintext_default_and_stays_in_the_boundary(w, tmp_path):
    """Probe P6. Pre-fix: project_evidence_path / evidence_path_from_client defaulted to cipher=None (plaintext) and a
    store outside the evidence root was never scanned."""
    import inspect
    from asmh.thread import signed_path as SP
    for fn in (SP.project_evidence_path, SP.evidence_path_from_client):
        assert inspect.signature(fn).parameters["cipher"].default is inspect.Parameter.empty, fn.__name__
    from tests.dev.test_evidence import TRUST
    kw = dict(address=("127.0.0.1", 9), server_name="signer", client_dir=tmp_path, identity="ctrl",
              key_register=tmp_path / "reg.json", trust_policy=TRUST)
    (tmp_path / "reg.json").write_text("[]")
    with pytest.raises(PolicyDenied, match="evidence root"):       # ALTERNATE PATH: outside the boundary
        SP.project_evidence_path(w.a, store_path=tmp_path / "elsewhere" / "e.sqlite", cipher=w.dp.cipher, **kw)
    (w.tmp / "evidence").mkdir(exist_ok=True)
    _, st = SP.project_evidence_path(w.a, store_path=w.tmp / "evidence" / f"{w.a}.sqlite", cipher=w.dp.cipher, **kw)
    assert st.cipher is w.dp.cipher


def test_fpolicy06_every_production_evidence_or_artifact_store_names_its_cipher():
    """Equivalent-defect audit (ALTERNATE ROUTE): every construction of the low-level EvidenceStore / ArtifactStore in
    asmh/ passes `cipher=` explicitly (the class default None stays for contract tests; residual stated)."""
    import ast
    sites = []
    for p in sorted((REPO / "asmh").rglob("*.py")):
        for n in ast.walk(ast.parse(p.read_text())):
            if isinstance(n, ast.Call) and getattr(n.func, "id", getattr(n.func, "attr", None)) in (
                    "EvidenceStore", "ArtifactStore"):
                sites.append((f"{p.relative_to(REPO)}:{n.lineno}", any(k.arg == "cipher" for k in n.keywords)))
    assert sites and all(ok for _, ok in sites), sites


def test_fpolicy06_the_gate_counts_unsealed_evidence_rows_structurally(w):
    """Weaker variant: a row whose JSON merely CONTAINS the sealed marker as a substring counted as sealed."""
    from asmh.thread.api import EvidenceStore
    path = w.tmp / "evidence" / f"{w.b}.sqlite"
    path.parent.mkdir(exist_ok=True)
    rec = _evidence(w.b)
    rec["rec"]["note"] = '"asmh_sealed":"v1"'
    EvidenceStore(path, _V(), project_id=w.b).append_evidence(rec)      # plaintext row with the marker inside
    c = sqlite3.connect(os.fspath(path))
    raw = c.execute("SELECT envelope FROM evidence").fetchone()[0]
    c.close()
    assert '"asmh_sealed":"v1"' in raw.replace(" ", "").replace('\\"', '"')
    probs = w.p.cp.data_protection_problems(encryption_status=OK_ENC)
    assert any("evidence store" in p and "not sealed" in p for p in probs), probs


# ------------------------------------------------------------------------------------------- Fpolicy-07
def test_fpolicy07_owner_restore_authorization_cannot_be_replayed_after_a_later_cut(tmp_path):
    """Probe test_probe_policy_anchor.py. Pre-fix: the same envelope restored a log cut back to the authorized head
    ('replayed restore accepted: status VALID ... lost events: 9') and the plane started."""
    from asmh.core.api import SqliteStateStore, store_head
    from tests.dev.test_cp23_anchor_inventory import (_anchor, _anchored_twice, _cut, _doc, _proc, _put, authorizer,
                                                      recovery_authorization)
    lay, h1, h2, _ = _anchored_twice(tmp_path)
    doc = _doc(lay)
    doc["checkpoints"] = []
    _put(lay, doc)                                                     # inventory INVALID (genuine incident)
    s = SqliteStateStore(lay["db"], verify_on_open=False)
    head = store_head(s)
    binding = _binding(lay)
    auth = recovery_authorization("restore", head, expires_in_h=20, **binding)
    _anchor(lay, authorize=authorizer()).restore(s, authorization=auth)
    s.close()
    later = _proc(lay, more=1, anchor=True)                            # work committed and anchored afterwards
    assert later["started"] and later["head"]["seq"] > head["seq"]
    _cut(lay, head["seq"])                                             # attacker: cut back to the authorized head
    doc = _doc(lay)
    doc["checkpoints"] = []
    _put(lay, doc)                                                     # and strip the inventory
    s = SqliteStateStore(lay["db"], verify_on_open=False)
    assert store_head(s) == head
    with pytest.raises((PolicyDenied, Unavailable)):
        _anchor(lay, authorize=authorizer()).restore(s, authorization=auth)   # SAME envelope replayed: refused
    s.close()
    assert _anchor(lay).state().status == "INVALID"
    assert _proc(lay)["started"] is False


def _binding(lay):
    """What the owner signs for a restore: LogAnchor.recovery_binding() (getattr: pre-fix there is none)."""
    from tests.dev.test_cp23_anchor_inventory import _anchor
    a = _anchor(lay)
    return {"replaces": a.recovery_binding(), "nonce": uuid.uuid4().hex} if hasattr(a, "recovery_binding") else {}


def test_fpolicy07_restore_needs_the_binding_to_the_damaged_files_and_a_nonce(tmp_path):
    from asmh.core.api import SqliteStateStore, store_head
    from tests.dev.test_cp23_anchor_inventory import (_anchor, _anchored_twice, _doc, _put, authorizer,
                                                      recovery_authorization)
    lay, h1, h2, _ = _anchored_twice(tmp_path)
    doc = _doc(lay)
    doc["checkpoints"] = []
    _put(lay, doc)
    s = SqliteStateStore(lay["db"], verify_on_open=False)
    head = store_head(s)
    good = _binding(lay)
    for bad in ({},                                                                        # ABSENT binding
                {"replaces": good["replaces"]},                                            # no nonce
                {"replaces": good["replaces"], "nonce": ""},                               # EMPTY nonce
                {"replaces": {**good["replaces"], "anchor": "sha256:" + "0" * 64}, "nonce": "n"},   # other bytes
                {**good, "expires_in_h": 30}):                                             # longer than 24 h
        with pytest.raises(PolicyDenied):
            _anchor(lay, authorize=authorizer()).restore(s, authorization=recovery_authorization("restore", head,
                                                                                                 **bad))
    _anchor(lay, authorize=authorizer()).restore(s, authorization=recovery_authorization("restore", head, **good))
    assert _anchor(lay).state().status == "VALID"
    s.close()


# ------------------------------------------------------------------------------------------- Fpolicy-08
def test_fpolicy08_customer_data_is_refused_while_protection_is_not_proved(w):
    """Probe P9. Pre-fix: with data_protection_problems() non-empty (this volume is not dm-crypt) a CUSTOMER_DATA
    record and a ProtectedStore CUSTOMER_DATA write were accepted."""
    assert w.p.cp.data_protection_problems()                            # real encryption check: not proved here
    # CR-0029 R3-a: in phase 1 the state store and the protected store refuse CUSTOMER_DATA whatever the protection
    # status (before the data-protection gate is consulted); the gate itself is observed directly
    with pytest.raises(PolicyDenied, match=f"phase {RUNTIME_PHASE}"):
        w.p.eng.put_record("note", new_id("art"), {"project_id": w.a, "data_class": "CUSTOMER_DATA",
                                                   "text": "jane@example.com"},
                           project_id=w.a, actor=_svc(), idempotency_key="cust")
    with pytest.raises(PolicyDenied, match=f"phase {RUNTIME_PHASE}"):
        w.dp.store.write(w.a, "CUSTOMER_DATA", b"customer row")
    with pytest.raises(PolicyDenied, match="not proved"):
        w.dp.store.sensitive_gate("CUSTOMER_DATA")
    w.p.eng.put_record("note", new_id("art"), {"project_id": w.a, "text": "synthetic"}, project_id=w.a,
                       actor=_svc(), idempotency_key="syn")             # other classes go on
    assert w.p.cp.data_protection_problems(encryption_status=OK_ENC) == []
    with pytest.raises(PolicyDenied, match="not proved"):   # fix wave 2: a per-call stand-in never opens the gate
        w.dp.store.sensitive_gate("CUSTOMER_DATA")
    w.dp.encryption_status = OK_ENC                         # the COMPOSED check port proves it
    assert w.p.cp.data_protection_problems() == []
    w.dp.store.sensitive_gate("CUSTOMER_DATA")              # the gate opens on the composed check only
    with pytest.raises(PolicyDenied, match=f"phase {RUNTIME_PHASE}"):      # CR-0029: proved, still refused in phase 1 (stronger)
        w.dp.store.write(w.a, "CUSTOMER_DATA", b"customer row")
    rid = w.dp.store.write(w.a, "TEST_DATA", b"synthetic customer row")
    assert w.dp.store.read(w.a, rid) == b"synthetic customer row"


# ------------------------------------------------------------------------------------------- Fpolicy-09
def test_fpolicy09_plaintext_projection_with_last_seq_zero_or_unknown_is_refused(w):
    """Probe P7. Pre-fix: served 'FORGED PLAINTEXT' and 'FORGED 2'."""
    c = sqlite3.connect(os.fspath(w.p.store.path))
    c.execute("UPDATE projections SET data=?, last_seq=0 WHERE entity_id=?",
              ('{"project_id":"%s","text":"FORGED PLAINTEXT"}' % w.a, w.notes[w.a]))
    c.execute("UPDATE projections SET data=?, last_seq=999999 WHERE entity_id=?",
              ('{"project_id":"%s","text":"FORGED 2"}' % w.b, w.notes[w.b]))
    c.commit()
    c.close()
    for pid in (w.a, w.b):
        with pytest.raises(PolicyDenied, match="downgrade"):
            _note(w, pid)


# ------------------------------------------------------------------------------------------- Fcold-01
def test_fcold01_every_record_type_written_in_asmh_has_a_data_class():
    """Static scan (resolves put_record's type through constants, imports, module aliases, class attributes and the
    enclosing function's call sites). Pre-fix: stakeholder_map, requirement_review, persistent_wait,
    verification_environment_pin, defect_report, defect_report_delivery had no class."""
    from asmh.security.data_protection import MACHINE_CLASSES, RECORD_CLASSES
    machines = {}
    found, unresolved = record_types_written(REPO / "asmh", machines)
    assert unresolved == []
    assert len(found) > 70
    # checkpoint 27 cold review: the scan now also covers put_record_in and put_entity / _write_entity
    assert {"run_admission_stop", "rejection_limit", "owner_decision_ack", "capability_register"} <= set(found)
    missing = {t: sorted(where) for t, where in found.items() if t not in RECORD_CLASSES}
    assert missing == {}
    assert machines and {t: sorted(w) for t, w in machines.items() if t not in MACHINE_CLASSES} == {}


def test_fcold01_every_event_subject_written_directly_has_a_data_class():
    """Events appended without put_record (EventDraft): the subject type is what classify_write sees. Pre-fix:
    'policy_decision' (asmh/policy/engine.py, the PDP decision log) was refused on a protected plane, so every agent
    proposal failed closed ('policy decision point failed: ValidationError'). The engine's generic writers
    (asmh.core.transitions: machines and record:<type>) are covered by the machine and record scans."""
    from asmh.security.data_protection import classify_write
    found, unresolved = event_subjects_written(REPO / "asmh")
    assert {w.split(":")[0] for w, _ in unresolved} <= {"asmh.core.transitions"}, unresolved
    assert "policy_decision" in found
    for t in found:
        assert classify_write(t, {}) in ("SPEC", "PROMPT_TRACE", "EVIDENCE_AUDIT", "TEST_DATA", "PROJECT_MEMORY",
                                         "SOURCE_CODE"), t


def test_fcold01_every_k2_machine_has_a_data_class():
    from asmh.core.statemachines import MACHINES
    from asmh.security.data_protection import MACHINE_CLASSES
    assert set(MACHINES) <= set(MACHINE_CLASSES)


@pytest.fixture
def dp_plane(tmp_path, identity_keys):
    from asmh.core.api import SqliteStateStore
    from asmh.security.api import SigningService
    from tests.dev import test_integration_flow as IF
    from tests.dev.test_evidence import TRUST
    clk = IF.Clock()
    store = SqliteStateStore(tmp_path / "s.db", max_outbox_attempts=3, clock=clk.dt)
    p = IF.Platform(store, clk)
    sgn = SigningService({k: v for k, v in identity_keys.items() if k != "run-identity"}, trust_policy=TRUST)
    p.cp.compose_data_protection(data_root=tmp_path / "data", signer=sgn, operations_project=new_id("prj"),
                                 backups_root=tmp_path / "b", drills_root=tmp_path / "d",
                                 kms_custody_root=tmp_path / "c" / "kms", kms_custodian_key=bytes(range(32)),
                                 evidence_root=tmp_path / "e", artifacts_root=tmp_path / "a", temp_dir=tmp_path / "t",
                                 logs_dir=tmp_path / "l")
    yield p
    store.close()


def test_fcold01_requirement_review_env_pin_and_waits_write_on_a_protected_plane(dp_plane):
    """Cold probes test_cold_unclassified_records.py. Pre-fix: 'unclassified write refused' for each."""
    from asmh.verify.env_currency import EnvironmentCurrency
    from tests.dev import test_integration_flow as IF
    from tests.dev.test_cp23_bounded_waits import _place
    p = dp_plane
    IF.to_requirements(p)
    p.req.record_stakeholder_map(p.prj, IF.stakeholder_map(), recorded_by=IF.OWNER, idempotency_key="m")
    EnvironmentCurrency(p.eng, p.prj, executor=None).ensure_pinned({"image": "sha256:" + "a" * 64})
    _place(p, "VERIFICATION")
    p.cp.waits.observe(p.prj, "k", "r")


def test_fcold01_a_parked_effect_on_a_protected_plane_holds_and_escalates(dp_plane):
    from tests.dev import test_integration_flow as IF
    from tests.dev.test_cp23_bounded_waits import _drain_until_parked, _escalations, _held, _place
    p = dp_plane
    IF.to_requirements(p)
    _place(p, "VERIFICATION")

    def boom(item):
        raise RuntimeError("target unreachable")
    p.cp.dispatcher._handlers["gate.evaluate"] = ("C14.evaluator", boom)
    p.eng.put_record("fixture_note", new_id("art"), {"n": 1, "data_class": "SPEC"}, project_id=p.prj, actor=IF.SVC,
                     idempotency_key="row", then=lambda ctx: ctx.outbox("gate.evaluate", {"project_id": p.prj,
                                                                                         "gate": "G"}))
    _drain_until_parked(p)
    assert _held(p) and len(_escalations(p)) == 1
    p.cp.maintenance(p.prj).jobs["parked_effects"].fn()               # the sweep runs clean
    assert len(_escalations(p)) == 1


def test_fcold01_a_failed_parked_escalation_is_logged_not_swallowed(dp_plane, caplog, monkeypatch):
    from asmh.core.api import AsmhError
    p = dp_plane

    def fail(*a, **kw):
        raise AsmhError("escalation write refused")
    monkeypatch.setattr(p.cp, "escalate_parked_effects", fail)
    item = type("I", (), {"event_id": "evt_x", "effect": "gate.evaluate"})()
    with caplog.at_level(logging.ERROR):
        p.cp._outbox_parked(item)
    assert any("escalation write refused" in r.getMessage() and r.levelno >= logging.ERROR for r in caplog.records)


CUSTODIAN_KEY = bytes(range(32))


def test_fcold01_the_composed_scripted_trial_reaches_done_on_a_data_protected_plane(tmp_path, evidence,
                                                                                     base_registry, identity_keys,
                                                                                     monkeypatch):
    """Cold probe test_cold_trial_sealed.py: the trial of test_trial_conductor_runs_the_whole_loop_to_a_verified_
    increment on a SqliteStateStore with per-project content encryption and data classification composed BEFORE the
    project exists. Pre-fix: ValidationError 'unclassified write refused: record:stakeholder_map'."""
    from asmh.core.api import SqliteStateStore
    from asmh.security.api import SigningService
    from tests.dev import test_integration_flow as IF
    from tests.dev.test_evidence import TRUST
    sgn = SigningService({k: v for k, v in identity_keys.items() if k != "run-identity"}, trust_policy=TRUST)
    ops = new_id("prj")
    orig = IF.Platform

    def platform(*a, **kw):
        p = orig(*a, **kw)
        p.dp = p.cp.compose_data_protection(
            data_root=tmp_path / "data", signer=sgn, operations_project=ops, backups_root=tmp_path / "backups",
            drills_root=tmp_path / "drills", kms_custody_root=tmp_path / "custodian" / "kms",
            kms_custodian_key=CUSTODIAN_KEY, evidence_root=tmp_path / "evidence",
            artifacts_root=tmp_path / "artifacts", temp_dir=tmp_path / "tmpd", logs_dir=tmp_path / "logs")
        return p

    monkeypatch.setattr(IF, "Platform", platform)
    store = SqliteStateStore(tmp_path / "s.db")
    try:
        p, rec, op, agents = IF.trial(store, evidence=evidence, rounds=60, work=tmp_path / "w", merges=True,
                                      policy_registry=base_registry)
        assert not rec.errors, rec.errors
        assert rec.outcome == "DONE", (rec.outcome, rec.blockers)
        with store.read() as u:
            assert all(ev.sealed for ev in u.events.since(0))         # every event sealed per project
    finally:
        store.close()


from tests.dev.test_integration_flow import evidence  # noqa: E402,F401
from tests.dev.test_evidence import producer, signer, verifier  # noqa: E402,F401


# ------------------------------------------------------------------------------------------- Fcold-05
def test_fcold05_run_archive_is_refused_on_a_protected_plane_and_its_root_is_in_the_boundary(w, tmp_path):
    from asmh.evals import run_archive as RA
    with pytest.raises(PolicyDenied, match="per-project encryption"):
        RA.write_archive(tmp_path / "archive", "r1", w.p.store, w.a, None, {})
    assert not (tmp_path / "archive").exists()


def test_fcold05_archive_root_given_to_the_composition_is_checked(tmp_path, identity_keys):
    from asmh.core.api import SqliteStateStore
    from asmh.security.api import SigningService
    from tests.dev.test_evidence import TRUST
    from tests.dev.test_integration_flow import Clock, Platform
    p = Platform(SqliteStateStore(tmp_path / "s.db"), Clock())
    sgn = SigningService({k: v for k, v in identity_keys.items() if k != "run-identity"}, trust_policy=TRUST)
    p.cp.compose_data_protection(data_root=tmp_path / "data", signer=sgn, operations_project=new_id("prj"),
                                 backups_root=tmp_path / "b", archive_root=tmp_path / "archive")
    probs = p.cp.data_protection_problems(encryption_status=lambda path, **kw: {
        "encrypted": "archive" not in os.fspath(path), "reason": "not dm-crypt"})
    assert any(x.startswith("run archive") for x in probs), probs


# ------------------------------------------------------------------------------------------- static scan helper
def event_subjects_written(root):
    """Every subject type of an `EventDraft(...)` built in the package at `root` (positional index 2 or the
    `subject_type` keyword), resolved through module constants and f-strings made only of string constants and such
    names (checkpoint 23 fix wave 2, P2-POLICY-CORE-02: the store genesis subject f"record:{GENESIS_RECORD}"). A name
    assigned two different values in a module, or any other expression, stays unresolved. Returns ({type: {where}},
    [unresolved])."""
    import ast
    root = Path(root)
    found, unresolved = {}, []

    def module_consts(tree):
        assigns = [(t.id, n.value) for n in ast.walk(tree) if isinstance(n, ast.Assign)
                   for t in n.targets if isinstance(t, ast.Name)]
        values, ambiguous = {}, set()

        def value(v):
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                return v.value
            if isinstance(v, ast.JoinedStr):
                parts = []
                for part in v.values:
                    if isinstance(part, ast.Constant) and isinstance(part.value, str):
                        parts.append(part.value)
                    elif isinstance(part, ast.FormattedValue) and part.conversion == -1 and part.format_spec is None \
                            and isinstance(part.value, ast.Name) and part.value.id in values \
                            and part.value.id not in ambiguous:
                        parts.append(values[part.value.id])
                    else:
                        return None
                return "".join(parts)
            return None
        for _ in range(3):                         # names used inside f-strings are resolved first
            for name, v in assigns:
                got = value(v)
                if got is None:
                    continue
                if name in values and values[name] != got:
                    ambiguous.add(name)
                values[name] = got
        return {k: v for k, v in values.items() if k not in ambiguous}
    for p in sorted(root.rglob("*.py")):
        rel = p.relative_to(root.parent).with_suffix("")
        mod = ".".join(rel.parts)
        tree = ast.parse(p.read_text())
        consts = module_consts(tree)
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and getattr(node.func, "id", getattr(node.func, "attr", None))
                    == "EventDraft"):
                continue
            arg = node.args[2] if len(node.args) > 2 else next(
                (k.value for k in node.keywords if k.arg == "subject_type"), None)
            where = f"{mod}:{node.lineno}"
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                found.setdefault(arg.value, set()).add(where)
            elif isinstance(arg, ast.Name) and arg.id in consts:
                found.setdefault(consts[arg.id], set()).add(where)
            else:
                unresolved.append((where, ast.unparse(arg) if arg is not None else None))
    return found, unresolved


# the record/entity writers whose type argument a static scan resolves: (positional index, keyword, kind). "record": a
# bare record type (written as record:<type>); "entity": a full entity type (record:<type>, else a K2 machine).
# Checkpoint 27 cold review: put_record_in (the run admission stop and limit records) and the effect context's
# put_entity (record:owner_decision_ack, record:capability_register, ...) were not scanned, so two unclassified records
# were missed. asmh.core.transitions' own generic writers take the type from their callers (scanned here).
RECORD_WRITERS = {"put_record": (0, "record_type", "record"), "put_record_in": (1, "record_type", "record"),
                  "put_entity": (0, "entity_type", "entity"), "_write_entity": (2, "entity_type", "entity")}


def record_types_written(root, machines=None):
    """Every record type passed to a record writer (RECORD_WRITERS: `put_record(...)`, `put_record_in(...)`, and the
    `record:<type>` entity types of `put_entity(...)` / `_write_entity(...)`) in the package at `root`, resolved through
    module constants, tuple assignments, f-strings of constants, imports (module level and local), module aliases,
    class attributes, dict class attributes and the call sites of the enclosing function. Returns ({type: {where}},
    [unresolved]); the non-record entity types put directly go to `machines` ({type: {where}}) when it is given."""
    import ast
    root = Path(root)
    mods, imports, consts = {}, {}, {}
    for p in sorted(root.rglob("*.py")):
        rel = p.relative_to(root.parent).with_suffix("")
        mods[".".join(rel.parts[:-1] if rel.name == "__init__" else rel.parts)] = ast.parse(p.read_text())
    for mod, tree in mods.items():
        imp = imports.setdefault(mod, {})
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                base = node.module
                if node.level:
                    base = ".".join(mod.split(".")[:-node.level] + [node.module])
                for a in node.names:
                    full = f"{base}.{a.name}"
                    imp[a.asname or a.name] = ("mod", full) if full in mods else ("name", base, a.name)
            elif isinstance(node, ast.Import):
                for a in node.names:
                    imp[a.asname or a.name] = ("mod", a.name)
            elif isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Name) and isinstance(node.value, ast.Constant) \
                            and isinstance(node.value.value, str):
                        consts[(mod, t.id)] = node.value.value
                    if isinstance(t, ast.Tuple) and isinstance(node.value, ast.Tuple):
                        for a, b in zip(t.elts, node.value.elts):
                            if isinstance(a, ast.Name) and isinstance(b, ast.Constant) and isinstance(b.value, str):
                                consts[(mod, a.id)] = b.value

    def const(mod, name, depth=0):
        if (mod, name) in consts:
            return consts[(mod, name)]
        ref = imports.get(mod, {}).get(name)
        return const(ref[1], ref[2], depth + 1) if ref and ref[0] == "name" and depth < 8 else None

    def resolve(mod, a):
        if isinstance(a, ast.Constant) and isinstance(a.value, str):
            return {a.value}
        if isinstance(a, ast.JoinedStr):
            parts = []
            for part in a.values:
                if isinstance(part, ast.Constant) and isinstance(part.value, str):
                    parts.append(part.value)
                elif isinstance(part, ast.FormattedValue) and part.conversion == -1 and part.format_spec is None:
                    got = resolve(mod, part.value)
                    if not got or len(got) != 1:
                        return None
                    parts.append(next(iter(got)))
                else:
                    return None
            return {"".join(parts)}
        if isinstance(a, ast.Name):
            v = const(mod, a.id)
            return {v} if v else None
        if isinstance(a, ast.Attribute) and isinstance(a.value, ast.Name):
            ref = imports.get(mod, {}).get(a.value.id)
            if ref and ref[0] == "mod":
                v = const(ref[1], a.attr)
                return {v} if v else None
        return None

    found, unresolved = {}, []
    for mod, tree in mods.items():
        parents = {ch: n for n in ast.walk(tree) for ch in ast.iter_child_nodes(n)}
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr in RECORD_WRITERS):
                continue
            pos, kw, kind = RECORD_WRITERS[node.func.attr]
            if kind == "entity" and mod == "asmh.core.transitions":
                continue                          # the engine's generic writers: the type is their caller's
            a = node.args[pos] if len(node.args) > pos else next(
                (k.value for k in node.keywords if k.arg == kw), None)
            where = f"{mod}:{node.lineno}"
            if a is None:
                unresolved.append((where, None))
                continue
            v = resolve(mod, a)
            if v is None and isinstance(a, ast.Name):
                f = node
                while f in parents and not isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    f = parents[f]
                params = [x.arg for x in f.args.args] if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)) else []
                if a.id in params:
                    idx = params.index(a.id) - (1 if params[0] in ("self", "cls") else 0)
                    v = set()
                    scope = list(mods.items()) if not f.name.startswith("_") else [(mod, tree)]
                    for cm, ct in scope:
                        for c in ast.walk(ct):
                            if isinstance(c, ast.Call) and f.name in (getattr(c.func, "attr", None),
                                                                      getattr(c.func, "id", None)):
                                arg = c.args[idx] if idx < len(c.args) else next(
                                    (k.value for k in c.keywords if k.arg == a.id), None)
                                r = resolve(cm, arg) if arg is not None else None
                                if r is None:
                                    unresolved.append((where, f"{cm}:{c.lineno}"))
                                else:
                                    v |= r
            if v is None and isinstance(a, ast.Attribute) and isinstance(a.value, ast.Name) and a.value.id == "self":
                v = {n.value.value for n in ast.walk(tree) if isinstance(n, ast.Assign)
                     and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str) and n.value.value
                     and any(isinstance(t, ast.Name) and t.id == a.attr for t in n.targets)}
            if v is None and isinstance(a, ast.Subscript) and isinstance(a.value, ast.Attribute):
                v = {c.value for n in ast.walk(tree) if isinstance(n, ast.Assign) and isinstance(n.value, ast.Dict)
                     and any(isinstance(t, ast.Name) and t.id == a.value.attr for t in n.targets)
                     for c in n.value.values if isinstance(c, ast.Constant)}
            if not v:
                unresolved.append((where, ast.unparse(a)))
                continue
            for x in v:
                if kind == "entity" and not x.startswith("record:"):
                    if machines is not None:
                        machines.setdefault(x, set()).add(where)
                    continue
                found.setdefault(x[7:] if kind == "entity" else x, set()).add(where)
    return found, unresolved
