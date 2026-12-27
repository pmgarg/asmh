"""cp23 B1 (Fpolicy-05, owner decision 2026-12-18): per-project envelope encryption at the control plane's content
boundary is a mandatory PHASE 1 requirement (NFR-PR-01/02/04/07, LLD C19, S1.13.1/S1.13.4). Tested here:

* the state store seals every new event payload and projection data field under the project's content key (one KMS
  data key per project, AES-256-GCM, the record identity as associated data); the hash chain covers the ciphertext;
* the evidence and artifact stores and the plane's lifecycle log seal project content the same way;
* backups hold only sealed content; the restore drill opens it with a KMS RESTORED from the custodian backup;
* key revocation blocks reads and writes; crypto-shredding a project makes its content unrecoverable in the stores AND
  every backup and custodian copy, while other projects stay readable;
* ControlPlane.data_protection_problems() reports every content path that is not sealed per project.

TRUST ANCHORS (owner standing rule). What the checks trust, and who can write it:
* the KMS file (data_root/kms.sqlite, KMS service user): project keys, content keys, key status. An attacker who can
  write it can delete or swap keys (probes: missing key, key file swapped, KMS status rolled back) but cannot read
  sealed content without the key; a rolled-back status is caught by the status pinned from the hash-chained log;
* the custodian backups (custodian target, custodian key): encrypted under the custodian's key; a shred purges them;
* the state store / evidence / artifact files (plane service user): every content value is AEAD-sealed and bound to
  its project and record identity; ids, digests, versions, sequence numbers and data classes are clear metadata bound
  as associated data. Probes: ABSENT (no cipher, missing key, sealed field removed), EMPTY (empty blob), OLDER COPY
  (older ciphertext of the same record replayed), ALTERED WITH ITS OWN METADATA (ciphertext of another project moved
  in with its wrapper; plaintext downgrade of a sealed row), ALTERNATE PATH (a store opened without the cipher, a
  restored backup, a swapped key file).
Residual of the same class (stated, not fixed here): a whole projection row rolled back to an older version WITH its
older version, sequence number and ciphertext authenticates (AEAD cannot know it is old); it is caught only by the
event log (projection_divergence / recover: the row is "behind" the log and rebuilt).
"""
from __future__ import annotations

import os
import sqlite3
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, new_id
from tests.dev.conftest import *  # noqa: F401,F403
from tests.dev.test_integration_flow import Clock, Platform  # noqa: F401
from tests.dev.k5_fixtures import k5_project

CUSTODIAN_KEY = bytes(range(32))           # synthetic test key (never a deployment key)


def _svc():
    from tests.dev.test_integration_flow import SVC
    return SVC


def _owner_authorizer():
    """Checkpoint 23 fix (Fpolicy-01/02): key revocation, reinstatement and shredding are the owner's signed decisions
    (test owner key from tests/dev/test_approvals; production keys come from the owner's key ceremony)."""
    from asmh.policy.api import project_key_authorizer
    from tests.dev.test_approvals import owner_trust
    return project_key_authorizer(owner_trust())


def _owner(w, operation, project):
    """The owner's signed PROJECT_KEY_CONTROL authorization (tests/dev/test_cp23_fix_data.key_authorization)."""
    from tests.dev.test_cp23_fix_data import key_authorization
    return key_authorization(w, operation, project)


@pytest.fixture
def world(tmp_path, identity_keys):
    from asmh.core.api import SqliteStateStore
    from asmh.security.api import SigningService
    from tests.dev.test_evidence import TRUST
    store = SqliteStateStore(tmp_path / "state.db")
    p = Platform(store, Clock())
    from asmh.policy.api import Directory
    p.cp.directory = Directory({**p.cp.directory.principals, "olivia-owner": {"kind": "human", "roles": ["owner"]}})   # P0B-01
    ops, a, b = new_id("prj"), new_id("prj"), new_id("prj")
    signer = SigningService({k: v for k, v in identity_keys.items() if k != "run-identity"}, trust_policy=TRUST)
    dp = p.cp.compose_data_protection(
        data_root=tmp_path / "data", signer=signer, operations_project=ops, backups_root=tmp_path / "backups",
        drills_root=tmp_path / "drills", kms_custody_root=tmp_path / "custodian" / "kms",
        kms_custodian_key=CUSTODIAN_KEY, evidence_root=tmp_path / "evidence", artifacts_root=tmp_path / "artifacts",
        temp_dir=tmp_path / "tmp", logs_dir=tmp_path / "logs", owner_authorizer=_owner_authorizer())
    notes = {}
    for pid in (ops, a, b):
        p.eng.create("project", pid, project_id=pid, actor=_svc(), idempotency_key="c",
                     data=k5_project(**{"project_id": pid, "request_accepted": True, "owner": f"owner-{pid}", "risk_class": "LOW",
                           "budget": {"tokens": 1000, "cost_usd": 5.0, "wall_seconds": 3600}}))
        notes[pid] = new_id("art")
        p.eng.put_record("note", notes[pid], {"project_id": pid, "text": f"REQ-TEXT managers approve {pid}"},
                         project_id=pid, actor=_svc(), idempotency_key="n1")
    return SimpleNamespace(p=p, dp=dp, ops=ops, a=a, b=b, tmp=tmp_path, signer=signer, notes=notes)


def _note(w, pid):
    with w.p.store.read() as u:
        return u.projections.get("record:note", w.notes[pid])


def _raw_db(path) -> bytes:
    out = b""
    for suffix in ("", "-wal"):
        if os.path.exists(f"{path}{suffix}"):
            out += open(f"{path}{suffix}", "rb").read()
    return out


def _attacker(path):
    """Raw write access to a store file (drops the append-only triggers, as an attacker with the file could)."""
    c = sqlite3.connect(os.fspath(path), isolation_level=None)
    c.execute("DROP TRIGGER IF EXISTS events_no_update")
    c.execute("DROP TRIGGER IF EXISTS evidence_no_update")
    return c


class _V:
    """A stand-in evidence verifier (the cipher, not the signature, is under test here)."""
    def verify_evidence(self, env):
        return SimpleNamespace(record=env["rec"], signer_identity="x", payload_digest="d")


def _evidence(pid, n=1):
    return {"rec": {"id": f"evd_01J0000000000000000000000{n}", "project_id": pid, "scope": "UNIT",
                    "result": {"outcome": "PASS"}, "subject": {"source_commit": "a" * 40},
                    "data_class": "EVIDENCE_AUDIT", "body": f"EVIDENCE-BODY {pid}"}}


# ------------------------------------------------------------------------------------- positive: sealed and readable
def test_state_store_content_is_sealed_per_project_and_the_chain_covers_the_ciphertext(world):
    """Pre-fix: the state store wrote requirement text and project data in plaintext (REQ-TEXT found in state.db)."""
    w = world
    raw = _raw_db(w.p.store.path)
    for pid in (w.a, w.b):
        assert f"REQ-TEXT managers approve {pid}".encode() not in raw
        assert f"owner-{pid}".encode() not in raw
        assert _note(w, pid).data["text"] == f"REQ-TEXT managers approve {pid}"  # opened on read | AT-NFR-SE-02: POSITIVE own-project-content-opens-under-its-own-key
    evs = list(w.p.store.iter_events())
    assert evs and all(ev.sealed for ev in evs)
    assert all("sealed" in ev.envelope["payload"] and "data_class" in ev.envelope["payload"] for ev in evs)
    assert evs[-1].payload["projection"]["data"]["text"].startswith("REQ-TEXT")
    assert w.p.store.verify_chain().ok
    assert w.p.cp.data_protection_problems(encryption_status=lambda path, **kw: {"encrypted": True}) == []


def test_evidence_artifacts_and_logs_are_sealed_under_their_projects_key(world):
    """Pre-fix: the evidence and artifact stores wrote payload bodies in plaintext (no cipher keyword)."""
    w = world
    ev = w.dp.evidence_store(w.a, _V())
    ev.append_evidence(_evidence(w.a))
    assert ev.get("evd_01J00000000000000000000001")["body"] == f"EVIDENCE-BODY {w.a}"
    assert b"EVIDENCE-BODY" not in _raw_db(w.tmp / "evidence" / f"{w.a}.sqlite")
    art = w.dp.artifact_store(w.a)
    d = art.put(b"ARTIFACT-BODY def main(): pass", data_class="SOURCE_CODE")
    assert art.get(d) == b"ARTIFACT-BODY def main(): pass"
    h = d[7:]
    assert b"ARTIFACT-BODY" not in (w.tmp / "artifacts" / w.a / h[:2] / h).read_bytes()
    w.dp.log.append(w.a, {"event": "LOG-BODY prompt text"})
    assert b"LOG-BODY" not in w.dp.log.path(w.a).read_bytes()
    assert list(w.dp.log.read(w.a)) == [{"event": "LOG-BODY prompt text"}]


# ------------------------------------------------------------------------------------- trust-anchor probes
def test_ciphertext_swapped_between_projects_is_refused(world):
    """ALTERED TOGETHER WITH ITS OWN METADATA: B's sealed note (with its wrapper naming B) moved into A's row."""
    w = world
    c = _attacker(w.p.store.path)
    b_data = c.execute("SELECT data FROM projections WHERE entity_type='record:note' AND entity_id=?",
                       (w.notes[w.b],)).fetchone()[0]
    c.execute("UPDATE projections SET data=? WHERE entity_type='record:note' AND entity_id=?", (b_data, w.notes[w.a]))
    with pytest.raises(PolicyDenied):  # AT-NFR-SE-02: NEGATIVE state-store-content-under-another-projects-key-refused
        _note(w, w.a)
    # evidence row of B's store copied into A's store, and an artifact object of B over A's
    ea, eb = w.dp.evidence_store(w.a, _V()), w.dp.evidence_store(w.b, _V())
    ea.append_evidence(_evidence(w.a))
    eb.append_evidence(_evidence(w.b))
    ca = _attacker(w.tmp / "evidence" / f"{w.a}.sqlite")
    env_b = sqlite3.connect(w.tmp / "evidence" / f"{w.b}.sqlite").execute("SELECT envelope FROM evidence").fetchone()[0]
    ca.execute("UPDATE evidence SET envelope=?", (env_b,))
    with pytest.raises(PolicyDenied):  # AT-NFR-SE-02: NEGATIVE evidence-under-another-projects-key-refused
        ea.get("evd_01J00000000000000000000001")
    aa, ab = w.dp.artifact_store(w.a), w.dp.artifact_store(w.b)
    d = aa.put(b"same bytes", data_class="SPEC")
    ab.put(b"same bytes", data_class="SPEC")
    h = d[7:]
    pa = w.tmp / "artifacts" / w.a / h[:2] / h
    os.chmod(pa, 0o600)
    pa.write_bytes((w.tmp / "artifacts" / w.b / h[:2] / h).read_bytes())
    with pytest.raises(PolicyDenied, match="sealed for project"):  # AT-NFR-SE-02: NEGATIVE artifact-under-another-projects-key-refused
        aa.get(d)


def test_an_older_ciphertext_of_the_same_record_is_refused(world):
    """OLDER COPY: the note's version-1 ciphertext replayed under its version-2 row; an event payload replayed."""
    w = world
    c = _attacker(w.p.store.path)
    v1 = c.execute("SELECT data FROM projections WHERE entity_type='record:note' AND entity_id=?",
                   (w.notes[w.a],)).fetchone()[0]
    w.p.eng.put_record("note", w.notes[w.a], {"project_id": w.a, "text": "REQ-TEXT v2"}, project_id=w.a,
                       actor=_svc(), idempotency_key="n2", expected_version=1)
    assert _note(w, w.a).data["text"] == "REQ-TEXT v2" and _note(w, w.a).version == 2
    c.execute("UPDATE projections SET data=? WHERE entity_type='record:note' AND entity_id=?", (v1, w.notes[w.a]))
    with pytest.raises(PolicyDenied, match="does not authenticate"):
        _note(w, w.a)
    first, last = c.execute("SELECT payload FROM events WHERE project_id=? ORDER BY seq", (w.a,)).fetchall()[0][0], \
        c.execute("SELECT seq FROM events WHERE project_id=? ORDER BY seq DESC", (w.a,)).fetchone()[0]
    c.execute("UPDATE events SET payload=? WHERE seq=?", (first, last))
    ev = [e for e in w.p.store.iter_events() if e.seq == last][0]
    with pytest.raises(PolicyDenied, match="does not authenticate"):
        ev.payload
    assert not w.p.store.verify_chain().ok                       # the chain over the ciphertext breaks too


def test_a_swapped_key_file_is_refused_by_key_id(world):
    """ALTERNATE ROOT: the plane restarted on another KMS file (it mints its own key for A): reads are refused."""
    from asmh.security.api import Kms, ProjectCipher
    w = world
    other = ProjectCipher(Kms(w.tmp / "other-kms.sqlite"))
    other.seal_json(w.a, {"x": 1}, {"y": 2}, scope=w.dp.cipher.day_scope("PROJECT_MEMORY", w.a))       # the swapped file has its own key for A
    w.p.store.content_cipher = other
    with pytest.raises(PolicyDenied, match="key file swapped or rolled back"):
        _note(w, w.a)


def test_associated_data_mismatch_is_refused(world):
    """ALTERED METADATA: an artifact's class tag file, and an evidence row's clear index column, changed."""
    w = world
    art = w.dp.artifact_store(w.a)
    d = art.put(b"secret test body", data_class="TEST_DATA")
    h = d[7:]
    tag = w.tmp / "artifacts" / w.a / h[:2] / (h + ".class")
    os.chmod(tag, 0o600)
    tag.write_text("SPEC")
    with pytest.raises(PolicyDenied, match="does not authenticate"):
        art.get(d)
    ev = w.dp.evidence_store(w.a, _V())
    ev.append_evidence(_evidence(w.a))
    _attacker(w.tmp / "evidence" / f"{w.a}.sqlite").execute("UPDATE evidence SET outcome='FAIL'")
    with pytest.raises(PolicyDenied, match="does not authenticate"):
        ev.get("evd_01J00000000000000000000001")


def test_absent_empty_and_downgraded_content_is_refused(world):
    """ABSENT / EMPTY: a sealed field with an empty blob; a plaintext row behind a sealed event (downgrade); a
    plaintext evidence row in an encrypted store; a store opened without the cipher serves no plaintext."""
    import json
    from asmh.core.api import SqliteStateStore
    w = world
    c = _attacker(w.p.store.path)
    row = json.loads(c.execute("SELECT data FROM projections WHERE entity_type='record:note' AND entity_id=?",
                               (w.notes[w.a],)).fetchone()[0])
    row["sealed"]["blob"] = ""
    c.execute("UPDATE projections SET data=? WHERE entity_type='record:note' AND entity_id=?",
              (json.dumps(row), w.notes[w.a]))
    with pytest.raises(PolicyDenied):
        _note(w, w.a)
    c.execute("UPDATE projections SET data=? WHERE entity_type='record:note' AND entity_id=?",
              (json.dumps({"project_id": w.a, "text": "forged plaintext"}), w.notes[w.b]))
    with pytest.raises(PolicyDenied, match="downgrade refused"):
        _note(w, w.b)
    ev = w.dp.evidence_store(w.a, _V())
    ev.append_evidence(_evidence(w.a))
    _attacker(w.tmp / "evidence" / f"{w.a}.sqlite").execute(
        "UPDATE evidence SET envelope=?", (json.dumps(_evidence(w.a)),))
    with pytest.raises(PolicyDenied, match="not sealed"):
        ev.get("evd_01J00000000000000000000001")
    bare = SqliteStateStore(w.p.store.path, verify_on_open=False)     # no cipher: sealed wrappers only
    with bare.read() as u:
        data = u.projections.get("project", w.ops).data
    assert "owner" not in data and "sealed" in data


def test_a_missing_key_is_refused_and_recovered_only_from_the_custodian(world):
    """ABSENT key: without a custodian copy a read is refused and the loss is reported; with one the key is recovered
    from the custodian backup (recorded)."""
    w = world
    kms = w.dp.kms
    w.dp.backups.shipper.ship()                                  # the event shipping takes a custodian copy at any moment: now, and it is lost
    for name in w.dp.custody.backups():
        (w.dp.custody.root / name).unlink()
    with kms._lock:
        kms._c.execute("DELETE FROM dek WHERE record=?", ("scope:" + w.a + ":" + w.dp.cipher.day_scope("PROJECT_MEMORY", w.a),))
    with pytest.raises(PolicyDenied, match="is lost: recover the KMS from its custodian copy"):
        _note(w, w.a)                                            # no custodian backup yet: refused
    assert _note(w, w.b).data["text"].startswith("REQ-TEXT")     # another project is unaffected
    w.p.eng.put_record("note", new_id("art"), {"project_id": w.a, "text": "new"}, project_id=w.a, actor=_svc(),
                       idempotency_key="n3")                     # a new key is minted only for new writes ...
    probs = w.p.cp.data_protection_problems(encryption_status=lambda path, **kw: {"encrypted": True})
    assert any(f"content key pck-" in x and w.a in x and "was lost" in x for x in probs), probs   # ... never silently
    with pytest.raises(PolicyDenied):
        _note(w, w.a)                                            # the lost key's content stays refused
    w.dp.backups.backup()                                        # custodian copy holds B's keys
    with kms._lock:
        kms._c.execute("DELETE FROM dek WHERE record=?", ("scope:" + w.b + ":" + w.dp.cipher.day_scope("PROJECT_MEMORY", w.b),))
        kms._c.execute("DELETE FROM kek WHERE project=?", (w.b,))
    assert _note(w, w.b).data["text"].startswith("REQ-TEXT")     # recovered from the custodian backup
    assert [r[0] for r in kms.key_recoveries()] == [w.b]


def test_key_revocation_blocks_reads_and_writes_and_survives_a_rolled_back_kms(world):
    w = world
    w.p.cp.revoke_project_key(w.a, reason="incident", authorization=_owner(w, "revoke", w.a))
    with pytest.raises(PolicyDenied, match="revoked"):
        _note(w, w.a)
    with pytest.raises(PolicyDenied, match="revoked"):
        w.p.eng.put_record("note", new_id("art"), {"project_id": w.a, "text": "x"}, project_id=w.a, actor=_svc(),
                           idempotency_key="n4")
    with pytest.raises(PolicyDenied, match="revoked"):
        w.dp.artifact_store(w.a).put(b"x", data_class="SPEC")
    with w.p.store.read() as u:
        assert w.notes[w.a] not in {x.entity_id for x in u.projections.list("record:note")}   # withheld
    assert _note(w, w.b).data["text"].startswith("REQ-TEXT")
    with w.dp.kms._lock:                                         # OLDER COPY of the KMS status (rolled back file)
        w.dp.kms._c.execute("UPDATE project_key SET status='ACTIVE' WHERE project=?", (w.a,))
    with pytest.raises(PolicyDenied, match="revoked"):
        _note(w, w.a)                                            # the status pinned from the log still blocks
    probs = w.p.cp.data_protection_problems(encryption_status=lambda path, **kw: {"encrypted": True})
    assert any("recorded REVOKED in the log but the KMS says ACTIVE" in x for x in probs), probs
    with w.dp.kms._lock:
        w.dp.kms._c.execute("UPDATE project_key SET status='REVOKED' WHERE project=?", (w.a,))
    w.p.cp.reinstate_project_key(w.a, reason="resolved", authorization=_owner(w, "reinstate", w.a))
    assert _note(w, w.a).data["text"].startswith("REQ-TEXT")


def test_crypto_shredding_a_project_makes_it_unrecoverable_in_stores_and_every_backup(world):
    """Shredded key + backup after shred: A's content cannot be opened from the live stores, any data backup, any
    custodian copy or a KMS restored from it; B stays readable everywhere and the drill PASSes on a restored KMS."""
    from asmh.core.api import SqliteStateStore
    from asmh.security.api import ProjectCipher
    w = world
    w.dp.evidence_store(w.a, _V()).append_evidence(_evidence(w.a))
    art = w.dp.artifact_store(w.a)
    d = art.put(b"A artifact", data_class="SPEC")
    rid = w.dp.store.write(w.a, "SPEC", b"A protected")
    before = w.dp.backups.backup()                               # a backup and custodian copy holding A's keys
    w.dp.log.append(w.a, {"event": "A log"})
    out = w.p.cp.shred_project(w.a, reason="erasure request", authorization=_owner(w, "shred", w.a))
    assert out["keys_left"] == 0 and out["custody_backups_rewritten"] >= 1 and out["projections_dropped"] >= 2
    assert w.dp.custody.backups_containing("pck:" + w.a) == 0
    with w.p.store.read() as u:
        assert u.projections.get("record:note", w.notes[w.a]) is None
    a_events = [e for e in w.p.store.iter_events() if e.project_id == w.a]
    for e in a_events:
        with pytest.raises(PolicyDenied, match="shredded"):
            e.payload
    assert w.p.store.verify_chain().ok                           # the chain still verifies over the ciphertext
    for read in (lambda: art.get(d), lambda: w.dp.evidence_store(w.a, _V()).get("evd_01J00000000000000000000001"),
                 lambda: list(w.dp.log.read(w.a))):
        with pytest.raises(PolicyDenied, match="shredded"):
            read()
    assert w.dp.store.get(rid).status == "SHREDDED"
    with pytest.raises(PolicyDenied):
        w.p.eng.put_record("note", new_id("art"), {"project_id": w.a, "text": "x"}, project_id=w.a, actor=_svc(),
                           idempotency_key="n5")                 # a shredded project is never keyed again
    assert _note(w, w.b).data["text"].startswith("REQ-TEXT")
    after = w.dp.backups.backup()                                # backup AFTER the shred
    for i, rec in enumerate((before, after)):
        k = w.dp.custody.restore(rec["kms_custody"], w.tmp / f"restored-{i}.sqlite")
        assert k.project_status(w.a) == "SHREDDED"
        st = SqliteStateStore(w.tmp / "backups" / rec["dir"] / "state.db", verify_on_open=False)
        st.content_cipher = ProjectCipher(k)
        for e in (e for e in st.iter_events() if e.project_id == w.a):
            with pytest.raises(PolicyDenied):
                e.payload
        with st.read() as u:
            assert u.projections.get("record:note", w.notes[w.b]).data["text"].startswith("REQ-TEXT")
    assert w.dp.backups.drill()["verdict"] == "PASS"             # opened with a KMS restored from the custodian
    probs = w.p.cp.data_protection_problems(encryption_status=lambda path, **kw: {"encrypted": True})
    assert probs == [], probs


def test_the_drill_fails_when_restored_state_content_does_not_open(world):
    """Restore verification: a custodian copy that lacks a project's content key makes the drill FAIL (the restored
    state store's sealed content must open with the RESTORED KMS, never the live one)."""
    from asmh.security.api import DrillFailed
    w = world
    rec = w.dp.backups.backup()
    name = rec["kms_custody"]
    body = w.dp.custody._open(name)
    body["dek"] = [e for e in body["dek"] if e[0] != f"scope:{w.b}:{w.dp.cipher.day_scope('PROJECT_MEMORY', w.b)}"]
    w.dp.custody.root.joinpath(name).unlink()
    import json as _json
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from asmh.core.api import canonical_json
    from asmh.security.wrapping import CUSTODY_AAD
    nonce = os.urandom(12)
    w.dp.custody.root.joinpath(name).write_bytes(nonce + AESGCM(CUSTODIAN_KEY).encrypt(
        nonce, canonical_json(_json.loads(canonical_json(body))), CUSTODY_AAD))
    with pytest.raises(DrillFailed, match="could not be opened and rebuilt"):
        w.dp.backups.drill()


def test_data_protection_problems_report_every_unsealed_content_path(world):
    """Pre-fix: data_protection_problems() only checked the volume, never whether content was sealed per project."""
    import json
    w = world
    probe = lambda path, **kw: {"encrypted": True}                   # noqa: E731
    assert w.p.cp.data_protection_problems(encryption_status=probe) == []
    (w.tmp / "artifacts").mkdir(exist_ok=True)
    (w.tmp / "artifacts" / "plain.bin").write_bytes(b"plaintext artifact")
    (w.tmp / "logs").mkdir(exist_ok=True)
    (w.tmp / "logs" / "plane.log").write_text("prompt: plaintext\n")
    (w.tmp / "tmp").mkdir()
    (w.tmp / "tmp" / "asmh-merge-tree-x").mkdir()
    ev = w.dp.evidence_store(w.a, _V())
    ev.append_evidence(_evidence(w.a))
    _attacker(w.tmp / "evidence" / f"{w.a}.sqlite").execute("UPDATE evidence SET envelope=?",
                                                             (json.dumps(_evidence(w.a)),))
    probs = w.p.cp.data_protection_problems(encryption_status=probe)
    for needle in ("artifacts (", "logs (", "temporary files (", f"evidence store {w.tmp / 'evidence' / w.a}"):
        assert any(x.startswith(needle) for x in probs), (needle, probs)
    w.p.store.content_cipher = None
    assert any("per-project content encryption is not installed" in x
               for x in w.p.cp.data_protection_problems(encryption_status=probe))
