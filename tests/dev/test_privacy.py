"""S1.13.1 (NFR-PR-01, NFR-PR-02, NFR-PR-04) and S1.13.2 (NFR-PR-03): data-class tags, per-project encryption at rest,
retention with signed deletion proofs, legal holds, crypto-shredding, backups, TLS 1.3 only.
AT-NFR-PR-01: writes without a valid tag are rejected. AT-NFR-PR-02: retention produces proof-of-deletion records;
backups no longer restore deleted records after the backup rotation window. AT-NFR-PR-03: held records are retained
and the conflict is logged; crypto-shred leaves digests verifiable. AT-NFR-PR-04: TLS probe refuses plaintext and
pre-1.3; storage scan finds no plaintext, keys per project."""
from __future__ import annotations

import hashlib
import json
import shutil
import socket
import sqlite3
import ssl
import subprocess
import threading

import pytest
from cryptography.exceptions import InvalidTag

from asmh.core.interfaces import NotFound, PolicyDenied, ValidationError, new_id
from asmh.security.api import IN_TOTO_PAYLOAD_TYPE, SignerKeyRegister, SigningService, verify_envelope
from asmh.security.privacy import (DELETION_PREDICATE, Kms, ProtectedStore, probe_tls, tls13_server_context)
from tests.dev.test_evidence import TRUST  # noqa: E402

PA, PB = new_id("prj"), new_id("prj")
HUMAN = {"id": "olivia", "kind": "human"}
CANARY = b"CANARY-plaintext-" + b"q" * 20


class Clock:
    t = 1_800_000_000.0

    def __call__(self):
        return self.t


@pytest.fixture
def env(tmp_path, identity_keys):
    clock, log = Clock(), []
    kms = Kms(tmp_path / "kms.db", clock=clock, backup_window_s=7 * 86400)
    store = ProtectedStore(tmp_path / "data.db", kms, clock=clock, log=log.append,
                           retention_days={(PA, "PROMPT_TRACE"): 1})
    signer = SigningService({k: v for k, v in identity_keys.items() if k != "run-identity"}, trust_policy=TRUST)
    return store, kms, clock, log, signer, tmp_path


@pytest.mark.parametrize("tag", [None, "", "secret", "PUBLIC", 3])
def test_at_nfr_pr_01_untagged_writes_rejected(env, tag):
    store = env[0]
    with pytest.raises(ValidationError):
        store.write(PA, tag, b"x")


def test_secret_class_never_stored(env):
    with pytest.raises(PolicyDenied):
        env[0].write(PA, "SECRET", b"x")


def test_encrypted_at_rest_with_per_project_keys_and_isolation(env):
    store, kms, *_, tmp = env
    # CR-0029 R3-a: CUSTOMER_DATA is refused by every store in phases 1 and 2 (CR-0048); the encryption canary is a synthetic class
    with pytest.raises(PolicyDenied, match="phase 2"):
        store.write(PA, "CUSTOMER_DATA", CANARY)
    a = store.write(PA, "TEST_DATA", CANARY)
    b = store.write(PB, "SPEC", CANARY)
    assert store.read(PA, a) == CANARY and store.read(PB, b) == CANARY
    with pytest.raises(NotFound):
        store.read(PB, a)                                        # cross-project read
    for f in tmp.glob("*.db*"):
        assert CANARY not in f.read_bytes(), f                   # storage scan: no plaintext anywhere
    assert kms.project_keys_distinct()
    with sqlite3.connect(tmp / "data.db") as c:                  # tampering with the class breaks decryption (AAD)
        c.execute("UPDATE rec SET class='SPEC' WHERE id=?", (a,))
    with pytest.raises(InvalidTag):
        store.read(PA, a)


def _verify_proof(out, signer):
    keys = SignerKeyRegister.from_records(signer.public_keys())
    ver = verify_envelope(out["envelope"], keys.keys())
    st = json.loads(ver.payload)
    assert ver.payload_type == IN_TOTO_PAYLOAD_TYPE and st["predicateType"] == DELETION_PREDICATE
    assert {keys.identity(k) for k in ver.keyids} == {"asmh-lifecycle-manager"}
    return st["predicate"]


def test_at_nfr_pr_02_retention_proofs_and_backup_rotation(env):
    store, kms, clock, log, signer, tmp = env
    rid = store.write(PA, "PROMPT_TRACE", CANARY)
    keep = store.write(PA, "SPEC", b"spec")
    store.backup(tmp / "data-backup.db")
    kms.backup()
    clock.t += 2 * 86400                                          # past the 1-day retention of PROMPT_TRACE
    outs = store.retention_job(signer=signer)
    proof = _verify_proof(outs[0], signer)
    assert [r["record"] for r in proof["records"]] == [rid] and proof["records"][0]["outcome"] == "DELETED"
    assert store.read(PA, keep) == b"spec"
    with pytest.raises(NotFound):
        store.read(PA, rid)
    # the data backup still holds ciphertext but no key exists live, and the KMS backup lost it before the proof was signed (DEC28-05)
    restored = ProtectedStore(tmp / "data-backup.db", kms, clock=clock)
    with pytest.raises(NotFound):
        restored.read(PA, rid)
    assert kms.backups_containing(rid) == 0 and kms.backups_containing(keep) == 1
    clock.t += 8 * 86400
    kms.rotate_backups()
    assert kms.backups_containing(keep) == 0
    assert any(e["event"] == "deletion.completed" for e in log)


def test_at_nfr_pr_03_legal_hold_and_crypto_shred(env):
    store, kms, clock, log, signer, tmp = env
    held = store.write(PA, "TEST_DATA", b"held")                 # CR-0029 R3-a: a synthetic class tag
    audit = store.write(PA, "EVIDENCE_AUDIT", b"audit content with PII")
    with pytest.raises(PolicyDenied):
        store.place_hold(PA, held, by={"id": "bot", "kind": "agent_role"}, reason="x")
    store.place_hold(PA, held, by=HUMAN, reason="litigation L-1")
    out = store.delete(PA, [held, audit], reason="data subject erasure", signer=signer)
    outcomes = {r["record"]: r["outcome"] for r in _verify_proof(out, signer)["records"]}
    assert outcomes == {held: "RETAINED_LEGAL_HOLD", audit: "SHREDDED_DIGEST_RETAINED"}
    assert store.read(PA, held) == b"held"
    assert any(e["event"] == "deletion.conflict" and e["record"] == held for e in log)
    rec = store.get(audit)
    assert rec.status == "SHREDDED" and rec.content_digest == "sha256:" + hashlib.sha256(
        b"audit content with PII").hexdigest()                     # digest still verifies the original content
    with pytest.raises(NotFound):
        store.read(PA, audit)
    store.release_hold(PA, held, by=HUMAN)
    out = store.delete(PA, [held], reason="hold released", signer=signer)
    assert _verify_proof(out, signer)["records"][0]["outcome"] == "DELETED"


def test_class_hold_covers_every_record_of_the_class(env):
    store, kms, clock, log, signer, tmp = env
    r = store.write(PA, "TEST_DATA", b"t")
    store.place_hold(PA, "class:TEST_DATA", by=HUMAN, reason="audit")
    assert store.delete(PA, [r], reason="x", signer=signer)["proof"]["records"][0]["outcome"] == "RETAINED_LEGAL_HOLD"


@pytest.mark.skipif(not shutil.which("openssl"), reason="needs openssl for a throwaway certificate")
def test_at_nfr_pr_04_tls_probe_refuses_plaintext_and_pre_13(tmp_path):
    run = lambda *a: subprocess.run(["openssl", *a], cwd=tmp_path, check=True, capture_output=True)  # noqa: E731
    run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "k.pem", "-out", "c.pem", "-days", "1",
        "-subj", "/CN=svc.asmh.test", "-addext", "subjectAltName=DNS:svc.asmh.test")
    ctx = tls13_server_context(str(tmp_path / "c.pem"), str(tmp_path / "k.pem"))
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    stop = threading.Event()

    def serve():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except OSError:
                continue
            try:
                with ctx.wrap_socket(c, server_side=True) as t:
                    t.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            except (ssl.SSLError, OSError):
                pass
    th = threading.Thread(target=serve, daemon=True)
    th.start()
    try:
        r = probe_tls("127.0.0.1", srv.getsockname()[1], cafile=str(tmp_path / "c.pem"), server_name="svc.asmh.test")
    finally:
        stop.set()
        th.join(2)
        srv.close()
    assert r == {"plaintext_refused": True, "tls12_refused": True, "tls13_ok": True, "pass": True}
