"""Checkpoint 24 (S1.13.1, S1.13.2; NFR-PR-02/03/04; owner decision 2026-12-18 on CR-DRAFT-Fpolicy-05, modified A):
the data-protection ATs on ONE control plane composed by ``ControlPlane.compose_data_protection`` over its durable
SQLite state store (per-project envelope encryption, data-class tagging, the LifecycleJob on the plane's
``maintenance(...)`` jobs, BackupSchedule with the KMS key backup at a separate custodian target), and the plane's own
K4 API (``ControlPlane.api`` -> asmh.api.compose.build_api) served by asmh.api.http with B's TLS 1.3 context.

Trust anchors (owner standing rule): the deletion proofs are DSSE envelopes signed by the lifecycle manager key (the
signing service's register) and bound by digest into the plane's hash-chained log (record:deletion_proof); the
retained digest is the sha256 of the plaintext the store computed at write time (the store file, plane service user);
the KMS and its custodian copies hold the only data keys (KMS service user / custodian key). Probes: ABSENT (a deleted
record's key in no KMS snapshot or custodian copy after the window: the old data backup no longer restores it), OLDER
COPY (the data backup taken before the deletion), ALTERED (a held record is not deleted by the job), ALTERNATE PATH
(the API port spoken in plaintext or TLS 1.2; the K4 server bound to a non-loopback address without TLS)."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import subprocess
import ssl
import urllib.error
import urllib.request

import pytest

from asmh.core.api import SqliteStateStore, canonical_json, new_id, thaw
from asmh.policy.api import HumanToken
from asmh.security.api import (IN_TOTO_PAYLOAD_TYPE, SignerKeyRegister, SigningService, restored_sample_problems,
                               verify_envelope)
from asmh.security.privacy import DELETION_PREDICATE, DELETION_RECORD
from tests.dev.conftest import *  # noqa: F401,F403
from tests.dev.test_integration_flow import SVC, Clock, Platform
from tests.dev.k5_fixtures import SIGNING_OWNER, k5_project

CUSTODIAN_KEY = bytes(range(32))           # synthetic test key (never a deployment key)


def compose_plane(roots, state, custodian_key, identity_keys, tmp):
    """(platform, project, data protection, lifecycle signer, tmp): one composed plane over ``roots`` (the arguments of
    ControlPlane.compose_data_protection), its state store at ``state``. The protected host's drill composes it on the owner's volumes."""
    from asmh.policy.api import Directory, data_protection_authorizer
    from tests.dev.test_approvals import owner_trust
    from tests.dev.test_evidence import TRUST
    p = Platform(SqliteStateStore(state), Clock())
    p.cp.directory = Directory({**p.cp.directory.principals, "olivia-owner": {"kind": "human", "roles": ["owner"]}})      # P0B-01
    pid = new_id("prj")
    signer = SigningService({k: v for k, v in identity_keys.items() if k != "run-identity"}, trust_policy=TRUST)
    dp = p.cp.compose_data_protection(**roots, signer=signer, operations_project=pid, kms_custodian_key=custodian_key,
                                      retention_days={(pid, "PROMPT_TRACE"): 1}, kms_backup_window_s=86400.0,
                                      owner_authorizer=data_protection_authorizer(owner_trust))
    p.eng.create("project", pid, project_id=pid, actor=SVC, idempotency_key="c",
                 data=k5_project(**{"project_id": pid, "request_accepted": True, "owner": "olivia", "risk_class": "LOW",
                       "budget": {"tokens": 1000, "cost_usd": 5.0, "wall_seconds": 3600}}))
    return p, pid, dp, signer, tmp


@pytest.fixture
def plane(tmp_path, identity_keys):
    roots = {"data_root": "data", "backups_root": "backups", "drills_root": "drills", "kms_custody_root": "custodian/kms",
             "evidence_root": "evidence", "artifacts_root": "artifacts", "temp_dir": "tmp", "logs_dir": "logs"}
    return compose_plane({k: tmp_path / v for k, v in roots.items()}, tmp_path / "state.db", CUSTODIAN_KEY, identity_keys, tmp_path)


def _proofs(p):
    with p.store.read() as u:
        return sorted((thaw(x.data) for x in u.projections.list(f"record:{DELETION_RECORD}")), key=lambda r: r["at"])


def test_at_nfr_pr_02_03_retention_hold_and_backups_on_the_composed_plane(plane):
    """Proves AT-NFR-PR-02 (the plane's retention job produces proof-of-deletion records; the data backup taken before
    the deletion no longer restores the deleted record after the backup rotation window) and AT-NFR-PR-03 (the
    deletion with an active legal hold retains the held record and logs the conflict; crypto-shred leaves the digest
    verifiable: the signed proof and the store keep the sha256 of the original content)."""
    p, pid, dp, signer, tmp = plane
    trace_body, held_body = b"prompt: approve expense 42", b"prompt under investigation"
    trace = dp.store.write(pid, "PROMPT_TRACE", trace_body)
    held = dp.store.write(pid, "PROMPT_TRACE", held_body)
    keep = dp.store.write(pid, "SPEC", b"managers approve expenses")
    from types import SimpleNamespace
    from tests.dev.test_cp23_fix_data import hold
    hold(SimpleNamespace(p=p, dp=dp), "place", pid, held, reason="incident 7")
    jobs = p.cp.maintenance(pid)
    out = jobs.run_due()
    assert out["data_lifecycle"] == "RAN" and out["backup"] == "RAN" and out["kms_backup"] == "RAN", out
    assert _proofs(p) == []                                            # nothing expired yet
    (first,) = [thaw(x.data) for x in p.listing("record:backup")]
    # ---- the retention period passes: the plane's own job deletes, with a signed proof; the hold wins
    p.clock.advance(days=2)
    out = jobs.run_due()
    assert out["data_lifecycle"] == "RAN", out
    (rec,) = _proofs(p)
    assert rec["project_id"] == pid and rec["reason"] == "retention period expired"
    outcomes = {o["record"]: o for o in rec["outcomes"]}
    assert {r: o["outcome"] for r, o in outcomes.items()} == {trace: "DELETED", held: "RETAINED_LEGAL_HOLD"}
    assert dp.store.read(pid, held) == held_body and dp.store.read(pid, keep)
    with pytest.raises(Exception):
        dp.store.read(pid, trace)
    conflicts = [e for e in dp.log.read(pid) if e.get("event") == "deletion.conflict"]
    assert [e["record"] for e in conflicts] == [held]                 # logged (sealed under the project's key)
    # ---- crypto-shred leaves the digest verifiable: store and signed proof keep sha256(original content)
    want = "sha256:" + hashlib.sha256(trace_body).hexdigest()
    assert dp.store.get(trace).content_digest == want
    (env_json,) = [r[0] for r in dp.store._c.execute("SELECT envelope FROM proof WHERE id=?", (rec["proof_id"],))]
    env = json.loads(env_json)
    assert hashlib.sha256(canonical_json(env)).hexdigest() == rec["envelope_sha256"]   # bound in the plane's log
    keys = SignerKeyRegister.from_records(signer.public_keys())
    ver = verify_envelope(env, keys.keys())
    st = json.loads(ver.payload)
    assert ver.payload_type == IN_TOTO_PAYLOAD_TYPE and st["predicateType"] == DELETION_PREDICATE
    assert {keys.identity(k) for k in ver.keyids} == {"asmh-lifecycle-manager"}
    assert {"name": trace, "digest": {"sha256": want.split(":", 1)[1]}} in st["subject"]
    # ---- backups: within the window a custodian copy still holds the destroyed key; after it, none does, and the
    # data backup taken BEFORE the deletion (older copy) no longer restores the deleted record
    p.clock.advance(days=2)
    jobs.run_due()
    assert dp.custody.backups_containing(trace) == 0 and dp.kms.backups_containing(trace) == 0
    old_data = tmp / "backups" / first["dir"] / "data.db"
    with sqlite3.connect(old_data) as c:
        assert c.execute("SELECT ct IS NOT NULL FROM rec WHERE id=?", (trace,)).fetchone()[0] == 1   # ciphertext only
    names = dp.custody.backups()
    assert names
    for i, name in enumerate(names):
        k = dp.custody.restore(name, tmp / f"restored-{i}.sqlite")
        assert k.data_key(pid, trace) is None                         # the deleted record never decrypts again
        assert k.data_key(pid, held) is not None and k.data_key(pid, keep) is not None
        assert restored_sample_problems(k, old_data, live=dp.store) == []
    assert dp.backups.drill()["verdict"] == "PASS"


def _cert(tmp_path):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "k.pem", "-out", "c.pem",
                    "-days", "1", "-subj", "/CN=api.asmh.test", "-addext", "subjectAltName=DNS:api.asmh.test"],
                   cwd=tmp_path, check=True, capture_output=True)
    return str(tmp_path / "c.pem"), str(tmp_path / "k.pem")


def test_at_nfr_pr_04_the_composed_planes_api_speaks_only_tls_1_3_and_its_store_is_sealed_per_project(plane):
    """Proves AT-NFR-PR-04 on the composed plane: the plane's K4 API (ControlPlane.api over the data-protected state
    store), served by asmh.api.http with B's TLS 1.3 context, is found by B's TLS probe to refuse plaintext and TLS
    1.2 and accept TLS 1.3; an owner's request over TLS 1.3 reads the project back from the composed plane; the server
    refuses to bind a non-loopback address without TLS or with a context allowing TLS 1.2. The storage scan of the
    same plane: the project's content is not in the state store file in plaintext, it opens with the project's own
    KMS key, and two projects have distinct keys."""
    from asmh.api.http import make_server, serve_in_thread
    from asmh.security.privacy import probe_tls, tls13_server_context
    p, pid, dp, _, tmp = plane
    other, other_owner = new_id("prj"), "omar of the other project"       # long: four letters turn up in sealed (base64) text by chance
    p.eng.create("project", other, project_id=other, actor=SVC, idempotency_key="c2",
                 data=k5_project(**{"project_id": other, "request_accepted": True, "owner": other_owner, "risk_class": "LOW",
                       "budget": {"tokens": 1000, "cost_usd": 5.0, "wall_seconds": 3600}}))
    marker = f"REQ-TEXT managers approve {pid}"
    p.eng.put_record("note", new_id("art"), {"project_id": pid, "text": marker}, project_id=pid, actor=SVC,
                     idempotency_key="n1")
    tokens = {"t-owner": HumanToken("olivia", project_roles={pid: frozenset({"owner"})})}
    app = p.cp.api(verify_token=tokens.get)
    cert, key = _cert(tmp)
    srv, url = serve_in_thread(app, tls=tls13_server_context(cert, key))
    try:
        port = srv.server_address[1]
        assert url.startswith("https://")
        assert probe_tls("127.0.0.1", port, cafile=cert, server_name="api.asmh.test") == {
            "plaintext_refused": True, "tls12_refused": True, "tls13_ok": True, "pass": True}
        ctx = ssl.create_default_context(cafile=cert)
        ctx.check_hostname = False
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        req = urllib.request.Request(f"https://127.0.0.1:{port}/v1/projects/{pid}",
                                     headers={"Authorization": "Bearer t-owner"})
        with urllib.request.urlopen(req, context=ctx, timeout=10) as r:
            body = json.loads(r.read())
        assert body["id"] == pid and body["owners"] == [{"id": "olivia", "kind": "human"}, SIGNING_OWNER], body      # K5 project (SEC-08)
        with pytest.raises(urllib.error.HTTPError) as e:          # another project's data: not this owner's
            urllib.request.urlopen(urllib.request.Request(f"https://127.0.0.1:{port}/v1/projects/{other}",
                                                          headers={"Authorization": "Bearer t-owner"}),
                                   context=ctx, timeout=10)
        assert e.value.code in (403, 404)
    finally:
        srv.shutdown()
        srv.server_close()
    with pytest.raises(ValueError, match="TLS 1.3"):
        make_server(app, "0.0.0.0")
    weak = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    weak.minimum_version = ssl.TLSVersion.TLSv1_2
    with pytest.raises(ValueError, match="below TLS 1.3"):
        make_server(app, "127.0.0.1", tls=weak)
    # storage scan: sealed at rest under per-project KMS keys
    raw = b"".join(open(f"{p.store.path}{s}", "rb").read() for s in ("", "-wal")
                   if __import__("os").path.exists(f"{p.store.path}{s}"))
    assert marker.encode() not in raw and other_owner.encode() not in raw
    assert all(ev.sealed for ev in p.store.iter_events())
    k1, k2 = (dp.kms.scope_key(x, next(s for s in dp.kms.scopes(x) if s.startswith("SPEC/")), create=False) for x in (pid, other))
    assert k1[1] != k2[1] and k1[0] != k2[0] and dp.kms.project_keys_distinct()
