"""Review 15 (S1.5.6, FR-RL-05, NFR-SE-08) and re-review 16 CP16-05 (LLD C19.3: a KMS-held key per project, each
service identity authorised per project and predicate, no cross-project signing, rotation and revocation with
historical verification). The deployed exercise (tools/signer_exercise.py) runs here and on the KVM runner from
tools/role_sandbox.py `all`; the unit tests below hold the same rules for the keyring, the signing service and the
project-bound verifier without a server.

On af97e7a: the signer kept one key per service identity for every project (`state/keys/<identity>`), signed any
project's record for any authorised identity, had no rotation or key revocation, and `EvidenceStore(project_id=A)`
accepted evidence signed by a key used for project B. These tests fail there (no asmh.security.project_signer)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, Unavailable, ValidationError
from asmh.security.api import SignerKeyRegister
from asmh.security.privacy import Kms
from asmh.security.project_signer import (Principal, ProjectKeyring, ProjectKms, ProjectSigningService,
                                          retire_project_keys)
from asmh.thread.api import EvidenceProducer, EvidenceRejected, EvidenceStore, EvidenceVerifier
from tests.dev.policy_fixtures import ensure_tools

ROOT = Path(__file__).resolve().parents[2]
TRUST = json.loads((ROOT / "governance/policies/asmh-trust-policy-v3.json").read_text())
CTRL = "asmh-verification-controller"
PA, PB = "prj_01J0KEYA000000000000000000", "prj_01J0KEYB000000000000000000"


def test_signer_zone_deployment_and_authenticated_signing(tmp_path):
    ensure_tools()
    sys.path.insert(0, str(ROOT / "tools"))
    import signer_exercise
    rep = signer_exercise.run(tmp_path / "out")
    assert rep["verdict"] == "PASS", rep
    assert set(rep["cells"]) == {
        "mtls_controller_signs_project_evidence_store_accepts", "socket_peer_uid_signs_and_verifies",
        "one_key_per_project_and_identity", "cross_project_request_refused", "cross_project_record_refused",
        "other_projects_store_refuses", "mtls_lifecycle_manager_may_not_sign_verification_evidence",
        "mtls_requester_field_refused", "mtls_foreign_ca_refused", "mtls_without_client_certificate_refused",
        "tls12_refused", "rotation_keeps_history_and_destroys_old_private_key",
        "key_revocation_rejects_its_signatures", "retired_project_cannot_sign",
        "retired_project_evidence_still_verifies", "private_files_0600_dirs_0700",
        "every_signing_decision_logged_with_project", "restart_keeps_kms_held_keys", "signs_after_restart",
        "copied_key_without_kms_cannot_sign", "revoked_latest_key_cannot_sign",
        "restart_never_restores_signing_after_revocation", "restarted_signer_refuses_without_explicit_rotation",
        "revoked_latest_key_evidence_rejected_by_deployed_path", "explicit_rotation_restores_signing"}


def test_client_certificates_only_for_signing_identities_with_projects(tmp_path):
    from asmh.security.signer_deploy import SignerDeployment
    ensure_tools()
    for who in ("builder-1", "run-identity", "owner"):
        with pytest.raises(ValidationError, match="only to signing identities"):
            SignerDeployment(tmp_path / who, TRUST, clients=[f"{who}@{PA}"])
    with pytest.raises(ValidationError, match="name the projects"):
        SignerDeployment(tmp_path / "noproj", TRUST, clients=[CTRL])
    with pytest.raises(ValidationError, match="not a project id"):
        SignerDeployment(tmp_path / "badproj", TRUST, clients=[f"{CTRL}@../etc"])


@pytest.fixture()
def keyring(tmp_path):
    ensure_tools()
    return ProjectKeyring(tmp_path / "keys", ProjectKms(Kms(tmp_path / "kms.sqlite"), "signer"))


def _record(project, n=1):
    sys.path.insert(0, str(ROOT / "tools"))
    import signer_exercise
    return signer_exercise.evidence(project, n)


def _store(tmp_path, keyring, project, name):
    v = EvidenceVerifier(TRUST, SignerKeyRegister.from_records(keyring.records()))
    return EvidenceStore(tmp_path / f"{name}.sqlite", v, project_id=project)


def _producer(service, principal, project):
    class Remote:   # the request path RemoteSigner takes, without the TLS hop
        def sign(self, identity, payload, payload_type):   # the server ignores what the client claims to be
            return service.sign_for(principal, payload, payload_type, project)

        def public_keys(self):
            return service.public_keys()
    return EvidenceProducer(Remote())


def test_one_key_per_project_and_identity_with_project_kek(keyring):
    a, b = keyring.ensure(PA, CTRL), keyring.ensure(PB, CTRL)
    assert a["keyid"] != b["keyid"] and keyring.ensure(PA, CTRL) == a
    with pytest.raises(PolicyDenied):
        keyring.ensure(PA, "builder-1")
    assert keyring.kms._kms.project_keys_distinct()      # each project's passwords wrapped under its own KEK
    assert keyring.active(PA, CTRL)[1]["keyid"] == a["keyid"]


def test_service_refuses_cross_project_and_unscoped_signing(tmp_path, keyring):
    keyring.ensure(PA, CTRL)
    keyring.ensure(PB, CTRL)
    log = []
    svc = ProjectSigningService(keyring, trust_policy=TRUST, on_log=log.append)
    only_a = Principal(CTRL, frozenset({PA}))
    both = Principal(CTRL, frozenset({PA, PB}))
    env = _producer(svc, only_a, PA).produce(_record(PA))
    with pytest.raises(PolicyDenied, match="not authorised for project"):
        _producer(svc, only_a, PB).produce(_record(PB))
    with pytest.raises(PolicyDenied, match="cross-project"):
        _producer(svc, both, PB).produce(_record(PA))
    with pytest.raises(PolicyDenied, match="project-scoped"):
        svc.sign(CTRL, b"{}", "application/vnd.in-toto+json")
    with pytest.raises(PolicyDenied, match="does not let it sign"):
        _producer(svc, Principal("asmh-lifecycle-manager", frozenset({PA})), PA).produce(_record(PA))
    assert [(e.result, e.project_id) for e in log][0] == ("SIGNED", PA)
    _store(tmp_path, keyring, PA, "a").append_evidence(env)
    with pytest.raises(PolicyDenied):
        _store(tmp_path, keyring, PB, "b").append_evidence(env)


def test_verifier_binds_key_to_its_project(tmp_path, keyring):
    """Evidence naming project B but signed with A's key is rejected even by B's store (forged project field)."""
    keyring.ensure(PA, CTRL)
    keyring.ensure(PB, CTRL)
    signer, _ = keyring.active(PA, CTRL)
    from asmh.security.api import sign_envelope
    from asmh.thread.api import evidence_statement
    st = evidence_statement(_record(PB))
    env = sign_envelope(json.dumps(st, sort_keys=True, separators=(",", ":")).encode(),
                        "application/vnd.in-toto+json", [signer])
    with pytest.raises(EvidenceRejected, match="project"):
        _store(tmp_path, keyring, PB, "b").append_evidence(env)


def test_rotation_revocation_retirement_with_history(tmp_path, keyring):
    keyring.ensure(PA, CTRL)
    svc = ProjectSigningService(keyring, trust_policy=TRUST)
    p = Principal(CTRL, frozenset({PA, PB}))
    old = _producer(svc, p, PA).produce(_record(PA, 1))
    v1 = keyring.records()[0]
    v2 = keyring.rotate(PA, CTRL)
    assert v2["version"] == 2 and not (keyring.dir / PA / CTRL / "v1" / "cosign.key").exists()
    with pytest.raises(Unavailable):
        keyring.kms.password(PA, CTRL, 1)
    new = _producer(svc, p, PA).produce(_record(PA, 2))
    s = _store(tmp_path, keyring, PA, "s1")
    s.append_evidence(old)                       # historical verification after rotation
    s.append_evidence(new)
    assert [r["status"] for r in keyring.records()] == ["RETIRED", "ACTIVE"]
    keyring.revoke(PA, CTRL, v1["version"], reason="drill")
    with pytest.raises(EvidenceRejected):
        _store(tmp_path, keyring, PA, "s2").append_evidence(old)
    _store(tmp_path, keyring, PA, "s3").append_evidence(new)
    with pytest.raises(ValidationError):
        keyring.revoke(PA, CTRL, 1, reason=" ")
    keyring.ensure(PB, CTRL)
    b = _producer(svc, p, PB).produce(_record(PB, 3))
    assert retire_project_keys(keyring, PB) == 1
    with pytest.raises(Unavailable):
        _producer(svc, p, PB).produce(_record(PB, 4))
    with pytest.raises(Unavailable, match="retired"):
        keyring.ensure(PB, CTRL)                 # a restart does not mint a new key for a retired project
    with pytest.raises(Unavailable, match="retired"):
        keyring.rotate(PB, CTRL)
    _store(tmp_path, keyring, PB, "s4").append_evidence(b)


def test_register_refuses_unknown_status_and_skips_revoked(keyring):
    keyring.ensure(PA, CTRL)
    recs = keyring.records()
    reg = SignerKeyRegister.from_records(recs)
    assert reg.project(recs[0]["keyid"]) == PA
    with pytest.raises(ValidationError, match="status"):
        SignerKeyRegister.from_records([{**recs[0], "status": "MAYBE"}])
    assert SignerKeyRegister.from_records([{**recs[0], "status": "REVOKED"}]).keys() == {}


def test_rotation_crash_before_destroy_never_leaves_an_active_entry_without_its_key(tmp_path, keyring, monkeypatch):
    """Recovery: the register is durable before old key material is destroyed. A crash in between leaves the old
    version RETIRED (signs nothing) and the new one ACTIVE and usable; the leftover material goes at the next change.
    A key directory left by a crash before registration is replaced, never registered as is."""
    keyring.ensure(PA, CTRL)
    real = keyring._destroy_private

    def crash(_e):
        raise OSError("crash after the register write")
    monkeypatch.setattr(keyring, "_destroy_private", crash)
    with pytest.raises(OSError):
        keyring.rotate(PA, CTRL)
    assert [r["status"] for r in keyring.records()] == ["RETIRED", "ACTIVE"]
    assert (keyring.dir / PA / CTRL / "v1" / "cosign.key").exists()          # material left by the crash
    svc = ProjectSigningService(keyring, trust_policy=TRUST)
    env = _producer(svc, Principal(CTRL, frozenset({PA})), PA).produce(_record(PA, 1))
    assert env["signatures"][0]["keyid"] == keyring.records()[1]["keyid"]
    monkeypatch.setattr(keyring, "_destroy_private", real)
    keyring.rotate(PA, CTRL)
    assert [r["status"] for r in keyring.records()] == ["RETIRED", "RETIRED", "ACTIVE"]
    assert not (keyring.dir / PA / CTRL / "v1" / "cosign.key").exists()      # the next rotation removed it
    with pytest.raises(Unavailable):
        keyring.kms.password(PA, CTRL, 1)
    (keyring.dir / PA / CTRL / "v4").mkdir()                                  # an unregistered leftover version
    (keyring.dir / PA / CTRL / "v4" / "cosign.key").write_text("junk")
    keyring.rotate(PA, CTRL)
    assert keyring.records()[-1]["version"] == 4 and keyring.active(PA, CTRL)[1]["version"] == 4


def test_production_composition_refuses_unscoped_keys(tmp_path, keyring, identity_keys):
    """asmh.thread.api.project_evidence_path verifies with require_project_keys: a signature by a key bound to no
    project (the pre-CP16-05 per-identity key) is refused even when its identity may sign the predicate."""
    from asmh.security.api import SigningService
    from asmh.thread.api import project_evidence_path
    keyring.ensure(PA, CTRL)
    legacy = SigningService({CTRL: identity_keys[CTRL]}, trust_policy=TRUST)
    reg = tmp_path / "register.json"
    reg.write_text(json.dumps(keyring.records() + legacy.public_keys()))
    _, store = project_evidence_path(PA, address=("127.0.0.1", 9), server_name="signer", client_dir=tmp_path,
                                     identity=CTRL, key_register=reg, store_path=tmp_path / "e.sqlite",
                                     trust_policy=TRUST, cipher=None)   # signer path under test, not sealing
    with pytest.raises(EvidenceRejected, match="not bound to a project"):
        store.append_evidence(EvidenceProducer(legacy).produce(_record(PA)))
    svc = ProjectSigningService(keyring, trust_policy=TRUST)
    store.append_evidence(_producer(svc, Principal(CTRL, frozenset({PA})), PA).produce(_record(PA, 2)))
    store.close()


def test_ensure_never_reprovisions_after_revocation_or_retirement(keyring):
    """Re-review CP17-04: v1 rotated (RETIRED), v2 ACTIVE then REVOKED, restart -> ensure() must not make v3.
    Only a (project, identity) without any key history is provisioned automatically; an explicit rotate recovers.
    On 944355a ensure() created v3 here (a historical non-REVOKED version existed)."""
    keyring.ensure(PA, CTRL)
    v2 = keyring.rotate(PA, CTRL)
    keyring.revoke(PA, CTRL, v2["version"], reason="compromise")
    restarted = ProjectKeyring(keyring.dir, keyring.kms)                     # a restart: same keyring, same KMS
    with pytest.raises(Unavailable, match="explicit rotation"):
        restarted.ensure(PA, CTRL)
    assert [r["status"] for r in restarted.records()] == ["RETIRED", "REVOKED"]
    with pytest.raises(Unavailable):
        restarted.active(PA, CTRL)
    v3 = restarted.rotate(PA, CTRL)
    assert v3["version"] == 3 and restarted.ensure(PA, CTRL)["keyid"] == v3["keyid"]
    keyring.ensure(PA, "asmh-lifecycle-manager")                             # no history: provisioned on first use
    keyring.revoke(PA, "asmh-lifecycle-manager", 1, reason="compromise")     # only version revoked: not remade
    with pytest.raises(Unavailable):
        ProjectKeyring(keyring.dir, keyring.kms).ensure(PA, "asmh-lifecycle-manager")


def test_deployment_entry_point_reads_the_issued_client_config(tmp_path):
    from asmh.thread.api import evidence_path_from_client
    d = tmp_path / "client"
    d.mkdir()
    (d / "client.json").write_text(json.dumps({"format": "asmh-signer-client/1", "identity": CTRL, "projects": [PA],
                                               "address": ["127.0.0.1", 9], "server_name": "s",
                                               "key_register": str(tmp_path / "reg.json")}))
    (tmp_path / "reg.json").write_text("[]")
    with pytest.raises(ValidationError, match="not issued for project"):
        evidence_path_from_client(PB, d, store_path=tmp_path / "b.sqlite", trust_policy=TRUST, cipher=None)
    prod, store = evidence_path_from_client(PA, d, store_path=tmp_path / "a.sqlite", trust_policy=TRUST,
                                            cipher=None)
    assert prod.signer.project_id == PA and store.project_id == PA
    store.close()
    (d / "client.json").write_text(json.dumps({"format": "other"}))
    with pytest.raises(ValidationError, match="signer client config"):
        evidence_path_from_client(PA, d, store_path=tmp_path / "c.sqlite", trust_policy=TRUST, cipher=None)
