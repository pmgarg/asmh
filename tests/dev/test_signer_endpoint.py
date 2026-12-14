"""S1.5.6 signing service with KMS-held keys, unreachable from sandboxes (FR-RL-05).
AT: network and identity tests from sandboxes fail to reach the signer. Identity: here (peer-credential endpoint, no
bearer tokens, no run identity for the signer audience, KMS only for the signer). Network: tools/role_sandbox.py on the
KVM runner (every Z4 role: signer and KMS cells blocked) plus the matrix check below."""
from __future__ import annotations

import base64
import json
import os
import socket

import pytest

from asmh.core.interfaces import PolicyDenied, Unavailable, ValidationError
from asmh.security.api import (IN_TOTO_PAYLOAD_TYPE, SignerKeyRegister, SigningService, WorkloadIdentityIssuer,
                               role_matrix, verify_envelope)
from asmh.security.dsse import CosignKeySigner
from asmh.security.privacy import Kms
from asmh.security.signer_server import SignerKms, SignerServer, load_key, provision_keys, sign_via_socket
from tests.dev.policy_fixtures import ensure_tools
from tests.dev.test_evidence import TRUST  # noqa: E402

CTRL = "asmh-verification-controller"
STATEMENT = json.dumps({"_type": "https://in-toto.io/Statement/v1", "subject": [],
                        "predicateType": "urn:asmh:predicate:verification-evidence:v1",
                        "predicate": {"environment_digest": "sha256:" + "e" * 64}}).encode()


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    ensure_tools()
    d = tmp_path_factory.mktemp("signer")
    kms = SignerKms(Kms(d / "kms.sqlite"), "signer")
    return d, kms, provision_keys(d / "keys", kms, [CTRL, "asmh-lifecycle-manager"])


@pytest.fixture
def server(keys, tmp_path):
    _, _, signers = keys
    sock_dir = tmp_path / "run"
    sock_dir.mkdir(mode=0o750)
    seen = []
    srv = SignerServer(SigningService(signers, trust_policy=TRUST), sock_dir / "signer.sock", {os.getuid(): CTRL},
                       on_request=lambda uid, who: seen.append((uid, who)))
    yield srv, seen
    srv.close()


def test_signs_for_the_identity_of_the_connection_only(server, keys):
    srv, seen = server
    env = sign_via_socket(srv.path, STATEMENT, IN_TOTO_PAYLOAD_TYPE)
    reg = SignerKeyRegister.from_records(srv.service.public_keys())
    v = verify_envelope(env, reg.keys())
    assert [reg.identity(k) for k in v.keyids] == [CTRL] and seen == [(os.getuid(), CTRL)]
    with pytest.raises(ValidationError, match="identity comes from the connection"):
        sign_via_socket(srv.path, b"x", IN_TOTO_PAYLOAD_TYPE, extra={"requester": "asmh-lifecycle-manager"})
    with pytest.raises(ValidationError):
        sign_via_socket(srv.path, b"x", IN_TOTO_PAYLOAD_TYPE, extra={"authorization": "Bearer run-token"})
    assert [e.result for e in srv.service.log] == ["SIGNED"]


def test_unmapped_caller_is_refused_and_logged(keys, tmp_path):
    _, _, signers = keys
    d = tmp_path / "run"
    d.mkdir(mode=0o700)
    srv = SignerServer(SigningService(signers, trust_policy=TRUST), d / "s.sock", {})
    try:
        with pytest.raises(PolicyDenied, match="not accepted"):
            sign_via_socket(srv.path, b"x", IN_TOTO_PAYLOAD_TYPE)
        assert [(e.requester, e.result) for e in srv.service.log] == [(f"uid:{os.getuid()}", "REFUSED")]
    finally:
        srv.close()


def test_garbage_requests_are_refused(server):
    srv, _ = server
    for raw in (b"not json\n", b'["a"]\n', b'{"payload_type": "t", "payload_b64": "%%%"}\n'):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(str(srv.path))
        s.sendall(raw)
        assert json.loads(s.makefile().readline())["error"] == "ValidationError"
        s.close()
    assert srv.service.log == []


def test_socket_directory_must_be_closed_to_others(keys, tmp_path):
    _, _, signers = keys
    d = tmp_path / "open"
    d.mkdir()
    os.chmod(d, 0o755)
    with pytest.raises(PolicyDenied, match="closed to others"):
        SignerServer(SigningService(signers, trust_policy=TRUST), d / "s.sock", {})


def test_keys_are_useless_without_the_kms(keys, tmp_path):
    d, kms, signers = keys
    with pytest.raises(PolicyDenied):
        SignerKms(Kms(d / "kms.sqlite"), "run-workload")
    with pytest.raises(PolicyDenied):
        SignerKms(Kms(d / "kms.sqlite"), "asmh-verification-controller")
    stolen = CosignKeySigner(d / "keys" / CTRL / "cosign.key", signers[CTRL].public_key_pem, lambda: "guess")
    with pytest.raises(Unavailable):
        stolen.sign(b"payload")
    other_kms = SignerKms(Kms(tmp_path / "other.sqlite"), "signer")
    with pytest.raises(Unavailable, match="no key password"):
        load_key(d / "keys" / CTRL, CTRL, other_kms).sign(b"payload")
    with pytest.raises(PolicyDenied):
        kms.key_password("run-workload")
    assert base64.b64decode(base64.b64encode(signers[CTRL].sign(b"payload")))
    with pytest.raises(ValidationError, match="already exists"):
        provision_keys(d / "keys", kms, [CTRL])


def test_no_run_identity_for_the_signer_or_kms_audience():
    class Leases:
        def lease(self, run_id):
            return (1, 1e12)
    iss = WorkloadIdentityIssuer({"k1": b"k" * 32}, "k1", Leases())
    for aud in ("signer", "kms"):
        with pytest.raises(PolicyDenied, match="does not accept run identities"):
            iss.issue(run_id="run_01J00000000000000000000001", task_id="tsk_01J00000000000000000000001",
                      project_id="prj_01J00000000000000000000001", fencing_token=1, audience=aud)


def test_every_sandbox_role_has_signer_and_kms_blocked():
    m = role_matrix()
    z4 = [r for r in m.values() if r["zone"] == "Z4"]
    assert len(z4) == 10 and all(r["services"]["signer"] == "blocked" and r["services"]["kms"] == "blocked"
                                 for r in z4)


def _st(ptype, predicate):
    return json.dumps({"_type": "https://in-toto.io/Statement/v1", "subject": [], "predicateType": ptype,
                       "predicate": predicate}).encode()


def test_d7_verification_results_are_signed_only_with_their_execution_claims(server):
    """Review 13 D7/N07: the controller-side signer refuses verification evidence without a sha256
    environment_digest (the executor identity D records) and a verifier-validation report whose bindings do not name
    the executor's isolation class. The guest never reaches the signer (KVM service cells); the claims come from the
    controller's launch plan."""
    srv, _ = server
    ev = "urn:asmh:predicate:verification-evidence:v1"
    tr = "urn:asmh:predicate:typed-record:v1"
    report = "artifacts/verifier-validation-report.schema.json"
    for bad in ({}, {"environment_digest": None}, {"environment_digest": "sha256:xyz"}, {"environment_digest": "e" * 64}):
        with pytest.raises(PolicyDenied, match="environment_digest"):
            sign_via_socket(srv.path, _st(ev, bad), IN_TOTO_PAYLOAD_TYPE)
    for bindings in ({}, {"executor": None}, {"executor": {"image": "x"}}, {"executor": {"isolation": "PROCESS"}},
                     {"executor": {"isolation": "microvm"}}):
        with pytest.raises(PolicyDenied, match="isolation"):
            sign_via_socket(srv.path, _st(tr, {"artifact_schema": report, "record": {}, "bindings": bindings}),
                            IN_TOTO_PAYLOAD_TYPE)
    refused = [e for e in srv.service.log if e.result == "REFUSED"]
    assert len(refused) == 9 and {e.reason for e in refused} == {"verification_claim_missing"}
    for iso in ("MICROVM", "CONTAINER_NOT_MICROVM"):
        sign_via_socket(srv.path, _st(tr, {"artifact_schema": report, "record": {},
                                           "bindings": {"executor": {"executor": "fc", "isolation": iso}}}),
                        IN_TOTO_PAYLOAD_TYPE)
    sign_via_socket(srv.path, _st(tr, {"artifact_schema": "artifacts/other.schema.json", "record": {}, "bindings": {}}),
                    IN_TOTO_PAYLOAD_TYPE)                     # other typed records are not verification results
    sign_via_socket(srv.path, STATEMENT, IN_TOTO_PAYLOAD_TYPE)
    assert [e.result for e in srv.service.log].count("SIGNED") == 4
