"""S1.14.3 signed harness releases promoted after evals (NFR-SE-06). AT-NFR-SE-06: deployment of an unsigned harness
build is refused (and of a build signed by the wrong identity, for another artifact, or not promoted by SR-23)."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest

from asmh.core.interfaces import PolicyDenied, canonical_json
from asmh.security.api import IN_TOTO_PAYLOAD_TYPE, SignerKeyRegister, SigningService, sign_envelope
from asmh.security.harness_release import SLSA_PROVENANCE, STATEMENT_TYPE, deploy_harness

ROOT = Path(__file__).resolve().parents[2]
TRUST = json.loads((ROOT / "governance/policies/asmh-trust-policy-v3.json").read_text())
ART = b"asmh-harness-1.0.0-phase1.whl bytes"
PROMOTE = {"decision": "PROMOTE", "errors": []}


@pytest.fixture
def svc(identity_keys):
    s = SigningService({k: v for k, v in identity_keys.items() if k != "run-identity"}, trust_policy=TRUST)
    return s, SignerKeyRegister.from_records(s.public_keys())


def statement(artifact=ART, candidate="cfg-candidate-1"):
    return {"_type": STATEMENT_TYPE, "subject": [{"name": "asmh.whl",
                                                  "digest": {"sha256": hashlib.sha256(artifact).hexdigest()}}],
            "predicateType": SLSA_PROVENANCE,
            "predicate": {"buildDefinition": {"buildType": "urn:asmh:harness-build:v1",
                                              "externalParameters": {"candidate": candidate}},
                          "runDetails": {"builder": {"id": "asmh-build-service"}}}}


def deploy(env, keys, **kw):
    installed = []
    args = dict(artifact=ART, envelope=env, keys=keys, trust_policy=TRUST, candidate="cfg-candidate-1",
                promotion=lambda c: PROMOTE, install=lambda a, st: installed.append(a) or "installed")
    args.update(kw)
    try:
        return deploy_harness(**args), installed
    except PolicyDenied:
        assert installed == []
        raise


def test_signed_promoted_build_deploys(svc):
    s, keys = svc
    env = s.sign("asmh-build-service", canonical_json(statement()), IN_TOTO_PAYLOAD_TYPE)
    out, installed = deploy(env, keys)
    assert out == "installed" and installed == [ART]


def test_unsigned_build_is_refused(svc):
    _, keys = svc
    with pytest.raises(PolicyDenied, match="unsigned"):
        deploy(None, keys)
    unsigned = {"payload": base64.b64encode(canonical_json(statement())).decode(), "payloadType": IN_TOTO_PAYLOAD_TYPE,
                "signatures": []}
    with pytest.raises(PolicyDenied):
        deploy(unsigned, keys)


def test_wrong_identity_other_artifact_tampering_and_unpromoted_are_refused(svc, identity_keys):
    s, keys = svc
    with pytest.raises(PolicyDenied, match="does not let it sign"):    # the signer refuses provenance from Z3
        s.sign("asmh-verification-controller", canonical_json(statement()), IN_TOTO_PAYLOAD_TYPE)
    by_controller = sign_envelope(canonical_json(statement()), IN_TOTO_PAYLOAD_TYPE,   # a rogue key holder
                                  [identity_keys["asmh-verification-controller"]])
    with pytest.raises(PolicyDenied, match="not by"):
        deploy(by_controller, keys)
    other = s.sign("asmh-build-service", canonical_json(statement(b"other build")), IN_TOTO_PAYLOAD_TYPE)
    with pytest.raises(PolicyDenied, match="digest"):
        deploy(other, keys)
    good = s.sign("asmh-build-service", canonical_json(statement()), IN_TOTO_PAYLOAD_TYPE)
    tampered = dict(good, payload=base64.b64encode(canonical_json(statement(candidate="x"))).decode())
    with pytest.raises(PolicyDenied, match="signature"):
        deploy(tampered, keys)
    unknown_key = sign_envelope(canonical_json(statement()), IN_TOTO_PAYLOAD_TYPE, [identity_keys["run-identity"]])
    with pytest.raises(PolicyDenied):
        deploy(unknown_key, keys)
    with pytest.raises(PolicyDenied, match="different candidate"):
        deploy(good, keys, candidate="cfg-candidate-2")
    with pytest.raises(PolicyDenied, match="not promoted"):
        deploy(good, keys, promotion=lambda c: {"decision": "REJECT", "errors": ["SR-23: no sealed evaluation"]})
