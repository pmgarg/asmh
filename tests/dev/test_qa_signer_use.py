"""Owner requirement 2026-12-15 point 8: "Synthetic QA credentials are technically restricted to development execution
and cannot produce qualified evidence."

* every QA signer register entry has a required use, QUALIFIED or DEVELOPMENT (no default);
* a key signs only bodies of its own use, and a qualified check refuses a DEVELOPMENT body;
* the pre-attested registration of a REGISTERED trial (evaluation data carries the trial register's start line, so the
  trial is authorization-bound) requires QUALIFIED;
* the runtime_manifest record stores the attestation's use and key, and ``manifest_attestation(engine, pid)`` reads
  them from committed state (UNSIGNED for the plain human path or for anything that does not match).
Synthetic SSH keys only (the real QA key never reaches the builder)."""
from __future__ import annotations

import functools

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, ValidationError
from asmh.verify import api as V
from asmh.verify.manifest import RuntimeManifestRegistry, manifest_attestation
from asmh.verify.product_loop import ProductValidation
from asmh.verify.qa_signers import (QaSignerRegister, attestation_body, register_entry, sign_attestation,
                                    verify_attestation)
from tests.dev import test_integration_flow as IF
from tests.dev import test_qa_preattestation_signed as S
from tests.dev.test_product_runtime import QA, ROLES, manifest, req_view
from tests.dev.test_qa_preattestation_signed import keys  # noqa: F401 (fixture)

REGISTRATION = "sha256:" + "7" * 64


def attest(keys, *, who=S.QA_ID, key="qa", use="QUALIFIED"):
    """S.attest with an explicit signer use (the shared helper predates the use field)."""
    kid = register_entry(keys[key][1], "x", use=use, registered_by="t")["key_id"]
    body = attestation_body(S.TEMPLATE, qa_identity=who, key_id=kid, criteria=S.REF, protocol_digest=S.PROTOCOL,
                            scope=S.SLICE, attested_at=S.clock(), use=use)
    return sign_attestation(body, keys[key][0])


def reg(keys, use_qa="QUALIFIED", use_dev="DEVELOPMENT"):  # noqa: F811
    return QaSignerRegister([register_entry(keys["qa"][1], S.QA_ID, use=use_qa, registered_by="owner"),
                             register_entry(keys["rogue"][1], "qa-dev", use=use_dev, registered_by="owner")])


class RegisteredTrial(S.Trial):
    """A trial project whose evaluation data names its register start line (the qualified runner's projects)."""

    def __init__(self, register):
        self.p = IF.Platform(InMemoryStateStore())
        ev = {"protocol_digest": S.PROTOCOL, "trial_id": "t1", "arm": "F", "slice": S.SLICE,
              "registration": REGISTRATION}
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(IF, "to_requirements", functools.partial(IF.to_requirements, evaluation=ev))
            self.rid, _t = IF.to_implementation(self.p)
        self.pv = ProductValidation(self.p.eng, S.clock, services_of=lambda pid: {}, qa_signers=lambda: register)
        self.allowed = {self.p.prj}


def test_a_register_entry_without_a_use_is_refused(keys):  # noqa: F811
    e = register_entry(keys["qa"][1], S.QA_ID, use="QUALIFIED", registered_by="owner")
    for bad in ({k: v for k, v in e.items() if k != "use"}, dict(e, use="qualified"), dict(e, use=None)):
        with pytest.raises(ValidationError, match="use is required"):
            QaSignerRegister([bad])
    with pytest.raises(ValidationError):
        register_entry(keys["qa"][1], S.QA_ID, use="TEST", registered_by="owner")


def test_a_key_signs_only_bodies_of_its_own_use(keys):  # noqa: F811
    r = reg(keys)
    dev_as_qualified = attest(keys, who="qa-dev", key="rogue", use="QUALIFIED")
    assert any("signed a QUALIFIED body" in p for p in verify_attestation(dev_as_qualified, r))
    qualified_as_dev = attest(keys, use="DEVELOPMENT")
    assert any("signed a DEVELOPMENT body" in p for p in verify_attestation(qualified_as_dev, r))
    dev = attest(keys, who="qa-dev", key="rogue", use="DEVELOPMENT")
    assert verify_attestation(dev, r) == []
    assert any("QUALIFIED is required" in p for p in verify_attestation(dev, r, require_use="QUALIFIED"))
    # a body edited to claim QUALIFIED no longer verifies at all
    forged = dict(dev, body=dict(dev["body"], use="QUALIFIED"), body_digest=None)
    assert verify_attestation(forged, r, require_use="QUALIFIED")


def test_a_registered_trial_refuses_a_development_attestation_and_records_a_qualified_one(keys):  # noqa: F811
    r = reg(keys)
    t = RegisteredTrial(r)
    with pytest.raises(PolicyDenied, match="QUALIFIED is required"):
        t.register(attest(keys, who="qa-dev", key="rogue", use="DEVELOPMENT"))
    assert manifest_attestation(t.p.eng, t.p.prj) is None
    rec = t.register(attest(keys))
    got = manifest_attestation(t.p.eng, t.p.prj)
    assert got["use"] == "QUALIFIED" and got["key"].startswith("ssh-ed25519:SHA256:") and got["digest"] == rec.digest


def test_a_development_trial_records_its_development_attestation(keys):  # noqa: F811
    t = S.Trial(reg(keys))
    t.register(attest(keys, who="qa-dev", key="rogue", use="DEVELOPMENT"))
    got = manifest_attestation(t.p.eng, t.p.prj)
    assert got["use"] == "DEVELOPMENT" and got["key"] == reg(keys).entries[1]["key_id"]
    assert "manifest_attestation" in V.__all__


def test_the_plain_path_and_unmatched_records_read_unsigned(keys):  # noqa: F811
    t = S.Trial(reg(keys))
    plain = RuntimeManifestRegistry(t.p.prj, S.clock, human_roles=lambda i: ROLES.get(i, ()), engine=t.p.eng)
    mf = manifest()
    plain.attest_obligations(mf["checks"] + mf["journeys"], QA)
    rec = plain.register(mf, req_view(), produced_by=QA)
    got = manifest_attestation(t.p.eng, t.p.prj)
    assert got == {"use": "UNSIGNED", "key": None, "digest": rec.digest, "id": rec.id, "manifest_version": 1}
    # a record that claims a use its stored attestation does not carry reads UNSIGNED
    t.p.eng.put_record("runtime_manifest", "art_01M9ZZZZZZZZZZZZZZZZZZZZZZ",
                       {"id": "art_01M9ZZZZZZZZZZZZZZZZZZZZZZ", "record": dict(rec.record, manifest_version=2),
                        "digest": rec.digest, "attestation_use": "QUALIFIED", "attestation_key": "k"},
                       project_id=t.p.prj, actor=dict(QA), idempotency_key="forged")
    assert manifest_attestation(t.p.eng, t.p.prj)["use"] == "UNSIGNED"
