"""S1.10.1 evidence producer (JCS, in-toto, DSSE through the signing service), S1.10.2 revocation and staleness,
S1.12.2 artifact and evidence stores (FR-VR-10, FR-VR-11, FR-DT-03; AT-FR-VR-10, AT-FR-VR-11, AT-FR-DT-03; K3
sections 1 to 4, 10, 12; trust policy v3 record_signers). Synthetic keys, one per signer identity."""
from __future__ import annotations

import copy
import dataclasses
import json
import sqlite3
import struct
from pathlib import Path

import pytest
import rfc8785
from hypothesis import given, settings, strategies as st

from asmh.core.api import Conflict, NotFound, PolicyDenied, ValidationError, canonical_json
from asmh.security.api import IN_TOTO_PAYLOAD_TYPE, SignerKeyRegister, SigningService, sign_envelope
from asmh.thread.api import (ArtifactStore, CurrentVersions, EvidenceProducer, EvidenceRejected, EvidenceStore,
                             EvidenceVerifier, evidence_statement, evidence_status, gate_use_problems, satisfies_gate,
                             sign_revocation, stale_reasons)
from tests.dev import jcs_reference

ROOT = Path(__file__).resolve().parents[2]
TRUST = json.loads((ROOT / "governance/policies/asmh-trust-policy-v3.json").read_text())
REQ, PRJ = "req_01J00000000000000000000000", "prj_01J00000000000000000000000"
COMMIT = "a" * 40
ART = ["sha256:" + "1" * 64, "sha256:" + "2" * 64]
SUITE, ENV, POL = "sha256:" + "3" * 64, "sha256:" + "4" * 64, "sha256:" + "5" * 64
APPROVER = "sec-approver-1"


def record(**over):
    r = {"id": "evd_01J00000000000000000000001", "version": 1, "project_id": PRJ, "data_class": "EVIDENCE_AUDIT",
         "created_at": "2026-12-12T00:00:00.000Z", "created_by": {"id": "asmh-verification-controller",
                                                                  "kind": "service"},
         "scope": "CRITERION",
         "subject": {"requirement": {"id": REQ, "version": 2, "criterion_id": REQ + ".AC1"}, "source_commit": COMMIT,
                     "artifact_digests": list(ART)},
         "test_suite": {"tier": 2, "suite_id": "protected-ac1", "digest": SUITE}, "environment_digest": ENV,
         "policy_bundle": {"version": "1.0.0-phase1.1", "digest": POL},
         "verifier": {"kind": "service", "identity": "asmh-verification-controller", "version": "0.1.0"},
         "execution_profile": "candidate_blackbox", "level": 3,
         "result": {"outcome": "PASS", "details": "3/3", "logs_digest": "sha256:" + "6" * 64, "gaps": []},
         "observation": {"channel": "CONTROLLER_OBSERVED", "integrity": "NONE"}}
    r.update(over)
    return r


CURRENT = CurrentVersions(requirements={REQ: 2}, source_commit=COMMIT, artifact_digests=frozenset(ART),
                          suites={"protected-ac1": SUITE}, environment_digest=ENV, policy_bundle_digest=POL)


@pytest.fixture(scope="module")
def signer(identity_keys):
    return SigningService({k: v for k, v in identity_keys.items() if k != "run-identity"}, trust_policy=TRUST)


@pytest.fixture(scope="module")
def verifier(signer):
    return EvidenceVerifier(TRUST, SignerKeyRegister.from_records(signer.public_keys()), security_approvers=[APPROVER])


@pytest.fixture(scope="module")
def producer(signer):
    return EvidenceProducer(signer)


# ------------------------------------------------------------------------------------------- AT-FR-VR-10
def test_produce_and_verify_round_trip(producer, verifier):
    env = producer.produce(record())
    v = verifier.verify_evidence(env)
    assert v.record == record() and v.signer_identity == "asmh-verification-controller"
    st_ = json.loads(__import__("base64").b64decode(env["payload"]))
    assert st_["predicateType"] == "urn:asmh:predicate:verification-evidence:v1"
    assert {"name": f"commit:{COMMIT}", "digest": {"gitCommit": COMMIT}} in st_["subject"]
    assert [s["name"] for s in st_["subject"][:2]] == ART


def test_signer_refuses_and_logs_other_identities(signer, identity_keys):
    """Proves AT-NFR-SE-08 (second clause): signature requests from a run identity and other non-signing identities are refused and each refusal is logged."""
    n = len(signer.log)
    for who in ("run-identity", "asmh-builder", "run_01J00000000000000000000000", ""):
        with pytest.raises(PolicyDenied):
            signer.sign(who, b"{}", IN_TOTO_PAYLOAD_TYPE)
    refused = signer.log[n:]
    assert [e.result for e in refused] == ["REFUSED"] * 4 and all(e.payload_digest.startswith("sha256:")  # AT-NFR-SE-08: NEGATIVE non-signing-identities-refused-and-logged
                                                                  for e in refused)
    with pytest.raises(ValidationError):
        SigningService({"run-identity": identity_keys["run-identity"]}, trust_policy=TRUST)       # cannot even be configured
    with pytest.raises(ValidationError):                                      # nor registered for verification
        SignerKeyRegister.from_records([{"keyid": identity_keys["run-identity"].keyid, "identity": "run-identity",
                                         "public_key_pem": identity_keys["run-identity"].public_key_pem}])


def test_producer_refuses_invalid_record(producer):
    bad = record()
    del bad["subject"]["requirement"]["criterion_id"]          # CRITERION scope needs its criterion (K5 conditional)
    with pytest.raises(ValidationError):
        producer.produce(bad)
    with pytest.raises(ValidationError):
        producer.produce(record(verifier={"kind": "service", "identity": "someone-else", "version": "1"}))


def _forge(signer, identity, statement, *, canonical=True):
    """Signs directly with the identity's key, bypassing the signing service's own checks: a rogue or compromised key
    holder. The verifier must still reject what the service would have refused (defence in depth)."""
    payload = canonical_json(statement) if canonical else json.dumps(statement, indent=2).encode()
    return sign_envelope(payload, IN_TOTO_PAYLOAD_TYPE, [signer._keys[identity]])


@pytest.mark.parametrize("case", ["build_service_signs_evidence", "lifecycle_signs_evidence", "non_canonical",
                                  "subject_missing_artifact", "subject_other_commit", "schema_invalid",
                                  "verifier_identity_mismatch", "unknown_predicate", "foreign_key",
                                  "tampered_payload", "no_signature"])
def test_verifier_rejects(signer, verifier, identity_keys, case):
    """Proves AT-FR-VR-16 (clause: evidence is signed only with the controller identity: any other identity, a foreign key or no signature is rejected)."""
    st_ = evidence_statement(record())
    if case == "build_service_signs_evidence":
        env = _forge(signer, "asmh-build-service", st_)
    elif case == "lifecycle_signs_evidence":
        env = _forge(signer, "asmh-lifecycle-manager", st_)
    elif case == "non_canonical":
        env = _forge(signer, "asmh-verification-controller", st_, canonical=False)
    elif case == "subject_missing_artifact":
        st_["subject"] = st_["subject"][1:]
        env = _forge(signer, "asmh-verification-controller", st_)
    elif case == "subject_other_commit":
        st_["subject"][-1] = {"name": "commit:" + "b" * 40, "digest": {"gitCommit": "b" * 40}}
        env = _forge(signer, "asmh-verification-controller", st_)
    elif case == "schema_invalid":
        st_["predicate"]["level"] = 9
        env = _forge(signer, "asmh-verification-controller", st_)
    elif case == "verifier_identity_mismatch":
        st_["predicate"]["verifier"]["identity"] = "asmh-build-service"
        env = _forge(signer, "asmh-verification-controller", st_)
    elif case == "unknown_predicate":
        st_["predicateType"] = "urn:asmh:predicate:made-up:v1"
        env = _forge(signer, "asmh-verification-controller", st_)
    elif case == "foreign_key":
        env = sign_envelope(canonical_json(st_), IN_TOTO_PAYLOAD_TYPE, [identity_keys["run-identity"]])
    elif case == "tampered_payload":
        env = _forge(signer, "asmh-verification-controller", st_)
        st_["predicate"]["result"]["outcome"] = "PASS"
        st_["predicate"]["result"]["details"] = "edited after signing"
        env = dict(env, payload=__import__("base64").b64encode(canonical_json(st_)).decode())
    elif case == "no_signature":
        env = dict(_forge(signer, "asmh-verification-controller", st_), signatures=[])
    with pytest.raises(EvidenceRejected):  # AT-FR-VR-16: NEGATIVE evidence-signed-by-other-identity-rejected
        verifier.verify_evidence(env)


def test_trust_policy_without_signers_fails_closed(signer):
    with pytest.raises(ValidationError):
        EvidenceVerifier({"record_signers": {}}, SignerKeyRegister.from_records(signer.public_keys()))


# ------------------------------------------------------------------------------------------- AT-FR-VR-11 canonical form
RFC8785_NUMBERS = {
    0x0000000000000000: "0", 0x8000000000000000: "0", 0x0000000000000001: "5e-324", 0x8000000000000001: "-5e-324",
    0x7fefffffffffffff: "1.7976931348623157e+308", 0xffefffffffffffff: "-1.7976931348623157e+308",
    0x4340000000000000: "9007199254740992", 0xc340000000000000: "-9007199254740992",
    0x4430000000000000: "295147905179352830000", 0x44b52d02c7e14af5: "9.999999999999997e+22",
    0x44b52d02c7e14af6: "1e+23", 0x44b52d02c7e14af7: "1.0000000000000001e+23",
    0x444b1ae4d6e2ef4e: "999999999999999700000", 0x444b1ae4d6e2ef4f: "999999999999999900000",
    0x444b1ae4d6e2ef50: "1e+21", 0x3eb0c6f7a0b5ed8c: "9.999999999999997e-7", 0x3eb0c6f7a0b5ed8d: "0.000001",
    0x41b3de4355555553: "333333333.3333332", 0x41b3de4355555554: "333333333.33333325",
    0x41b3de4355555555: "333333333.3333333", 0x41b3de4355555556: "333333333.3333334",
    0x41b3de4355555557: "333333333.33333343", 0xbecbf647612f3696: "-0.0000033333333333333333",
    0x43143ff3c1cb0959: "1424953923781206.2",
}


@pytest.mark.parametrize("bits,want", sorted(RFC8785_NUMBERS.items()))
def test_rfc8785_appendix_b_numbers_both_implementations(bits, want):
    f = struct.unpack(">d", bits.to_bytes(8, "big"))[0]
    assert rfc8785.dumps(f).decode() == want
    assert jcs_reference.dumps(f).decode() == want


def test_rfc8785_section_3_2_2_example_both_implementations():
    s = "".join(map(chr, [0x20AC, 0x24, 0x0F, 0x0A, 0x41, 0x27, 0x42, 0x22, 0x5C, 0x5C, 0x22, 0x2F]))
    obj = {"numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001], "string": s,
           "literals": [None, True, False]}
    want = ('{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],'
            '"string":"' + chr(0x20AC) + '$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}').encode()
    assert rfc8785.dumps(obj) == want and jcs_reference.dumps(obj) == want
    sort_case = {"\U0001F600": 1, "דּ": 2, "a": 3, "é": 4, "A": 5}   # UTF-16 code-unit order
    assert rfc8785.dumps(sort_case) == jcs_reference.dumps(sort_case)


_json = st.recursive(
    st.none() | st.booleans() | st.integers(-(2 ** 53 - 1), 2 ** 53 - 1) | st.floats(allow_nan=False, allow_infinity=False)
    | st.text(max_size=12),
    lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=6), c, max_size=4), max_leaves=20)


@settings(max_examples=300, deadline=None, derandomize=True)
@given(_json)
def test_cross_implementation_canonicalisation(value):
    a = rfc8785.dumps(value)
    assert a == jcs_reference.dumps(value)
    # idempotent round trip; an integral float beyond 2**53 re-parses as a JSON number, i.e. an IEEE double (I-JSON)
    reparsed = json.loads(a, parse_int=lambda t: int(t) if abs(int(t)) < 2 ** 53 else float(t))
    assert rfc8785.dumps(reparsed) == a


def test_integers_outside_the_ijson_domain_are_refused():
    # RFC 8785 section 3.2.2.3 / I-JSON: integers beyond 2**53 - 1 are not representable exactly; the signing path
    # refuses them instead of silently rounding (fail closed).
    with pytest.raises(Exception):
        canonical_json({"n": 2 ** 53})


def test_evidence_payload_is_canonical_and_round_trips(producer):
    env = producer.produce(record())
    payload = __import__("base64").b64decode(env["payload"])
    assert payload == jcs_reference.dumps(json.loads(payload)) == canonical_json(evidence_statement(record()))


# ------------------------------------------------------------------------------------------- S1.10.2 revocation, status
USE = {"project_id": PRJ, "required_artifacts": ART}


def test_gate_use_needs_this_project_and_every_required_artifact():
    """Owner review A11 / K3 section 5: evidence covering only some of the gate's artifacts, or another project's
    evidence, does not satisfy the gate even when CURRENT and PASS."""
    rec = record()
    assert gate_use_problems(rec, CURRENT, [], **USE) == []
    partial = record(subject={**rec["subject"], "artifact_digests": ART[:1]})
    assert "does not cover required artifacts" in gate_use_problems(partial, CURRENT, [], **USE)[0]
    assert not satisfies_gate(partial, CURRENT, [], **USE)
    assert satisfies_gate(partial, CURRENT, [], project_id=PRJ, required_artifacts=ART[:1])
    other = "prj_01J00000000000000000000099"
    assert gate_use_problems(rec, CURRENT, [], project_id=other, required_artifacts=ART) == ["evidence of another project"]
    assert gate_use_problems(rec, CURRENT, [], project_id=PRJ, required_artifacts=[])[0].startswith("the gate names")
def test_status_current_stale_revoked_and_gate(producer, verifier, signer):
    rec = record()
    assert evidence_status(rec, CURRENT, []) == "CURRENT" and satisfies_gate(rec, CURRENT, [], **USE)
    for field, cur in {"requirement_version": CurrentVersions(**{**CURRENT.__dict__, "requirements": {REQ: 3}}),
                       "source_commit": CurrentVersions(**{**CURRENT.__dict__, "source_commit": "c" * 40}),
                       "artifact_digests": CurrentVersions(**{**CURRENT.__dict__, "artifact_digests": frozenset(ART[:1])}),
                       "test_suite": CurrentVersions(**{**CURRENT.__dict__, "suites": {"protected-ac1": ENV}}),
                       "environment": CurrentVersions(**{**CURRENT.__dict__, "environment_digest": SUITE}),
                       "policy_bundle": CurrentVersions(**{**CURRENT.__dict__, "policy_bundle_digest": None})}.items():
        assert stale_reasons(rec, cur) == [field]
        assert evidence_status(rec, cur, []) == "STALE" and not satisfies_gate(rec, cur, [], **USE)
    for outcome in ("FAIL", "ERROR", "UNVERIFIABLE"):
        r = record(result={**rec["result"], "outcome": outcome})
        assert not satisfies_gate(r, CURRENT, [], **USE)
    assert evidence_status(rec, CURRENT, [rec["id"]]) == "REVOKED" and not satisfies_gate(rec, CURRENT, [rec["id"]], **USE)


def test_revocation_signers(signer, verifier):
    ok = sign_revocation(signer, "asmh-verification-controller", "evd_01J00000000000000000000001", "SUITE_DEFECT",
                         {"id": "asmh-verification-controller", "kind": "service"})
    assert verifier.verify_revocation(ok).record["reason"] == "SUITE_DEFECT"
    human = sign_revocation(signer, "asmh-lifecycle-manager", "evd_01J00000000000000000000001", "TAMPERING",
                            {"id": APPROVER, "kind": "human"})
    assert verifier.verify_revocation(human).signer_identity == "asmh-lifecycle-manager"
    for who, by in (("asmh-lifecycle-manager", {"id": "someone", "kind": "human"}),
                    ("asmh-lifecycle-manager", {"id": APPROVER, "kind": "service"})):
        env = sign_revocation(signer, who, "evd_01J00000000000000000000001", "OTHER", by)
        with pytest.raises(EvidenceRejected):
            verifier.verify_revocation(env)
    with pytest.raises(PolicyDenied, match="does not let it sign"):          # the signer refuses first (A11)
        sign_revocation(signer, "asmh-build-service", "evd_01J00000000000000000000001", "OTHER",
                        {"id": APPROVER, "kind": "human"})
    with pytest.raises(ValidationError):
        sign_revocation(signer, "asmh-verification-controller", "evd_x", "BECAUSE", {"id": "x", "kind": "human"})


def test_signer_authorises_each_request_by_record_type(signer):
    """Owner review A11: only the identities the trust policy lists for a predicate type get it signed; anything that
    is not an in-toto statement is refused; every refusal is logged."""
    st_ = canonical_json(evidence_statement(record()))
    assert signer.sign("asmh-verification-controller", st_, IN_TOTO_PAYLOAD_TYPE)
    for who in ("asmh-build-service", "asmh-lifecycle-manager"):
        with pytest.raises(PolicyDenied, match="does not let it sign urn:asmh:predicate:verification-evidence:v1"):
            signer.sign(who, st_, IN_TOTO_PAYLOAD_TYPE)
    for payload, ptype in ((b"raw bytes", IN_TOTO_PAYLOAD_TYPE), (st_, "application/octet-stream"),
                           (canonical_json({"_type": "x", "predicateType": "urn:asmh:predicate:verification-evidence:v1"}),
                            IN_TOTO_PAYLOAD_TYPE)):
        with pytest.raises(PolicyDenied, match="non in-toto"):
            signer.sign("asmh-verification-controller", payload, ptype)
    assert signer.log[-1].reason == "predicate_not_authorised"
    with pytest.raises(PolicyDenied):
        SigningService({}, trust_policy={**TRUST, "record_signers": {}})        # an edited policy is not the approved one


# ------------------------------------------------------------------------------------------- S1.12.2 stores
def test_artifact_store_write_once(tmp_path):
    s = ArtifactStore(tmp_path / "a")
    d = s.put(b"hello", data_class="SOURCE_CODE")                 # cp22d Fpolicy-05: every write carries its class
    assert s.put(b"hello", data_class="SOURCE_CODE") == d and s.get(d) == b"hello"
    with pytest.raises(Conflict):
        s.overwrite(d, b"other")
    p = tmp_path / "a" / d[7:9] / d[7:]
    assert p.stat().st_mode & 0o777 == 0o400                       # stored read-only
    p.chmod(0o600)
    p.write_bytes(b"tampered")                                     # someone with file access edits it
    with pytest.raises(Conflict):
        s.get(d)
    with pytest.raises(Conflict):
        s.put(b"hello", data_class="SOURCE_CODE")                  # the stored object no longer matches: refuse
    with pytest.raises(NotFound):
        s.get("sha256:" + "9" * 64)
    with pytest.raises(ValidationError):
        s.get("../../etc/passwd")


def test_evidence_store_append_only(tmp_path, producer, verifier, signer):
    db = tmp_path / "ev.db"
    store = EvidenceStore(db, verifier, project_id=PRJ)
    env = producer.produce(record())
    eid = store.append_evidence(env)
    assert store.append_evidence(env) == eid                       # identical repeat: no-op
    other = producer.produce(record(result={**record()["result"], "outcome": "FAIL"}))
    with pytest.raises(Conflict):
        store.append_evidence(other)                                # same id, different content: refused
    assert store.get(eid)["result"]["outcome"] == "PASS"
    assert [r["id"] for r in store.by_subject(record())] == [eid]
    with pytest.raises(EvidenceRejected):
        store.append_evidence(_forge(signer, "asmh-build-service",
                                     evidence_statement(record(id="evd_01J00000000000000000000002"))))
    raw = sqlite3.connect(db, isolation_level=None)
    for sql in ("UPDATE evidence SET outcome = 'FAIL'", "DELETE FROM evidence"):
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            raw.execute(sql)
    rev = sign_revocation(signer, "asmh-verification-controller", eid, "VERIFIER_DEFECT",
                          {"id": "asmh-verification-controller", "kind": "service"})
    store.append_revocation(rev)
    assert store.revoked_ids() == {eid}
    assert store.get(eid)["id"] == eid                              # revocation never deletes evidence
    assert evidence_status(store.get(eid), CURRENT, store.revoked_ids()) == "REVOKED"
    with pytest.raises(NotFound):
        store.append_revocation(sign_revocation(signer, "asmh-verification-controller", "evd_01J000000000000000000000ZZ",
                                                "OTHER", {"id": "asmh-verification-controller", "kind": "service"}))
    # an attacker with file access drops the trigger and edits a row: the read re-verifies and refuses it
    raw.execute("DROP TRIGGER evidence_no_update")
    e = json.loads(raw.execute("SELECT envelope FROM evidence WHERE kind='EVIDENCE'").fetchone()[0])
    e2 = copy.deepcopy(e)
    p = json.loads(__import__("base64").b64decode(e2["payload"]))
    p["predicate"]["result"]["details"] = "rewritten"
    e2["payload"] = __import__("base64").b64encode(canonical_json(p)).decode()
    raw.execute("UPDATE evidence SET envelope = ? WHERE kind='EVIDENCE'", (json.dumps(e2),))
    raw.commit()
    with pytest.raises(EvidenceRejected):
        store.get(eid)
    store.close()


def test_evidence_store_is_project_scoped_and_announces_revocations(tmp_path, producer, verifier, signer):
    """Owner review A11: one store per project (other projects' evidence refused on append and invisible on read,
    even in a shared file); a new signed revocation is announced once to every listener."""
    other = "prj_01J00000000000000000000099"
    db = tmp_path / "shared.db"
    mine, theirs = EvidenceStore(db, verifier, project_id=PRJ), EvidenceStore(db, verifier, project_id=other)
    eid = mine.append_evidence(producer.produce(record()))
    with pytest.raises(PolicyDenied):
        theirs.append_evidence(producer.produce(record(id="evd_01J00000000000000000000005")))
    with pytest.raises(NotFound):
        theirs.get(eid)
    like = {k: v for k, v in record().items() if k in ("scope", "subject")}
    assert theirs.by_subject(like) == [] and [r["id"] for r in mine.by_subject(like)] == [eid]
    with pytest.raises(PolicyDenied):
        mine.by_subject(record(project_id=other))
    with pytest.raises(ValidationError):
        EvidenceStore(tmp_path / "x.db", verifier, project_id="")
    heard = []
    mine.on_revocation(heard.append)
    rev = sign_revocation(signer, "asmh-verification-controller", eid, "VERIFIER_DEFECT",
                          {"id": "asmh-verification-controller", "kind": "service"})
    with pytest.raises(NotFound):
        theirs.append_revocation(rev)                     # cannot revoke another project's evidence through its store
    mine.append_revocation(rev)
    mine.append_revocation(rev)                           # byte-identical repeat: stored once, announced once
    assert heard == [eid] and mine.revoked_ids() == {eid}


PV_SUITE, PV_ENV = "asmh-product-validation", "sha256:" + "7" * 64


def test_a_suite_with_its_own_environment_is_current_only_there():
    """K3 section 3 per suite: the product-validation suite runs in the product sandbox, not the verifier executor."""
    pv = record(test_suite={"tier": 1, "suite_id": PV_SUITE, "digest": SUITE}, environment_digest=PV_ENV)
    cur = dataclasses.replace(CURRENT, suites={**CURRENT.suites, PV_SUITE: SUITE}, suite_environments={PV_SUITE: PV_ENV})
    assert stale_reasons(pv, cur) == []
    assert stale_reasons(record(), cur) == []                                       # no entry: the default
    # without the entry, an honest product-sandbox record is STALE(environment), as before
    assert stale_reasons(pv, dataclasses.replace(cur, suite_environments={})) == ["environment"]
    # wrong environment for the suite, including the verifier executor's default
    for env in ("sha256:" + "8" * 64, ENV):
        assert stale_reasons({**pv, "environment_digest": env}, cur) == ["environment"]
    # another suite never borrows the product-validation environment
    assert stale_reasons({**record(), "environment_digest": PV_ENV}, cur) == ["environment"]
    # a suite not in force is STALE whatever environment it names
    unknown = record(test_suite={"tier": 1, "suite_id": "other-suite", "digest": SUITE}, environment_digest=PV_ENV)
    assert "test_suite" in stale_reasons(unknown, cur)
    assert "test_suite" in stale_reasons(pv, dataclasses.replace(cur, suites=CURRENT.suites))
    # no environment in force at all: STALE (fail closed)
    assert stale_reasons(record(), dataclasses.replace(cur, environment_digest=None)) == ["environment"]


def test_a_remembered_verification_still_refuses_a_changed_record_and_a_revoked_key(producer, signer, monkeypatch):
    """The trace graph and the gates read the same signed records in every round, so a verifier remembers what verified. It trusts
    only the envelope's bytes and the key register read for this call: a change of either is verified again in full."""
    from asmh.security.api import LiveKeyRegister
    published = [dict(r) for r in signer.public_keys()]
    v = EvidenceVerifier(TRUST, LiveKeyRegister(lambda: published))
    env = producer.produce(record())
    full, ran = v._verify_evidence, []
    monkeypatch.setattr(v, "_verify_evidence", lambda *a: (ran.append(1), full(*a))[1])
    first = v.verify_evidence(env)
    first.record["result"]["outcome"] = "changed by a caller"
    again = v.verify_evidence(copy.deepcopy(env))
    assert len(ran) == 1 and again.record["result"]["outcome"] == "PASS" and again.signer_identity == first.signer_identity
    bad = copy.deepcopy(env)
    sig = bad["signatures"][0]["sig"]
    bad["signatures"][0]["sig"] = ("A" if sig[0] != "A" else "B") + sig[1:]
    for _ in range(2):                                  # a refusal is never remembered
        with pytest.raises(EvidenceRejected):
            v.verify_evidence(bad)
    assert len(ran) == 3
    for r in published:
        r["status"] = "REVOKED"
    with pytest.raises(EvidenceRejected):
        v.verify_evidence(env)
