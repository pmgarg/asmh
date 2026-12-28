"""Signing service core (LLD C19.3; K3 sections 2 and 12; NFR-SE-08, FR-RL-05).

One signing key per accepted identity; the identity whose key signed IS the signer identity that verification checks
against the trust policy (`record_signers` per predicate type). The service signs only for identities the signer
accepts (`trust-zones.yaml` services.signer.accepts_identities: asmh-verification-controller, asmh-build-service,
asmh-lifecycle-manager) and only for the requester's own identity; any other request is refused and logged. Every
signature is logged with requester, key id, payload type and payload digest. Each request is also authorised by
record type (owner review A11): the payload must be an in-toto statement whose predicateType lists the requester in
the ACTIVE trust policy's record_signers (verified against the approved-policy register), so only the verification
controller can get verification evidence signed, only the build service provenance, and so on.

The request identity is the authenticated caller identity: `asmh.security.signer_server.SignerServer` (S1.5.6) derives
it from the connection's peer credential and keeps the keys encrypted with KMS-held passwords.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any, Callable, Mapping

import json
import re
from importlib import resources

from asmh.core.api import PolicyDenied, ValidationError, bytes_digest, record_digest
from asmh.security.dsse import IN_TOTO_PAYLOAD_TYPE, CosignKeySigner, key_id, sign_envelope

TRUST_POLICY_KEY = "provenance.trust_policy"


def active_trust_policy() -> dict[str, Any]:
    """The register's own entry {policy_id, digest, ...} of the trust policy in force."""
    reg = json.loads(resources.files("asmh.core").joinpath("contracts/approved-policies.json").read_text())
    act = [p for p in reg["policies"] if p.get("key") == TRUST_POLICY_KEY and p.get("status") == "ACTIVE"]
    if len(act) != 1:
        raise PolicyDenied(f"exactly one ACTIVE {TRUST_POLICY_KEY} required in the approved-policy register")
    return act[0]


def verified_trust_policy(document: Mapping[str, Any]) -> dict[str, Any]:
    """The trust policy document, accepted only if it is the ACTIVE `provenance.trust_policy` entry of the
    approved-policy register and hashes to its approved digest (no downgrade, no edit)."""
    act = active_trust_policy()
    if not isinstance(document, Mapping) or document.get("policy_id") != act["policy_id"]:
        raise PolicyDenied(f"trust policy must be the ACTIVE {act['policy_id']}")
    if record_digest(dict(document)) != act["digest"]:
        raise PolicyDenied("trust policy document does not match its approved digest")
    return dict(document)


@lru_cache(maxsize=1)
def accepted_identities() -> frozenset[str]:
    from asmh.security.sandbox import trust_zones
    return frozenset(trust_zones()["services"]["signer"]["accepts_identities"])


@dataclass(frozen=True)
class SignatureLogEntry:
    ts: str
    requester: str
    result: str                 # SIGNED | REFUSED
    reason: str
    payload_type: str
    payload_digest: str
    keyid: str | None
    project_id: str | None = None        # re-review CP16-05: the project whose key signed (project-scoped signer)
    session: str | None = None           # the session it was signed for (asmh/security/signer_deploy.py SignerSessions)


class SigningService:
    def __init__(self, keys: Mapping[str, CosignKeySigner], *, trust_policy: Mapping[str, Any],
                 on_log: Callable[[SignatureLogEntry], None] | None = None,
                 clock: Callable[[], datetime] | None = None):
        bad = sorted(set(keys) - accepted_identities())
        if bad:
            raise ValidationError(f"signing keys for identities the signer does not accept: {bad}")
        policy = verified_trust_policy(trust_policy)
        rs, self.record_kinds = policy.get("record_signers"), frozenset(policy.get("typed_record_schemas") or ())
        if not isinstance(rs, Mapping) or not rs:
            raise ValidationError("trust policy has no record_signers (fail closed)")
        self.record_signers = {k: frozenset(v) for k, v in rs.items()}
        self._keys = dict(keys)
        self._on_log = on_log
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = threading.Lock()
        self.log: list[SignatureLogEntry] = []

    def public_keys(self) -> list[dict[str, str]]:
        """Key register records {keyid, public_key_pem, identity} for verifiers."""
        return [{"keyid": s.keyid, "public_key_pem": s.public_key_pem, "identity": i} for i, s in self._keys.items()]

    def _record(self, requester: str, result: str, reason: str, payload_type: str, payload: bytes,
                keyid: str | None, project_id: str | None = None, session: str | None = None) -> None:
        e = SignatureLogEntry(self._clock().strftime("%Y-%m-%dT%H:%M:%S.%fZ"), requester, result, reason,
                              payload_type, bytes_digest(payload), keyid, project_id, session)
        with self._lock:
            self.log.append(e)
        if self._on_log is not None:
            self._on_log(e)

    def sign(self, requester: str, payload: bytes, payload_type: str) -> dict[str, Any]:
        """DSSE envelope signed with the requester's own identity key. Refuses (PolicyDenied, logged) any identity
        the signer does not accept or holds no key for."""
        self._authorise(requester, payload, payload_type)
        signer = self._keys.get(requester)
        if signer is None:
            self._record(requester, "REFUSED", "no_key_for_identity", payload_type, payload, None)
            raise PolicyDenied(f"signature request from {requester!r} refused: no signing key for this identity")
        env = sign_envelope(payload, payload_type, [signer])
        self._record(requester, "SIGNED", "ok", payload_type, payload, signer.keyid)
        return env

    def _authorise(self, requester: str, payload: bytes, payload_type: str) -> str:
        """The checks every signature passes (identity accepted, predicate authorised for it by the active trust
        policy, verification claims present). Returns the predicate type."""
        if requester not in accepted_identities():
            self._record(requester, "REFUSED", "identity_not_accepted_by_signer", payload_type, payload, None)
            raise PolicyDenied(f"signature request from {requester!r} refused: identity not accepted by the signer")
        predicate = _predicate_type(payload, payload_type)
        if predicate is None or requester not in self.record_signers.get(predicate, ()):
            self._record(requester, "REFUSED", "predicate_not_authorised", payload_type, payload, None)
            raise PolicyDenied(f"signature request from {requester!r} refused: the trust policy does not let it sign "
                               f"{predicate or 'a non in-toto payload'} (owner review A11)")
        said = json.loads(payload).get("predicate")
        if predicate == TYPED_RECORD_PREDICATE and isinstance(said, dict) and said.get("artifact_schema") == SOURCE_SCHEMA and SOURCE_KIND not in self.record_kinds:
            self._record(requester, "REFUSED", "record_kind_not_in_policy", payload_type, payload, None)
            raise PolicyDenied(f"signature request from {requester!r} refused: the trust policy in force names no typed record {SOURCE_KIND!r} (CR-0131)")
        problem = _verification_claim_problem(predicate, said)
        if problem:
            self._record(requester, "REFUSED", "verification_claim_missing", payload_type, payload, None)
            raise PolicyDenied(f"signature request from {requester!r} refused: {problem} (review 13 D7/N07)")
        return predicate


VERIFICATION_EVIDENCE_PREDICATE = "urn:asmh:predicate:verification-evidence:v1"
TYPED_RECORD_PREDICATE = "urn:asmh:predicate:typed-record:v1"
SOURCE_SCHEMA, SOURCE_KIND = "artifacts/source-provenance.schema.json", "source provenance"            # CR-0131; the kind as the trust policy names it
VERIFIER_VALIDATION_SCHEMA = "artifacts/verifier-validation-report.schema.json"
ISOLATION_CLASSES = frozenset({"CONTAINER_NOT_MICROVM", "MICROVM"})
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}\Z")


def _verification_claim_problem(predicate_type: str, predicate: Any) -> str | None:
    """Review 13 D7/N07: the signer signs a verification result only if it carries the execution claims a verifier
    resolves isolation from. Verification evidence must bind `environment_digest` (the record_digest of the executor
    identity D records as record:verification_environment); a verifier-validation report must name its executor and
    an isolation class. The claims come from the controller that launched the executor, never from the guest."""
    if predicate_type == VERIFICATION_EVIDENCE_PREDICATE:
        env = predicate.get("environment_digest") if isinstance(predicate, dict) else None
        if not isinstance(env, str) or not _DIGEST.match(env):
            return "verification evidence without a sha256 environment_digest"
    if predicate_type == TYPED_RECORD_PREDICATE and isinstance(predicate, dict) \
            and predicate.get("artifact_schema") == VERIFIER_VALIDATION_SCHEMA:
        ex = (predicate.get("bindings") or {}).get("executor") if isinstance(predicate.get("bindings"), dict) else None
        if not isinstance(ex, dict) or ex.get("isolation") not in ISOLATION_CLASSES:
            return (f"verifier validation report without bindings.executor.isolation in "
                    f"{sorted(ISOLATION_CLASSES)}")
    return None


def _predicate_type(payload: bytes, payload_type: str) -> str | None:
    """The in-toto statement's predicateType; None for anything that is not an in-toto statement."""
    if payload_type != IN_TOTO_PAYLOAD_TYPE:
        return None
    try:
        st = json.loads(payload)
    except ValueError:
        return None
    if not isinstance(st, dict) or st.get("_type") != "https://in-toto.io/Statement/v1":
        return None
    p = st.get("predicateType")
    return p if isinstance(p, str) else None


KEY_STATUSES = ("ACTIVE", "RETIRED", "REVOKED")


@dataclass(frozen=True)
class SignerKeyRegister:
    """keyid -> (signer identity, public key). Built from the signing service's published keys; a verifier trusts
    only keys in its register.

    Re-review CP16-05 (LLD C19.3 "KMS-backed key per project"): a record may carry `project_id` (the key signs only for
    that project) and `status`. ACTIVE keys sign now; RETIRED keys were rotated out (their private keys destroyed) and
    still verify the signatures made before; REVOKED keys (compromise) verify nothing and are left out of the
    register."""
    entries: Mapping[str, tuple[str, str]]
    projects: Mapping[str, str] = field(default_factory=dict)          # keyid -> project_id of a project-scoped key

    @classmethod
    def from_records(cls, records: list[Mapping[str, str]]) -> "SignerKeyRegister":
        out, projects = {}, {}
        for r in records:
            if key_id(r["public_key_pem"]) != r["keyid"]:
                raise ValidationError(f"signer key {r.get('identity')}: keyid does not match the public key")
            if r["identity"] not in accepted_identities():
                raise ValidationError(f"signer key for {r['identity']!r}: identity not accepted by the signer")
            status = r.get("status", "ACTIVE")
            if status not in KEY_STATUSES:
                raise ValidationError(f"signer key {r['keyid']}: unknown status {status!r}")
            if status == "REVOKED":
                continue
            out[r["keyid"]] = (r["identity"], r["public_key_pem"])
            if r.get("project_id") is not None:
                projects[r["keyid"]] = str(r["project_id"])
        return cls(out, projects)

    def keys(self) -> dict[str, str]:
        return {k: pem for k, (_, pem) in self.entries.items()}

    def identity(self, keyid: str) -> str:
        return self.entries[keyid][0]

    def project(self, keyid: str) -> str | None:
        return self.projects.get(keyid)

    def snapshot(self) -> "SignerKeyRegister":
        return self


class LiveKeyRegister:
    """A key register read from the signer deployment's published register (`records()`, e.g. its keyring.json) at
    every use, so a long-lived verifier sees a rotation's new key and a revocation at once (re-review CP16-05). The
    register is rebuilt with `SignerKeyRegister.from_records`, which refuses malformed records (fail closed)."""

    def __init__(self, records: Callable[[], list[Mapping[str, Any]]]):
        self._records = records

    def snapshot(self) -> SignerKeyRegister:
        """One consistent register for one verification (keys, identities and projects from the same read)."""
        return SignerKeyRegister.from_records(self._records())

    _now = snapshot

    def keys(self) -> dict[str, str]:
        return self._now().keys()

    def identity(self, keyid: str) -> str:
        return self._now().identity(keyid)

    def project(self, keyid: str) -> str | None:
        return self._now().project(keyid)
