"""Signing service core (LLD C19.3; K3 sections 2 and 12; NFR-SE-08, FR-RL-05).

One signing key per accepted identity; the identity whose key signed IS the signer identity that verification checks
against the trust policy (`record_signers` per predicate type). The service signs only for identities the signer
accepts (`trust-zones.yaml` services.signer.accepts_identities: asmh-verification-controller, asmh-build-service,
asmh-lifecycle-manager) and only for the requester's own identity; any other request is refused and logged. Every
signature is logged with requester, key id, payload type and payload digest.

Phase 1 limits (recorded in the handoff): keys are cosign key files held by this process, not a KMS; the request
identity is the authenticated caller identity the control plane passes in (mTLS, network unreachability from Z4
sandboxes and the KMS are S1.5.6 / S1.5.7).
"""
from __future__ import annotations

import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any, Callable, Mapping

from asmh.core.api import PolicyDenied, ValidationError, bytes_digest
from asmh.security.dsse import CosignKeySigner, key_id, sign_envelope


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


class SigningService:
    def __init__(self, keys: Mapping[str, CosignKeySigner], *,
                 on_log: Callable[[SignatureLogEntry], None] | None = None,
                 clock: Callable[[], datetime] | None = None):
        bad = sorted(set(keys) - accepted_identities())
        if bad:
            raise ValidationError(f"signing keys for identities the signer does not accept: {bad}")
        self._keys = dict(keys)
        self._on_log = on_log
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = threading.Lock()
        self.log: list[SignatureLogEntry] = []

    def public_keys(self) -> list[dict[str, str]]:
        """Key register records {keyid, public_key_pem, identity} for verifiers."""
        return [{"keyid": s.keyid, "public_key_pem": s.public_key_pem, "identity": i} for i, s in self._keys.items()]

    def _record(self, requester: str, result: str, reason: str, payload_type: str, payload: bytes,
                keyid: str | None) -> None:
        e = SignatureLogEntry(self._clock().strftime("%Y-%m-%dT%H:%M:%S.%fZ"), requester, result, reason,
                              payload_type, bytes_digest(payload), keyid)
        with self._lock:
            self.log.append(e)
        if self._on_log is not None:
            self._on_log(e)

    def sign(self, requester: str, payload: bytes, payload_type: str) -> dict[str, Any]:
        """DSSE envelope signed with the requester's own identity key. Refuses (PolicyDenied, logged) any identity
        the signer does not accept or holds no key for."""
        if requester not in accepted_identities():
            self._record(requester, "REFUSED", "identity_not_accepted_by_signer", payload_type, payload, None)
            raise PolicyDenied(f"signature request from {requester!r} refused: identity not accepted by the signer")
        signer = self._keys.get(requester)
        if signer is None:
            self._record(requester, "REFUSED", "no_key_for_identity", payload_type, payload, None)
            raise PolicyDenied(f"signature request from {requester!r} refused: no signing key for this identity")
        env = sign_envelope(payload, payload_type, [signer])
        self._record(requester, "SIGNED", "ok", payload_type, payload, signer.keyid)
        return env


@dataclass(frozen=True)
class SignerKeyRegister:
    """keyid -> (signer identity, public key). Built from the signing service's published keys; a verifier trusts
    only keys in its register."""
    entries: Mapping[str, tuple[str, str]]

    @classmethod
    def from_records(cls, records: list[Mapping[str, str]]) -> "SignerKeyRegister":
        out = {}
        for r in records:
            if key_id(r["public_key_pem"]) != r["keyid"]:
                raise ValidationError(f"signer key {r.get('identity')}: keyid does not match the public key")
            if r["identity"] not in accepted_identities():
                raise ValidationError(f"signer key for {r['identity']!r}: identity not accepted by the signer")
            out[r["keyid"]] = (r["identity"], r["public_key_pem"])
        return cls(out)

    def keys(self) -> dict[str, str]:
        return {k: pem for k, (_, pem) in self.entries.items()}

    def identity(self, keyid: str) -> str:
        return self.entries[keyid][0]
