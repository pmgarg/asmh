"""Publisher provenance of PyPI distribution files: PEP 740 attestations (re-review CP16-04; FR-RL-01 "publisher
identity or provenance where the ecosystem supports it").

The approved registry serves the provenance of one file at `{api}/integrity/{name}/{version}/{filename}/provenance`.
The controller fetches it through the same guarded fetcher as every other registry request. It holds attestation
bundles, each naming a Trusted Publisher, and each attestation is a DSSE envelope over an in-toto statement, signed by
a short-lived Sigstore (Fulcio) certificate and entered in the Rekor transparency log.

`verify_provenance` accepts a file's provenance only if all of the following hold, checked here and not taken from
the registry's word:

1. The leaf certificate chains to the pinned Sigstore Fulcio CA (asmh/security/contracts/sigstore-trusted-root.json,
   pinned by digest in `TRUSTED_ROOT_SHA256`). It is a code-signing certificate, valid at the time Rekor integrated
   the entry.
2. The Rekor signed entry timestamp (inclusion promise) verifies under the pinned Rekor key of that log ID. Its entry
   body is this exact envelope: the payload hash, the signature and the signing certificate.
3. The DSSE signature over PAE(in-toto, statement) verifies under the leaf key.
4. The statement is the PyPI publish attestation (predicate type `https://docs.pypi.org/attestations/publish/v1`).
   Its single subject is exactly this file name, with the sha256 the controller computed over the downloaded bytes.
5. The certificate identity is the Trusted Publisher the bundle names (GitHub: OIDC issuer, source repository and
   workflow path). When the organisation pins a publisher for the distribution, it must be that one.

The outcome is a fact for admission (`publisher_verified`):
- True: every attestation verifies.
- False: an attestation exists and fails, or names a publisher other than the pinned one. Admission asks with a
  risk signal.
- None: no provenance, or a format this verifier does not support, such as Rekor v2 entries or non-GitHub publishers.
  The fact is unknown and admission asks.

Nothing here downgrades a failure to success.
"""
from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID

from asmh.core.api import ValidationError
from asmh.security.dsse import IN_TOTO_PAYLOAD_TYPE, pae

TRUSTED_ROOT = Path(__file__).with_name("contracts") / "sigstore-trusted-root.json"
TRUSTED_ROOT_SHA256 = "6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66"
PYPI_PUBLISH_PREDICATE = "https://docs.pypi.org/attestations/publish/v1"
OID_ISSUER_V2 = x509.ObjectIdentifier("1.3.6.1.4.1.57264.1.8")
OID_SOURCE_REPO_URI = x509.ObjectIdentifier("1.3.6.1.4.1.57264.1.12")
GITHUB_ISSUER = "https://token.actions.githubusercontent.com"


@dataclass(frozen=True)
class ProvenanceResult:
    verified: bool | None
    publishers: tuple[str, ...]          # "github:owner/repo:workflow" per verified bundle
    reason: str


class _Unsupported(Exception):
    """A provenance format this verifier does not handle: the fact is unknown (None), never verified."""


def _load_root() -> dict[str, Any]:
    raw = TRUSTED_ROOT.read_bytes()
    if hashlib.sha256(raw).hexdigest() != TRUSTED_ROOT_SHA256:
        raise ValidationError("the pinned Sigstore trusted root does not match its digest (fail closed)")
    return json.loads(raw)


def _ts(s: str | None) -> datetime | None:
    return None if not s else datetime.fromisoformat(s.replace("Z", "+00:00"))


def _within(valid: Mapping[str, Any], t: datetime) -> bool:
    start, end = _ts(valid.get("start")), _ts(valid.get("end"))
    return (start is None or start <= t) and (end is None or t <= end)


def _der_utf8(value: bytes) -> str:
    """The value of a Fulcio v2 extension: a DER UTF8String."""
    if len(value) < 2 or value[0] != 0x0C:
        raise ValueError("not a DER UTF8String")
    n, i = value[1], 2
    if n & 0x80:
        k = n & 0x7F
        n, i = int.from_bytes(value[2:2 + k], "big"), 2 + k
    if i + n != len(value):
        raise ValueError("DER length mismatch")
    return value[i:i + n].decode("utf-8")


def _ext(cert: x509.Certificate, oid: x509.ObjectIdentifier) -> str | None:
    try:
        return _der_utf8(cert.extensions.get_extension_for_oid(oid).value.value)
    except x509.ExtensionNotFound:
        return None


def _verify_ecdsa(key: Any, sig: bytes, data: bytes) -> None:
    if not isinstance(key, ec.EllipticCurvePublicKey):
        raise _Unsupported("not an ECDSA key")
    key.verify(sig, data, ec.ECDSA(hashes.SHA256()))


def _chain_ok(root: Mapping[str, Any], leaf: x509.Certificate, t: datetime) -> None:
    for ca in root.get("certificateAuthorities") or []:
        if not _within(ca.get("validFor") or {}, t):
            continue
        chain = [x509.load_der_x509_certificate(base64.b64decode(c["rawBytes"]))
                 for c in ca["certChain"]["certificates"]]
        try:
            leaf.verify_directly_issued_by(chain[0])
            for child, parent in zip(chain, chain[1:]):
                child.verify_directly_issued_by(parent)
            chain[-1].verify_directly_issued_by(chain[-1])
            return
        except (InvalidSignature, ValueError, TypeError):
            continue
    raise ValueError("the signing certificate does not chain to the pinned Sigstore CA")


def _set_ok(root: Mapping[str, Any], entry: Mapping[str, Any]) -> datetime:
    promise = (entry.get("inclusionPromise") or {}).get("signedEntryTimestamp")
    if not promise:
        raise _Unsupported("no Rekor inclusion promise (Rekor v2 entries are not supported here)")
    log_id = base64.b64decode(entry["logId"]["keyId"])
    tlog = [t for t in root.get("tlogs") or [] if base64.b64decode(t["logId"]["keyId"]) == log_id]
    if not tlog:
        raise ValueError("the entry's transparency log is not a pinned log")
    key = serialization.load_der_public_key(base64.b64decode(tlog[0]["publicKey"]["rawBytes"]))
    t = datetime.fromtimestamp(int(entry["integratedTime"]), tz=timezone.utc)
    if not _within(tlog[0]["publicKey"].get("validFor") or {}, t):
        raise ValueError("the log key was not valid when the entry was integrated")
    payload = json.dumps({"body": entry["canonicalizedBody"], "integratedTime": int(entry["integratedTime"]),
                          "logID": log_id.hex(), "logIndex": int(entry["logIndex"])},
                         sort_keys=True, separators=(",", ":")).encode()
    _verify_ecdsa(key, base64.b64decode(promise), payload)
    return t


def _attestation(root: Mapping[str, Any], att: Mapping[str, Any], publisher: Mapping[str, Any], filename: str,
                 sha256_hex: str) -> str:
    env, vm = att["envelope"], att["verification_material"]
    statement, sig = base64.b64decode(env["statement"]), base64.b64decode(env["signature"])
    der = base64.b64decode(vm["certificate"])
    leaf = x509.load_der_x509_certificate(der)
    entries = vm.get("transparency_entries") or []
    if len(entries) != 1:
        raise _Unsupported(f"{len(entries)} transparency entries")
    entry = entries[0]
    if (entry.get("kindVersion") or {}) != {"kind": "dsse", "version": "0.0.1"}:
        raise _Unsupported(f"Rekor entry kind {entry.get('kindVersion')}")
    t = _set_ok(root, entry)
    body = json.loads(base64.b64decode(entry["canonicalizedBody"]))
    spec = body.get("spec") or {}
    if (spec.get("payloadHash") or {}).get("value") != hashlib.sha256(statement).hexdigest():
        raise ValueError("the Rekor entry is for another statement")
    sigs = spec.get("signatures") or []
    if len(sigs) != 1 or base64.b64decode(sigs[0]["signature"]) != sig:
        raise ValueError("the Rekor entry is for another signature")
    logged = x509.load_pem_x509_certificate(base64.b64decode(sigs[0]["verifier"]))
    if logged.public_bytes(serialization.Encoding.DER) != der:
        raise ValueError("the Rekor entry names another signing certificate")
    if not (leaf.not_valid_before_utc <= t <= leaf.not_valid_after_utc):
        raise ValueError("the certificate was not valid when the entry was integrated")
    _chain_ok(root, leaf, t)
    eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    if ExtendedKeyUsageOID.CODE_SIGNING not in eku:
        raise ValueError("not a code-signing certificate")
    _verify_ecdsa(leaf.public_key(), sig, pae(IN_TOTO_PAYLOAD_TYPE, statement))
    st = json.loads(statement)
    if st.get("_type") != "https://in-toto.io/Statement/v1" or st.get("predicateType") != PYPI_PUBLISH_PREDICATE:
        raise ValueError(f"not a PyPI publish attestation: {st.get('predicateType')}")
    subj = st.get("subject") or []
    if len(subj) != 1 or subj[0].get("name") != filename or (subj[0].get("digest") or {}).get("sha256") != sha256_hex:
        raise ValueError("the attestation is not for this exact file and digest")
    # the certificate identity is the publisher the bundle names
    if publisher.get("kind") != "GitHub":
        raise _Unsupported(f"publisher kind {publisher.get('kind')!r}")
    repo, wf = str(publisher.get("repository") or ""), str(publisher.get("workflow") or "")
    if not repo or not wf:
        raise ValueError("the bundle names no publisher repository and workflow")
    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    uris = san.get_values_for_type(x509.UniformResourceIdentifier)
    if _ext(leaf, OID_ISSUER_V2) != GITHUB_ISSUER or _ext(leaf, OID_SOURCE_REPO_URI) != f"https://github.com/{repo}":
        raise ValueError("the certificate identity is not the named publisher's repository")
    if not any(u.startswith(f"https://github.com/{repo}/.github/workflows/{wf}@") for u in uris):
        raise ValueError("the certificate identity is not the named publisher's workflow")
    return f"github:{repo.lower()}:{wf}"


def verify_provenance(provenance: Mapping[str, Any] | None, *, filename: str, sha256_hex: str,
                      pinned_publisher: str | None = None) -> ProvenanceResult:
    """The `publisher_verified` fact of one file (see the module docstring). `pinned_publisher`: the organisation's
    expected "github:owner/repo:workflow" for this distribution, if it pins one."""
    if provenance is None:
        return ProvenanceResult(None, (), "no provenance published")
    root = _load_root()
    bundles = provenance.get("attestation_bundles") or []
    if not bundles:
        return ProvenanceResult(None, (), "no attestation bundles")
    pubs: list[str] = []
    try:
        for b in bundles:
            atts = b.get("attestations") or []
            if not atts:
                raise ValueError("a bundle without attestations")
            for att in atts:
                pubs.append(_attestation(root, att, b.get("publisher") or {}, filename, sha256_hex))
    except _Unsupported as e:
        return ProvenanceResult(None, (), f"unsupported provenance: {e}")
    except (ValueError, KeyError, TypeError, InvalidSignature) as e:
        return ProvenanceResult(False, (), f"provenance does not verify: {e!r}"[:300])
    if pinned_publisher is not None and set(pubs) != {pinned_publisher.lower()}:
        return ProvenanceResult(False, tuple(sorted(set(pubs))),
                                f"published by {sorted(set(pubs))}, not the pinned {pinned_publisher}")
    return ProvenanceResult(True, tuple(sorted(set(pubs))), "every attestation verifies")
