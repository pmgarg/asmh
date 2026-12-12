"""Signed harness releases, promoted only after evaluation (S1.14.3; NFR-SE-06; LLD C17.3, C19.3).

A harness build is deployable only if ALL hold (fail closed):

1. it is signed: a DSSE envelope over an in-toto Statement v1 with predicate SLSA provenance v1, verified with the
   signer key register, by an identity the trust policy accepts for that predicate (asmh-build-service);
2. the statement's subject digest is the sha256 of the exact artifact bytes being deployed;
3. its promotion decision is PROMOTE from the SR-23 check (asmh.evals sr23_promotion) for the candidate the
   provenance names, computed here from the evaluation report and trusted evidence, never taken from the caller.

`deploy_harness` performs these checks and only then calls the installer. This is the harness's own release path
(LLD C17.3 promotion), not the product release/deploy path, which stays disabled until phase 4 and R31.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Callable, Mapping

from asmh.core.api import PolicyDenied, ValidationError
from asmh.security.dsse import IN_TOTO_PAYLOAD_TYPE, verify_envelope
from asmh.security.signer import SignerKeyRegister

SLSA_PROVENANCE = "https://slsa.dev/provenance/v1"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"


def verify_harness_build(envelope: Mapping[str, Any], artifact: bytes, *, keys: SignerKeyRegister,
                         trust_policy: Mapping[str, Any]) -> dict[str, Any]:
    """Returns the verified statement; raises PolicyDenied for anything unsigned, untrusted or not matching."""
    if not envelope:
        raise PolicyDenied("unsigned harness build refused (NFR-SE-06)")
    try:
        ver = verify_envelope(envelope, keys.keys())
    except ValidationError as e:
        raise PolicyDenied(f"harness build signature does not verify: {e}") from e
    if ver.payload_type != IN_TOTO_PAYLOAD_TYPE:
        raise PolicyDenied("harness provenance is not an in-toto statement")
    try:
        st = json.loads(ver.payload)
    except ValueError as e:
        raise PolicyDenied("harness provenance is not JSON") from e
    if st.get("_type") != STATEMENT_TYPE or st.get("predicateType") != SLSA_PROVENANCE:
        raise PolicyDenied("harness provenance must be an in-toto Statement v1 with SLSA provenance v1")
    allowed = frozenset((trust_policy.get("record_signers") or {}).get(SLSA_PROVENANCE, ()))
    signers = {keys.identity(k) for k in ver.keyids}
    if not signers & allowed:
        raise PolicyDenied(f"harness provenance signed by {sorted(signers)}, not by {sorted(allowed)}")
    digest = hashlib.sha256(artifact).hexdigest()
    subjects = [s for s in st.get("subject") or [] if isinstance(s, Mapping)]
    if not any((s.get("digest") or {}).get("sha256") == digest for s in subjects):
        raise PolicyDenied("harness provenance does not name this artifact's digest")
    return st


def deploy_harness(*, artifact: bytes, envelope: Mapping[str, Any] | None, keys: SignerKeyRegister,
                   trust_policy: Mapping[str, Any], candidate: str, promotion: Callable[[str], Mapping[str, Any]],
                   install: Callable[[bytes, Mapping[str, Any]], Any]) -> Any:
    """`promotion(candidate)` runs the SR-23 check for that candidate (e.g. a closure over sr23_promotion with the
    report, trusted evidence and configurations)."""
    st = verify_harness_build(envelope or {}, artifact, keys=keys, trust_policy=trust_policy)
    params = ((st.get("predicate") or {}).get("buildDefinition") or {}).get("externalParameters") or {}
    if params.get("candidate") != candidate:
        raise PolicyDenied("harness provenance names a different candidate configuration")
    decision = promotion(candidate)
    if decision.get("decision") != "PROMOTE":
        raise PolicyDenied(f"harness candidate not promoted by SR-23: {list(decision.get('errors') or [])[:3]}")
    return install(artifact, st)
