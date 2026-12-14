"""Verification execution environments in committed state (review N03/N04 for A's result resolver; NFR-SE-01).

Every signed verification-evidence record carries ``environment_digest`` = record_digest(executor identity) (K5
entities/verification-evidence, signed by the verification controller). The K5 record has no field for the identity
itself, so the controller records it once per (project, digest) as ``record:verification_environment``:
{digest, identity {image, image_id, flags, boot, isolation, ...}}.

A reader resolves the isolation of a run from AUTHENTICATED data only: take ``environment_digest`` from the verified
evidence (B's EvidenceVerifier / EvidenceStore.get), load the record by that digest and accept the identity only if
record_digest(identity) equals it (``environment_of`` does this); a missing or mismatching identity is UNDECLARED.
"""
from __future__ import annotations

from typing import Any, Mapping

from asmh.core.api import Conflict, record_digest, thaw

RECORD = "verification_environment"
CONTROLLER = {"id": "asmh-verification-controller", "kind": "service"}
_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def environment_record_id(project_id: str, digest: str) -> str:
    d = int(record_digest({"environment": digest, "project": project_id})[7:], 16)
    return "art_0" + "".join(_ALPHABET[(d >> (5 * i)) & 31] for i in range(25))


def record_environment(engine: Any, project_id: str, identity: Mapping) -> str:
    """Record the executor identity a verification ran under (idempotent); returns its digest."""
    ident = thaw(dict(identity))
    digest = record_digest(ident)
    rid = environment_record_id(project_id, digest)
    with engine.store.read() as u:
        if u.projections.get(f"record:{RECORD}", rid) is not None:
            return digest
    try:
        engine.put_record(RECORD, rid, {"digest": digest, "identity": ident}, project_id=project_id,
                          actor=dict(CONTROLLER), idempotency_key=f"environment:{digest}")
    except Conflict:
        pass                                         # recorded concurrently: same content by construction
    return digest


def environment_of(engine: Any, project_id: str, digest: str) -> dict | None:
    """The executor identity whose digest is ``digest`` (as bound in signed evidence), or None."""
    with engine.store.read() as u:
        p = u.projections.get(f"record:{RECORD}", environment_record_id(project_id, digest))
    if p is None:
        return None
    d = thaw(p.data)
    ident = d.get("identity")
    if not isinstance(ident, dict) or record_digest(ident) != digest or d.get("digest") != digest:
        return None
    return ident


def isolation_of(engine: Any, project_id: str, digest: str) -> str:
    ident = environment_of(engine, project_id, digest)
    return str((ident or {}).get("isolation") or "UNDECLARED")


__all__ = ["RECORD", "environment_of", "environment_record_id", "isolation_of", "record_environment"]
