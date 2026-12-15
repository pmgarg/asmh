"""Typed verification records as K3 signed evidence (K3 section 10: `urn:asmh:predicate:typed-record:v1` with
`artifact_schema`, signed by the verification controller; review N07).

Statement (in-toto v1, payload = RFC 8785 canonical JSON, DSSE-signed through B's SigningService as
`asmh-verification-controller`, which the trust policy lists for this predicate type):

    subject   = [{"name": "record:<artifact_schema>", "digest": {"sha256": <digest of the record>}},
                 {"name": "bindings", "digest": {"sha256": <digest of the bindings>}}]
    predicate = {"artifact_schema": "artifacts/<name>.schema.json", "record": <K5 record>, "bindings": {...}}

`bindings` carries what the K5 artifact schema has no field for but the record's use depends on (for a verifier
qualification: the suite id/kind/digest and the executor identity incl. its isolation class).

`verify_typed_record(envelope, verifier, artifact_schema)` opens the envelope with B's trust material (the
EvidenceVerifier's key register and record_signers): DSSE signature, in-toto payload, canonical form byte for byte,
predicate type, signer authorised for it, the requested artifact schema, K5 validation of the record and the subject
digests. Any failure raises EvidenceRejected; nothing is read from an unverified envelope.

Project binding (review CP16-05, with B's project-scoped signer): the record's project is its K5 ``project_id``, or
``bindings.project_id`` for a schema without one (both present must agree). A signing key the register scopes to a
project (``keys.project(keyid)`` is not None) signs only records of that project; a record of another project, or
with no project at all, is refused. A key without a project scope (the global controller key) is not restricted here.
"""
from __future__ import annotations

import json
from typing import Any, Mapping

from asmh.core.api import ValidationError, canonical_json, record_digest, thaw
from asmh.schemas import k5
from asmh.security.api import IN_TOTO_PAYLOAD_TYPE, verify_envelope
from asmh.thread.api import EvidenceRejected

TYPED_RECORD_PREDICATE = "urn:asmh:predicate:typed-record:v1"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
SIGNER = "asmh-verification-controller"
TYPED_SCHEMAS = frozenset({"artifacts/verifier-validation-report.schema.json", "artifacts/rubric-score.schema.json",
                           "artifacts/judge-calibration-report.schema.json",
                           "artifacts/trace-validation-report.schema.json",
                           "artifacts/design-coverage-report.schema.json",
                           "artifacts/scientific-replay-record.schema.json"})   # K3 section 10's list


def _sha(d: str) -> str:
    return d.split(":", 1)[1]


def typed_statement(artifact_schema: str, record: Mapping, bindings: Mapping) -> dict:
    if artifact_schema not in TYPED_SCHEMAS:
        raise ValidationError(f"{artifact_schema} is not a typed verification record of K3 section 10")
    rec, b = thaw(dict(record)), thaw(dict(bindings))
    k5().validate(artifact_schema, rec)
    return {"_type": STATEMENT_TYPE,
            "subject": [{"name": f"record:{artifact_schema}", "digest": {"sha256": _sha(record_digest(rec))}},
                        {"name": "bindings", "digest": {"sha256": _sha(record_digest(b))}}],
            "predicateType": TYPED_RECORD_PREDICATE,
            "predicate": {"artifact_schema": artifact_schema, "record": rec, "bindings": b}}


def sign_typed_record(signing: Any, artifact_schema: str, record: Mapping, bindings: Mapping) -> dict:
    """DSSE envelope signed by the verification controller through B's SigningService."""
    return signing.sign(SIGNER, canonical_json(typed_statement(artifact_schema, record, bindings)), IN_TOTO_PAYLOAD_TYPE)


def record_project(predicate: Mapping) -> str | None:
    """The project a typed record belongs to (K5 ``project_id``, else ``bindings.project_id``); Conflicting -> raise."""
    rec = predicate.get("record") if isinstance(predicate.get("record"), dict) else {}
    b = predicate.get("bindings") if isinstance(predicate.get("bindings"), dict) else {}
    a, c = rec.get("project_id"), b.get("project_id")
    if a is not None and c is not None and a != c:
        raise EvidenceRejected(f"record project {a!r} and bound project {c!r} differ")
    return a if a is not None else c


def _check_project(predicate: Mapping, keyids: Any, verifier: Any) -> None:
    scope = getattr(verifier.keys, "project", None)     # B's SignerKeyRegister.project(keyid) (CP16-05)
    if scope is None:
        return
    pid = record_project(predicate)
    for k in keyids:
        kp = scope(k)
        if kp is not None and kp != pid:
            raise EvidenceRejected(f"signing key {k} is scoped to project {kp!r}; the record is of project {pid!r}")


def verify_typed_record(envelope: Mapping, verifier: Any, artifact_schema: str) -> tuple[dict, dict, str]:
    """-> (record, bindings, signer identity) of a verified typed record of ``artifact_schema``."""
    try:
        ver = verify_envelope(envelope, verifier.keys.keys())
    except (ValidationError, KeyError, TypeError, ValueError) as e:
        raise EvidenceRejected(f"signature: {e}") from None
    if ver.payload_type != IN_TOTO_PAYLOAD_TYPE:
        raise EvidenceRejected("payload type is not in-toto")
    try:
        st = json.loads(ver.payload)
    except ValueError:
        raise EvidenceRejected("payload is not JSON") from None
    if not isinstance(st, dict) or st.get("_type") != STATEMENT_TYPE or canonical_json(st) != ver.payload:
        raise EvidenceRejected("payload is not a canonical in-toto Statement v1")
    if st.get("predicateType") != TYPED_RECORD_PREDICATE:
        raise EvidenceRejected("not a typed verification record")
    identities = {verifier.keys.identity(k) for k in ver.keyids}
    allowed = identities & set(verifier.record_signers.get(TYPED_RECORD_PREDICATE, ()))
    if not allowed:
        raise EvidenceRejected(f"signer {sorted(identities)} not authorised for {TYPED_RECORD_PREDICATE}")
    p = st.get("predicate") if isinstance(st.get("predicate"), dict) else {}
    _check_project(p, ver.keyids, verifier)
    if p.get("artifact_schema") != artifact_schema or set(p) != {"artifact_schema", "record", "bindings"}:
        raise EvidenceRejected(f"typed record is not a {artifact_schema}")
    try:
        want = typed_statement(artifact_schema, p["record"], p["bindings"])
    except ValidationError as e:
        raise EvidenceRejected(f"record does not validate: {e}") from None
    if st.get("subject") != want["subject"]:
        raise EvidenceRejected("statement subject does not bind exactly the record and its bindings")
    return dict(p["record"]), dict(p["bindings"]), sorted(allowed)[0]


__all__ = ["TYPED_RECORD_PREDICATE", "record_project", "sign_typed_record", "typed_statement", "verify_typed_record"]
