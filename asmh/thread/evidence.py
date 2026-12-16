"""Evidence producer, verifier, revocation and status (S1.10.1, S1.10.2; FR-VR-10, FR-VR-11; K3 sections 1 to 4, 10,
12; trust policy `record_signers` and `verification_rules`).

Produce (K3 section 2): validate the record against K5 `entities/verification-evidence`; statement = in-toto v1 with
subject = every artifact digest plus `commit:<sha>` (gitCommit), predicateType
`urn:asmh:predicate:verification-evidence:v1`, predicate = the record; payload = RFC 8785 canonical JSON of the
statement; DSSE-signed by the signing service as `asmh-verification-controller` (only that identity may request it).

Verify (trust policy rules 1 to 7, all conjunctive; any failure raises `EvidenceRejected` naming the first failed
check): predicate type listed; signer identity (from the key that verified) listed for that type; schema valid;
signature valid AND the canonical form recomputed from the parsed statement equals the signed payload byte for byte;
subject binds exactly the record's artifact digests and commit; not revoked (checked by `status`).

Revoke (K3 section 4): a signed record `{revocation_id, evidence_id, reason, revoked_by, created_at}`, predicateType
`urn:asmh:predicate:evidence-revocation:v1`, signed by the verification controller or the lifecycle manager (the latter
only carrying a human security approver's request). Revocation never deletes evidence.

Status (K3 section 3): derived, never stored: REVOKED if a verified revocation names it, else STALE if any bound version
(requirement, commit, artifacts, suite, environment, policy bundle) differs from the current one, else CURRENT. Only
CURRENT evidence with outcome PASS satisfies a gate item; ERROR and UNVERIFIABLE never do.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

from asmh.core.api import AsmhError, ValidationError, bytes_digest, canonical_json, new_id
from asmh.security.api import (IN_TOTO_PAYLOAD_TYPE, SignerKeyRegister, SigningService, verify_envelope)

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
EVIDENCE_PREDICATE = "urn:asmh:predicate:verification-evidence:v1"
REVOCATION_PREDICATE = "urn:asmh:predicate:evidence-revocation:v1"
CONTROLLER = "asmh-verification-controller"
LIFECYCLE = "asmh-lifecycle-manager"
REVOCATION_REASONS = ("KEY_COMPROMISE", "VERIFIER_DEFECT", "SUITE_DEFECT", "TAMPERING", "OTHER")


class EvidenceRejected(AsmhError):
    status, title, type_uri = 422, "Evidence rejected", "urn:asmh:problem:evidence-rejected"


def _schema():
    from asmh.schemas import k5
    return k5()


def evidence_statement(record: Mapping[str, Any]) -> dict[str, Any]:
    subj = record["subject"]
    subjects = [{"name": d, "digest": {"sha256": d.split(":", 1)[1]}} for d in subj["artifact_digests"]]
    subjects.append({"name": f"commit:{subj['source_commit']}", "digest": {"gitCommit": subj["source_commit"]}})
    return {"_type": STATEMENT_TYPE, "subject": subjects, "predicateType": EVIDENCE_PREDICATE,
            "predicate": dict(record)}


class EvidenceProducer:
    """Used only inside the verification controller (Z3); it signs through the signing service as its own identity."""

    def __init__(self, signer: SigningService, identity: str = CONTROLLER):
        self.signer, self.identity = signer, identity

    def produce(self, record: Mapping[str, Any]) -> dict[str, Any]:
        _schema().validate("entities/verification-evidence.schema.json", record)
        if record["verifier"]["kind"] == "service" and record["verifier"]["identity"] != CONTROLLER:
            raise ValidationError("service evidence must name verifier identity asmh-verification-controller (K3 s1)")
        payload = canonical_json(evidence_statement(record))
        return self.signer.sign(self.identity, payload, IN_TOTO_PAYLOAD_TYPE)

    def revoke(self, evidence_id: str, reason: str, revoked_by: Mapping[str, str], *,
               created_at: str | None = None) -> dict[str, Any]:
        return sign_revocation(self.signer, self.identity, evidence_id, reason, revoked_by, created_at=created_at)


def sign_revocation(signer: SigningService, identity: str, evidence_id: str, reason: str,
                    revoked_by: Mapping[str, str], *, created_at: str | None = None) -> dict[str, Any]:
    rec = revocation_record(evidence_id, reason, revoked_by, created_at=created_at)
    st = {"_type": STATEMENT_TYPE, "subject": _revocation_subject(evidence_id),
          "predicateType": REVOCATION_PREDICATE, "predicate": rec}
    return signer.sign(identity, canonical_json(st), IN_TOTO_PAYLOAD_TYPE)


def _revocation_subject(evidence_id: str) -> list[dict[str, Any]]:
    import hashlib
    return [{"name": f"evidence:{evidence_id}", "digest": {"sha256": hashlib.sha256(evidence_id.encode()).hexdigest()}}]


def revocation_record(evidence_id: str, reason: str, revoked_by: Mapping[str, str], *,
                      created_at: str | None = None) -> dict[str, Any]:
    if reason not in REVOCATION_REASONS:
        raise ValidationError(f"revocation reason must be one of {REVOCATION_REASONS}")
    if not (isinstance(revoked_by, Mapping) and revoked_by.get("id") and revoked_by.get("kind") in
            ("human", "service")):
        raise ValidationError("revoked_by must be a principal {id, kind}")
    return {"revocation_id": new_id("evd"), "evidence_id": evidence_id, "reason": reason,
            "revoked_by": dict(revoked_by),
            "created_at": created_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"}


@dataclass(frozen=True)
class VerifiedRecord:
    predicate_type: str
    record: Mapping[str, Any]
    signer_identity: str
    payload_digest: str
    key_project: str | None = None          # the project of the project-scoped key that signed (None: unscoped key)


class EvidenceVerifier:
    def __init__(self, trust_policy: Mapping[str, Any], keys: SignerKeyRegister,
                 security_approvers: Iterable[str] = (), *, require_project_keys: bool = False):
        """`require_project_keys` (the production composition, asmh.thread.signed_path): a signature by a key that
        is not bound to a project is refused, so no unscoped key can stand in for a project's key (CP16-05)."""
        rs = trust_policy.get("record_signers")
        if not isinstance(rs, Mapping) or not rs:
            raise ValidationError("trust policy has no record_signers (fail closed)")
        self.record_signers = {k: frozenset(v) for k, v in rs.items()}
        self.keys = keys
        self.security_approvers = frozenset(security_approvers)
        self.require_project_keys = bool(require_project_keys)

    def _open(self, envelope: Mapping[str, Any]) -> tuple[dict, str, str | None]:
        reg = self.keys.snapshot()       # one register read per verification (a live register may change)
        try:
            ver = verify_envelope(envelope, reg.keys())
        except ValidationError as e:
            raise EvidenceRejected(f"signature: {e}") from e
        if ver.payload_type != IN_TOTO_PAYLOAD_TYPE:
            raise EvidenceRejected("payload type is not in-toto")
        try:
            st = json.loads(ver.payload)
        except ValueError as e:
            raise EvidenceRejected("payload is not JSON") from e
        if not isinstance(st, dict) or st.get("_type") != STATEMENT_TYPE:
            raise EvidenceRejected("payload is not an in-toto Statement v1")
        try:
            canonical = canonical_json(st)
        except Exception as e:  # noqa: BLE001 - not representable canonically: reject
            raise EvidenceRejected("statement has no canonical form") from e
        if canonical != ver.payload:
            raise EvidenceRejected("signed payload is not the RFC 8785 canonical form of the statement")
        ptype = st.get("predicateType")
        if ptype not in self.record_signers:
            raise EvidenceRejected(f"predicate type {ptype!r} is not in the trust policy")
        identities = {reg.identity(k) for k in ver.keyids}
        allowed = identities & self.record_signers[ptype]
        if not allowed:
            raise EvidenceRejected(f"signer {sorted(identities)} not authorised for {ptype} (NFR-SE-08)")
        projects = {reg.project(k) for k in ver.keyids}
        if len(projects) != 1:
            raise EvidenceRejected("the record is signed by keys of different project scopes")
        if self.require_project_keys and None in projects:
            raise EvidenceRejected("signed by a key that is not bound to a project (LLD C19.3: key per project)")
        return st, sorted(allowed)[0] + "|" + bytes_digest(ver.payload), next(iter(projects))

    def verify_evidence(self, envelope: Mapping[str, Any]) -> VerifiedRecord:
        st, who, kp = self._open(envelope)
        identity, pdigest = who.split("|", 1)
        if st["predicateType"] != EVIDENCE_PREDICATE:
            raise EvidenceRejected("not a verification-evidence statement")
        rec = st.get("predicate")
        try:
            _schema().validate("entities/verification-evidence.schema.json", rec)
        except ValidationError as e:
            raise EvidenceRejected(f"record does not validate: {e}") from e
        if st.get("subject") != evidence_statement(rec)["subject"]:
            raise EvidenceRejected("statement subject does not bind exactly the record's artifacts and commit")
        if rec["verifier"]["kind"] == "service" and rec["verifier"]["identity"] != identity:
            raise EvidenceRejected("record names a verifier identity other than its signer")
        if kp is not None and rec.get("project_id") != kp:        # re-review CP16-05: LLD C19.3 project-scoped key
            raise EvidenceRejected(f"signed with project {kp}'s key, for project {rec.get('project_id')!r}")
        return VerifiedRecord(EVIDENCE_PREDICATE, rec, identity, pdigest, kp)

    def verify_revocation(self, envelope: Mapping[str, Any]) -> VerifiedRecord:
        st, who, kp = self._open(envelope)
        identity, pdigest = who.split("|", 1)
        if st["predicateType"] != REVOCATION_PREDICATE:
            raise EvidenceRejected("not an evidence-revocation statement")
        rec = st.get("predicate") or {}
        if set(rec) != {"revocation_id", "evidence_id", "reason", "revoked_by", "created_at"} or \
                rec["reason"] not in REVOCATION_REASONS or not isinstance(rec.get("revoked_by"), dict):
            raise EvidenceRejected("malformed revocation record")
        if st.get("subject") != _revocation_subject(rec["evidence_id"]):
            raise EvidenceRejected("revocation subject does not name its evidence")
        if identity == LIFECYCLE:          # trust policy record_conditions: carries a human security approver's request
            rb = rec["revoked_by"]
            if rb.get("kind") != "human" or rb.get("id") not in self.security_approvers:
                raise EvidenceRejected("lifecycle-manager revocation must carry a human security approver's request")
        return VerifiedRecord(REVOCATION_PREDICATE, rec, identity, pdigest, kp)


@dataclass(frozen=True)
class CurrentVersions:
    """The versions in force now. A bound item absent here counts as not current (fail closed)."""
    requirements: Mapping[str, int] = field(default_factory=dict)          # requirement id -> current version
    source_commit: str | None = None
    artifact_digests: frozenset[str] = frozenset()
    suites: Mapping[str, str] = field(default_factory=dict)                # suite_id -> current digest
    environment_digest: str | None = None
    policy_bundle_digest: str | None = None
    # K3 section 3: the environment bound by a record must be the one in force for the environment that record's
    # suite runs in. A suite listed here (for example the product-validation suite, run in the product sandbox) is
    # current only in its own environment; every other suite only in `environment_digest` (the verifier executor).
    suite_environments: Mapping[str, str] = field(default_factory=dict)  # suite_id -> environment digest in force

    def environment_for(self, suite_id: str) -> str | None:
        return self.suite_environments[suite_id] if suite_id in self.suite_environments else self.environment_digest


def stale_reasons(record: Mapping[str, Any], cur: CurrentVersions) -> list[str]:
    out = []
    subj = record["subject"]
    req = subj.get("requirement")
    if req is not None and cur.requirements.get(req["id"]) != req["version"]:
        out.append("requirement_version")
    if subj["source_commit"] != cur.source_commit:
        out.append("source_commit")
    if not set(subj["artifact_digests"]) <= cur.artifact_digests:
        out.append("artifact_digests")
    ts = record["test_suite"]
    if cur.suites.get(ts["suite_id"]) != ts["digest"]:
        out.append("test_suite")
    env = cur.environment_for(ts["suite_id"])
    if env is None or record["environment_digest"] != env:
        out.append("environment")
    if record["policy_bundle"]["digest"] != cur.policy_bundle_digest:
        out.append("policy_bundle")
    return out


def evidence_status(record: Mapping[str, Any], cur: CurrentVersions, revoked_ids: Iterable[str]) -> str:
    if record["id"] in set(revoked_ids):
        return "REVOKED"
    return "STALE" if stale_reasons(record, cur) else "CURRENT"


def gate_use_problems(record: Mapping[str, Any], cur: CurrentVersions, revoked_ids: Iterable[str], *,
                      project_id: str, required_artifacts: Iterable[str]) -> list[str]:
    """Why this evidence cannot be used by a gate now (K3 section 5, owner review A11): it must be this project's,
    CURRENT (not revoked, every bound version the current one), PASS, and cover EVERY artifact digest the gate
    requires (ev.artifact_digests a superset of the gate's digests), not merely be a subset of current artifacts."""
    out = []
    if record.get("project_id") != project_id:
        out.append("evidence of another project")
    status = evidence_status(record, cur, revoked_ids)
    if status != "CURRENT":
        out.append(status if status == "REVOKED" else "STALE: " + ",".join(stale_reasons(record, cur)))
    if record["result"]["outcome"] != "PASS":
        out.append(f"outcome {record['result']['outcome']}")
    need = set(required_artifacts)
    if not need:
        out.append("the gate names no required artifact digests (fail closed)")
    missing = sorted(need - set(record["subject"]["artifact_digests"]))
    if missing:
        out.append(f"does not cover required artifacts {missing}")
    return out


def satisfies_gate(record: Mapping[str, Any], cur: CurrentVersions, revoked_ids: Iterable[str], *,
                   project_id: str, required_artifacts: Iterable[str]) -> bool:
    return not gate_use_problems(record, cur, revoked_ids, project_id=project_id,
                                 required_artifacts=required_artifacts)
