"""The three signed records of a release file: SLSA provenance, CycloneDX SBOM, vulnerability report (K3 section 10; trust policy v3).

Each is an in-toto statement with exactly one subject, the release file, signed by asmh-build-service with the project's key. `BuildRecords`
opens one for a check: signature, signer, project and canonical form are the ones of the evidence path (asmh.thread), not a second way."""
from __future__ import annotations

from typing import Any, Mapping

from asmh.core.api import canonical_json
from asmh.thread.api import EvidenceRejected, EvidenceVerifier

BUILD_IDENTITY = "asmh-build-service"
PROVENANCE = "https://slsa.dev/provenance/v1"
SBOM = "https://cyclonedx.org/bom"
VULNERABILITIES = "https://cosign.sigstore.dev/attestation/vuln/v1"
STATEMENT = "https://in-toto.io/Statement/v1"
INVOCATION = "asmh:build_invocation_id"        # the property of the SBOM that names the build it comes from
BLOCKING, LESSER = frozenset({"HIGH", "CRITICAL"}), frozenset({"MEDIUM", "LOW"})             # any other word is a severity nobody established


def statement(name: str, digest: str, kind: str, predicate: Mapping[str, Any]) -> bytes:
    return canonical_json({"_type": STATEMENT, "subject": [{"name": name, "digest": {"sha256": digest.removeprefix("sha256:")}}],
                           "predicateType": kind, "predicate": dict(predicate)})


def subject_digests(st: Mapping[str, Any]) -> list[str]:
    """Of a statement that verified: the digests of all its subjects."""
    return ["sha256:" + str((s.get("digest") or {}).get("sha256")) for s in st.get("subject") or [] if isinstance(s, Mapping)]


def sbom_invocation(predicate: Mapping[str, Any]) -> str | None:
    named = [p.get("value") for p in (predicate.get("metadata") or {}).get("properties") or [] if p.get("name") == INVOCATION]
    return named[0] if len(named) == 1 else None


class BuildRecords(EvidenceVerifier):
    def statement(self, envelope: Mapping[str, Any], project_id: str) -> dict[str, Any]:
        """The verified statement, or `EvidenceRejected`: a bad signature, a signer without the right to this kind of record, another
        project's key or none."""
        st, _who, key_project = self._open(envelope, self.keys.snapshot())
        if key_project != project_id:
            raise EvidenceRejected(f"signed with the key of {key_project or 'no project'}, for {project_id}")
        return st
