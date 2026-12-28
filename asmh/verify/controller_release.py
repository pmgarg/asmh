"""The release file of a product session in the verification controller's service (asmh/verify/controller_product.py; FR-VR-37, FR-RL-02): the
session installs the very bytes that would be deployed, and which bytes these are is not the control plane's word.

What it trusts: the signer's published key register, the trust policy with its approved digest (who may sign a provenance) and the build service's
signature. The digest is taken here from the bytes that were handed over. The build service's signed provenance of this project names that
digest, and with it the commit, its tree, its content and the runtime manifest; each is held against what this service froze itself and against the
manifest the session runs. The caller's own digest only decides whether the caller is told that it meant another file.

Not decided here: whether the builder is the one the owner trusts and whether the release may be deployed (asmh/release/deploy_verifier.py)."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping

from asmh.core.api import PolicyDenied, Unavailable, ValidationError, bytes_digest, documents, record_digest
from asmh.security import api as S
from asmh.security.api import TRUST_FILE, verified_trust_policy
from asmh.thread.api import EvidenceRejected, register_file


def records_of(service: Any) -> Any:
    """What verifies a signature of the build service. A deployment that names no key register validates no release."""
    from asmh.release.api import BuildRecords
    if service.key_register is None:
        raise Unavailable("OWNER: the verification service was started without the signer's key register: it cannot tell a release file from another one")
    policy = verified_trust_policy(documents.read(TRUST_FILE, "the trust policy"))
    return BuildRecords(policy, S.LiveKeyRegister(register_file(service.key_register)), require_project_keys=True)


def released(session: Any, candidate: Any, manifest: Mapping[str, Any], said: Mapping[str, Any], work: Path) -> tuple[Any, dict[str, str]]:
    """(the release file as :func:`asmh.verify.product_validation.run_product` takes it, what the ledger says of it). ``manifest``: the runtime
    manifest as the control plane holds it, the one that was handed to the build."""
    from asmh.release.api import PROVENANCE, opened, subject_digests
    from asmh.verify.product_validation import ReleaseUnderTest
    data = said.get("file")
    if set(said) != {"digest", "file", "provenance"} or not isinstance(data, bytes) or not isinstance(said["provenance"], Mapping):
        raise ValidationError("a release is handed over as its digest, its bytes and its signed provenance")
    digest = bytes_digest(data)
    try:
        st = records_of(session.service).statement(said["provenance"], session.project)
    except EvidenceRejected as e:
        raise PolicyDenied(f"the release has no provenance of the build service for this project: {e}"[:600]) from None
    try:
        sources = {str(d["uri"]).partition("+")[0]: d["digest"] for d in st["predicate"]["buildDefinition"]["resolvedDependencies"]}
        source, runtime = sources["git"], "sha256:" + str(sources["urn:asmh:runtime-manifest"]["sha256"])
        built = (source["gitCommit"], source["gitTree"], source["asmhCandidate"])
    except (KeyError, TypeError, AttributeError):
        raise PolicyDenied("the provenance of the release does not say what it was built from") from None
    problems = [what for what, ok in (
        ("the signed record is no provenance", st.get("predicateType") == PROVENANCE),
        ("the caller named another file than it handed over", said["digest"] == digest),
        ("the provenance is of another file", subject_digests(st) == [digest]),
        ("it was built from another commit", built == (candidate.commit, candidate.tree, candidate.digest)),
        ("it was built under another runtime manifest", runtime == record_digest(dict(manifest)))) if not ok]
    if problems:
        raise PolicyDenied("this release file is not validated: " + "; ".join(problems), issues=problems)
    file = opened(data, digest, work / "release")
    if record_digest(dict(file.runtime)) != runtime:
        raise PolicyDenied("this release file is not validated: it holds another runtime manifest than its provenance names")
    return ReleaseUnderTest(digest, file.artifact), {"release": digest, "provenance": record_digest(dict(said["provenance"]))}


__all__ = ["records_of", "released"]
