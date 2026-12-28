"""The owner's trust record of one project: what a deployment of it is compared with (trust policy v3, `per_project_values`).

The approved trust policy says HOW a release is checked; which builder, repository and workflow are the right ones is the project's, and the
policy lets no project without a signed record deploy. The record also names the digest of the trust policy, which is the owner's approval of
that policy for production (its `approval.production`).

    {"format": "asmh-project-trust/1", "project_id", "version", "trust_policy_digest", "source_repository", "release_branch",
     "source_baseline": null | the commit the owner accepted as the start of the branch,
     "builders": [{"builder_id", "signing_identity", "build_type", "level", "qualification_digest"}],
     "workflow": {"path", "digest"}}

It lies in the event log as ``record:project_trust`` (id = the project's id) with the owner's SSH signature. What is trusted is the signature
and the reviewer register in the repository, not the row: `version` must be the row's version, so an older signed record put back, or one
record under two versions, is refused."""
from __future__ import annotations

import re
from typing import Any, Mapping

from asmh.core.api import PolicyDenied, record_digest, thaw

RECORD = "project_trust"
FORMAT = "asmh-project-trust/1"
OWNER = "OWNER_APPROVER"                       # the role in governance/reviewers/register.json
KEYS = {"format", "project_id", "version", "trust_policy_digest", "source_repository", "release_branch", "source_baseline", "builders", "workflow"}
BUILDER_KEYS = {"builder_id", "signing_identity", "build_type", "level", "qualification_digest"}
_DIGEST, _COMMIT = re.compile(r"sha256:[0-9a-f]{64}\Z"), re.compile(r"[0-9a-f]{40}\Z")


def problem(record: Any) -> str | None:
    """Why this is no complete trust record. It is shown to the owner before it is signed, and asked again at every use."""
    if not isinstance(record, Mapping) or set(record) != KEYS or record["format"] != FORMAT:
        return f"it is no {FORMAT} record with exactly {sorted(KEYS)}"
    workflow, builders = record["workflow"], record["builders"]
    if not isinstance(workflow, Mapping) or set(workflow) != {"path", "digest"} or not _DIGEST.match(str(workflow["digest"])) or not workflow["path"]:
        return "the workflow is named by its path and sha256 digest"
    if not isinstance(builders, (list, tuple)) or not builders or any(not isinstance(b, Mapping) or set(b) != BUILDER_KEYS for b in builders):
        return f"each builder has exactly {sorted(BUILDER_KEYS)}"
    if any(type(b["level"]) is not int or not 0 <= b["level"] <= 3 or not _DIGEST.match(str(b["qualification_digest"])) for b in builders):
        return "a builder's level is 0 to 3 and its qualification a sha256 digest"
    if len({b["builder_id"] for b in builders}) != len(builders):
        return "a builder is named twice"
    if not _DIGEST.match(str(record["trust_policy_digest"])) or type(record["version"]) is not int or record["version"] < 1:
        return "it names no trust policy digest or no version"
    if not all(isinstance(record[k], str) and record[k] for k in ("project_id", "source_repository", "release_branch")):
        return "project, source repository and release branch are texts"
    if record["source_baseline"] is not None and not _COMMIT.match(str(record["source_baseline"])):
        return "the baseline is a full commit id"
    return None


def signed_body(record: Mapping[str, Any]) -> dict[str, Any]:
    """What the owner signs."""
    return {"purpose": "project_trust", "record": thaw(record)}


def project_trust(view: Any, project_id: str, *, owner: Any, policy: Mapping[str, Any]) -> dict[str, Any]:
    """The project's trust record in force, or `PolicyDenied`. `owner`: the register of signers (asmh.evals ReviewerTrust)."""
    p = view.projection(f"record:{RECORD}", project_id)
    if p is None:
        raise PolicyDenied(f"OWNER: {project_id} has no signed trust record: it cannot deploy")
    return verified_trust(thaw(p.data), project_id, p.version, owner=owner, policy=policy)


def verified_trust(data: Mapping[str, Any], project_id: str, version: int, *, owner: Any, policy: Mapping[str, Any]) -> dict[str, Any]:
    """The trust record in `data` ({"record", "signed_by", "signature"}), or `PolicyDenied`: for a process that is handed the record."""
    record, by = data.get("record"), data.get("signed_by") or {}
    why = problem(record)
    if why:
        raise PolicyDenied(f"the trust record of {project_id}: {why}")
    owner.verify(by.get("identity"), OWNER, by.get("key_id"), signed_body(record), data.get("signature"), "the project's trust record")
    if (record["project_id"], record["version"]) != (project_id, version):
        raise PolicyDenied(f"the trust record is for {record['project_id']} in version {record['version']}, not {project_id} in version {version}")
    if record["trust_policy_digest"] != record_digest(dict(policy)):
        raise PolicyDenied("the owner's trust record approves another trust policy than the one in force")
    return record
