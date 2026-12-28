"""What a release is made of, as the release path records and reads it (LLD C15; K5 entities/release, entities/deployment).

The K5 release entity is closed (ten gate rows, five artifact fields), so everything else a later step decides on lies in ONE write-once
record, ``record:release_manifest`` (id = the release's id), written before the entity exists: what was built, from which commit and tree, the
merges and dependency versions it contains, its place in the order of the project's releases. `manifest_digest` is the digest every later
step is bound to (L03 freezes it, the intents carry it, the target is asked for it)."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Mapping

from asmh.core.api import NotFound, Unavailable, record_digest, thaw

MANIFEST = "release_manifest"                 # record:release_manifest, id = release id, version 1 only
CONTROLLER = {"id": "asmh-release-controller", "kind": "service"}
STAGING, PRODUCTION = "STAGING", "PRODUCTION"
ENVIRONMENTS = (STAGING, PRODUCTION)
STAGE_OF_INTENT = {"DEPLOY_STAGING": STAGING, "DEPLOY_CANARY": PRODUCTION, "DEPLOY_FULL": PRODUCTION}


UNSIGNED = ("OPEN: the verification service of this deployment has no way to the staging environment (CR-0137), so it cannot see and sign what a release does "
            "there, and the control plane may not sign it in its place")


class Unsigned(Unavailable):
    """Nobody may sign what the release path would state here: it waits, and says so."""


def signer(producer: Any) -> Any:
    """The verification controller's own signing session, or a refusal by name. Where that controller is a service of its own, it signs only what
    it observed or computed itself (asmh/verify/controller_release_gates.py), nothing of staging yet; the control plane never signs in its place."""
    if producer is None:
        raise Unsigned(UNSIGNED)
    return producer


@dataclass(frozen=True)
class Composition:
    """What the release may contain, decided by the release decision (JOIN: `release_admissible`) before anything is built."""
    project_id: str
    sequence: int                              # the order of composition; never a clock (REL-b)
    branch: str                                # the project's release branch
    source_commit: str                         # its confirmed head
    source_tree: str                           # the verified tree of the latest settled merge
    merges: tuple[str, ...]                    # the settled MERGE intents the tree contains
    dependency_lock: Mapping[str, str] = field(default_factory=dict)          # package -> admitted version
    requirement_versions: tuple[Mapping[str, Any], ...] = ()                  # [{id, version}] of the approved scope
    changes_data: bool | None = None           # a schema, stored data or a retention rule changes; None: not stated, treated as True


@dataclass(frozen=True)
class BuiltArtifact:
    name: str
    digest: str                                # sha256 of the exact bytes
    signature_ref: str                         # digest of the signed envelope in the attestation store, as the two below
    provenance_ref: str
    sbom_ref: str
    vuln_ref: str


@dataclass(frozen=True)
class BuildResult:
    invocation_id: str                         # one build; the SBOM of an artifact names the same one
    source_commit: str
    source_tree: str
    source_digest: str                         # the frozen candidate's digest, which evidence of the levels 1 to 4 is bound to
    artifacts: tuple[BuiltArtifact, ...]


def tree_digest(tree: str) -> str:
    """The digest that evidence about a whole merged tree is bound to (asmh.sched.phase2_gates)."""
    return record_digest({"git_tree": tree})


def manifest_of(release_id: str, name: str, composition: Composition, built: BuildResult, runtime: Mapping[str, Any]) -> dict[str, Any]:
    """The content of ``record:release_manifest``. `runtime`: {"version", "digest"} of the registered runtime manifest it was built with."""
    return {"release_id": release_id, "project_id": composition.project_id, "name": name, "sequence": composition.sequence,
            "branch": composition.branch, "source_commit": built.source_commit, "source_tree": built.source_tree, "source_digest": built.source_digest,
            "merges": list(composition.merges), "dependencies": dict(composition.dependency_lock),
            "requirement_versions": [dict(r) for r in composition.requirement_versions],
            "changes_data": composition.changes_data is not False, "invocation_id": built.invocation_id, "runtime_manifest": dict(runtime),
            "artifacts": [asdict(a) for a in built.artifacts]}


def manifest_record(view: Any, release_id: str) -> dict[str, Any]:
    """The release's manifest, read in the caller's transaction."""
    p = view.projection(f"record:{MANIFEST}", release_id)
    if p is None:
        raise NotFound(f"release {release_id} has no manifest")
    return thaw(p.data)


def manifest_digest(view: Any, release_id: str) -> str:
    return record_digest(manifest_record(view, release_id))


def intent_params(manifest: Mapping[str, Any]) -> dict[str, Any]:
    """The parameters of EVERY intent of this release (deploy and rollback alike): `fencing_current` compares their digest with
    `release_params_digest`, which does not know the kind. What a rollback restores is the release's own `rollback_to`."""
    return {"release_id": manifest["release_id"], "manifest_digest": record_digest(dict(manifest)),
            "artifacts": [{"name": a["name"], "digest": a["digest"]} for a in manifest["artifacts"]]}


def release_params_digest(view: Any, release_id: str) -> str | None:
    """The `release_digest` port of `asmh.core.intents.intent_guards`; None (refused) for a release without a manifest."""
    try:
        return record_digest(intent_params(manifest_record(view, release_id)))
    except NotFound:
        return None
