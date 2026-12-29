"""S4.1.1: the control plane's side of the build service (FR-RL-02; LLD C15 step 1; K3 sections 10 and 12).

`BuildService` hands over what is released and keeps what comes back: the release file and the three signed records, each under its digest in
the artifact store. It believes nothing it is told: the file must have the digest, and each record must verify as signed by the build service
for this project and this file, before anything is kept."""
from __future__ import annotations

import base64
import io
import json
import tarfile
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import NotFound, Unavailable, ValidationError, bytes_digest, canonical_json, workdirs
from asmh.release.model import BuildResult, BuiltArtifact, Composition
from asmh.release.statements import BUILD_IDENTITY, PROVENANCE, SBOM, VULNERABILITIES, BuildRecords, subject_digests
from asmh.security.api import CallClient, ServiceSession
from asmh.verify.api import commit_pack, declared_closures, freeze

SUBJECT = {"principal": BUILD_IDENTITY, "kind": "service", "role": "build_service"}
RECORD_KINDS = {"provenance": PROVENANCE, "sbom": SBOM, "vulnerabilities": VULNERABILITIES}
REPORT = "release_vulnerability_report"        # record:..., id = release id: {"reports": {digest of a release file: reference of its newest report}}
CLASS = "EVIDENCE_AUDIT"
BUILD_S = 900


class BuildService:
    """`call(name, body) -> body`: the session with the service (asmh.security CallClient). `install`: DependencyController.install, which
    establishes each admission again and gives its wheels. `repository`: the project's host repository, only to read which admissions the
    commit lists; the service reads the commit itself. `newest(question)`: the verification controller's signed answer to the service's question before it signs. `packed`: the service runs under a user of its own (CR-0130, proposed) and cannot read that
    repository, so the commit is handed over as git's own pack; its id says what is in it, and `proof()` gives the signed
    words of others that it is the project's source (asmh.release.source_proof; the release path sets it)."""

    def __init__(self, call: Callable[[str, bytes], bytes], *, store: Any, records: BuildRecords, repository: Path, install: Any = None, packed: bool = False):
        self._call, self.store, self.records, self.repository, self.install, self.packed = call, store, records, Path(repository), install, packed
        self.proof: Callable[[], Mapping[str, Any]] | None = None
        self.newest: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None

    def _ask(self, name: str, **args: Any) -> dict[str, Any]:
        return json.loads(self._call(name, json.dumps(args).encode()))

    def build(self, composition: Composition, runtime_manifest: Mapping[str, Any], copied: Sequence[Mapping[str, Any]] = ()) -> BuildResult:
        """`copied`: the licensed code in the source, for the NOTICE (asmh.release.merge_licences MergeLicences.copied)."""
        project = composition.project_id
        wheels, listed = self._wheels(composition.source_commit)
        if dict(composition.dependency_lock) != listed:
            raise ValidationError(f"the release was composed with the dependencies {dict(composition.dependency_lock)}, its commit lists {listed}")
        pack = {"pack": base64.b64encode(commit_pack(self.repository, composition.source_commit, None)).decode(),
                "proof": self.proof and dict(self.proof())} if self.packed else {}
        got = self._ask("build", project_id=project, commit=composition.source_commit, runtime_manifest=dict(runtime_manifest), wheels=wheels, copied=list(copied), **pack)
        if set(got) == {"question"}:                             # built, and not signed yet
            if self.newest is None:
                raise Unavailable("nobody can bring the build service the verification controller's answer about the newest merge")
            got = self._ask("sign", project_id=project, operation=got["question"]["operation"], latest=dict(self.newest(got["question"])))
        file = base64.b64decode(got["file"], validate=True)
        digest = bytes_digest(file)
        if (digest, got["source_commit"], got["source_tree"]) != (got["digest"], composition.source_commit, composition.source_tree):
            raise ValidationError("the build service answered with another commit, tree or file than it was asked for")
        refs = {kind: self._kept(project, digest, kind, got["records"][kind]) for kind in RECORD_KINDS}
        self.store.put(file, data_class="SOURCE_CODE")
        # the artifact's signature is the build service's signature over the provenance statement, whose one subject is the file: the
        # signer signs statements only (asmh.security.signer), and the trust policy names the same identity for both
        return BuildResult(got["invocation_id"], got["source_commit"], got["source_tree"], got["source_digest"],
                           (BuiltArtifact(got["name"], digest, refs["provenance"], refs["provenance"], refs["sbom"], refs["vulnerabilities"]),))

    def rescan(self, project_id: str, digest: str) -> str:
        """A new vulnerability report for exactly this file (trust policy v3: no older than 24 hours at each deploy); its reference."""
        return self._kept(project_id, digest, "vulnerabilities", self._ask("rescan", project_id=project_id, digest=digest)["vulnerabilities"])

    def file(self, digest: str) -> bytes:
        return self.store.get(digest)

    def _kept(self, project_id: str, digest: str, kind: str, envelope: Mapping[str, Any]) -> str:
        st = self.records.statement(envelope, project_id)
        if st["predicateType"] != RECORD_KINDS[kind] or subject_digests(st) != [digest]:
            raise ValidationError(f"the {kind} record of the build service is not about {digest}")
        return self.store.put(canonical_json(dict(envelope)), data_class=CLASS)

    def _wheels(self, commit: str) -> tuple[dict[str, str], dict[str, str]]:
        with workdirs.held("release-source") as work:
            declared = declared_closures(freeze(self.repository, commit, Path(work) / "src").root)
            if declared and self.install is None:
                raise ValidationError(f"the commit lists the admissions {sorted(declared)} and no dependency controller is composed")
            out = {}
            for n, (admission, listed) in enumerate(declared.items()):
                at = Path(work) / f"wheels-{n}"
                self.install(admission, at, subject=dict(SUBJECT), purpose="product", declared=listed, wheels=True)
                out[admission] = base64.b64encode(_tar(at)).decode()
        return out, {n: v for listed in declared.values() for n, v, _h in listed}


def zoned_build(project_id: str, *, deployment: Callable[[], Mapping[str, Any]], store: Any, records: BuildRecords, repository: Path, install: Any = None) -> BuildService:
    """The build service under its own user (CR-0130, proposed), for a session of the control plane's user; `deployment()`: root's file of the zones."""
    def opened(_ended: Any = None) -> ServiceSession:
        return ServiceSession("builder", {"project": project_id}, doc=deployment())
    return BuildService(CallClient(opened(), reopen=opened, timeout=BUILD_S), store=store, records=records, repository=repository, install=install, packed=True)


def _tar(folder: Path) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as t:
        for f in sorted(folder.iterdir()):
            t.add(f, arcname=f.name)
    return out.getvalue()


def newest_report(view: Any, release_id: str, artifact: Mapping[str, Any]) -> str:
    """The reference of the newest report the plane has for this release file: the last rescan, or the one of the build."""
    p = view.projection(f"record:{REPORT}", release_id)
    ref = artifact["vuln_ref"] if p is None else (p.data.get("reports") or {}).get(artifact["digest"], artifact["vuln_ref"])
    if not isinstance(ref, str):
        raise NotFound("the newest vulnerability report has no reference")
    return ref


__all__ = ["BUILD_IDENTITY", "BuildService", "newest_report", "zoned_build"]
