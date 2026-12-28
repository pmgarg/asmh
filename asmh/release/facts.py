"""What operations (C16, phase 6) asks of the release path: `asmh.ops.interface.ReleaseFacts`. The release machine's own facts (which release
serves, what a rollback restores, the release decision) come from the machine's owner; here are the file's SBOM, a real question to the
running product, and the rollback."""
from __future__ import annotations

import base64
import json
from datetime import datetime, timezone
from typing import Any, Callable

from asmh.core.api import ReadView, ValidationError, bytes_digest, canonical_json, record_digest
from asmh.release.health import HEALTHY, UNKNOWN, HealthWatch, questions
from asmh.release.model import CONTROLLER, PRODUCTION, manifest_record
from asmh.release.statements import SBOM, VULNERABILITIES, BuildRecords, subject_digests

ASKED = "release_rollback_request"             # record:release_rollback_request, id = incident id, version 1 only


class ReleaseFacts:
    """`envelope(ref)`: the bytes of a signed statement from the plane's store. `look_type(release_id, status, question, answer, observed_at)`:
    the operations loop's `HealthLook`; `scan_type`, `finding_type`: its `Scan` and `Finding`. `rescan(project id, digest of the file)`:
    asmh.release.build.BuildService.rescan."""

    def __init__(self, engine: Any, *, records: BuildRecords, envelope: Callable[[str], bytes], watch: HealthWatch, pipeline: Any,
                 rescan: Callable[[str, str], str], look_type: Callable[..., Any] = dict, scan_type: Callable[..., Any] = dict,
                 finding_type: Callable[..., Any] = dict, clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        self.engine, self.records, self.envelope, self.watch, self.pipeline, self.look_type = engine, records, envelope, watch, pipeline, look_type
        self.rescan, self.scan_type, self.finding_type, self.clock = rescan, scan_type, finding_type, clock

    def sbom(self, release_id: str) -> tuple[str, bytes]:
        """(sha256 digest of these bytes, the exact CycloneDX bytes): the predicate of the signed SBOM statement of the release's file, after
        its signature, its kind and its subject were checked."""
        a = self._manifest(release_id)["artifacts"][0]
        with self.engine.store.read() as u:
            project = ReadView(u).projection("release", release_id).data["project_id"]
        envelope = json.loads(self.envelope(a["sbom_ref"]))
        st = self.records.statement(envelope, project)
        if st["predicateType"] != SBOM or subject_digests(st) != [a["digest"]]:
            raise ValidationError(f"the SBOM record of {release_id} is not about its file")
        data = canonical_json(json.loads(base64.b64decode(envelope["payload"]))["predicate"])
        return bytes_digest(data), data

    def scan(self, release_id: str) -> Any:
        """A new signed vulnerability report over the release's own SBOM, made now by the build service, and what it says."""
        m, a = self._manifest(release_id), self._manifest(release_id)["artifacts"][0]
        ref = self.rescan(m["project_id"], a["digest"])
        st = self.records.statement(json.loads(self.envelope(ref)), m["project_id"])
        if st["predicateType"] != VULNERABILITIES or subject_digests(st) != [a["digest"]]:
            raise ValidationError(f"the vulnerability report of {release_id} is not about its file")
        seen = st["predicate"]
        findings = tuple(self.finding_type(vulnerability=f["id"], package=f["package"], version=f["version"], severity=f["severity"],
                                           fixed_in=f.get("fixed_in") or "") for f in seen["scanner"]["result"]["findings"])
        return self.scan_type(release_id=release_id, reference=ref, finished_at=seen["metadata"]["scanFinishedOn"],
                              database_at=seen["scanner"]["db"]["version"], findings=findings)

    def look(self, release_id: str) -> Any:
        """One real question to the running release: HEALTHY, FAILED or UNKNOWN."""
        m = self._manifest(release_id)
        question, at = "GET ?", self.clock().isoformat()
        try:
            paths = questions(self.watch.target.runtime(m["artifacts"][0]["digest"]))
            question = "GET " + paths[-1]                       # the last one is the product's own page or operation where it declares one
            got = self.watch.target.ask(PRODUCTION, release_id, [{"path": paths[-1], "timeout": self.watch.rule.slowest_ms / 1000}])
            if not got["answers"]:
                status, answer = UNKNOWN, "no revision of this release is deployed to production"
            else:
                a = got["answers"][0]
                status = HEALTHY if 200 <= (a.get("code") or 0) < 400 and a["ms"] <= self.watch.rule.slowest_ms else "FAILED"
                answer = f"{a.get('code') or a.get('error')} after {a['ms']} ms"
        except Exception as e:  # noqa: BLE001 - the look itself could not be made
            status, answer = UNKNOWN, f"{type(e).__name__}: {e}"[:300]
        return self.look_type(release_id=release_id, status=status, question=question, answer=answer, observed_at=at)

    def rollback(self, release_id: str, *, incident_id: str, reason: str) -> None:
        """L12 or L17, whichever its state allows; a second call for the same incident changes nothing, also when the release was
        deployed again since. The request is on record only once the machine took it, so a refused one can be asked again."""
        with self.engine.store.read() as u:
            old = ReadView(u).projection(f"record:{ASKED}", incident_id)
        if old is not None:
            if old.data["release_id"] != release_id:
                raise ValidationError(f"the rollback for {incident_id} was asked of {old.data['release_id']}")
            return
        self.pipeline.roll_back(release_id, trigger="health.breach", reason=f"{incident_id}: {reason}")
        with self.engine.store.read() as u:
            project = ReadView(u).projection("release", release_id).data["project_id"]
        self.engine.put_record(ASKED, incident_id, {"release_id": release_id, "reason": reason[:900]}, project_id=project, actor=CONTROLLER,
                               idempotency_key=record_digest([incident_id, release_id]))

    def _manifest(self, release_id: str) -> dict[str, Any]:
        with self.engine.store.read() as u:
            return manifest_record(ReadView(u), release_id)


__all__ = ["ReleaseFacts"]
