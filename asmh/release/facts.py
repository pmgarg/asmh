"""What operations (C16, phase 6) asks of the release path: `asmh.ops.interface.ReleaseFacts`."""
from __future__ import annotations

from asmh.release._refuse import not_built


class ReleaseFacts:
    def sbom(self, release_id: str) -> tuple[str, bytes]:
        """(sha256 digest the release names, the exact CycloneDX bytes): the predicate of the signed SBOM statement of its artifact."""
        not_built("S4.1.1", "SBOM of a release")

    def look(self, release_id: str) -> str:
        """One real question to the running release: HEALTHY, FAILED or UNKNOWN."""
        not_built("S4.2.1", "health reading")

    def rollback(self, release_id: str, *, incident_id: str, reason: str) -> None:
        """L12 or L17, whichever its state allows; a second call for the same incident changes nothing."""
        not_built("S4.2.1", "rollback")
