"""S4.1.1: the isolated build service (FR-RL-02; LLD C15 step 1; K3 sections 10 and 12; trust-zones.yaml profile build_service, Z5)."""
from __future__ import annotations

from typing import Any

from asmh.release._refuse import not_built
from asmh.release.model import BuildResult, BuiltArtifact, Composition

BUILD_IDENTITY = "asmh-build-service"


class BuildService:
    """The client of the build service. The service reads the commit from the host repository itself, builds, scans and signs."""

    def __init__(self, call: Any) -> None:
        self._call = call

    def build(self, composition: Composition, release_id: str) -> BuildResult:
        not_built("S4.1.1", "build")

    def rescan(self, project_id: str, artifact: BuiltArtifact) -> str:
        """A new vulnerability report for exactly these bytes (trust policy v3: no older than 24 hours at each deploy); its reference."""
        not_built("S4.1.1", "rescan")
