"""CR-0137 (PROPOSED, not approved): smoke and recovery of a release on staging (FR-RL-06), for a controller that has a way to staging alone. The checks
are those of `StagingController`; what differs is that staging is asked over `StagingDoor`, about a release file that the caller verified itself."""
from __future__ import annotations

import json
from typing import Any, Mapping

from asmh.core.api import AsmhError, PolicyDenied
from asmh.release import bundle
from asmh.release.model import STAGING
from asmh.release.staging import RECOVERY, SMOKE, Checked, StagingController, _member
from asmh.release.staging_access import StagingDoor
from asmh.release.targets import RUNNER_IMAGE


class _Seen(StagingDoor):
    image = RUNNER_IMAGE                                         # where the controller compares two stores: its own engine


def runs_alone(door: Any, m: Mapping[str, Any]) -> None:
    """Refused unless staging runs exactly the file of this release for everybody."""
    now = [(r.release_id, list(r.digests), r.percent) for r in door.running(STAGING)]
    if now != [(m["release_id"], [a["digest"] for a in m["artifacts"]], 100)]:
        raise PolicyDenied(f"staging does not run exactly the release file that was verified here: {now}"[:600])


class StagingLook(StagingController):
    def __init__(self, way: Mapping[str, Any]):
        self.way = way
        super().__init__(None, producer=None, policy_bundle={}, clock=lambda: "")   # type: ignore[arg-type]

    def look(self, m: Mapping[str, Any], file: bytes) -> list[Checked]:
        """Both checks, whatever staging answers. Another file there before or after them, or no answer, leaves both without a result."""
        self._about(m, file)
        self.target = _Seen(self.way, runtimes={m["artifacts"][0]["digest"]: json.loads(_member(file, bundle.RUNTIME))})     # type: ignore[assignment]
        try:
            runs_alone(self.target, m)
            out = [self._checked(SMOKE, lambda: self._smoke(m)), self._checked(RECOVERY, lambda: self._recovery(m))]
            runs_alone(self.target, m)
        except AsmhError as e:
            return [Checked(c, "UNVERIFIABLE", f"it could not be established: {type(e).__name__}: {e}"[:900]) for c in (SMOKE, RECOVERY)]
        return out


__all__ = ["StagingLook", "runs_alone"]
