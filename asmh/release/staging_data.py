"""CR-0137 (PROPOSED, not approved): the rehearsal of a release for a controller that has a way to staging alone (FR-RL-06, FR-RL-07; S4.2.2). The checks are
those of `StagingController`: rollback_rehearsal, migration, backup_restore, reconciliation and privacy, in one run.

The products run in an environment made for the check on the controller's own engine, from files that the controller verified. What they store is test data that
the release before this one makes there (asmh.release.rehearsal_data), under the owner's signed data statement; without one nothing begins. Nothing that is stored in
staging or production is asked for. When staging runs anything else than this release, before or after the run, no check has an answer."""
from __future__ import annotations

from types import SimpleNamespace
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import AsmhError, record_digest
from asmh.release.deploy_verifier import DATA_CHECKS, LEVEL5_CHECKS
from asmh.release.staging import Checked, StagingController
from asmh.release.staging_access import StagingDoor
from asmh.release.staging_look import runs_alone
from asmh.release.targets import RUNNER_IMAGE

REHEARSAL = LEVEL5_CHECKS[2]


def data_inputs(m: Mapping[str, Any], serving: str | None, datasets: Iterable[Mapping[str, Any]], evidence: Iterable[Mapping[str, Any]], statement: Mapping[str, Any]) -> str:
    """The first word of the signed text: the digest of all that the answer can change with, by which the control plane finds it again and asks anew when
    one of them changed. `serving`: the file of the release that serves; `statement`: the owner's signed data statement."""
    return record_digest([m, serving, list(datasets), sorted(record_digest(e) for e in evidence), record_digest(dict(statement))])


class DataRehearsal(StagingController):
    """`door`: the way to staging. `records.verify_evidence(envelope)` opens the evidence of a deletion test. `admitted`, `keeps_nothing`: as in StagingController."""

    def __init__(self, door: StagingDoor, *, records: Any, admitted: Callable[[], str], keeps_nothing: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
                 image: str = RUNNER_IMAGE):
        self.door = door
        super().__init__(SimpleNamespace(image=image), producer=None, policy_bundle={}, clock=lambda: "", records=records, admitted=admitted,   # type: ignore[arg-type]
                         keeps_nothing=keeps_nothing)

    def rehearse(self, m: Mapping[str, Any], file: bytes, previous: tuple[Mapping[str, Any], bytes] | None, stated: Mapping[str, Any]) -> list[Checked]:
        """Every due check. Never an exception for an answer that staging owes: then the checks are UNVERIFIABLE."""
        self._about(m, file)
        if previous is not None:
            self._about(*previous)
        due = (REHEARSAL, *(DATA_CHECKS if m["changes_data"] is not False else ()))
        try:
            runs_alone(self.door, m)
            out = self._rehearsal_of(m, file, previous, stated)
            runs_alone(self.door, m)
        except AsmhError as e:
            return [Checked(c, "UNVERIFIABLE", f"it could not be established: {type(e).__name__}: {e}"[:900]) for c in due]
        return out


__all__ = ["DataRehearsal", "data_inputs"]
