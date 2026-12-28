"""CR-0137 (PROPOSED, not approved): the rehearsal of a release over a copy of the stored data, for a controller that has a way to staging alone (FR-RL-06,
FR-RL-07; S4.2.2). The checks are those of `StagingController`: rollback_rehearsal, migration, backup_restore, reconciliation and privacy, in one run.

What differs: production is not reached. Its data is the copy that the deployment laid down beside staging before the release started there
(asmh.release.staging_access.lay_down). It must be laid down for exactly this release file, by a deployment that saw the same release serve as the caller
names. The products run in an environment made for the check on the controller's own engine, from files that the controller verified.
Without a copy, or when staging runs anything else before or after the run, no check has an answer."""
from __future__ import annotations

import json
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import AsmhError, PolicyDenied, record_digest
from asmh.release import bundle, stored_data
from asmh.release.deploy_verifier import DATA_CHECKS, LEVEL5_CHECKS
from asmh.release.model import PRODUCTION, STAGING
from asmh.release.staging import CheckFailed, Checked, StagingController, _member
from asmh.release.staging_access import StagingDoor
from asmh.release.targets import RUNNER_IMAGE, DeployFailed

REHEARSAL = LEVEL5_CHECKS[2]


def data_inputs(m: Mapping[str, Any], serving: str | None, datasets: Iterable[Mapping[str, Any]], evidence: Iterable[Mapping[str, Any]], copy: str | None) -> str:
    """The first word of the signed text: the digest of all that the answer can change with, by which the control plane finds it again and asks anew when
    one of them changed. `serving`: the file of the release that serves; `copy`: the digest that `lay_down` gave."""
    return record_digest([m, serving, list(datasets), sorted(record_digest(e) for e in evidence), copy])


class _Handed:
    """Stands where the rehearsal asks the target for production's data."""

    def __init__(self, data: bytes | None, image: str):
        self.data, self.image = data, image

    def export(self, environment: str, _runtime: Mapping[str, Any]) -> bytes | None:
        return self.data if environment == PRODUCTION else None


class DataRehearsal(StagingController):
    """`door`: the way to staging. `records.verify_evidence(envelope)` opens the evidence of a deletion test."""

    def __init__(self, door: StagingDoor, *, records: Any, image: str = RUNNER_IMAGE, design: Any = lambda: None):
        self.door, self.records, self.image = door, records, image
        super().__init__(_Handed(None, image), producer=None, policy_bundle={}, clock=lambda: "", records=records, design=design)   # type: ignore[arg-type]

    def rehearse(self, m: Mapping[str, Any], file: bytes, previous: tuple[Mapping[str, Any], bytes] | None, stated: Mapping[str, Any]
                 ) -> tuple[list[Checked], str, str | None]:
        """(every due check, what is said of the copy, its digest; None: no copy was read, or nothing is stored). Never an exception for an answer that staging owes: then the checks are UNVERIFIABLE."""
        self._about(m, file)
        if previous is not None:
            self._about(*previous)
        due = (REHEARSAL, *(DATA_CHECKS if m["changes_data"] is not False else ()))
        try:
            self._runs(m)
            about, data = self.door.handed()
            whence = self._is_for(about, m, previous)
        except AsmhError as e:
            return self._open(due, e), "no copy was used", None
        if data is not None and previous is not None and (moved := self._moved(file, previous[1])):
            return [Checked(c, "FAIL", moved) for c in due], whence, about["digest"]
        self.target = _Handed(data, self.image)                  # type: ignore[assignment]
        found: dict[str, Any] = {}
        whole = self._checked(REHEARSAL, lambda: self._rehearsal(m, file, previous, found, stated))
        out = [whole if c == REHEARSAL else found.get(c) or Checked(c, "UNVERIFIABLE", f"the rehearsal did not get this far: {whole.said}"[:900]) for c in due]
        try:
            self._runs(m)
        except AsmhError as e:
            return self._open(due, e), whence, about["digest"]
        return out, whence, about["digest"]

    @staticmethod
    def _checked(check: str, run: Callable[[], tuple[str, dict[str, Any]]]) -> Checked:
        """What a product wrote before it died is not signed: here it runs on the customers' data, and evidence is kept and handed on."""
        def quiet() -> tuple[str, dict[str, Any]]:
            try:
                return run()
            except DeployFailed as e:
                raise CheckFailed(f"{str(e).partition(': ')[0]} (what it wrote itself is left out, because it can hold the customers' data)") from None
        return StagingController._checked(check, quiet)

    @staticmethod
    def _open(due: tuple[str, ...], e: AsmhError) -> list[Checked]:
        return [Checked(c, "UNVERIFIABLE", f"it could not be established: {type(e).__name__}: {e}"[:900]) for c in due]

    def _runs(self, m: Mapping[str, Any]) -> None:
        now = [(r.release_id, list(r.digests), r.percent) for r in self.door.running(STAGING)]
        if now != [(m["release_id"], [a["digest"] for a in m["artifacts"]], 100)]:
            raise PolicyDenied(f"staging does not run exactly the release file that was verified here: {now}")

    @staticmethod
    def _is_for(about: Mapping[str, Any], m: Mapping[str, Any], previous: tuple[Mapping[str, Any], bytes] | None) -> str:
        if about["for"] != m["artifacts"][0]["digest"]:
            raise PolicyDenied("the copy of production's data was laid down for another release")
        serving = None if previous is None else previous[0]["artifacts"][0]["digest"]
        if about["serving"] != serving:
            raise PolicyDenied(f"the deployment saw {about['serving'] or 'nothing'} serve production, the caller names {serving or 'nothing'}")
        return f"the copy {about['digest'] or '(nothing stored)'} is production's of {str(about['at'])[:40]}"

    @staticmethod
    def _moved(new: bytes, old: bytes) -> str | None:
        was, now = (stored_data.store_of(json.loads(_member(f, bundle.RUNTIME))) for f in (old, new))
        if was is None or now is not None and now.rpartition("/")[2] == was.rpartition("/")[2]:
            return None
        return f"the release would not find what is stored: it keeps its data in {now or 'nothing'}, the release that serves in {was}"


__all__ = ["DataRehearsal", "data_inputs"]
