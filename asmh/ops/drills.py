"""Drills on an isolated copy of a release: restore, disaster recovery, and the failure of one dependency (LLD C16.6; S6.2.2).

The controller does the drill and measures it itself: it writes its own markers through the product, destroys the copy, has it
restored and asks the product. Nothing the product says about its own recovery counts. Every drill that began leaves a
signed record, also one that failed or broke off, because the latest record decides (asmh/ops/resilience.py).
"""
from __future__ import annotations

import json
import time
from typing import Any, Callable, Mapping, Protocol

from asmh.core.api import NotFound, bytes_digest, new_id, record_digest, thaw
from asmh.ops.records import bounded, iso
from asmh.ops.resilience import INTAKE, NOT_APPLICABLE, NOTHING, RECOVERY, RESTORE, fault_obligation

WORKS, REFUSES, DEAD = "WORKS", "REFUSES", "DEAD"
VERIFIER = "asmh-verification-controller"     # K3: the only identity that signs evidence
POLL_S = 0.5


class DrillTarget(Protocol):
    """One isolated copy of the product with its own data. No production data and no production system behind it."""

    def start(self, release_id: str) -> None: ...
    def stores(self) -> bool | None: ...        # False: seen (never believed) to keep nothing, so there is no data to lose (CR-0133). None: neither was shown
    def nothing(self) -> Mapping[str, Any]: ... # False: what that rests on, with the digest of the approved design that says it. None: the problem
    def ask(self) -> str: ...                   # WORKS, REFUSES (a clean answer that says no) or DEAD (no clean answer)
    def write(self, marker: str) -> None: ...   # through the product, stored before it returns
    def markers(self) -> set[str]: ...          # what the product still knows, read through the product
    def backup(self) -> None: ...
    def lose(self, everything: bool) -> None: ...   # the stored data; everything: the whole place, but not its backups
    def restore(self) -> None: ...              # by the product's own recovery procedure, from the backup
    def cut(self, dependency: str) -> None: ...
    def mend(self, dependency: str) -> None: ...
    def reaches(self, dependency: str) -> bool: ...  # tried now from where the product runs, not from what `cut` or `mend` noted
    def published(self) -> str: ...             # what the release publishes about reporting a vulnerability
    def describe(self) -> Mapping[str, Any]: ...    # what the copy ran on, for the environment digest
    def stop(self) -> None: ...


class Drills:
    def __init__(self, view_of: Callable[[Callable[[Any], Any]], Any], clock: Any, sign: Callable[[Mapping[str, Any]], str],
                 bundle: Callable[[], Mapping[str, str]], version: str, *, sleep: Callable[[float], None] = time.sleep):
        """`sign(record)`: has the verification controller sign and store this K5 record; its id. `bundle()`: the policy
        bundle in force."""
        self.read, self.clock, self.sign, self.bundle, self.version, self.sleep = view_of, clock, sign, bundle, version, sleep

    def _back(self, target: DrillTarget, since: float, limit: float) -> float | None:
        """Seconds until the product works again; None when it does not within `limit`."""
        while True:
            works, took = target.ask() == WORKS, self.clock.ts() - since
            if works:
                return took
            if took > limit:
                return None
            self.sleep(POLL_S)

    def _recovery(self, target: DrillTarget, everything: bool, drills: Mapping[str, float]) -> tuple[bool | None, dict[str, Any]]:
        stores = target.stores()
        if stores is not True and stores is not False:          # an incomplete look shows nothing: UNVERIFIABLE. That it keeps something undeclared was seen: FAIL
            seen = {"problem": "the copy does not say whether the product stores anything", **target.nothing()}
            return False if seen.get("keeps") else None, seen
        if not stores and not everything:
            return True, {**target.nothing(), "stored": NOTHING, "rpo_s": NOT_APPLICABLE}
        written = {}
        for n in (1, 2) if stores else ():
            written[f"drill-{new_id('evt')}"] = self.clock.ts()
            target.write(list(written)[-1])
            if n == 1:
                target.backup()
        lost_at = self.clock.ts()
        target.lose(everything)
        if target.ask() == WORKS and (not stores or set(written) <= target.markers()):
            return False, {"problem": "nothing was lost, so nothing was shown to be restored"}
        target.restore()
        rto = self._back(target, lost_at, 2 * drills["rto_s"])
        if rto is None:
            return False, {"problem": f"the product did not work again within {2 * drills['rto_s']} s"}
        if not stores:
            return rto <= drills["rto_s"], {**target.nothing(), "rto_s": round(rto, 3), "rpo_s": NOT_APPLICABLE, "stored": NOTHING}
        kept = [t for k, t in written.items() if k in target.markers()]
        if not kept:
            return False, {"rto_s": round(rto, 3), "problem": "nothing written before the backup came back"}
        rpo = 0.0 if len(kept) == len(written) else lost_at - max(kept)
        return rto <= drills["rto_s"] and rpo <= drills["rpo_s"], {"rto_s": round(rto, 3), "rpo_s": round(rpo, 3)}

    def _fault(self, target: DrillTarget, name: str, dep: Mapping[str, Any]) -> tuple[bool, dict[str, Any]]:
        if not target.reaches(name):
            return False, {"problem": "the dependency could not be reached before it was cut, so its loss was not shown"}
        target.cut(name)
        try:
            if target.reaches(name):
                return False, {"problem": "the dependency could still be reached, so its loss was not shown"}
            during = target.ask()
        finally:
            target.mend(name)
        rto = self._back(target, self.clock.ts(), 2 * dep["recovery_s"])
        good = during == WORKS or (during == REFUSES and dep["without"] == "REFUSES")
        out: dict[str, Any] = {"without": during, "declared": dep["without"]}
        if rto is None:
            return False, {**out, "problem": f"the product did not work again within {2 * dep['recovery_s']} s"}
        return good and rto <= dep["recovery_s"], {**out, "rto_s": round(rto, 3)}

    def run(self, project_id: str, release_id: str, declared: Mapping[str, Any], target: DrillTarget) -> dict[str, tuple[str, str]]:
        """Every drill the declaration asks of this release: {obligation: (outcome, evidence id)}."""
        t = declared["text"]
        steps: dict[str, Callable[[], tuple[bool | None, dict[str, Any]]]] = {
            RESTORE: lambda: self._recovery(target, False, t["drills"]), RECOVERY: lambda: self._recovery(target, True, t["drills"])}
        contact = t["disclosure"]["contact"]
        steps[INTAKE] = lambda: ((lambda got: (contact in got, {"contact": contact, "published": bounded(got)}))(target.published()))
        for name, dep in t["dependencies"].items():
            if dep["critical"]:
                steps[fault_obligation(name)] = lambda n=name, d=dep: self._fault(target, n, d)
        rel = self.read(lambda v: v.projection("release", release_id))
        if rel is None or rel.data.get("project_id") != project_id:
            raise NotFound(f"no release {release_id} in project {project_id}")
        out = {}
        for ob, step in steps.items():
            try:
                target.start(release_id)
                if target.ask() != WORKS:
                    raise RuntimeError("the copy did not work before the drill began")
                good, seen = step()
                outcome = "UNVERIFIABLE" if good is None else "PASS" if good else "FAIL"
            except Exception as e:  # noqa: BLE001 - a drill that broke off is recorded as one
                outcome, seen = "ERROR", {"problem": f"{type(e).__name__}: {bounded(e, 300)}"}
            finally:
                target.stop()
            out[ob] = (outcome, self.sign(self.record(project_id, thaw(rel.data), release_id, declared["digest"], ob, outcome, seen, target)))
        return out

    def record(self, project_id: str, release: Mapping[str, Any], release_id: str, declaration: str, obligation: str, outcome: str,
               seen: Mapping[str, Any], target: DrillTarget) -> dict[str, Any]:
        details = json.dumps({"release": release_id, **seen}, sort_keys=True)
        return {"id": new_id("evd"), "version": 1, "project_id": project_id, "data_class": "EVIDENCE_AUDIT", "created_at": iso(self.clock.dt()),
                "created_by": {"id": VERIFIER, "kind": "service"}, "scope": "STAGING_LEVEL5",
                "subject": {"source_commit": release["source_commit"], "artifact_digests": sorted(a["digest"] for a in release["artifacts"])},
                "test_suite": {"tier": 2, "suite_id": "asmh-operations-drills", "digest": declaration},
                "environment_digest": record_digest(dict(target.describe())), "policy_bundle": dict(self.bundle()),
                "verifier": {"kind": "service", "identity": VERIFIER, "version": self.version}, "execution_profile": "staging", "level": 5,
                "result": {"outcome": outcome, "details": details, "logs_digest": bytes_digest(details.encode()), "gaps": []},
                "observation": {"channel": "CONTROLLER_OBSERVED", "integrity": "NONE"}, "obligation_id": obligation}


__all__ = ["DEAD", "REFUSES", "WORKS", "DrillTarget", "Drills"]
