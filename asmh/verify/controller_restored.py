"""What the verification controller keeps, just put back from a backup, loses what was deleted since before the service may start on it
(NFR-PR-02, NFR-PR-03; DEC28-05; asmh.evals.service_backup). The service's own ledger gets the same entries as for an end at its time, so it
takes nothing for a loss, and its deletion records begin anew (asmh/verify/controller_records.py: the head on the other volume names more lines, or is
gone), so no older backup counts as covered by them. An order of the owner to shred or revoke is not written there: the plane, whose log has it, gives it again, and until
then the keys are destroyed or revoked all the same."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Mapping

from asmh.security import api as S
from asmh.verify import controller_retention as retention


def end_restored(state: Path, seal_key: Path, *, records: Mapping[str, Any], days: Mapping[tuple[str, str], int], named: Mapping[str, int],
                 now: float) -> dict[str, Any]:
    """`records`: `asmh.evals.current_deletions.Records.plain`. `days`: the projects' periods, `named`: the deployment's for this service; the
    longer one counts. `now`: the time by a clock that may be believed. Content under a legal hold of `records` stays; a hold on one item, which
    is not looked for here, keeps all of its project."""
    from asmh.verify.controller_service import ControllerService
    service = ControllerService({"state": os.fspath(state), "seal_key_file": os.fspath(seal_key), "retention_days": dict(named)}, uid=os.geteuid(), open_signer=None,
                                executor=None, serve=False)
    service.clock, service.clock_check = (lambda: now), (lambda: None)
    destroyed, undated = set(records["ended_there"]), service.kms.undated()              # never what the control plane alone said of these tests
    holds: dict[str, set[str]] = {}
    for project, scope in (x.split(" ", 1) for x in records["held"]):
        holds.setdefault(project, set()).add(scope)
    out: dict[str, Any] = {"projects_shredded": 0, "projects_revoked": 0, "ended": []}
    end = []
    projects = sorted(set(service.kms.project_statuses()) | {p for p, _s in service.kms.every_scope()})
    for project in projects:
        if project in records["shredded"]:
            service.kms.shred_project(project, reason="crypto-shredded after the backup")
            out["projects_shredded"] += 1
            continue
        if project in records["revoked"] and service.kms.project_status(project) == "ACTIVE":
            service.kms.revoke_project(project, reason="revoked after the backup")
            out["projects_revoked"] += 1
        for scope in sorted(service.kms.scopes(project)):
            cls = S.scope_class(scope)
            period = max(named.get(cls, 0), days.get((project, cls), days.get(("*", cls), S.DEFAULT_RETENTION_DAYS[cls])))
            at = S.undated_due(undated[(project, scope)], period) if (project, scope) in undated else S.scope_due(scope, period)
            over = at is not None and at <= now
            held = any(h == f"class:{cls}" or not h.startswith("class:") for h in holds.get(project, ()))
            if f"scope:{project}:{scope}" in destroyed or over and not held:
                end.append((project, scope, period))
    for project, scope, period in end:
        _end(service, project, scope, period)
        out["ended"].append(f"{scope} of {project}")
    return out


def _end(service: Any, project: str, scope: str, days: int) -> None:
    """`controller_retention.end_scope` without a session: what is there is written to the ledger first, then the key is destroyed."""
    intent = retention.intent(service, project, scope, days)
    retention.withhold(service, project, scope, intent["lists"])
    retention.finish(service, project, scope, intent)


__all__ = ["end_restored"]
