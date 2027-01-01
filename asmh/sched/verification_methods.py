"""The signed table of how each criterion is verified (:mod:`asmh.verify.observation`), read from the plane's committed records."""
from __future__ import annotations

from typing import Any, Iterable, Mapping

from asmh.arch.api import current_design_record, design_record_digest
from asmh.core.api import NotFound, ValidationError
from asmh.sched.design_stage import approved_criterion_texts, approved_requirement_versions, compilation_of
from asmh.verify.api import observation


def facts(view: Any, project_id: str) -> tuple[Mapping, str, dict, dict]:
    """(compilation, design digest, requirement versions, criterion texts) in force now: what table() and problem() are computed from."""
    rec = current_design_record(view, project_id)
    comp, why = compilation_of(rec)
    if comp is None:
        raise NotFound(why if rec is not None else "no accepted design compilation")
    return comp, design_record_digest(rec.data), approved_requirement_versions(view, project_id), approved_criterion_texts(view, project_id)


def problem(view: Any, project_id: str, criteria: Iterable[str] | None = None) -> str | None:
    """Why `criteria` (None: all in force) may not be taken as verified by the current design's obligations now."""
    try:
        now = facts(view, project_id)
    except NotFound as e:
        return str(e)
    return observation.problem(view, project_id, *now, criteria)


def binds(view: Any, design_id: str) -> dict[str, Any] | None:
    """Binds provider of the approval (ControlPlane.subject_binds): the table as it is NOW, so a yes to an older one is not granted and one
    that was given goes STALE. None: not the design in force, or a criterion has no way, so there is nothing a person could confirm."""
    rec = view.projection("record:design_compilation", design_id)
    pid = rec.data.get("project_id") if rec is not None else None
    cur = current_design_record(view, pid) if pid else None
    if cur is None or cur.entity_id != design_id:
        return None
    try:
        t = observation.table(*facts(view, pid))
        observation.acknowledgements(t)
    except (NotFound, ValidationError):
        return None
    return {"artifact_digests": [observation.table_digest(t)]}


__all__ = ["binds", "facts", "problem"]
