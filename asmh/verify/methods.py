"""The signed check of how each criterion is verified, for the gates (reviewer's answer on 48bfbd9f, E07-IR01 and IR02).

The rules on words (asmh.verify.capabilities) can miss a need that no verification route has. So no test is ordered, admitted or relied on
until a person has signed, criterion by criterion, that the named route can observe it (asmh.verify.observation: the table, what it binds and
who counts). Both are needed, each computed from committed state at every gate: a route, and the yes of a person. The yes is never an input of
the route, so it lifts no restriction of the verifier.

``phase`` and ``timing`` (the project's time calibrations) are the routers', as every gate passes them to asmh.verify.capabilities.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping

from asmh.core.api import RUNTIME_PHASE, ValidationError, record_digest
from asmh.verify import observation


def _now(view: Any, project_id: str) -> tuple[Any, tuple] | None:
    """(the current design record, the arguments of the table) or None without a valid design. The design is named by the digest of its content, as
    the verification service computes it for itself (asmh.verify.controller_approved)."""
    from asmh.arch.api import current_design_record
    from asmh.verify.product_loop import criteria_texts
    from asmh.verify.test_jobs import _compilation
    rec = current_design_record(view, project_id)
    comp, _ = _compilation(rec)
    if comp is None:
        return None
    texts = criteria_texts(view, project_id)
    versions = {p.entity_id: int(p.data.get("version", p.version)) for p in view.projections("requirement")
                if p.data.get("project_id") == project_id and p.state == "APPROVED" and not p.data.get("stale")}
    return rec, (comp, record_digest(comp), versions, texts)


def methods_question(view: Any, project_id: str, *, phase: int = RUNTIME_PHASE, timing: Any = None) -> dict[str, Any] | None:
    """What a person is asked about the current design: {subject, digest, table, record, acknowledgements}. None: there is no design, or a
    criterion in force has no way at all, and then nobody is asked (the capability gap's own way stays)."""
    got = _now(view, project_id)
    if got is None:
        return None
    try:
        table = observation.table(*got[1], phase=phase, timing=timing)
        acks = observation.acknowledgements(table)
    except ValidationError:
        return None
    return {"subject": (observation.SUBJECT, got[0].entity_id), "digest": observation.table_digest(table), "table": table,
            "record": observation.record(project_id, got[0].entity_id, table), "acknowledgements": acks}


def methods_problem(view: Any, project_id: str, confirmed: Callable[[Any, str], list] | None, *, phase: int = RUNTIME_PHASE, timing: Any = None) -> str | None:
    """Why nothing may be built on the routes of the current design yet; None: a person's signed yes to today's table is in force. `confirmed`: the
    engine's `confirmed_methods` (observation.confirmed_by_signature), which checks the signature at each question; None confirms nothing."""
    got = _now(view, project_id)
    if got is None:
        return "no current design compilation whose verification methods somebody could sign"
    return observation.problem(confirmed(view, project_id) if confirmed is not None else (), *got[1], phase=phase, timing=timing)


def methods_awaited(view: Any, project_id: str, confirmed: Callable[[Any, str], list] | None, *, phase: int = RUNTIME_PHASE, timing: Any = None) -> str | None:
    """Why a verification waits for a person: every criterion has a way, and nobody has signed a yes to today's table yet (a design that was
    replaced while the product is built). None: nothing to wait for; a criterion without a way is no wait, its refusal stands."""
    how = {"phase": phase, "timing": timing}
    return methods_problem(view, project_id, confirmed, **how) if methods_question(view, project_id, **how) is not None else None


def methods_binds(view: Any, design_id: str, *, phase: int = RUNTIME_PHASE, timing_of: Callable[[str], Any] = lambda _project: None) -> Mapping[str, Any] | None:
    """Binds provider of the approval subject: the digest of the table as it is now, None for a design that is not the current one."""
    from asmh.arch.api import DESIGN_RECORD
    p = view.projection(DESIGN_RECORD, design_id)
    pid = None if p is None else str(p.data.get("project_id"))
    q = None if pid is None else methods_question(view, pid, phase=phase, timing=timing_of(pid))
    return None if q is None or q["subject"][1] != design_id else {"artifact_digests": [q["digest"]]}


__all__ = ["methods_awaited", "methods_binds", "methods_problem", "methods_question"]
