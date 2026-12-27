"""Trace validation report and the P10 guard `trace_report_complete` (S1.12.1; LLD C18.4; SR-11; K2 P10).

Independent trace validation over the project's trace links (record:trace_link, the TraceGraph's records), read
from the guard's own transaction view:

* a link counts only when it is VALIDATED, its structural assurance PASSed and both endpoints are at their CURRENT
  versions (a stale version never counts, G13), and every assurance level its edge requires (trace-edge-rules.yaml)
  is PASS, except `semantic` while independent trace discovery is not yet available (capability
  independent_trace_discovery, available from phase 2; fallback STRUCTURAL_ONLY: the report marks semantic NOT_RUN);
* every APPROVED requirement criterion needs a `realises` link (INTERFACE or DECISION -> CRITERION), every interface
  that realises one needs a VALIDATED `implements` link, and every criterion needs a `verifies` link whose behavioural
  assurance PASSed;
* links found only by independent discovery and never proposed are listed (informational, not blocking).

The verdict is COMPLETE when nothing is unrealised, unimplemented or without behavioural evidence. `trace_guards`
gives the composition root the guard: it is evaluated in the committing transaction (INV-16) and fails closed when
the version resolver is missing.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import RUNTIME_PHASE, thaw
from asmh.thread.trace import RECORD, SEMANTIC_FROM_PHASE, edge_rules


def approved_criteria(view: Any, project_id: str) -> list[str]:
    out = set()
    for r in view.projections("requirement"):
        d = thaw(r.data)
        if d.get("project_id") == project_id and r.state == "APPROVED" and not d.get("stale"):
            out.update(c for c in d.get("criteria") or [] if isinstance(c, str))
    return sorted(out)


def trace_report(links: Iterable[Mapping[str, Any]], criteria: Iterable[str],
                 current: Callable[[str, str], str | None], *, phase: int = RUNTIME_PHASE) -> dict[str, Any]:
    structural_only = phase < SEMANTIC_FROM_PHASE
    rules = edge_rules()
    links = [thaw(lk) for lk in links]

    def at_current(n) -> bool:
        return current(n["type"], n["id"]) == str(n["version"])

    def need(edge: str) -> list[str]:
        return [a for a in rules.get(edge, {}).get("validated_requires", ["structural", "semantic"])
                if not (structural_only and a == "semantic")]
    L = [lk for lk in links if lk["validation"]["status"] == "VALIDATED"
         and lk["validation"].get("assurance", {}).get("structural") == "PASS"
         and at_current(lk["from"]) and at_current(lk["to"])
         and all(lk["validation"]["assurance"].get(a) == "PASS" for a in need(lk["edge"]))]
    crit = sorted(set(criteria))
    realised = {lk["to"]["id"] for lk in L if lk["edge"] == "realises"}
    implemented = {lk["to"]["id"] for lk in L if lk["edge"] == "implements"}
    behavioural = {lk["to"]["id"] for lk in L if lk["edge"] == "verifies"
                   and lk["validation"]["assurance"].get("behavioural") == "PASS"}
    ifs_for: dict[str, set[str]] = defaultdict(set)
    for lk in L:
        if lk["edge"] == "realises" and lk["from"]["type"] == "INTERFACE":              # no code implements a DECISION
            ifs_for[lk["to"]["id"]].add(lk["from"]["id"])
    unreal = [c for c in crit if c not in realised]
    unimpl = sorted({i for c in crit for i in ifs_for[c] if i not in implemented})
    nobeh = [c for c in crit if c not in behavioural]
    proposed = {(x["from"]["id"], x["edge"], x["to"]["id"]) for x in links if x.get("origin") != "INDEPENDENT_DISCOVERY"}
    disc_only = sorted(f"{x['from']['id']} -{x['edge']}-> {x['to']['id']}" for x in links
                       if x.get("origin") == "INDEPENDENT_DISCOVERY"
                       and (x["from"]["id"], x["edge"], x["to"]["id"]) not in proposed)
    return {"criteria": crit, "unrealised_criteria": unreal, "unimplemented_interfaces": unimpl,
            "criteria_without_behavioural_evidence": nobeh, "discovered_not_proposed": disc_only,
            "semantic_assurance": "NOT_RUN (structural-only fallback before phase 2)" if structural_only else "REQUIRED",
            "verdict": "COMPLETE" if crit and not (unreal or unimpl or nobeh) else "INCOMPLETE"}


def project_trace_report(view: Any, project_id: str, current: Callable[[str, str], str | None], *,
                         phase: int = RUNTIME_PHASE) -> dict[str, Any]:
    links = [thaw(p.data) for p in view.projections(f"record:{RECORD}")
             if thaw(p.data).get("project_id") == project_id]
    return trace_report(links, approved_criteria(view, project_id), current, phase=phase)


def trace_guards(current_of: Callable[[Any, str], Callable[[str, str], str | None]] | None, *,
                 phase: int = RUNTIME_PHASE,
                 report_of: Callable[[Any, str], list[str]] | None = None) -> dict[str, Callable]:
    """{"trace_report_complete": guard} for P10. current_of(view, project_id) -> current(type, id) -> version or None,
    resolved over the same transaction view. No resolver: the guard fails closed. From phase 2 the independent
    validator's report counts too: `report_of(view, project_id)` returns why it does not carry the project (REQ-2)."""
    def guard(ctx):
        pid = ctx.entity.entity_id if ctx.machine == "project" else (thaw(ctx.entity.data).get("project_id")
                                                                     or ctx.command.project_id)
        if current_of is None:
            return False, "no trace version resolver composed (fail closed)"
        r = project_trace_report(ctx.view, pid, current_of(ctx.view, pid), phase=phase)
        if not r["criteria"]:
            return False, "trace INCOMPLETE: no approved criteria in the project"
        if r["verdict"] == "COMPLETE" and phase >= SEMANTIC_FROM_PHASE:
            why = report_of(ctx.view, pid) if report_of is not None else ["no trace validation report is composed"]
            if why:
                return False, "REQ-2: " + "; ".join(why)
        return r["verdict"] == "COMPLETE", f"trace {r['verdict']} {r}"
    return {"trace_report_complete": guard}


__all__ = ["SEMANTIC_FROM_PHASE", "approved_criteria", "project_trace_report", "trace_guards", "trace_report"]
