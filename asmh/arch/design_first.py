"""Interface-and-test-first derivation: implementation waits for interfaces and test obligations (S2.2.4; FR-AC-04;
LLD C10.3-C10.7, C10.10; P15 ARC §4.2-§4.3; P16 §3.5).

For each approved requirement the design compilation must hold, before any IMPLEMENTATION task for it is planned:

* the requirement at its current approved version (`requirement_versions`);
* for every acceptance criterion, at least one interface that realises it (new or reused) and at least one test
  obligation that covers it, and a test obligation for every such interface;
* an independent design coverage report (K5 `design-coverage-report`) bound to this exact compilation digest,
  checked by an identity other than the compilation's producer, with verdict COMPLETE.

`planning_refusals(task, ...)` gives the reasons to refuse an IMPLEMENTATION task (empty = may be planned); it is a
pure guard for the planner admission path (workstream A) and the P07 transition. `plan_refusals` applies it to every
IMPLEMENTATION task of a task-graph proposal. Other task kinds are not affected.
"""
from __future__ import annotations

from typing import Any, Callable, Iterable, Mapping


def _crit_req(c: str) -> str:
    return c.split(".", 1)[0]


def compilation_problems(req_id: str, req_version: int, criteria: Iterable[str], comp: Mapping[str, Any]) -> list[str]:
    E = []
    rv = {r["id"]: r["version"] for r in comp.get("requirement_versions") or []}
    if rv.get(req_id) != req_version:
        E.append(f"{req_id}: compilation is for version {rv.get(req_id)}, current approved version is {req_version}")
    crits = sorted(set(criteria))
    if not crits:
        E.append(f"{req_id}: no approved acceptance criteria")
    ifs = comp.get("interfaces") or []
    obls = comp.get("test_obligations") or []
    for c in crits:
        if not any(c in (i.get("realises") or []) for i in ifs):
            E.append(f"{c}: no interface realises it")
        if not any(c in (o.get("criteria") or []) for o in obls):
            E.append(f"{c}: no test obligation covers it")
    for i in ifs:
        if any(_crit_req(c) == req_id for c in i.get("realises") or []) and \
                not any(i["id"] in (o.get("interfaces") or []) for o in obls):
            E.append(f"{i['id']}: interface has no test obligation")
    return E


def coverage_problems(report: Mapping[str, Any] | None, comp_ref: Mapping[str, str],
                      compiler: Mapping[str, str]) -> list[str]:
    if report is None:
        return ["no design coverage report"]
    E = []
    if report.get("artifact_type") != "DesignCoverageReport":
        E.append("not a design coverage report")
    if dict(report.get("compilation") or {}) != dict(comp_ref):
        E.append("coverage report is for another compilation")
    chk = report.get("checked_by") or {}
    if not chk.get("id") or (chk.get("id"), chk.get("kind")) == (compiler.get("id"), compiler.get("kind")):
        E.append("coverage report was checked by the compilation's producer (not independent)")
    if report.get("verdict") != "COMPLETE":
        E.append(f"coverage report verdict {report.get('verdict')}")
    return E


def planning_refusals(task: Mapping[str, Any], *, requirements: Callable[[str], Mapping[str, Any] | None],
                      compilation: Mapping[str, Any] | None, compilation_ref: Mapping[str, str] | None,
                      coverage_report: Mapping[str, Any] | None) -> list[str]:
    """`requirements(id)` -> {version, state, criteria} of the current requirement (or None)."""
    if task.get("kind") != "IMPLEMENTATION":
        return []
    refs = task.get("requirement_refs") or []
    if not refs:
        return ["an IMPLEMENTATION task names no requirement"]
    if compilation is None or compilation_ref is None:
        return ["no accepted design compilation: interfaces and test obligations come first"]
    E = coverage_problems(coverage_report, compilation_ref, (compilation.get("produced_by") or {}).get("principal") or {})
    for r in refs:
        rid = r["id"] if isinstance(r, Mapping) else str(r)
        cur = requirements(rid)
        if cur is None or cur.get("state") != "APPROVED":
            E.append(f"{rid}: not an APPROVED requirement")
            continue
        E += compilation_problems(rid, cur["version"], cur.get("criteria") or [], compilation)
    ifaces = {i["id"] for i in compilation.get("interfaces") or []}
    for i in task.get("interface_refs") or []:
        iid = i["id"] if isinstance(i, Mapping) else str(i)
        if iid not in ifaces:
            E.append(f"{iid}: task targets an interface the compilation does not define")
    return E


def plan_refusals(tasks: Iterable[Mapping[str, Any]], **kw: Any) -> dict[str, list[str]]:
    out = {}
    for t in tasks:
        why = planning_refusals(t, **kw)
        if why:
            out[str(t.get("id"))] = why
    return out
