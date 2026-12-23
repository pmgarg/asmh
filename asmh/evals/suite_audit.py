"""Eval-suite audit (checkpoint 24 round 2): the four acceptance clauses that are stated "across the eval suite",
computed from what the trial projects COMMITTED and what the composed telemetry collector stored, never from a
runtime's or caller's word.

| AT | clause | check (per trial project, then over the suite) |
|---|---|---|
| AT-FR-CP-07 | ledger totals reconcile with model-gateway billing records within 1% | every run: the K5 usage records `record:usage_record`, each carrying the model gateway's settlement of its call (CR-0028: `cost_usd` is the settled amount), against the budget ledger's settled model spend `record:budget_reservation` (asmh.api.usage.reconcile_run: 1% aggregate AND every call exactly against its own ledger reservation); no reservation left open; suite totals within 1% |
| AT-FR-RT-09 / AT-NFR-OB-01 | every run has a complete trace with the required attributes; trace completeness over the suite | asmh.api.telemetry.completeness over every task that ran and every run of the project (one tree per task, the run span under the root, every K1 section 9 attribute, a gen_ai.client span per run) |
| AT-NFR-PF-02 | control-plane overhead under 10% of total run wall time on the suite | asmh.api.telemetry.overhead per run; the suite ratio is the sum of control-plane time over the sum of run wall time |
| AT-FR-DT-02 | for every delivered digest a backward query reaches the approved requirement versions, and every MANDATORY requirement reaches PASS evidence | for every commit a record:verified_baseline of the project names (phase 1 delivers verified increments; RELEASE and deployment start in phase 4, so the delivered digest is the verified merged commit), TraceGraph.requirements_for(COMMIT) over VALIDATED links equals the project's approved requirement versions; every approved MANDATORY requirement's criteria each have a VALIDATED verifies link from CURRENT PASS evidence |

Trust anchors: the usage and reservation records are written by the model gateway and A's budget ledger (actors
asmh-model-gateway / the plane), the trace links by B's deriver and validated by the verification controller, the
evidence node versions by B's signed evidence store; spans come from the collector the run endpoints feed
(identity re-stamped from the authenticated run). The audit itself writes nothing; the conductor records its result
(`record:eval_suite_audit`) at the end of a trial so a later reader sees the result computed when the spans existed.
"""
from __future__ import annotations

import math
from typing import Any, Iterable, Mapping

from asmh.api.api import (RECONCILE_TOLERANCE, OVERHEAD_LIMIT, completeness, ledger_model_spend, overhead,
                          reconcile_run, usage_records_of)
from asmh.core.api import ReadView, thaw

RECORD = "eval_suite_audit"
TERMINAL_RUN = ("COMPLETED", "FAILED", "CANCELLED", "EXPIRED", "REJECTED")


def _runs(view: Any, project_id: str) -> dict[str, str]:
    """run id -> task id of every run of the project that started (a run that never started made no call)."""
    out = {}
    for r in view.projections("execution_run"):
        d = r.data
        if d.get("project_id") == project_id and isinstance(d.get("task_id"), str) and \
                r.state not in ("REQUESTED", "NEGOTIATING", "REJECTED"):
            out[r.entity_id] = d["task_id"]
    return out


def ledger_section(view: Any, project_id: str, runs: Iterable[str], *, profiles: Any = None) -> dict[str, Any]:
    """CR-0028: the usage figure is each call's K5 usage record `cost_usd`, which IS the model gateway's settled
    amount (the record carries the settlement); the profile figure is kept as `estimated_usage_usd` and never summed
    as cost. Each run is reconciled exactly by reconcile_run (every record against its own ledger reservation), so an
    uncertain, overrun, unrecorded (draft.3) or missing record fails the section even when the aggregate difference is
    under 1%. Checkpoint 27 cold review 2: EVERY run is reconciled (before, only a run with usage records or settled
    ledger spend was, so a run whose only reserved call became a record:usage_gap passed) and its usage gaps are
    counted; each record's pinned profile is checked against the plane's model-profile store ``profiles``."""
    problems, rows, usage_total, ledger_total = [], {}, 0.0, 0.0
    gaps: dict[str, int] = {}
    for g in view.projections("record:usage_gap"):
        if isinstance(g.data.get("run_id"), str):
            gaps[g.data["run_id"]] = gaps.get(g.data["run_id"], 0) + 1
    for run in sorted(runs):
        recs = usage_records_of(view, run)
        led = ledger_model_spend(view, run)
        used = sum(float(r["cost_usd"]) for r in recs if isinstance(r.get("cost_usd"), (int, float))
                   and not isinstance(r.get("cost_usd"), bool) and math.isfinite(r["cost_usd"]))
        usage_total, ledger_total = usage_total + used, ledger_total + led
        rc = reconcile_run(view, run, tolerance=RECONCILE_TOLERANCE, profiles=profiles)
        rows[run] = {"usage_usd": used, "estimated_usage_usd": sum(float(r.get("estimated_cost_usd") or 0)
                                                                   for r in recs),
                     "ledger_usd": led, "calls": len(recs), "gaps": gaps.get(run, 0), "ok": rc.ok}
        if not rc.ok:
            problems += [f"run {run}: {p}" for p in rc.problems]
    open_res = [p.entity_id for p in view.projections("record:budget_reservation")
                if p.data.get("project_id") == project_id and p.data.get("state") == "RESERVED"
                and p.data.get("run_id") in rows and _run_ended(view, p.data.get("run_id"))]
    if open_res:
        problems.append(f"open reservations of ended runs: {sorted(open_res)}")
    rel = abs(usage_total - ledger_total) / ledger_total if ledger_total else (0.0 if usage_total == 0 else 1.0)
    if rel > RECONCILE_TOLERANCE:
        problems.append(f"project totals: usage {usage_total:.6f} vs ledger {ledger_total:.6f} USD ({rel:.2%})")
    return {"ok": not problems, "runs": rows, "usage_usd": usage_total, "ledger_usd": ledger_total,
            "relative_diff": rel, "problems": problems}


def _run_ended(view: Any, run_id: Any) -> bool:
    r = view.projection("execution_run", run_id) if isinstance(run_id, str) else None
    return r is not None and r.state in TERMINAL_RUN


def trace_section(spans: list, runs: Mapping[str, str]) -> dict[str, Any]:
    tasks = sorted(set(runs.values()))
    problems = completeness(spans, tasks=tasks, runs=dict(runs))
    if not runs:
        problems = ["no run of the project: nothing was traced"]
    return {"ok": not problems, "tasks": len(tasks), "runs": len(runs), "problems": problems}


def overhead_section(spans: list, runs: Iterable[str]) -> dict[str, Any]:
    per = {run: overhead(spans, run) for run in sorted(runs)}
    wall = sum(o.get("wall_s", 0.0) for o in per.values())
    cp = sum(o.get("control_plane_s", 0.0) for o in per.values())
    problems = [f"run {r}: {o.get('reason')}" for r, o in per.items() if "ratio" not in o]
    ratio = cp / wall if wall else None
    if ratio is None or ratio >= OVERHEAD_LIMIT:
        problems.append(f"control-plane overhead {ratio} of run wall time is not under {OVERHEAD_LIMIT:.0%}")
    return {"ok": not problems, "wall_s": wall, "control_plane_s": cp, "ratio": ratio, "runs": per,
            "problems": problems}


def _increment(d: Any) -> bool:
    """Not baseline 0 (CR-0010: the owner-accepted intake record, sequence exactly 0)."""
    return not (type(d.get("sequence")) is int and d.get("sequence") == 0)


def thread_section(view: Any, project_id: str, graph: Any) -> dict[str, Any]:
    from asmh.thread.api import Node
    problems: list[str] = []
    approved = {}
    for r in view.projections("requirement"):
        d = thaw(r.data)
        if d.get("project_id") == project_id and r.state == "APPROVED" and not d.get("stale"):
            approved[r.entity_id] = d
    want = {Node("REQUIREMENT", rid, str(d.get("version", 1))) for rid, d in approved.items()}
    # a delivered commit is a verified INCREMENT, not baseline 0: the owner-accepted intake commit the
    # first increment starts from (CR-0010), never a delivery (checkpoint 29: trials now record it before their first
    # build)
    commits = sorted({c for b in view.projections("record:verified_baseline") if b.data.get("project_id") == project_id
                      and _increment(b.data)
                      for c in (b.data.get("commit"), b.data.get("verified_commit")) if isinstance(c, str)})
    reached: dict[str, list[str]] = {}
    if not commits:
        problems.append("no delivered (verified baseline) commit")
    for c in commits:
        got = graph.requirements_for(project_id, Node("COMMIT", c, c), validated_only=True)
        reached[c] = sorted(f"{n.id}@{n.version}" for n in got)
        if got != want:
            problems.append(f"commit {c}: backward query reaches {reached[c]}, the approved requirement versions are "
                            f"{sorted(f'{n.id}@{n.version}' for n in want)}")
    verified = {lk["to"]["id"] for lk in graph.links(project_id, statuses=("VALIDATED",))
                if lk["edge"] == "verifies" and lk["from"]["type"] == "EVIDENCE" and lk["to"]["type"] == "CRITERION"
                and graph.status(lk) == "VALIDATED"}
    mandatory = {rid: d for rid, d in approved.items() if d.get("priority") == "MANDATORY"}
    for rid, d in sorted(mandatory.items()):
        missing = [c for c in d.get("criteria") or [] if c not in verified]
        if not d.get("criteria") or missing:
            problems.append(f"MANDATORY requirement {rid}: criteria without CURRENT PASS evidence {missing or 'all'}")
    return {"ok": not problems, "delivered": commits, "reached": reached, "approved": sorted(approved),
            "mandatory": sorted(mandatory), "problems": problems}


def project_audit(cp: Any, project_id: str, *, spans: Iterable[Any]) -> dict[str, Any]:
    """The four eval-suite clauses for one trial project on the composed plane `cp` (its state store, its trace graph:
    ControlPlane.trace_graph) and the collector's spans."""
    spans = list(spans)
    graph = cp.trace_graph(project_id)
    with cp.store.read() as u:
        view = ReadView(u)
        runs = _runs(view, project_id)
        out = {"project_id": project_id,
               "ledger": ledger_section(view, project_id, runs, profiles=getattr(cp, "model_profiles", None)),
               "trace": trace_section(spans, runs),
               "overhead": overhead_section(spans, runs),
               "thread": thread_section(view, project_id, graph)}
    out["ok"] = all(out[k]["ok"] for k in ("ledger", "trace", "overhead", "thread"))
    return out


def suite_audit(audits: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Over the suite's trial projects: each project's clauses, the suite's ledger totals (1%) and its overhead
    ratio (sum of control-plane time over the sum of run wall time, under 10%)."""
    audits = [thaw(a) for a in audits]
    problems = [f"{a['project_id']}: {k}: {p}" for a in audits for k in ("ledger", "trace", "overhead", "thread")
                for p in a[k]["problems"]]
    usage = sum(a["ledger"]["usage_usd"] for a in audits)
    ledger = sum(a["ledger"]["ledger_usd"] for a in audits)
    rel = abs(usage - ledger) / ledger if ledger else (0.0 if usage == 0 else 1.0)
    if rel > RECONCILE_TOLERANCE:
        problems.append(f"suite totals: usage {usage:.6f} vs ledger {ledger:.6f} USD ({rel:.2%})")
    wall = sum(a["overhead"]["wall_s"] for a in audits)
    cpt = sum(a["overhead"]["control_plane_s"] for a in audits)
    ratio = cpt / wall if wall else None
    if ratio is None or ratio >= OVERHEAD_LIMIT:
        problems.append(f"suite control-plane overhead {ratio} is not under {OVERHEAD_LIMIT:.0%}")
    if not audits:
        problems.append("no trial project in the suite")
    return {"ok": not problems, "projects": len(audits), "usage_usd": usage, "ledger_usd": ledger,
            "relative_diff": rel, "overhead_ratio": ratio,
            "runs": sum(a["trace"]["runs"] for a in audits), "problems": problems}


__all__ = ["RECORD", "project_audit", "suite_audit", "ledger_section", "trace_section", "overhead_section",
           "thread_section"]
