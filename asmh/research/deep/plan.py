"""Replanning (S5.2.1; LLD C09.2, C09.8; FR-RS-05; P19 App A.1). The structural rules are `semantics.plan_check`; here is what changes
between two versions.

A plan is stable by default. Every difference between the committed plan and the next one is an operation (ADD, PRUNE, REWIRE, MODIFY) of a
new `replans` entry, every operation of the entry is a difference, and the entry cites one of the six triggers of C09.8 that holds NOW by
what the controller holds (statuses, the checked ledger, the requirement versions); an agent's word alone holds for the two gaps that only
its rubric can name. The nodes that have run are untouched.
"""
from __future__ import annotations

from typing import Any, Iterable, Mapping

TRIGGERS = ("TASK_FAILED_OR_OFF_TOPIC", "SECTION_UNCOVERED", "INSUFFICIENT_DEPTH", "CONFLICTING_EVIDENCE", "NEW_HIGH_VALUE_GAP",
            "REQUIREMENT_CHANGED")
MAX_DRY_REPLANS = 5                    # TBC (C09.8): replans in a row without a new SUPPORTED claim
RAN = ("RUNNING", "SUCCEEDED", "FAILED")


def structure_problems(plan: Mapping) -> list[str]:
    """What a phase 5 plan has beyond `plan_check`: its scope, an explicit window, the synthesis at the last stage, and no step that can never run."""
    E, scope, subs = [], plan.get("scope"), plan["subtasks"]
    if not scope or not scope.get("source_classes") or not str(scope.get("time_window") or "").strip():
        E.append("C09.2: `scope` with its source_classes and an explicit time_window is needed: actions and pages are checked against it")
    deepest = max(s["depth"] for s in subs)
    E += [f"C09.2: {s['id']} is the SYNTHESIS and must be at the greatest depth {deepest} (rule 3)" for s in subs
          if s["type"] == "SYNTHESIS" and s["depth"] != deepest]
    against = {s["id"] for s in subs if s["type"] == "VERIFY_CLAIM" and s["status"] != "PRUNED"}
    E += [f"C09.14: {s['id']} depends on {', '.join(d)}, a VERIFY_CLAIM: a search that finds nothing against a claim leaves no evidence of its own, so {s['id']} "
          "could never run (SR-09). Let it depend on the subtasks whose claims it uses" for s in subs
          if s["status"] != "PRUNED" and (d := sorted(against & set(s.get("depends_on") or ())))]
    return E


def frozen_problems(prior: Mapping, plan: Mapping) -> list[str]:
    """What the agent may not widen for itself after the first version."""
    E = [f"C09.2: `{k}` was committed with the first version and stays" for k in ("question", "scope", "limits") if plan.get(k) != prior.get(k)]
    return E + ([f"C09.1: level {plan['level']} lowers the committed level {prior['level']}"] if plan["level"] < prior["level"] else [])


def operations(prior: Mapping, plan: Mapping) -> set[tuple[str, str]]:
    """The differences between two versions, as operations."""
    was, out = {s["id"]: s for s in prior["subtasks"]}, set()
    for s in plan["subtasks"]:
        i, o = s["id"], was.get(s["id"])
        if o is None:
            out.add(("ADD", i))
            continue
        if s["status"] == "PRUNED" and o["status"] != "PRUNED":
            out.add(("PRUNE", i))
        if set(s["depends_on"]) != set(o["depends_on"]):
            out.add(("REWIRE", i))
        if any(s.get(k) != o.get(k) for k in ("question", "type", "addresses", "depth")) \
                or o["status"] == "PENDING" and (s.get("queries") or []) != (o.get("queries") or []):       # a reformulated query (C09.15 H16)
            out.add(("MODIFY", i))
    return out


def triggers(prior: Mapping, plan: Mapping, ledger: Mapping | None, *, off_topic: Iterable[str] = (), requirement_changed: Iterable[str] = ()) -> dict[str, list[str]]:
    """The triggers that hold for `plan` after `prior`, each with what it is about. `off_topic`: subtasks whose checked claims answer something else;
    `requirement_changed`: requirements of the task with a newer version (both the controller's)."""
    subs = plan["subtasks"]
    ran = {a for s in prior["subtasks"] if s["status"] in RAN for a in s["addresses"]}
    eph = [i for i in plan.get("ephemeral_rubric") or () if i.get("gap_type") not in (None, "NONE")]
    mapped = {a for s in subs for a in s["addresses"]}
    found = {
        "TASK_FAILED_OR_OFF_TOPIC": [s["id"] for s in subs if s["status"] == "FAILED"] + sorted(off_topic),
        "SECTION_UNCOVERED": [u for u in (*plan["unknowns"], *(i["id"] for i in plan["persistent_rubric"])) if u not in ran],
        "INSUFFICIENT_DEPTH": [i["id"] for i in eph if i["gap_type"] == "DEPTH_IMBALANCE"],
        "CONFLICTING_EVIDENCE": [c["id"] for c in (ledger or {}).get("claims") or () if c.get("status") in ("CONTESTED", "CONTRADICTED")
                                 and not str(c.get("resolution") or "").strip()],
        "NEW_HIGH_VALUE_GAP": [i["id"] for i in eph if i["gap_type"] == "COVERAGE_GAP" and i["id"] not in mapped],
        "REQUIREMENT_CHANGED": sorted(requirement_changed)}
    return {k: v for k, v in found.items() if v}


def replan_problems(prior: Mapping, plan: Mapping, holds: Mapping[str, list[str]]) -> list[str]:
    old = list(prior.get("replans") or ())
    if list(plan.get("replans") or ())[:len(old)] != old:
        return [f"C09.8: `replans` is a log: the {len(old)} entries committed before must stay as they are, in front of the new ones"]
    E, new, real = [], (plan.get("replans") or ())[len(old):], operations(prior, plan)
    was, nodes = {s["id"]: s for s in prior["subtasks"]}, {s["id"]: s for s in plan["subtasks"]}
    said = {(o["op"], o["subtask"]) for r in new for o in r["ops"]}
    if missing := sorted(real - said):
        E.append("C09.8: the plan changed without a replan that says so: " + ", ".join(f"{o} {i}" for o, i in missing)
                 + (f"; triggers that hold now: {_told(holds)}" if not new else ""))
    E += [f"C09.8: a replan names {o} {i}, but nothing of the kind changed" for o, i in sorted(said - real)]
    E += [f"C09.8: {o} {i}: it has run ({was[i]['status']}) and stays as it is; add another subtask" for o, i in sorted(real)
          if i in was and was[i]["status"] in RAN]
    for r in new:
        t, ops = r["trigger"], r["ops"]
        if t not in holds:
            E.append(f"C09.8: trigger {t} does not hold; those that do: {_told(holds)}")
        elif t == "SECTION_UNCOVERED" and not any(set(nodes[o["subtask"]]["addresses"]) & set(holds[t]) for o in ops
                                                  if o["op"] in ("ADD", "MODIFY") and o["subtask"] in nodes):
            E.append(f"C09.8: trigger {t}: no added or modified subtask addresses what is uncovered ({', '.join(holds[t])})")
        if not ops or not str(r["rationale"]).strip():
            E.append("C09.8: a replan records its operations and its rationale")
    return E


def _told(holds: Mapping[str, list[str]]) -> str:
    return "; ".join(f"{k} ({', '.join(v[:5])})" for k, v in holds.items()) or "none, so the plan stays"


def supported(ledger: Mapping | None) -> int:
    return sum(c.get("status") == "SUPPORTED" for c in (ledger or {}).get("claims") or ())


def dry_replans(plan: Mapping, ledger: Mapping | None, record: Mapping[str, Any]) -> dict[str, int]:
    """The controller's count: {supported: the most SUPPORTED claims so far, at: replans at that moment}."""
    n, k = supported(ledger), len(plan.get("replans") or ())
    return {"supported": n, "at": k} if n > int(record.get("supported") or 0) else {"supported": int(record.get("supported") or 0),
                                                                                    "at": int(record.get("at") or 0)}


__all__ = ["MAX_DRY_REPLANS", "TRIGGERS", "dry_replans", "frozen_problems", "operations", "replan_problems", "structure_problems", "supported", "triggers"]
