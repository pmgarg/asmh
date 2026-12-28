"""What the controller keeps of a level 2 or 3 research beside the plan (C09.3, C09.7, C09.8, C09.13), and the judgement of one update.

`research_control.deep`, written only by the controller:
  accepted  subtask -> the action its last reflection outcome accepted (`frontier.accepted_now`)
  cycles    how many committed versions started work (Alg. 2, t <= T_max)
  dry       replans in a row without a new SUPPORTED claim (`plan.dry_replans`)
  searches  VERIFY_CLAIM subtask -> {claims: {claim id: its statement when the search began}, first: reads of this research before it, urls}
  said      claim id -> the version of the ledger since which it says what it says now (S5.1.3: an ADR cites a version)
  expert    who sent the research to an expert, and why (S5.3.6)
  stopped   {outcome, reason}: how the research ended (C09.10)
"""
from __future__ import annotations

from typing import Any, Iterable, Mapping, Sequence

from asmh.research.deep import discovery, frontier, plan as P, rubrics
from asmh.research.semantics import SUBTASK_TYPES

WORK = tuple(t for t in SUBTASK_TYPES if t != "SYNTHESIS")


def empty() -> dict[str, Any]:
    return {"accepted": {}, "cycles": 0, "dry": {"supported": 0, "at": 0}, "searches": {}}


def cycles_spent(plan: Mapping, deep: Mapping) -> bool:
    return int(deep.get("cycles") or 0) >= frontier.limit(plan, "t_max", frontier.T_MAX)


def replans_spent(plan: Mapping, ledger: Mapping | None, deep: Mapping) -> bool:
    dry = P.dry_replans(plan, ledger, deep.get("dry") or {})
    return len(plan.get("replans") or ()) - dry["at"] >= P.MAX_DRY_REPLANS


def off_topic(plan: Mapping, ledger: Mapping | None, accepted: Iterable[str], failed_spikes: Iterable[str] = ()) -> list[str]:
    """Subtasks that ended, whose claims are all checked, and that no SUPPORTED claim answers (or whose experiment was not repeatable)."""
    accepted, claims = set(accepted), (ledger or {}).get("claims") or ()
    out = []
    for s in plan["subtasks"]:
        if s["status"] != "SUCCEEDED" or s["id"] in accepted or s["type"] in ("INTEGRATE", "SYNTHESIS", "VERIFY_CLAIM"):
            continue
        mine = [c for c in claims if s["id"] in (c.get("subtask_ids") or ())]
        if s["id"] in failed_spikes or s["type"] != "SPIKE" and mine and all(c.get("status") != "PROPOSED" for c in mine):
            out.append(s["id"])
    return out


def judge_update(prior: Mapping | None, plan: dict, deep: Mapping, *, ledger: Mapping | None, accepted: Iterable[str], failed_spikes: Iterable[str],
                 requirement_changed: Iterable[str], reads: Sequence[str]) -> tuple[list[str], dict[str, Any]]:
    """(problems, the record after this version). `accepted`: the subtasks with accepted evidence; `reads`: every address this research fetched, in
    the order of the broker's log. `executed` of a subtask is derived here from its status."""
    before, deep = prior or {}, {**empty(), **deep}
    E = P.structure_problems(plan) + rubrics.rubric_problems(prior, plan) + frontier.reflection_problems(before, plan)
    now = frontier.accepted_now(before, plan, deep["accepted"])
    E += frontier.progress_problems(before, plan, now)
    dry = P.dry_replans(prior, ledger, deep["dry"]) if prior else deep["dry"]
    if prior is None:
        if plan.get("replans"):
            E.append("C09.8: the first version has no `replans`: there is nothing it changes")
    else:
        E += P.frozen_problems(prior, plan)
        E += P.replan_problems(prior, plan, P.triggers(prior, plan, ledger, off_topic=off_topic(prior, ledger, accepted, failed_spikes),
                                                       requirement_changed=requirement_changed))
        if len(plan.get("replans") or ()) > max(len(prior.get("replans") or ()), dry["at"] + P.MAX_DRY_REPLANS):
            E.append(f"C09.8: {P.MAX_DRY_REPLANS} replans in a row brought no new SUPPORTED claim: the research ends with what it has; record that the "
                     "evidence is insufficient")
    begun = frontier.started(before, plan)
    cycle = any(s["type"] in WORK for s in begun)
    if cycle and prior is not None and cycles_spent(prior, deep):
        E.append(f"C09.3: this research has had its {frontier.limit(prior, 't_max', frontier.T_MAX)} cycles (t_max): only the synthesis of what it has "
                 "may still run")
    searches = {k: dict(v) for k, v in deep["searches"].items()}
    was = {s["id"]: s["status"] for s in before.get("subtasks") or ()}
    claims = {c["id"]: c for c in (ledger or {}).get("claims") or ()}
    for s in plan["subtasks"]:
        s["executed"] = s["status"] in P.RAN
        if s["type"] != "VERIFY_CLAIM":
            continue
        if was.get(s["id"], "PENDING") == "PENDING" and s["status"] == "RUNNING":
            named = [i for i in dict.fromkeys(s.get("evidence_ids") or ()) if i in claims]
            if not named:
                E.append(f"C09.6: {s['id']} is a VERIFY_CLAIM and names in `evidence_ids` no claim of the ledger: hand in the claim first "
                         "(research_evidence.add), then search for what contradicts it")
            searches[s["id"]] = {"claims": {i: discovery.statement_digest(claims[i]) for i in named}, "first": len(reads), "urls": []}
        elif was.get(s["id"]) == "RUNNING" and s["status"] in frontier.DONE and s["id"] in searches:
            searches[s["id"]]["urls"] = sorted(set(reads[searches[s["id"]]["first"]:]))
    return E, {**deep, "accepted": now, "cycles": deep["cycles"] + cycle, "dry": dry, "searches": searches}


__all__ = ["cycles_spent", "empty", "judge_update", "off_topic", "replans_spent"]
