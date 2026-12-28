"""Whether a level 2 or 3 research goes on, and with what (C09.3 loop, C09.6, C09.10): one run is one round of Alg. 2.

A run ends before the independent check has read its claims, so what depends on them needs another run. The scheduler opens it as a task of its own
(`research_round_of` = the research task) when `next_round` gives one; everything the round hands in belongs to the research task.

  SEARCH     subtasks are ready whose dependencies have accepted evidence
  REPLAN     nothing is ready, and something is still unanswered, contested without a resolution, not searched against, or outdated
  SYNTHESIS  every unknown is answered, and the report that says so is missing or did not pass its audit

A round that changed nothing that counts (`state`) is the last; there are never more rounds than t_max, and none after a failed run.
"""
from __future__ import annotations

import json
from typing import Any, Mapping, Sequence

from asmh.research.deep import control, discovery, frontier
from asmh.research.semantics import digest

ROUND_OF = "research_round_of"            # task data of a round: the research task it goes on with
SEARCH, REPLAN, SYNTHESIS = "SEARCH", "REPLAN", "SYNTHESIS"
PURPOSE = {
    SEARCH: "Do the subtasks that are ready now: {subtasks}.",
    REPLAN: "No subtask is ready and the research is not finished: change the plan (a new entry of `replans`), then do what it adds.",
    SYNTHESIS: "Every unknown is answered: write the report (`research_report.submit`) from the checked claims, then set the SYNTHESIS subtask to SUCCEEDED."}
RULES = (
    "How this research is run (the controller refuses anything else and says why):\n"
    "- The first `research_plan.update` has `scope` (source_classes, an explicit time_window such as \"2020 to 2026\", exclusions) and 4 to 6 persistent "
    "rubric items. Question, scope, limits and the persistent rubric then stay as they are.\n"
    "- Before a subtask starts, `reflections` holds an ACCEPTED (or REVISED_ACCEPTED) outcome for it. Then commit it as RUNNING, with an entry in "
    "`executions`; only then read pages for it. Commit SUCCEEDED or FAILED when it ended, together with a new `ephemeral_rubric`: 2 to 4 gaps in the order "
    "COVERAGE_GAP, DEPTH_IMBALANCE, CONFLICT_TO_RESOLVE, or one item with gap_type NONE when nothing more is to be looked for. At most 3 run at once.\n"
    "- `reflections`, `executions` and `replans` only grow. A subtask that has run stays as it is.\n"
    "- Every other change of the plan is an operation (ADD, PRUNE, REWIRE, MODIFY) of a new `replans` entry that cites one of the triggers that hold.\n"
    "- For every DECISIVE claim run a VERIFY_CLAIM subtask that names the claim in `evidence_ids` (hand in the claim first) and looks, on other pages, for what "
    "contradicts it. Record what you find under `contradicting`. No subtask depends on a VERIFY_CLAIM one.\n"
    "- `research_evidence.add` in a later run: hand in what is new or changed. Claims that were checked stay, with their sources. A source id keeps its page.\n"
    "- An experiment measures every option by the same metrics.")


def state(plan: Mapping, ledger: Mapping | None, spikes: Mapping[str, str], audit: Any) -> str:
    """What a round can move: the subtasks, the claims and their status, the experiments, the audit."""
    return digest({"subtasks": sorted([s["id"], s["status"]] for s in plan["subtasks"]), "spikes": dict(sorted(spikes.items())), "audit": audit,
                   "claims": sorted([c["id"], str(c.get("status")), discovery.statement_digest(c), str(c.get("resolution") or "")]
                                    for c in (ledger or {}).get("claims") or ()),
                   "gaps": sorted(str(i.get("gap_type")) for i in plan.get("ephemeral_rubric") or ())})


def purpose(plan: Mapping, ledger: Mapping | None, deep: Mapping, *, ready: Sequence[str], unanswered: Sequence[str], must: Sequence[str],
            audited: bool) -> tuple[str, list[str]] | None:
    """(what the next round is for, its subtasks); None: the research has ended."""
    if control.cycles_spent(plan, deep):
        return None
    if work := frontier.open_reading(plan, ready):
        return SEARCH, work
    claims = (ledger or {}).get("claims") or ()
    contested = [c["id"] for c in claims if c.get("materiality") == "DECISIVE" and c.get("status") in ("CONTESTED", "CONTRADICTED")
                 and not str(c.get("resolution") or "").strip()]
    gaps = [i["id"] for i in plan.get("ephemeral_rubric") or () if i.get("gap_type") != "NONE"]
    if unanswered or must or contested or gaps or any(s["status"] in ("PENDING", "RUNNING") and s["type"] != "SYNTHESIS" for s in plan["subtasks"]):
        return None if control.replans_spent(plan, ledger, deep) else (REPLAN, [])
    return None if audited else (SYNTHESIS, [s["id"] for s in plan["subtasks"] if s["type"] == "SYNTHESIS"])


def text(plan: Mapping | None, *, what: str | None, subtasks: Sequence[str], must: Sequence[str], unanswered: Sequence[str], holds: Mapping[str, list[str]],
         deep: Mapping) -> str:
    """The controller's words to a run of this research."""
    if plan is None:
        return RULES
    left = max(0, frontier.limit(plan, "t_max", frontier.T_MAX) - int(deep.get("cycles") or 0))
    out = [RULES, "", "Where this research stands:"]
    if what:
        out.append("- " + PURPOSE[what].format(subtasks=", ".join(subtasks)))
    out += [f"- Not answered yet by a supported decisive claim: {', '.join(unanswered)}."] if unanswered else []
    out += [f"- Still needed: {m}." for m in must]
    out.append(f"- Triggers that hold now: {'; '.join(f'{k} ({', '.join(v)})' for k, v in holds.items()) or 'none, so the plan stays'}.")
    return "\n".join([*out, f"- Cycles left: {left}."])


def leads(sources: Sequence[Mapping], *, superseded: Mapping[str, str], cited: Mapping[str, Mapping[str, list[str]]], said: Mapping[str, list[dict]],
          unfiled: Sequence[str]) -> str:
    """What the pages read so far point to (data: the words and addresses are the web's)."""
    urls = {s["source_id"]: (s.get("identity") or {}).get("url") for s in sources}
    rows = {**({"superseded_sources": {i: {"page": urls.get(i), "why": w} for i, w in superseded.items()}} if superseded else {}),
            **({"pages_read_against_a_claim_that_no_source_names": list(unfiled)} if unfiled else {}),
            **({"a_page_says_of_itself_or_another": dict(said)} if said else {}),
            **({"citations": {i: {"page": urls.get(i), **c} for i, c in cited.items()}} if cited else {})}
    return json.dumps(rows, indent=1, ensure_ascii=False) if rows else ""


__all__ = ["REPLAN", "ROUND_OF", "RULES", "SEARCH", "SYNTHESIS", "leads", "purpose", "state", "text"]
