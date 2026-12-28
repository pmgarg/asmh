"""Architecture decisions that rest on level 2 or 3 research (S5.1.3; LLD C09.10 to C09.12; FR-RS-03, FR-RS-10; SR-04, SR-13).

SR-04 itself (two options, a choice among them, claims the check supported, the risk of an open limitation) is the design stage's rule for every
ADR. This module adds what a level 2 or 3 research asks of the ADR that cites it:

* it compares: every option rests on claims, and every pro and con names the claim (`CLM-<n>`) it rests on;
* it cites the plan and the claim ledger, and no claim it cites says something else since the version it cites;
* without a SUFFICIENT outcome it says what stays open;
* the final report, when there is one, passed its audit;
* level 3: an expert's REVIEW of exactly this research, a frozen paper contract, and a reproduction within the approved tolerances.
"""
from __future__ import annotations

import re
from typing import Any, Mapping

_CLAIM = re.compile(r"\bCLM-\d{1,9}\b")


def draft_problems(adr: Mapping, *, plan: tuple[str, int], ledger: tuple[str, int], claims: Mapping[str, int], draft: bool = True) -> list[str]:
    """What only the author can mend: told in the run that drafts it. `plan`, `ledger`: (artifact id, current version) of the research it cites;
    `claims`: claim id -> the ledger version since which it says what it says now. A new draft cites the current versions."""
    refs = {str(r.get("id")): int(r.get("version") or 0) for r in adr.get("evidence_refs") or ()}
    named = {(str(r.get("id")), r.get("version")) for r in adr.get("evidence_refs") or ()}
    E = [f"C09.11: `evidence_refs` names {i} in more than one version: say which one the decision rests on" for i in refs if sum(i == n for n, _ in named) > 1]
    for what, (rid, version) in (("research plan", plan), ("claim ledger", ledger)):
        if rid not in refs or not 1 <= refs[rid] <= version or draft and refs[rid] != version:
            E.append(f"C09.11: `evidence_refs` must name the {what} {rid} at its current version {version}"
                     + (f", not {refs[rid]}" if rid in refs else ""))
    for o in adr.get("options") or ():
        name, mine = o.get("name"), set(o.get("evidence_claims") or ())
        if not mine:
            E.append(f"C09.11: option {name!r} cites no claim in `evidence_claims`: a comparison needs evidence for every option")
        if unknown := sorted(mine - set(claims)):
            E.append(f"C09.11: option {name!r} cites {', '.join(unknown)}, which the claim ledger {ledger[0]} does not have")
        if moved := sorted(i for i in mine & set(claims) if claims[i] > refs.get(ledger[0], 0)):
            E.append(f"C09.11: {', '.join(moved)} says something else since version {refs.get(ledger[0])} of the claim ledger: read it again")
        said = [*(("pro", x) for x in o.get("pros") or ()), *(("con", x) for x in o.get("cons") or ())]
        if not said:
            E.append(f"C09.11: option {name!r} has neither a pro nor a con")
        for kind, text in said:
            if not set(_CLAIM.findall(str(text)[:4000])) & mine:
                E.append(f"C09.11: a {kind} of option {name!r} names no claim of its `evidence_claims`: write the claim it rests on beside it, "
                         f"for example \"... (CLM-1)\": {str(text)[:80]!r}")
    return E


def waits_for(*, level: int, open_work: str | None, expert: str | None, reproduction: Mapping[str, Any] | None) -> list[str]:
    """What the decision still waits for from others: the ADR itself is not wrong for it, so nobody refuses it. `expert`: the GRANTED REVIEW of this
    plan with what it found. `reproduction`: {contract, frozen, problems} (None: nothing says so)."""
    if open_work:
        return [f"FR-RS-03: the research this ADR cites still works: {open_work}"]
    E = []
    if level >= 3 and expert is None:
        E.append("FR-RS-03: a level 3 decision needs a GRANTED REVIEW by an expert of this research plan and what it found")
    if level >= 3 and reproduction is None:
        E.append("FR-RS-03: no reproduction of the paper is on record for this research: a level 3 decision needs a frozen paper contract and a result "
                 "within its approved tolerances")
    elif level >= 3 and (not reproduction.get("contract") or reproduction.get("frozen") is not True):
        E.append("C09.12: the paper contract of this research is not frozen")
    return E


def decision_problems(adr: Mapping, *, level: int, outcome: str, report: bool | None, reproduction: Mapping[str, Any] | None) -> list[str]:
    """What is wrong with the decision now that its research has ended. `report`: the audit of the last report passed (None: there is no report)."""
    E, limits = [], [x for x in adr.get("unresolved_limitations") or () if str(x).strip()]
    if outcome == "SOURCE_UNAVAILABLE":
        E.append("C09.10: a source the research needs cannot be read: nothing can be decided on it")
    if outcome != "SUFFICIENT" and not limits and not (level == 3 and outcome == "EXPERT_REVIEW_REQUIRED"):
        E.append(f"C09.11: the research ended {outcome}: `unresolved_limitations` must say what stays open")
    if report is False or report is None and outcome == "SUFFICIENT":
        E.append("SR-13: the last research report has not passed its audit: a material statement of it matches no supported claim")
    return E + [f"FR-RS-03: {p}" for p in (reproduction or {}).get("problems") or () if level >= 3]


__all__ = ["decision_problems", "draft_problems", "waits_for"]
