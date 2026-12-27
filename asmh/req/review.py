"""Automated specification review rounds, independent requirement-quality review and the stakeholder map
(S1.7.1, S1.17.7; FR-RQ-07, FR-RQ-13; LLD C06.1, C06.7; P14 §3.1-§3.2, §4.6; ISO/IEC/IEEE 29148).

* `review_rounds` is the automated reviewer pass before sign-off: deterministic checks for unambiguity,
  completeness, consistency and testability, with at most `max_rounds` (default 3) refinement rounds. A model-based
  refiner may be plugged in; the verdicts are always recomputed by these checks, never taken from the refiner.
* `apply_quality_review` applies the result of the independent REQUIREMENT_REVIEW verification job (C13.14): every
  requirement is judged on the eight 29148 characteristics and the set on completeness and consistency. Item verdicts
  come from the verification controller (SR-07 derives them from scores); the author of a requirement can never be
  its reviewer. Any FAIL or UNVERIFIABLE is a defect and blocks SPEC like a BLOCKING ambiguity.
* `stakeholder_map_problems` checks the discovery stakeholder map: each class CONSULTED, SIMULATED or NOT_APPLICABLE
  with a reason; a simulated persona never counts as consulted and its answers never count as a stakeholder
  statement.
"""
from __future__ import annotations

import hashlib
from typing import Any, Callable, Iterable, Mapping, Sequence

from asmh.core.api import ValidationError, named_in, new_id, record_digest, thaw
from asmh.req.linter import lint_criteria, vague_words

CHARACTERISTICS_29148 = ("necessary", "unambiguous", "complete", "singular", "feasible", "verifiable", "correct",
                         "conforming")
SET_CHARACTERISTICS = ("complete", "consistent")
STAKEHOLDER_CLASSES = ("end_user", "administrator", "support", "security", "operations", "compliance", "integrators")
MAP_STATUSES = ("CONSULTED", "SIMULATED", "NOT_APPLICABLE")
MAX_ROUNDS = 3

CriterionCheck = Callable[[Mapping[str, Any]], "str | None"]
Refiner = Callable[[list[dict[str, Any]], list[str]], list[dict[str, Any]]]


def _norm(s: str) -> str:
    return " ".join(str(s).lower().split())


def check_set(drafts: Sequence[Mapping[str, Any]], report: Mapping[str, Any] | None = None, *,
              criterion_check: CriterionCheck | None = None) -> dict[str, Any]:
    """One deterministic review pass over requirement drafts (proposal bodies or entity data) and the elicitation
    report. `criterion_check`: a further check of each criterion this plane deploys (phase 2: status_only_problem). Returns the K5 elicitation-report `review` verdicts with findings (without the round count)."""
    f = {"unambiguity": [], "completeness": [], "consistency": [], "testability": []}
    seen_titles: dict[str, str] = {}
    by_trigger: dict[tuple[str, str], tuple[str, str]] = {}
    for n, r in enumerate(drafts, 1):
        rid = r.get("id") or f"R{n}"
        crit = r.get("acceptance_criteria") or []
        for e in lint_criteria(crit):
            (f["unambiguity"] if "vague" in e else f["testability"]).append(f"{rid} {e}")
        for k, c in enumerate(crit, 1):
            if criterion_check is not None and (why := criterion_check(c)):
                f["testability"].append(f"{rid} AC{k}: {why}")
        stmt = _norm(r.get("statement", ""))
        vague = [w for w in vague_words(str(r.get("statement", "")), " ".join(str(v) for c in crit for v in c.values()))
                 if f" {w} " in f" {stmt} "]
        if vague and not any(ch.isdigit() for ch in stmt):
            f["unambiguity"].append(f"{rid} statement: vague term without a number: {', '.join(vague)}")
        if not crit:
            f["completeness"].append(f"{rid}: no acceptance criteria")
        if r.get("kind") == "NON_FUNCTIONAL" and not (r.get("quality_characteristic") and r.get("target")):
            f["completeness"].append(f"{rid}: NON_FUNCTIONAL without quality characteristic and target")
        t = _norm(r.get("title", ""))
        if t in seen_titles:
            f["consistency"].append(f"{rid}: same title as {seen_titles[t]}")
        seen_titles.setdefault(t, rid)
        for c in crit:
            key = (_norm(c.get("given", "")), _norm(c.get("when", "")))
            then = _norm(c.get("then", ""))
            if key in by_trigger and by_trigger[key][1] != then:
                f["consistency"].append(f"{rid}: same Given/When as {by_trigger[key][0]} with a different Then")
            by_trigger.setdefault(key, (rid, then))
    if report:
        for a in report.get("ambiguities") or []:
            if a["status"] == "OPEN" and a["severity"] in ("BLOCKING", "MAJOR"):
                f["unambiguity"].append(f"ambiguity {a['id']} ({a['severity']}) OPEN")
        for c in report.get("conflicts") or []:
            if c["status"] == "OPEN":
                f["consistency"].append(f"stakeholder conflict {c['id']} OPEN")
        for rd in report.get("rounds") or []:
            for q in rd["questions"]:
                if q["status"] == "UNANSWERED":
                    f["completeness"].append(f"question {q['id']} UNANSWERED")
    out = {k: ("FAIL" if v else "PASS") for k, v in f.items()}
    out["findings"] = [x for k in ("unambiguity", "completeness", "consistency", "testability") for x in f[k]]
    return out


def review_rounds(drafts: Sequence[Mapping[str, Any]], report: Mapping[str, Any] | None = None, *,
                  refine: Refiner | None = None, max_rounds: int = MAX_ROUNDS,
                  criterion_check: CriterionCheck | None = None) -> tuple[dict[str, Any], list[dict]]:
    """FR-RQ-07: review, refine, re-review, at most `max_rounds` refinements (default 3, configurable 0..3 per K5).
    Returns (review record for the elicitation report, final drafts). What still fails goes to the human with the
    findings; the review never claims PASS for a check it did not pass."""
    if not isinstance(max_rounds, int) or not 0 <= max_rounds <= MAX_ROUNDS:
        raise ValidationError(f"max_rounds must be 0..{MAX_ROUNDS}")
    cur = [thaw(d) for d in drafts]
    rounds = 0
    res = check_set(cur, report, criterion_check=criterion_check)
    while res["findings"] and refine is not None and rounds < max_rounds:
        cur = [thaw(d) for d in refine(cur, list(res["findings"]))]
        rounds += 1
        res = check_set(cur, report, criterion_check=criterion_check)
    return {"rounds": rounds, **res}, cur


# ----------------------------------------------------------------------------------------- independent 29148 review

def quality_items(requirement_ids: Iterable[str]) -> list[str]:
    """The rubric items the REQUIREMENT_REVIEW job must score: each requirement on each 29148 characteristic, and the
    set on completeness and consistency."""
    return [f"{r}:{c}" for r in sorted(requirement_ids) for c in CHARACTERISTICS_29148] + \
           [f"SET:{c}" for c in SET_CHARACTERISTICS]


def apply_quality_review(requirements: Mapping[str, Mapping[str, Any]], result: Mapping[str, Any]
                         ) -> dict[str, list[str]]:
    """Apply a REQUIREMENT_REVIEW result {job_id, assurance_type, reviewer, verdicts {item: verdict}} to the
    requirements (id -> entity data). Returns the defects per requirement id ("SET" for set-level ones). Refuses a
    result from the author of a reviewed requirement, from another job type, or with missing items (a missing item is
    never a pass)."""
    if result.get("assurance_type") != "REQUIREMENT_REVIEW":
        raise ValidationError("quality review must come from a REQUIREMENT_REVIEW verification job")
    reviewer = result.get("reviewer") or {}
    for rid, d in requirements.items():
        if named_in(reviewer.get("id"), [(d.get("created_by") or {}).get("id")]):
            raise ValidationError(f"the author of {rid} cannot review it (independent review, C06.7)")
    verdicts = result.get("verdicts") or {}
    expected = quality_items(requirements)
    missing = [i for i in expected if i not in verdicts]
    if missing:
        raise ValidationError(f"review result misses items {missing[:5]}")
    defects: dict[str, list[str]] = {}
    for item in expected:
        v = verdicts[item]
        if v not in ("PASS", "FAIL", "UNVERIFIABLE"):
            raise ValidationError(f"{item}: verdict {v!r}")
        if v != "PASS":
            owner, _, ch = item.partition(":")
            defects.setdefault(owner, []).append(f"{ch} {v}")
    return defects


# ----------------------------------------------------------------------------------------- stakeholder map

def stakeholder_map_problems(smap: Sequence[Mapping[str, Any]], report: Mapping[str, Any] | None = None) -> list[str]:
    """Entries {class, concerns[], status, reason?, stakeholder_ids[]}. Every class is listed; NOT_APPLICABLE and
    SIMULATED need a reason; CONSULTED needs at least one real stakeholder who answered a question in the elicitation
    rounds; a simulated persona's answers never back a STAKEHOLDER_STATEMENT assumption."""
    errs: list[str] = []
    by_class = {}
    for e in smap:
        c = e.get("class")
        if c not in STAKEHOLDER_CLASSES:
            errs.append(f"unknown stakeholder class {c!r}")
            continue
        if c in by_class:
            errs.append(f"class {c} listed twice")
        by_class[c] = e
        st = e.get("status")
        if st not in MAP_STATUSES:
            errs.append(f"{c}: status {st!r} not in {MAP_STATUSES}")
        if st in ("NOT_APPLICABLE", "SIMULATED") and not str(e.get("reason") or "").strip():
            errs.append(f"{c}: {st} needs a reason")
        if not e.get("concerns") and st != "NOT_APPLICABLE":
            errs.append(f"{c}: no concerns recorded")
    for c in STAKEHOLDER_CLASSES:
        if c not in by_class:
            errs.append(f"class {c} missing from the stakeholder map")
    simulated = {s for e in smap if e.get("status") == "SIMULATED" for s in e.get("stakeholder_ids") or []}
    answered = set()
    if report:
        answered = {q.get("answered_by") for rd in report.get("rounds") or [] for q in rd["questions"]
                    if q["status"] == "ANSWERED" and q.get("answered_by")}
        sim_sources = {s["source_id"] for s in report.get("sources") or [] if s.get("stakeholder") in simulated}
        for a in report.get("assumptions") or []:
            if a["basis"] == "STAKEHOLDER_STATEMENT" and {r["source_id"] for r in a.get("source_refs") or []} & sim_sources:
                errs.append(f"{a['id']}: a simulated persona's answer is not a stakeholder statement")
    for c, e in by_class.items():
        if e.get("status") == "CONSULTED":
            real = set(e.get("stakeholder_ids") or []) - simulated
            if report is None:
                # recorded at discovery (cp22 F-runtime-02), before any elicitation round: a CONSULTED class names at
                # least one real stakeholder; the elicitation answers are checked when a report is given
                if not real:
                    errs.append(f"{c}: CONSULTED but names no real stakeholder")
            elif not real & answered:
                errs.append(f"{c}: CONSULTED but no real stakeholder of the class answered in the elicitation rounds")
    return errs


_CLASS_WORDS = {"end_user": ("end user", "end-user", "user", "customer", "client"),
                "administrator": ("administrator", "admin"), "support": ("support", "helpdesk", "help desk"),
                "security": ("security",), "operations": ("operations", "operator", "ops", "sre"),
                "compliance": ("compliance", "legal", "audit", "regulator"),
                "integrators": ("integrator", "integration", "developer", "api consumer")}


def proposed_stakeholder_map(report: Mapping[str, Any], *, owner: str | None = None) -> list[dict]:
    """Checkpoint 23 pass 2 P2-RV-01: the stakeholder map PROPOSED to the owner from the project's discovery report
    (its ``stakeholders`` {id, role, interest}), one entry per C06.7 class: a class whose words appear in a
    stakeholder's role is CONSULTED with those stakeholders (their interests as concerns); the end user falls back to
    the project owner when no stakeholder names it; every other class is NOT_APPLICABLE with a reason the owner must
    check. It is only a proposal: nothing is recorded until the owner confirms it with their own key (they may edit
    the packet before signing); a proposal is never evidence."""
    rows = [s for s in (report or {}).get("stakeholders") or () if isinstance(s, Mapping) and s.get("id")]
    out = []
    for c in STAKEHOLDER_CLASSES:
        words = _CLASS_WORDS.get(c, (c,))
        hit = [s for s in rows if any(w in str(s.get("role") or "").lower() for w in words)]
        if not hit and c == "end_user" and owner:
            hit = [{"id": owner, "interest": "the product's primary user (the project owner)"}]
        if hit:
            out.append({"class": c, "status": "CONSULTED", "stakeholder_ids": sorted({str(s["id"]) for s in hit}),
                        "concerns": sorted({str(s.get("interest") or s.get("role") or "named in discovery")
                                            for s in hit})})
        else:
            out.append({"class": c, "status": "NOT_APPLICABLE", "stakeholder_ids": [], "concerns": [],
                        "reason": "proposed: no stakeholder of this class in the discovery report (the owner "
                                  "confirms or corrects this before signing)"})
    return out


def simulated_stakeholders(smap: Sequence[Mapping[str, Any]] | None) -> set[str]:
    """Ids the stakeholder map marks SIMULATED: a simulated persona never approves anything (C06.7)."""
    return {s for e in smap or () if isinstance(e, Mapping) and e.get("status") == "SIMULATED"
            for s in e.get("stakeholder_ids") or () if isinstance(s, str)}


def stakeholder_map_digest(smap: Sequence[Mapping[str, Any]]) -> str:
    return record_digest({"stakeholder_map": [thaw(e) for e in smap]})


# ----------------------------------------------------------------------------------------- human REQUIREMENT_REVIEW
# cp22 F-runtime-02 (owner decision 2026-12-18, Option B interim): the independent 29148 review is decided by a HUMAN
# through the existing approval machinery. The verdict record (`record:requirement_review`) is bound to the exact
# requirement-set digest; a REVIEW approval of subject ("requirement_review", id) is requested for it and granted by
# the same human. SPEC approval (A01 of a SPEC approval, Q02) needs a current, complete, all-PASS review.

QUALITY_RECORD = "requirement_review"          # record:requirement_review (the verdict record)
QUALITY_SUBJECT = "requirement_review"         # approval subject type of its REVIEW approval
MAP_RECORD = "stakeholder_map"                 # record:stakeholder_map, keyed by project id
VERDICTS = ("PASS", "FAIL", "UNVERIFIABLE")
# who may decide the human REQUIREMENT_REVIEW: an authenticated human of the trusted directory (checkpoint 23 B2) who
# holds the role its REVIEW approval is requested for, so the decider can also settle (grant/deny) that approval.
# Checkpoint 23 pass 2 P2-RV-02: ONE rule. The REVIEW ask is requested for REVIEW_DECIDER_ROLE (B's default for REVIEW,
# owner), and a decider without that role is refused at ingest BEFORE anything is recorded; before, a `reviewer`-role
# signer was recorded HUMAN but could never settle the owner-role ask (a dead end until the set changed)
REVIEW_DECIDER_ROLE = "owner"
REVIEWER_ROLES = frozenset({REVIEW_DECIDER_ROLE})
SET_STATES = ("DRAFT", "PROPOSED", "APPROVED")


def in_review_set(state: str, data: Mapping[str, Any]) -> bool:
    """A member of the project's requirement set: a current version (DRAFT, PROPOSED or APPROVED) that goes through
    SPEC approval (a derived child settled within its parent's scope by Q06 is not)."""
    return state in SET_STATES and not (data.get("derived_from") and not data.get("needs_spec_approval"))


def requirement_authors(data: Mapping[str, Any]) -> list[str]:
    """Every principal that wrote the requirement's content: the drafting task, the design task of a derived child
    and every task whose clarification is recorded."""
    d = thaw(data)
    out = {(d.get("created_by") or {}).get("id"), (d.get("derived_from") or {}).get("design_task")}
    out |= {c.get("by_task") for c in d.get("clarifications") or () if isinstance(c, Mapping)}
    return sorted(a for a in out if isinstance(a, str) and a)


def human_author(data: Mapping[str, Any]) -> str | None:
    """The owner who wrote this next version of an approved requirement (CR-0083)."""
    by = data.get("created_by") or {}
    return str(by.get("id")) if data.get("supersedes") and by.get("kind") == "human" else None


def authors_under_review(members: Iterable[tuple[str, Mapping[str, Any]]]) -> list[str]:
    """Who wrote what the review of this set decides about: its members that nobody approved yet. An APPROVED one was reviewed and
    approved by another person than its author; it bars nobody from reviewing the next change (V-ZA-01)."""
    return sorted({a for state, d in members if state != "APPROVED" for a in requirement_authors(d)})


def barred(rec: Mapping[str, Any]) -> set[str]:
    """Who may not decide the recorded review: fixed when it was opened. A record from before that names the authors of the whole set."""
    if isinstance(rec.get("independent_of"), (list, tuple)):
        return set(rec["independent_of"])
    return {a for e in rec.get("set") or () for a in e.get("authors") or ()}


def set_entries(members: Iterable[tuple[str, Mapping[str, Any]]], binding: Callable[[Mapping[str, Any]], str],
                assumptions: Callable[[Mapping[str, Any]], list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """The reviewed set: (id, version, spec_binding, authors, the assumption records it cites) of each member, by id."""
    return [{"id": d["id"], "version": d["version"], "spec_binding": binding(d), "authors": requirement_authors(d),
             "assumptions": assumptions(d)}
            for _, d in sorted(((s, thaw(d)) for s, d in members), key=lambda x: x[1]["id"])]


def set_digest(entries: Sequence[Mapping[str, Any]], map_digest: str | None, proposals: Sequence[Mapping[str, Any]] = ()) -> str:
    """``proposals``: the withdrawals proposed for members as they are now (asmh/req/withdrawal.py), so a decision answers them."""
    from asmh.req.withdrawal import bound
    more = {"withdrawal_proposals": bound(proposals)} if proposals else {}
    return record_digest({"requirements": [thaw(e) for e in entries], "stakeholder_map": map_digest, **more})


def verdict_of(v: Any) -> Any:
    """The verdict of one item entry {verdict, evidence} (cp23: item-level evidence is part of every verdict)."""
    return v.get("verdict") if isinstance(v, Mapping) else None


def verdict_problems(items: Sequence[str], verdicts: Mapping[str, Any]) -> list[str]:
    """Missing or unknown verdicts (a missing item is never a pass), verdicts without evidence, and items the reviewer
    did not expect. Each item's entry is {"verdict": PASS|FAIL|UNVERIFIABLE, "evidence": what the reviewer checked};
    a bare verdict without evidence is refused (checkpoint 23 B2: item-level PASS/FAIL/evidence)."""
    errs = [f"no verdict for {i}" for i in items if i not in verdicts]
    errs += [f"{i}: verdict {verdict_of(verdicts[i])!r} not in {VERDICTS}" for i in items
             if i in verdicts and verdict_of(verdicts[i]) not in VERDICTS]
    errs += [f"{i}: no evidence for the verdict" for i in items if i in verdicts
             and verdict_of(verdicts[i]) in VERDICTS
             and not (isinstance(verdicts[i].get("evidence"), str) and verdicts[i]["evidence"].strip())]
    errs += [f"{i}: not an item of this set" for i in verdicts if i not in items]
    return errs


def verdict_defects(items: Sequence[str], verdicts: Mapping[str, Any]) -> dict[str, list[str]]:
    """FAIL and UNVERIFIABLE (and anything missing or unknown) per requirement id ("SET" for the set level)."""
    out: dict[str, list[str]] = {}
    for item in items:
        v = verdict_of(verdicts.get(item))
        if v != "PASS":
            owner, _, ch = item.partition(":")
            out.setdefault(owner, []).append(f"{ch} {v if v in VERDICTS else 'MISSING'}")
    return out


def review_id(project_id: str, digest: str) -> str:
    """The id of the REQUIREMENT_REVIEW of one project's set at one set digest: deterministic, so the review is opened
    once per set (a retried trigger or a second process finds it)."""
    h = hashlib.sha256(f"requirement-review\0{project_id}\0{digest}".encode()).digest()
    return new_id("art", ms=int.from_bytes(h[10:16], "big"), rand=h[:10])


def review_binding(record: Mapping[str, Any]) -> str:
    """What the REVIEW approval of a requirement review binds: the review, its project, the exact set digest and the
    complete checklist (items). Stable from opening to decision; any change of the set makes a new review."""
    r = thaw(record)
    return record_digest({"review": "REQUIREMENT_REVIEW", "project_id": r.get("project_id"),
                          "set_digest": r.get("set_digest"), "items": list(r.get("items") or ())})
