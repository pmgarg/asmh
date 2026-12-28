"""C07 product discovery, full component checks (S3.2.1; FR-RQ-05; LLD C07.1 to C07.4, C06.5). Called at submission by
`asmh.discovery.intake.review_report`.

Phase 1 delivers the minimal discovery path (workstream C: `asmh.req` intake `discovery_problems` /
`discovery_submission`, ReqService.submit_discovery: K5 validity, persona/journey/seed references, the brownfield
baseline, the cited accepted request; the DISCOVERY approval at P02 binds the report digest). Drafting the report is
the DISCOVERY task's agent work in the runtime (C11), read-only and without side effects (AUTH-1). This module is the
control plane's deterministic part of the full component, added on top of C's checks, never instead of them:

* `full_problems`: the C07.2 structure rules C's minimal path does not check (unique ids, MVP within scope, scope
  in/out disjoint, every journey and metric reached by a requirement seed, RISKY/UNKNOWN feasibility carrying research
  seeds, assumption sanity: a CONFIRMED or REJECTED assumption needs a human validator; agent inference cannot be
  CONFIRMED by its author).
* `conflicts` (C07.4): contradictions found in the report itself, listed for the owner.
* `approval_summary` (C07.4): what the DISCOVERY approval must show: UNVALIDATED assumptions (HIGH risk first), open
  questions, conflicts, research seeds.
* `effective` (FR-RQ-05): discovery outputs take effect only once a GRANTED DISCOVERY approval by a human binds this
  exact report digest; anything else (pending, denied, stale, other digest, agent approver) is PROPOSED.
* `revision` (C07.3): a changed request after approval creates a new report version citing the new request, and says
  whether the project must go through P06 (requirements were already approved).

Record shapes are the frozen K5 schemas named below; this module defines no new record type.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Any, Iterable, Mapping, Sequence

from asmh.core.interfaces import ValidationError, record_digest
from asmh.policy.api import binds_digest
from asmh.schemas import overlays

STORY = "S3.2.1"
REPORT_SCHEMA = "artifacts/discovery-report.schema.json"          # K5 DiscoveryReport (TYPED_RECORD)
SUBMIT_SCHEMA = "proposals/discovery-report-submit.schema.json"   # proposal discovery_report.submit
PLAN_FIELD = "product_validation_plan"
APPROVAL_KIND = "DISCOVERY"                                        # K2 approval kind required at P02

# C07.2 steps, in order. Step 11 is the only write, and it is a proposal (never a direct state write).
STEPS = ("stakeholders", "problem", "users", "journeys", "scope", "metrics", "feasibility", "brownfield",
         "assumptions", "seeds", "submit")


class Feasibility(str, Enum):
    """discovery-report feasibility.technical. RISKY and UNKNOWN become research seeds for the depth selector (C09.1)."""
    FEASIBLE = "FEASIBLE"
    RISKY = "RISKY"
    INFEASIBLE = "INFEASIBLE"
    UNKNOWN = "UNKNOWN"


class StakeholderMark(str, Enum):
    """C06.7 stakeholder-map mark per stakeholder class. A SIMULATED persona never satisfies CONSULTED.
    Not in the draft.6 discovery-report schema (CR-P3-1)."""
    CONSULTED = "CONSULTED"
    SIMULATED = "SIMULATED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


STAKEHOLDER_CLASSES = ("end user", "administrator", "support", "security", "operations", "compliance", "integrators")
_RISK_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}


def schema_issues(base: str, report: Mapping[str, Any], document: Mapping[str, Any]) -> list[str]:
    """What the schema refuses in `document` (the report, or the proposal carrying it). A report that declares a product validation
    plan is read against the CR-0121 overlay once that is approved and deployed; until then the frozen schema refuses the field."""
    schemas = overlays.k5_with_overlays()
    planned = base.replace(".schema.json", ".cr-0121.schema.json")
    return [str(i) for i in schemas.issues(planned if PLAN_FIELD in report and planned in schemas.keys() else base, document)]


def takes_plans() -> bool:
    """The text that gives the report its validation plan (CR-0121) is approved and deployed: from then on a report without one is refused."""
    return REPORT_SCHEMA.replace(".schema.json", ".cr-0121.schema.json") in overlays.k5_with_overlays().keys()


def _valid(report: Mapping[str, Any]) -> dict[str, Any]:
    issues = schema_issues(REPORT_SCHEMA, report, report)
    if issues:
        raise ValidationError(f"discovery report invalid: {issues[:3]}")
    return dict(report)


def _same(text: str) -> str:
    """Scope items are the author's words: another case or spacing is the same item."""
    return " ".join(text.split()).casefold()


def _dups(values: Iterable[str]) -> list[str]:
    return sorted(v for v, n in Counter(values).items() if n > 1)


def full_problems(report: Mapping[str, Any]) -> list[str]:
    """C07.2 rules beyond the phase 1 minimal path. Empty list = no problem found."""
    r = _valid(report)
    probs = []
    for what, vals in (("stakeholder", [s["id"] for s in r["stakeholders"]]),
                       ("persona", [u["persona"] for u in r["users"]]),
                       ("journey", [j["id"] for j in r["journeys"]]),
                       ("success metric", [m["id"] for m in r["success_metrics"]]),
                       ("assumption", [a["id"] for a in r["assumptions"]])):
        probs += [f"duplicate {what} id {d!r}" for d in _dups(vals)]
    scope = r["scope"]
    inside, outside = {_same(x) for x in scope["in"]}, {_same(x) for x in scope["out"]}
    probs += [f"MVP item {m!r} is not in scope.in" for m in scope["mvp"] if _same(m) not in inside]
    probs += [f"scope item {x!r} is both in and out of scope" for x in sorted(scope["in"]) if _same(x) in outside]
    seeds = r.get("requirement_seeds") or []
    if seeds:
        seeded_j = {j for s in seeds for j in s["journey_ids"]}
        seeded_m = {m for s in seeds for m in s["metric_ids"]}
        probs += [f"journey {j['id']} is reached by no requirement seed" for j in r["journeys"]
                  if j["id"] not in seeded_j]
        probs += [f"success metric {m['id']} is reached by no requirement seed" for m in r["success_metrics"]
                  if m["id"] not in seeded_m]
    else:
        probs.append("the report has no requirement seeds (C07.2 step 10)")
    feas = r["feasibility"]
    if feas["technical"] in (Feasibility.RISKY.value, Feasibility.UNKNOWN.value) and not feas["research_needed"]:
        probs.append(f"feasibility {feas['technical']} needs research seeds (feasibility.research_needed, C09.1)")
    for a in r["assumptions"]:
        status, who = a["validation_status"], a.get("validated_by")
        if status in ("CONFIRMED", "REJECTED"):
            if not who or who.get("kind") != "human":
                probs.append(f"assumption {a['id']} is {status} without a human validator")
        elif who:
            probs.append(f"assumption {a['id']} is UNVALIDATED but names a validator")
        if a["basis"] in ("STAKEHOLDER_STATEMENT", "SOURCE_DOCUMENT") and not a.get("source_refs"):
            probs.append(f"assumption {a['id']} has basis {a['basis']} but no source locator")
    return probs


def conflicts(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    """C07.4: contradictions inside the report, for the owner to resolve. Deterministic: same assumption statement
    both CONFIRMED and REJECTED, scope in/out overlap, an MVP item declared out of scope, and INFEASIBLE feasibility
    with a non-empty MVP."""
    r = _valid(report)
    out: list[dict[str, Any]] = []
    by_stmt: dict[str, set[str]] = {}
    for a in r["assumptions"]:
        by_stmt.setdefault(_same(a["statement"]), set()).add(a["validation_status"])
    for stmt, sts in sorted(by_stmt.items()):
        if {"CONFIRMED", "REJECTED"} <= sts:
            out.append({"kind": "ASSUMPTION", "detail": f"assumption {stmt!r} is both CONFIRMED and REJECTED"})
    scope = r["scope"]
    outside = {_same(x) for x in scope["out"]}
    out += [{"kind": "SCOPE", "detail": f"{x!r} is both in and out of scope"} for x in sorted(scope["in"]) if _same(x) in outside]
    out += [{"kind": "SCOPE", "detail": f"MVP item {x!r} is out of scope"} for x in sorted(scope["mvp"]) if _same(x) in outside]
    if r["feasibility"]["technical"] == Feasibility.INFEASIBLE.value and scope["mvp"]:
        out.append({"kind": "FEASIBILITY", "detail": "feasibility is INFEASIBLE but the MVP is not empty"})
    return out


def approval_summary(report: Mapping[str, Any]) -> dict[str, Any]:
    """C07.4: what the product owner sees on the DISCOVERY approval, bound to the report digest."""
    r = _valid(report)
    unvalidated = sorted((a for a in r["assumptions"] if a["validation_status"] == "UNVALIDATED"),
                         key=lambda a: (_RISK_ORDER[a["risk_if_wrong"]], a["id"]))
    return {"report_digest": record_digest(r), "approval_kind": APPROVAL_KIND,
            "unvalidated_assumptions": [{"id": a["id"], "risk_if_wrong": a["risk_if_wrong"],
                                         "statement": a["statement"], "owner": a["owner"]} for a in unvalidated],
            "open_questions": list(r["open_questions"]), "conflicts": conflicts(r),
            "research_seeds": list(r["feasibility"]["research_needed"]),
            "feasibility": r["feasibility"]["technical"]}


def _ts(x: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(x[:-1] + "+00:00") if isinstance(x, str) and x.endswith("Z") else None
    except ValueError:
        return None


def effective(report: Mapping[str, Any], approvals: Iterable[Mapping[str, Any]], *, project_id: str,
              now: str) -> bool:
    """FR-RQ-05 / AT-FR-RQ-05: True only if a GRANTED, unexpired DISCOVERY approval of this project, decided by a
    human, binds exactly this report: binds = {"artifact_digests": [record_digest(report)]}, as submit_discovery requests it.
    Fail closed on everything else, including an unparseable time."""
    digest, t = binds_digest({"artifact_digests": [record_digest(_valid(report))]}), _ts(now)
    if t is None:
        raise ValidationError(f"now {now!r} is not RFC 3339 UTC")
    for a in approvals:
        exp = _ts(a.get("expires_at"))
        if (a.get("kind") == APPROVAL_KIND and a.get("state") == "GRANTED" and a.get("project_id") == project_id
                and (a.get("approver") or {}).get("kind") == "human" and a.get("binds_digest") == digest
                and exp is not None and exp > t):
            return True
    return False


@dataclass(frozen=True)
class Revision:
    report: Mapping[str, Any]
    needs_p06: bool                # requirements were approved: the project returns through P06


def revision(report: Mapping[str, Any], *, request_ref: Mapping[str, str], created_at: str,
             produced_by: Mapping[str, Any], requirements_approved: bool) -> Revision:
    """C07.3: a changed request after approval creates a new report version (never an edit of the approved one).
    The new version cites the new request and starts PROPOSED again (it needs its own DISCOVERY approval)."""
    old = _valid(report)
    if dict(request_ref) == dict(old["request_ref"]):
        raise ValidationError("the request did not change: no new discovery report version")
    new = {**old, "version": old["version"] + 1, "request_ref": dict(request_ref), "created_at": created_at,
           "produced_by": dict(produced_by)}
    _valid(new)
    return Revision(new, bool(requirements_approved))


def stakeholder_map_problems(stakeholder_map: Sequence[Mapping[str, Any]]) -> list[str]:
    """C06.7 rules for a stakeholder map (shape pending CR-P3-1): every class present once, marked, a reason for
    SIMULATED and NOT_APPLICABLE; SIMULATED never counts as CONSULTED."""
    probs = []
    seen = Counter(s.get("class") for s in stakeholder_map)
    probs += [f"stakeholder class {c!r} is missing" for c in STAKEHOLDER_CLASSES if seen[c] == 0]
    probs += [f"stakeholder class {c!r} appears {n} times" for c, n in seen.items() if n > 1]
    probs += [f"unknown stakeholder class {c!r}" for c in seen if c not in STAKEHOLDER_CLASSES]
    for s in stakeholder_map:
        mark = s.get("mark")
        if mark not in {m.value for m in StakeholderMark}:
            probs.append(f"stakeholder class {s.get('class')!r} has mark {mark!r}")
        elif mark != StakeholderMark.CONSULTED.value and not (s.get("reason") or "").strip():
            probs.append(f"stakeholder class {s.get('class')!r} is {mark} without a reason")
        elif mark == StakeholderMark.CONSULTED.value and (s.get("consulted_by") or {}).get("kind") != "human":
            probs.append(f"stakeholder class {s.get('class')!r} is CONSULTED without a human consultation record")
    return probs
