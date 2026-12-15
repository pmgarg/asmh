"""Product validation plan (S3.3.2; FR-RQ-14, mandatory control; LLD C06.8, with C10, C14 and C16). PHASE 3
GROUNDWORK, NOT WIRED.

At intake the discovery report declares the plan: stakeholder acceptance per increment (an approval bound to the
increment digest, by a named stakeholder role), usability and accessibility checks compiled by C10 as test obligations
(WCAG 2.2 AA for the Web/SaaS profile), and business-outcome measures with an owner, a baseline and a reading window.
The release gate refuses promotion of an increment without recorded stakeholder acceptance; after release C16 records
each outcome reading or opens an item for the discovery owner.

Deterministic functions only. Contract gaps are open (CR-P3-2): the draft.6 discovery report has no field for the plan,
K2 has no stakeholder-acceptance approval kind and gates.yaml has no gate item for it. The recommended resolution is
used here and isolated in constants: the plan is a mapping read by `parse_plan`, acceptance is a REVIEW approval with
`required_role` = the stakeholder role bound to the increment digest (`ACCEPTANCE_APPROVAL_KIND`). Nothing calls
`promotion_refusal` until the gate item exists; post-release readings belong to C16 (phase 6, R31).
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Iterable, Mapping, Sequence

from asmh.core.interfaces import ValidationError, is_digest, record_digest

STORY = "S3.3.2"
WEB_SAAS_PROFILE = "web-saas"
WEB_SAAS_ACCESSIBILITY = "WCAG 2.2 AA"
ACCEPTANCE_APPROVAL_KIND = "REVIEW"            # pending CR-P3-2 (b)


@dataclass(frozen=True)
class AccessibilityObligation:
    profile: str
    standard: str
    journey_ids: Sequence[str]


@dataclass(frozen=True)
class OutcomeMeasure:
    measure_id: str
    metric_id: str                 # a discovery-report success_metrics id
    owner: str                     # stakeholder role that owns the reading
    baseline: str
    reading_window_days: int


@dataclass(frozen=True)
class ProductValidationPlan:
    project_id: str
    report_digest: str             # the discovery report that declares the plan
    profile: str
    acceptance_roles: Sequence[str]
    accessibility: Sequence[AccessibilityObligation]
    outcomes: Sequence[OutcomeMeasure]


def _utc(ts: str) -> datetime:
    if not isinstance(ts, str) or not ts.endswith("Z"):
        raise ValidationError(f"timestamp {ts!r} is not RFC 3339 UTC")
    try:
        return datetime.fromisoformat(ts[:-1] + "+00:00")
    except ValueError as e:
        raise ValidationError(f"timestamp {ts!r} is not RFC 3339 UTC") from e


def parse_plan(report: Mapping[str, Any], plan: Mapping[str, Any], *, profile: str) -> ProductValidationPlan:
    """Validate a declared plan against its discovery report (roles, journeys and metrics must exist there)."""
    if not isinstance(plan, Mapping):
        raise ValidationError("the product validation plan is an object")
    extra = set(plan) - {"acceptance_roles", "accessibility", "outcome_measures"}
    if extra:
        raise ValidationError(f"product validation plan has undeclared members {sorted(extra)}")
    roles = {s["role"] for s in report["stakeholders"]}
    journeys = {j["id"] for j in report["journeys"]}
    metrics = {m["id"] for m in report["success_metrics"]}
    probs = []
    acc_roles = list(plan.get("acceptance_roles") or [])
    if not acc_roles:
        probs.append("no stakeholder role accepts increments")
    probs += [f"acceptance role {r!r} is not a stakeholder role of the report" for r in acc_roles if r not in roles]
    a11y = []
    for i, a in enumerate(plan.get("accessibility") or []):
        js = list(a.get("journey_ids") or [])
        probs += [f"accessibility[{i}] names unknown journey {j!r}" for j in js if j not in journeys]
        a11y.append(AccessibilityObligation(a.get("profile", profile), a.get("standard", ""), tuple(js)))
    if profile == WEB_SAAS_PROFILE:
        covered = {j for a in a11y if a.standard == WEB_SAAS_ACCESSIBILITY for j in a.journey_ids}
        probs += [f"journey {j} has no {WEB_SAAS_ACCESSIBILITY} obligation (Web/SaaS profile)"
                  for j in sorted(journeys - covered)]
    outs, seen = [], set()
    for i, m in enumerate(plan.get("outcome_measures") or []):
        mid = m.get("id")
        if not isinstance(mid, str) or not mid or mid in seen:
            probs.append(f"outcome_measures[{i}] needs a unique id")
        seen.add(mid)
        if m.get("metric_id") not in metrics:
            probs.append(f"outcome measure {mid!r} names unknown success metric {m.get('metric_id')!r}")
        if m.get("owner") not in roles:
            probs.append(f"outcome measure {mid!r} owner {m.get('owner')!r} is not a stakeholder role")
        if not isinstance(m.get("baseline"), str) or not m["baseline"].strip():
            probs.append(f"outcome measure {mid!r} has no baseline")
        w = m.get("reading_window_days")
        if not isinstance(w, int) or isinstance(w, bool) or w <= 0:
            probs.append(f"outcome measure {mid!r} needs a positive reading window in days")
        outs.append(OutcomeMeasure(mid, m.get("metric_id"), m.get("owner"), m.get("baseline"), w))
    if not outs:
        probs.append("no business-outcome measure is declared")
    if probs:
        raise ValidationError("; ".join(probs))
    return ProductValidationPlan(report["project_id"], record_digest(dict(report)), profile, tuple(acc_roles),
                                 tuple(a11y), tuple(outs))


def obligations(plan: ProductValidationPlan) -> list[dict[str, Any]]:
    """Usability and accessibility checks handed to C10 as test obligations: one per (standard, journey)."""
    return [{"kind": "ACCESSIBILITY", "standard": a.standard, "profile": a.profile, "journey_id": j,
             "source": {"report_digest": plan.report_digest, "story": STORY}}
            for a in plan.accessibility for j in a.journey_ids]


def _expiry_ok(a: Mapping[str, Any], t: datetime) -> bool:
    try:
        return _utc(a.get("expires_at")) > t
    except ValidationError:
        return False


def promotion_refusal(plan: ProductValidationPlan, increment_digest: str, approvals: Iterable[Mapping[str, Any]],
                      accessibility_results: Mapping[str, str], *, now: str) -> str | None:
    """For C14 (AT-FR-RQ-14): the reason this increment may not be promoted, or None. Needs, for EVERY acceptance role,
    a GRANTED, unexpired acceptance approval of this project decided by a human, with that role, whose binds_digest is
    this exact increment digest (B's approval_current convention; a STALE approval is not GRANTED); and every
    accessibility obligation PASS. Unknown results fail."""
    if not is_digest(increment_digest):
        return "the increment digest is not a sha256 digest"
    t = _utc(now)
    approvals = list(approvals)
    for role in plan.acceptance_roles:
        if not any(a.get("kind") == ACCEPTANCE_APPROVAL_KIND and a.get("state") == "GRANTED"
                   and a.get("project_id") == plan.project_id and a.get("required_role") == role
                   and (a.get("approver") or {}).get("kind") == "human"
                   and a.get("binds_digest") == increment_digest and _expiry_ok(a, t)
                   for a in approvals):
            return f"no recorded stakeholder acceptance by {role!r} for increment {increment_digest}"
    for ob in obligations(plan):
        key = f"{ob['standard']}:{ob['journey_id']}"
        if accessibility_results.get(key) != "PASS":
            return f"accessibility obligation {key} is {accessibility_results.get(key, 'NOT_RUN')}"
    return None


def open_items(plan: ProductValidationPlan, *, released_at: str, now: str,
               readings: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Measures whose reading window has closed without a reading: items for the discovery owner (C16, phase 6)."""
    start, t = _utc(released_at), _utc(now)
    return [{"measure_id": m.measure_id, "owner": m.owner, "metric_id": m.metric_id,
             "window_closed_at": (start + timedelta(days=m.reading_window_days)).isoformat()}
            for m in plan.outcomes
            if m.measure_id not in readings and start + timedelta(days=m.reading_window_days) <= t]
