"""Product validation plan (S3.3.2; FR-RQ-14, mandatory control; LLD C06.8, with C10, C14 and C16). Pure rules; the records, the
approvals and the gate check are in `asmh.discovery.acceptance`.

The discovery report declares the plan (`product_validation_plan`, CR-0121): which stakeholder roles accept each increment, the
accessibility checks per journey (WCAG 2.2 AA for the Web/SaaS profile) and the business-outcome measures with owner, baseline and
reading window. A role is accepted by one person: the `contact_ref` of the report's stakeholder with that role. K5 approvals know no
free stakeholder role, so the acceptance is a REVIEW approval that counts only when exactly that person granted it (CR-0121).
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Iterable, Mapping, Sequence

from asmh.core.interfaces import ValidationError, is_digest, record_digest
from asmh.policy.api import binds_digest

STORY = "S3.3.2"
WEB_SAAS_PROFILE = "web-saas"
WEB_SAAS_ACCESSIBILITY = "WCAG 2.2 AA"
ACCEPTANCE_APPROVAL_KIND = "REVIEW"            # CR-0121


@dataclass(frozen=True)
class Acceptance:
    role: str                      # the stakeholder role of the report
    person: str                    # the one human who speaks for it (principal id of the trusted directory)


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
    acceptance: Sequence[Acceptance]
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
    if len(set(acc_roles)) != len(acc_roles):
        probs.append("an acceptance role is named twice")
    acceptance = []
    for r in acc_roles:
        people = [s.get("contact_ref") or "" for s in report["stakeholders"] if s["role"] == r]
        if r not in roles:
            probs.append(f"acceptance role {r!r} is not a stakeholder role of the report")
        elif len(people) != 1 or not people[0]:
            probs.append(f"acceptance role {r!r} needs exactly one stakeholder with a contact_ref: the person who accepts")
        else:
            acceptance.append(Acceptance(r, people[0]))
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
    return ProductValidationPlan(report["project_id"], record_digest(dict(report)), profile, tuple(acceptance),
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


def acceptance_binds(plan: ProductValidationPlan, increment_digest: str, since: str | None = None) -> dict[str, Any]:
    """What an acceptance binds: the exact increment, the report whose plan it answers and, where something changed after that report, the digest
    of the changes for which the owner confirmed it."""
    return {"artifact_digests": sorted(d for d in (increment_digest, plan.report_digest, since) if d is not None)}


def promotion_refusal(plan: ProductValidationPlan, increment_digest: str, approvals: Iterable[Mapping[str, Any]],
                      accessibility_results: Mapping[str, str], *, now: str, since: str | None = None) -> str | None:
    """For C14 (AT-FR-RQ-14): the reason this increment may not be promoted, or None. Needs, for EVERY acceptance role, a GRANTED,
    unexpired acceptance of this project, granted by exactly the person who speaks for the role and bound to this increment and this
    plan; and every accessibility obligation PASS. Unknown results fail."""
    if not is_digest(increment_digest):
        return "the increment digest is not a sha256 digest"
    t, approvals, bound = _utc(now), list(approvals), binds_digest(acceptance_binds(plan, increment_digest, since))
    for who in plan.acceptance:
        if not any(a.get("kind") == ACCEPTANCE_APPROVAL_KIND and a.get("state") == "GRANTED"
                   and a.get("project_id") == plan.project_id
                   and dict(a.get("approver") or {}) == {"id": who.person, "kind": "human"}
                   and a.get("binds_digest") == bound and _expiry_ok(a, t)
                   for a in approvals):
            return f"no recorded acceptance by {who.person} ({who.role}) of increment {increment_digest}"
    for ob in obligations(plan):
        key = f"{ob['standard']}:{ob['journey_id']}"
        if accessibility_results.get(key) != "PASS":
            return f"accessibility obligation {key} is {accessibility_results.get(key, 'NOT_RUN')}"
    return None


def open_items(plan: ProductValidationPlan, *, released_at: str, now: str,
               readings: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Every declared measure without a reading, from the release on: an item for the discovery owner (C16), `overdue` once its
    reading window has closed."""
    start, t = _utc(released_at), _utc(now)
    if t < start:
        return []
    ends = {m.measure_id: start + timedelta(days=m.reading_window_days) for m in plan.outcomes}
    return [{"measure_id": m.measure_id, "owner": m.owner, "metric_id": m.metric_id, "baseline": m.baseline,
             "read_by": ends[m.measure_id].strftime("%Y-%m-%dT%H:%M:%SZ"), "overdue": ends[m.measure_id] <= t}
            for m in plan.outcomes if m.measure_id not in readings]
