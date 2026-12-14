"""Product validation plan (S3.3.2; FR-RQ-14, mandatory control; LLD C06.8, with C14 and C16). PHASE 3 SKELETON.

At intake the discovery report declares the plan: stakeholder acceptance per increment (an approval bound to the
increment digest, by a named stakeholder role), usability and accessibility checks compiled by C10 as test obligations
(WCAG 2.2 AA for the Web/SaaS profile), and business-outcome measures with an owner, a baseline and a reading window.
The release gate refuses promotion of an increment without recorded stakeholder acceptance; after release C16 records
each outcome reading or opens an item for the discovery owner.

Every operation refuses with `Unavailable` until phase 3 is authorised and built. In particular `promotion_refusal`
never answers "no refusal": a skeleton can only block. The shapes below are working types for the build; the
draft.6 K5 discovery-report schema has no field for this plan (CR candidate CR-P3-2 in the phase 3 build plan).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, NoReturn, Sequence

from asmh.core.interfaces import Unavailable

STORY = "S3.3.2"
WEB_SAAS_ACCESSIBILITY = "WCAG 2.2 AA"


@dataclass(frozen=True)
class StakeholderAcceptance:
    increment_digest: str          # sha256:<hex> of the increment (the approval binds it, K3 section 7)
    stakeholder_role: str          # a named stakeholder role from the discovery report
    approval_id: str               # apr_<ULID>; GRANTED and not STALE at promotion time


@dataclass(frozen=True)
class AccessibilityObligation:
    profile: str                   # e.g. web-saas
    standard: str                  # WCAG 2.2 AA for Web/SaaS
    journey_ids: Sequence[str]     # discovery journeys the checks cover; compiled by C10 as test obligations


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
    acceptance_roles: Sequence[str]
    accessibility: Sequence[AccessibilityObligation]
    outcomes: Sequence[OutcomeMeasure]


def _refuse(op: str) -> NoReturn:
    raise Unavailable(f"product validation plan {op}: phase 3 is not authorised; {STORY} is a fail-closed skeleton",
                      story=STORY, phase=3)


class ProductValidationPlanner:

    def declare(self, report: Mapping[str, Any]) -> ProductValidationPlan:
        """Read the plan declared at intake from the discovery report."""
        _refuse("declare")

    def obligations(self, plan: ProductValidationPlan) -> Sequence[Mapping[str, Any]]:
        """Usability and accessibility checks handed to C10 as test obligations (obligation-set records)."""
        _refuse("obligations")

    def record_acceptance(self, acceptance: StakeholderAcceptance) -> None:
        _refuse("record_acceptance")

    def promotion_refusal(self, plan: ProductValidationPlan, increment_digest: str) -> str:
        """For C14: the reason an increment may not be promoted. Never returns 'none' as a skeleton."""
        _refuse("promotion_refusal")

    def record_reading(self, measure_id: str, value: str, evidence_ref: Mapping[str, Any]) -> None:
        """For C16 after release (C16 is phase 6; R31)."""
        _refuse("record_reading")

    def open_items(self, plan: ProductValidationPlan, now: str) -> Sequence[Mapping[str, Any]]:
        """Measures whose reading window closed without a reading: items for the discovery owner."""
        _refuse("open_items")
