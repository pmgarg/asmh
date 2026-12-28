# CR-P3-2 - Product validation plan, stakeholder acceptance and its gate item (DRAFT; mandatory control)

* Story S3.3.2; FR-RQ-14 (MC = Yes): "stakeholder acceptance per increment recorded as an approval bound to the
  increment ... The release gate refuses promotion of an increment without recorded stakeholder acceptance" (LLD
  C06.8). AT-FR-RQ-14 is a Test.

## Gaps (three, one root cause: C06.8 was added in review round 7 without contract changes)
1. The discovery report has no field for the plan (acceptance roles, accessibility obligations, outcome measures
   with owner, baseline and reading window).
2. K2 approval kinds are SPEC, DISCOVERY, TEST_REVIEW, ASK, ESCALATION, REVIEW, STAGING_DEPLOY, RELEASE,
   POLICY_CHANGE, HARNESS_PROMOTION, RISK_ACCEPTANCE: none is "stakeholder acceptance of an increment".
3. gates.yaml has no gate item that refuses promotion without it, so the evaluator cannot enforce the MC.

## Proposed change (recommended)
1. Discovery report overlay (same version bump as CR-P3-1): optional `product_validation_plan` =
   `{acceptance_roles: [role], accessibility: [{standard, journey_ids}], outcome_measures: [{id, metric_id, owner,
   baseline, reading_window_days}]}`; required from phase 3. Roles, journeys and metrics must exist in the report.
2. Reuse approval kind **REVIEW** with `required_role` = the stakeholder role, `binds_digest` = the increment
   digest (B's approval_current convention), decided by a human holding that role; any change of the increment makes it STALE (K2 A04, as today).
   No new kind, no new state.
3. New gate item in FUNCTIONALITY, **PVP-1** "Every acceptance role of the product validation plan has a CURRENT
   GRANTED acceptance of this increment; every accessibility obligation PASS", mandatory: true, waivable: false.
   Post-release readings or open items for each outcome measure (C16) stay phase 6 (R31).

Groundwork (not wired): `asmh.discovery.validation_plan` (`parse_plan`, `obligations`, `promotion_refusal`,
`open_items`) with negative tests for other increment, other role, STALE, agent approver, wrong kind, missing or failed
accessibility result.

## Alternatives
* A new approval kind STAKEHOLDER_ACCEPTANCE: clearer in audit, but changes the K2 approval machine's kind list and
  every consumer of it. Acceptable if the owner prefers clarity over minimal change.
* Read FUN-1/FUN-2 as covering acceptance: they cover tests and rubrics, not a stakeholder's decision; rejected.

## Owner decision needed
(a) overlay yes/no, (b) REVIEW reuse vs new kind, (c) PVP-1 text and non-waivable. Because this is a mandatory control,
the decision is needed before S3.3.2 starts.
