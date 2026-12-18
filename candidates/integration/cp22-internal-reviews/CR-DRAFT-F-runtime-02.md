# CR draft F-runtime-02: FR-RQ-13 independent REQUIREMENT_REVIEW and stakeholder map on the production path

Status: DRAFT (checkpoint 22 full review, area runtime). The owner decides. No behaviour was changed for this finding.

## Problem

FR-RQ-13 (Should, phase 1) and LLD C06.7 require three things before SPEC approval:

* a stakeholder map recorded at discovery;
* an independent REQUIREMENT_REVIEW verification job (C13.14) that checks each requirement against the eight ISO/IEC/IEEE 29148 characteristics, and checks the set for completeness and consistency;
* that "defects block SPEC approval like BLOCKING ambiguities (C06.5)".

The code has the parts:

* `asmh/req/review.py`: `quality_items`, `apply_quality_review`, `stakeholder_map_problems`;
* `RequirementsService.apply_quality_review`;
* the `requirement_quality` rubric family in `asmh/verify/flow.py` `REVIEW_FAMILIES`;
* `records.spec_submit_problems`, which refuses Q01 while `quality_defects` is set.

None of them is on the production path:

* no REQUIREMENT_REVIEW job is ordered;
* no producer turns a job result into `apply_quality_review`;
* Q01 does not require a review.

A requirement therefore reaches SPEC approval with `quality_review=None`. The probe is `/tmp/w22-full-probe/runtime/test_probe_rq13_no_quality_review.py`.

## Why the fix needs a decision, not just composition

1. **The frozen K2 Q01 contract does not carry the gate.** `state-machines.yaml` Q01 has `pre: [criteria_linted, no_blocking_ambiguity]`, with the guard text "criteria linted; automated review report attached; no BLOCKING ambiguity; every value sourced". C06.7 says "block SPEC approval", which could mean Q01 (submit) or Q02 (grant). A new guard, or a stronger `no_blocking_ambiguity`, is a K2 change.
2. **The stakeholder map has no contract field.**
   * The K5 `discovery-report.schema.json` has `stakeholders: [{id, role, interest, influence, contact_ref}]` with `additionalProperties: false`.
   * It has no class or status field: no CONSULTED, SIMULATED or NOT_APPLICABLE, and no reason.
   * So `stakeholder_map_problems` cannot be fed from a valid discovery report. This needs a K5 change.
3. **The result path of a REQUIREMENT_REVIEW job is unspecified for phase 1.**
   * The job's agent submits `rubric_score.submit`.
   * Per C10.1 and C13.14, an uncalibrated SEMANTIC_JUDGE result is HUMAN_REVIEW, which only a QA or owner decision settles. Before phase 4 no judge is calibrated.
   * Nothing says how that decision becomes the per-item verdicts `{req:characteristic: PASS|FAIL|UNVERIFIABLE}` that `apply_quality_review` takes.
   * The `derivation_scope` family has the same gap: `record_scope_review` has no production caller.
4. **Trigger and binding are unspecified:**
   * when the set is "ready" for the job (each draft, after the automated review rounds, or at the owner's submit);
   * how a review is invalidated when a requirement changes. `spec_binding` is the natural binding, but the contract does not say so.
5. **Failing closed now halts every project.** If Q01 required a current quality review, every SPEC submit would be refused, because no producer exists. That stops all development and evaluation trials at REQUIREMENTS.

## Options

* **A. Full composition (the design as written).** Make these changes:
  * K2: add a Q01 guard `quality_review_current` (a current REQUIREMENT_REVIEW bound to `spec_binding`, with no defect).
  * K5: add `class`, `status` and `reason` to the stakeholders entries of `discovery-report`.
  * Discovery: P-transition or `submit_discovery` refuses a map with `stakeholder_map_problems`.
  * The requirements service orders `requirement_quality` through D's `ReviewJobService` when the automated review is attached to a set.
  * D's rubric scorer delivers the verdicts. An uncalibrated result goes to a human QA/owner decision through the existing K4 verification decision operation.
  * C applies the result with `apply_quality_review` and binds it to `spec_binding`.
  * Cost: K2 and K5 changes, plus work across C, D and A (composition and conductor).
* **B. Phase 1: the SPEC approver is the independent reviewer.**
  * The SPEC approval request carries `quality_items(...)` as must-review items.
  * The grant (Q02) records a per-item verdict by the human approver, who is never the author (separation of duties already holds).
  * Any FAIL or UNVERIFIABLE denies the grant (Q03).
  * The stakeholder map stays SPECIFIED for phase 3 together with simulated personas.
  * Cost: a K5 grant-body change and B's grant check. No new job type.
* **C. Defer FR-RQ-13 to phase 3** (it is Should). Record the residual in the ledger: S1.17.7 is not CANDIDATE_READY. The only phase 1 gate is the human SPEC approval.

## Recommendation

**B for phase 1, A in phase 3.**

* B meets "checked before SPEC approval, independently of the author" with mechanisms that exist today: a human SPEC approval with separation of duties.
* B does not stop every trial.
* B keeps 29148 visible to the approver item by item.

Whatever the owner chooses:

* the ledger entry for S1.17.7 should be changed from CANDIDATE_READY to NOT IMPLEMENTED (production path) until the chosen option is built;
* AT-FR-RQ-13 should not be counted as passed.

## Behaviour now

Unchanged:

* Q01 refuses while `quality_defects` is set, but nothing sets it in production.
* The human SPEC approval is the only gate on requirement quality.

The worker did not make Q01 refuse submits that lack a review. That would block every project, and it needs the K2 change in A.
