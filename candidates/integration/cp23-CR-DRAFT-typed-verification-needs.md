# CR DRAFT (checkpoint 23): typed verification-need declarations for test obligations

Status: DRAFT, not approved. No K5 schema, guard, RTM or baseline file is changed by this draft or by the CP22-05
correction. CP19-03 and CP20-03 stay OPEN until the owner decides this CR and the decided option is implemented and
independently reviewed.

Raised by: implementation (checkpoint 23, item CP22-05). Source finding: independent checkpoint 22 re-review, CP22-05
(P0 before qualification, P1 development): "verifier routing still understates needs ... An authorized independent
reviewer must validate the completeness and version binding of need declarations; keywords/LLM alone are not proof."

## Problem

A test obligation (K5 design-compilation `test_obligations[]`) states its interfaces, trigger, inputs, sequence,
expected results, assertions, timing (`contract.timing.max_ms`) and cleanup as typed fields, but most verification needs
are only implied by prose: the covered criterion's given/when/then, `scenario_step`, preconditions, fixtures, sequence
and cleanup strings. Concurrency, dependency services, published events, hardware, clock/scheduler control, restart and
the meaning of vague timing ("immediately") have no typed field. The verifier can therefore only REFUSE when a
recogniser finds such a need in text; it can never PROVE that no such need exists. Checkpoint 23 (CP22-05) strengthened
the recognisers (overlap phrased as order, unresolved timing/sequence/vague terms -> NEED_CLARIFICATION, hardware,
needs in inputs/trigger payload/assertions) and made the criterion mapping complete and current, and applies the rule
at every gate. That reduces, but cannot eliminate, the false-PASS risk: a need written in a shape no recogniser knows is
still routed.

## What checkpoint 23 implemented without a K5 change (in force now)

* Route acceptance requires every class in `asmh.verify.capabilities.NEED_CLASSES` (criteria, interface, trigger,
  assertion, observation, input, scenario, event, sequence, timing, concurrency, dependency, state, side effect,
  cleanup) to have no problem (`route_coverage`).
* Criterion mapping: >= 1 criterion; each an APPROVED current criterion with text; its requirement version equals the
  design's `requirement_versions` pin; empty/partial/unknown/stale/unbound mapping refused.
* Ambiguous text is NEED_CLARIFICATION (a CAPABILITY_GAP code): P07 escalates it to the owner (CR-0022 condition 12),
  submit and the TEST_REVIEW analysis refuse its test, task verification takes the bounded refusal route (recorded,
  then T10 UNRECOVERABLE), system verification records UNVERIFIABLE, product qualification lists the problem.
* Uses only existing normative structures: obligation fields, interface kinds, trigger kinds/refs, assertion
  operators, expected-result kinds, `contract.timing`, `requirement_versions`.

## Options

A. No schema change (status quo after checkpoint 23). Heuristic refusal + owner escalation; the owner's design review
   and TEST_REVIEW stay the backstop. Compatibility: none needed. Residual: no positive proof of completeness; CP19-03
   and CP20-03 cannot close on evidence of absence.

B. Typed `needs` on each test obligation (recommended). Add to K5 `test_obligations[].contract` an OPTIONAL-then-
   REQUIRED member:

   ```json
   "needs": {
     "type": "object",
     "additionalProperties": false,
     "required": ["classes", "declared_by", "criteria_versions"],
     "properties": {
       "classes": {"type": "array", "uniqueItems": true, "items": {"enum": [
         "CONCURRENCY", "DEPENDENCY_SERVICE", "EVENT_PUBLISH", "EVENT_CONSUME", "TIMING_BOUND", "CLOCK_CONTROL",
         "RESTART", "HARDWARE", "UI_BROWSER", "PROTOCOL_CONFORMANCE", "DISK_VIEW", "NONE_BEYOND_CONTRACT"]}},
       "timing": {"type": "object", "properties": {"max_ms": {"type": "integer", "minimum": 1},
                                                   "semantics": {"enum": ["BOUND", "ORDER_ONLY", "NOT_A_REQUIREMENT"]}}},
       "declared_by": {"$ref": "../common.schema.json#/$defs/actorRef"},
       "criteria_versions": {"type": "array", "items": {"$ref": "../common.schema.json#/$defs/versionRef"}},
       "review": {"$ref": "../common.schema.json#/$defs/approvalRef"}
     }
   }
   ```

   Routing: a route is accepted only if `classes` is a subset of the route's register capabilities AND the
   recognisers find no need beyond the declared classes (the declaration can add needs, never remove one found in
   text) AND the declaration is bound to the current criteria versions AND an independent reviewer approval (below)
   covers its digest. `NONE_BEYOND_CONTRACT` must be the only class when present.

C. Typed needs on each acceptance criterion (requirement schema, C's records) instead of the obligation. Closer to the
   source of the need and reviewed with the requirement (ISO 29148 review, FR-RQ-13), but changes the requirement
   schema and the elicitation flow; obligations would inherit the union of their criteria's needs.

## Authority

* Declarer: the design agent (B) or requirements author (C), never the verifier.
* Validator: an authenticated independent reviewer (human TEST_REVIEW authority under CR-0024, or the ISO 29148
  reviewer for option C) approves the declaration's completeness for the exact digest and criteria versions; the
  approval is a K2 approval bound like other artifact approvals. Keyword or LLM analysis is advisory only.
* The owner decides any declared class that no route has (existing CR-0022 escalation).

## Compatibility

* Option B as OPTIONAL first: existing designs without `needs` keep the checkpoint 23 behaviour (heuristic refusal,
  no qualification claim of completeness). Qualified mode (phase 1 exit, product qualification) would require `needs`
  plus a current review approval: a design without them is refused for qualification (fail closed), not migrated
  automatically.
* Schema version: K5 design-compilation minor bump; the overlay mechanism (asmh/schemas/overlays) can stage it the way
  CR-0020 staged `configuration`.

## Schema and RTM impact

* K5: design-compilation.schema.json `test_obligations[].contract.needs` (B) or requirement acceptance criterion
  `needs` (C); semantic-rules.yaml: new rule "needs bound to current criteria versions; declared classes subset of
  route capabilities; text-found needs subset of declared classes".
* RTM: S1.9.x (verification routing), FR-VR-* (capability register), CP19-03/CP20-03 closure evidence; new acceptance
  tests: declaration missing/stale/unreviewed/under-declared refused at P07, submit, TEST_REVIEW, task, system and
  product qualification gates.
* No change to K2 states or transitions (escalation reuses CR-0022's verifier capability gap record).

## Decision record (owner)

Pending. Until decided: option A is in force; CP19-03 and CP20-03 remain OPEN; no qualification claim of complete need
coverage is made.

## Checkpoint 23 fix wave: Fverify-01 (full review, area verify), in force without a K5 change

The full review found that routing never read the approved requirement's own `statement` or, for a NON_FUNCTIONAL
requirement, its `quality_characteristic` and `target` (K5 requirement.schema.json). Implemented (branch cp23-ff):

* Every approved criterion text carries its requirement binding {id, version, kind, statement,
  quality_characteristic, target}, all read from the same committed APPROVED record as the version
  (`asmh.verify.capabilities.criterion_text_entry`, the one builder used by `product_loop.criteria_texts`,
  `design_stage.approved_criterion_texts` and the archive replay `run_archive._criteria`).
* The statement and target are scanned for every need class like criterion text (concurrency, dependency, events,
  timing, restart, hardware, unresolved wording).
* Fail closed: a NON_FUNCTIONAL requirement, or any requirement with a quality characteristic or target, is refused
  for every phase 1 route (`NEED_NFR_ACCEPTANCE`, a CAPABILITY_GAP: P07 escalates it to the owner; submit, the
  TEST_REVIEW analysis, task/system verification and product qualification refuse). This holds until a measurable
  acceptance harness exists or the owner records an explicit gap.
* A binding without the requirement's kind (K5 enum) and non-empty statement is refused (`NEED_CRITERION_CURRENT`).

Contract delta: none to K5/K3 schemas. New routing reason code `NEED_NFR_ACCEPTANCE` (ROUTE_REASON_KINDS:
CAPABILITY_GAP). If option B or C is approved, typed NFR needs (e.g. a `TIMING_BOUND`/`LOAD` class with the target as
a typed bound) should replace the blanket NFR refusal; until then CP19-03/CP20-03 stay OPEN.

## Checkpoint 23 fix wave 2 (second review pass P2-RV-04, P3-RV-06): a disposition for the NFR refusal

The second review pass found that the blanket NFR refusal above had no owner disposition: P07 refused, one
VERIFIER_CAPABILITY_GAP escalation was asked per design digest, and nothing read the owner's GRANT or DENY, so every
project whose agent wrote a NON_FUNCTIONAL requirement stopped at DESIGN for good; and no earlier gate or prompt told the
agents. Implemented (branch cp23-gc), without a K2/K5 change:

* **Told up front.** `asmh.context.task_context.NFR_PHASE1_RULE` is part of the ELICITATION and DESIGN deliverables:
  phase 1 cannot verify non-functional targets; such a requirement stops the design at the design review as a verifier
  capability gap; draft only what a protected test or the product journey can observe and record quality goals as
  open questions or assumptions for the owner.
* **The escalation has a disposition** (`DesignStageController._gap_dispositions`, the design stage's step). The gap
  record keeps the id of its ESCALATION ask (`approval`). Once the owner decides it:
  * DENIED: one ELICITATION revision task (reason `VERIFIER_CAPABILITY_GAP_DENIED`: gap record, design digest, the
    unroutable obligations and why). Its context item (`TaskContext._capability_gap_rework`, shown only when the
    committed gap record says REVISION_TASK for the same digest) asks the requirements agent to bring the requirements
    behind the gap back to what phase 1 verifies through the existing change path (`consultation.request` to the
    owner to withdraw or defer the target, then `requirement.clarify`; P06 replans).
  * GRANTED: the owner takes the change on themselves (withdraw or defer the requirement through the same change path):
    recorded `OWNER_CHANGE` and listed as the owner's pending work (`DesignStageController.human_needs`, read by the
    conductor's built-in human dependencies) while that design is current, so the run waits visibly
    (AWAITING_HUMAN) instead of STALLED.
  * Recorded once per gap record (`disposition`, optimistic concurrency). P07 is NOT relaxed: CR-0022 condition 12
    still refuses every design with an unroutable obligation in phase 1.
* Tests: tests/dev/test_cp23_fix2_review.py (`test_an_owner_deny_of_a_capability_gap_opens_a_revision_task_with_the_
  reason`, `test_an_owner_grant_of_a_capability_gap_is_the_owners_listed_change`,
  `test_agents_are_told_up_front_that_phase_1_cannot_verify_nfr_targets`).

Residual, stays OPEN (owner decision needed):

* **P3-RV-06 (class C1-04).** The requirement `kind`, `quality_characteristic` and `target` that the NFR refusal
  trusts are written by the agent being verified. A FUNCTIONAL-labelled requirement with the bound only in its
  statement ("available 99.9% of the month") still routes BLACK_BOX_TEST. The human REQUIREMENT_REVIEW packet shows
  `kind`; closing the field angle needs "kind and target correct" in the 29148 checklist (a checklist change of the
  requirement review, K5 `requirement_review` items) or an operator SPEC check. The text-heuristic class itself
  (C1-04) is not corrected here; CP19-03/CP20-03 stay OPEN.
* The real-model NFR path (an agent that writes an NFR, the owner's decision, the revision task's consultation and
  clarification, P06) was exercised in unit composition only, not in an end-to-end run.
* Owner decision requested: whether the GRANT of a VERIFIER_CAPABILITY_GAP escalation should instead record the gap
  as an accepted UNVERIFIED obligation in the trace and let P07 pass (a CR-0022 condition 12 change), or the
  requirement be descoped automatically. Until decided, GRANT = OWNER_CHANGE as above.
