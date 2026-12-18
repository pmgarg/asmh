# CR draft F-runtime-02: FR-RQ-13 independent REQUIREMENT_REVIEW and stakeholder map on the production path

Status: APPROVED-CONDITIONAL (owner decision 2026-12-18 10:24 UTC: Option B as an interim implementation, with conditions). Implemented on branch cp22d-rq; see "Decision record (owner 2026-12-18)" at the end. S1.17.7 and AT-FR-RQ-13 stay OPEN.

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


## Decision record (owner 2026-12-18)

### Decision (verbatim)

"Conditionally approve Option B as an interim implementation. Implement the independent human requirement-quality review using the existing approval mechanism. The reviewer must assess each requirement against all eight quality characteristics defined in LLD C06.7: Necessary, Unambiguous, Complete, Singular, Feasible, Verifiable, Correct, Conforming. Also assess completeness and consistency across the entire requirement set. Mandatory conditions: The reviewer must be independent of the requirement author. Missing verdicts, FAIL and UNVERIFIABLE must block SPEC approval. Bind the review to the exact requirement-set digest. Invalidate the review whenever the requirements change. Implement the stakeholder map during Phase 1. Only simulated-persona functionality is originally deferred to Phase 3. Prevent simulated stakeholders or agents from granting human approval. Prefer wiring this through a human-backed REQUIREMENT_REVIEW job now, rather than creating an entirely separate approval mechanism. An automated reviewer can be deferred through a formal CR, but S1.17.7 and AT-FR-RQ-13 must not be marked complete unless their applicable acceptance requirements are satisfied."

### What was implemented

* **Human-backed REQUIREMENT_REVIEW on the existing approval machinery.**
  * `RequirementsService.record_quality_review(project_id, reviewer=, verdicts=, idempotency_key=)` (asmh/req/service.py) records `record:requirement_review`: `assurance_type REQUIREMENT_REVIEW`, the reviewed set (each member's id, version, `spec_binding` and authors), the stakeholder map digest, `set_digest`, `items` (= `quality_items`: every requirement x the eight 29148 characteristics, plus `SET:complete` and `SET:consistent`), the verdicts, the reviewer, the defects and `outcome` PASS or DEFECTS.
  * It then requests an existing-kind **REVIEW approval** whose subject is `("requirement_review", <record id>)` and whose binds are the record and the set digest (`requirement_review_binds`). The reviewer grants it (or denies it) through the normal approval grant path (A01 / A02, B's guards: human, separation of duties, binds current).
  * No agent VERIFICATION_JOB is ordered: C13.14's `ReviewJobService` only orders agent jobs (semantic_judge profile, `rubric_score.submit`), whose uncalibrated result would anyway go to a human. The "job" is human-backed: the verdict record plus the REVIEW approval request in the human's queue. The automated reviewer (agent job + calibrated judge) is deferred; it needs its own formal CR.
* **Independence.** The reviewer must be `kind: human` (agents, services and the CR-0012 evaluation operator are refused), must not be an author of any member of the set (the drafting task, the design task of a derived child, the task of any recorded clarification), and must not be a SIMULATED stakeholder of the map. The REVIEW approval only counts if it was granted by the same human who recorded the verdicts.
* **Gate on SPEC approval (the existing guard path, no K2 change).** B's `ApprovalGuards` gets a port `spec_quality` (C's `spec_quality_problem`), composed in `asmh/sched/composition.py`. For a SPEC approval of a PROPOSED requirement:
  * A01 (`binds_digest_current`) refuses the SPEC grant, and
  * Q02 (`approval_current(SPEC)`) refuses the approval of the requirement,
  unless the requirement names (`quality_review` pointer) the recorded review of the project's CURRENT set, covering the requirement at its current `spec_binding`, with a verdict on every item and every verdict PASS, decided by an independent human, whose REVIEW approval is GRANTED by that human for the current binding. Missing verdicts are refused at recording; FAIL and UNVERIFIABLE are recorded as defects (also `quality_defects` on DRAFT/PROPOSED members, which Q01 already refuses) and block. No port composed: SPEC approval is refused (fail closed). A SIMULATED stakeholder of the map is refused as a SPEC approver too.
  * APPROVED versions are not re-gated: their SPEC approval stays as it was (a later review only gates PROPOSED ones).
* **Binding and invalidation.** `set_digest` covers every current member of the project's requirement set (DRAFT, PROPOSED, APPROVED; a derived child settled within scope by Q06 excluded): id, version, `spec_binding` (content and clarifications) and authors, plus the stakeholder map digest. Any new requirement, new version, clarification, withdrawal, supersession or new stakeholder map changes it: the review becomes stale, its REVIEW approval can no longer be granted (binds provider returns None, A04 sweep), and SPEC approval is refused until a review of the new set is granted.
* **Stakeholder map (phase 1).** `RequirementsService.record_stakeholder_map(project_id, smap, recorded_by=, idempotency_key=)` records `record:stakeholder_map` (keyed by project) while the project is in DISCOVERY or REQUIREMENTS, confirmed by a human (the owner confirms the stakeholders, C07.2 step 1). Entries `{class, concerns, status CONSULTED|SIMULATED|NOT_APPLICABLE, reason, stakeholder_ids}`; validated by `stakeholder_map_problems` (all seven classes once, known status, reason for SIMULATED and NOT_APPLICABLE, concerns, CONSULTED names a real stakeholder; with an elicitation report, CONSULTED needs a real stakeholder who answered). Malformed: refused. Missing: the review cannot be recorded and SPEC approval is refused.
* Simulated-persona elicitation rounds themselves stay phase 3 (as the decision says).

### Contract delta

* **K2 (state-machines.yaml): none.** The frozen K2 file is a byte copy of the baseline (test_k2_tables, test_config_floors). The gate lives inside the existing A01 guard `binds_digest_current` and Q02 guard `approval_current(SPEC)` through a composed port. Guard-text delta to record when the baseline is next amended (owner): A01 "... expected_binds_digest equals the current binds digest; for a SPEC approval of a PROPOSED requirement, a current, complete, all-PASS human REQUIREMENT_REVIEW of the requirement set (C06.7)"; Q02 "SPEC approval bound to this version and a current, complete, all-PASS human REQUIREMENT_REVIEW of the requirement set".
* **K5: no frozen schema changed.** New controller records (no K5 artifact): `record:requirement_review` and `record:stakeholder_map` (shapes above). New approval subject type `requirement_review` for the existing REVIEW kind (K5 approval `subject` is controller-internal). New requirement data keys `quality_review {review_id, digest}` (controller-internal, not in K5_FIELDS).
* **Open K5 delta (not applied; protected path):** for the DISCOVERY agent to propose the map inside `discovery_report.submit`, the K5 `artifacts/discovery-report.schema.json` needs an overlay adding `stakeholder_map: {type: array, items: {type: object, additionalProperties: false, required: [class, status, concerns, stakeholder_ids], properties: {class: {enum: [end_user, administrator, support, security, operations, compliance, integrators]}, concerns: {type: array, items: {type: string}}, status: {enum: [CONSULTED, SIMULATED, NOT_APPLICABLE]}, reason: {type: string}, stakeholder_ids: {type: array, items: {type: string}}}}}`. An overlay belongs in design/overlays/ (owner path); until then the map is recorded by the human owner through `record_stakeholder_map`.

### Evaluation projects (CR-0012 operator): open owner question

* The evaluation operator is not a human, so it can neither record the REQUIREMENT_REVIEW nor grant its REVIEW approval (the operator only decides REVIEW of research plans and design records, CR-0012 item 3). No exception was added.
* Consequence: on an evaluation project the operator's SPEC grant is refused at A01 until a human has recorded and granted a current all-PASS review. **Unattended benchmark trials therefore cannot reach SPEC approval.** Every trial arm that goes through REQUIREMENTS needs a human reviewer, or the owner must decide one of: (a) a human reviewer per trial; (b) a formally approved automated reviewer (the deferred CR) for evaluation projects; (c) another rule. **Owner question, open.**

### Stories and acceptance

* **S1.17.7 stays OPEN (not CANDIDATE_READY, not ACCEPTED).** The automated REQUIREMENT_REVIEW reviewer (agent job, calibrated judge) is deferred and needs a formal CR; the stakeholder map is not yet part of the K5 discovery report (overlay above).
* **AT-FR-RQ-13 is not passed.** Its text ("a requirement set with an ambiguous and an unverifiable requirement is blocked by the review job; a simulated persona cannot grant SPEC") is met here only with a human reviewer: tests/dev/test_cp22d_requirement_review.py shows FAIL/UNVERIFIABLE verdicts block SPEC and a simulated stakeholder cannot review or grant, but no review *job* finds the defects on its own.

### Residual (not finished on cp22d-rq) - superseded by checkpoint 23 (branch cp23-rq2)

* ~~Conductor-driven trials stop at REQUIREMENTS.~~ Fixed on cp23-rq2, see "Checkpoint 23 (B2)" below.

### Checkpoint 23 (reviewer item B2): the review on the production path

What changed (no K2/K5 frozen file changed; the contract delta above is unchanged except for the record shape below):

* **Opened by the controller, not by the reviewer.** `RequirementsService.ensure_quality_review(project_id)` opens the
  review when the requirement set is SUBMITTED (no DRAFT member, at least one PROPOSED) and the stakeholder map is
  recorded. It runs after every Q01 (`submit_spec`), after `record_stakeholder_map`, and as the composed maintenance
  job `requirement_review` (HEARTBEAT; covers a crash between Q01 and the request, a changed map or clarification, a
  request that expired before any decision). `open_quality_review` writes `record:requirement_review` status OPEN with
  the reviewed set, the set digest and the complete checklist (each requirement x the eight 29148 characteristics,
  plus SET:complete and SET:consistent), and ONE REVIEW approval request (subject `requirement_review`; binds =
  `review_binding`: project, set digest and checklist; `authors` = every author of the set, so B's
  separation_of_duties refuses them in the committing transaction). The review id is derived from (project, set
  digest): one review per exact set.
* **Item-level evidence.** Every verdict is `{verdict: PASS|FAIL|UNVERIFIABLE, evidence: non-empty text}`. A missing
  item, an unknown verdict, a bare verdict or blank evidence is refused at recording and never counts as PASS
  (`verdict_problems`); SPEC approval also needs the record DECIDED (an OPEN review is never a pass).
* **Authenticated independent authority.** `record_quality_review` and `record_stakeholder_map` take the principal's
  roles from the trusted directory (composed port `human_roles` = B's Directory.human_roles), not from the caller's
  principal dict: the reviewer must be a directory human with the owner or reviewer role (the map: owner), never the
  evaluation operator, an agent, a service, an unknown "human", an author of the set or a simulated stakeholder. No
  port composed: refused (fail closed). Before this change any `{kind: human}` dict was accepted (pre-fix probe:
  `test_only_an_authenticated_human_of_the_directory_decides[who2/who3]` "DID NOT RAISE PolicyDenied").
* **Exact set digest.** `record_quality_review(review_id=...)` refuses a review whose set digest is no longer the
  project's current one (stale); the REVIEW approval of a stale review cannot be granted (binds provider None, A04).
* **Conductor.** `HumanDecision` carries `verdicts` and `use`. For a REVIEW of a `requirement_review` the conductor
  records the port's verdicts through C (`record_quality_review` with the review id), then B grants by the same human
  only when the human grants AND every verdict is PASS, and denies otherwise. No verdicts, or a refused decider: nothing
  is decided, the approval stays open ("left open", not progress). The requirement review is asked first; a SPEC
  approval whose review gate refuses (B's `spec_quality_refusal`, the same check as A01/Q02) is not put to anyone until
  the review allows it, so a SPEC request is never answered on the way and never refused into a dead end.
* **Development stand-ins.** In SCRIPTED trials (tests/dev/test_integration_flow.py `trial`, used by the pi/greenfield
  and scripted KVM eval suites) the stakeholder map is confirmed and the review decided by the synthetic owner "olivia"
  (`TrialRequirementReviewer`, `use: DEVELOPMENT` on both records, "DEVELOPMENT" in the conductor's action log), in the
  same way the scripted source reviewer (CR-0017) and the DEVELOPMENT QA stand-in are composed: test fixtures only,
  never in asmh/, never for a real-model run. A DEVELOPMENT review is development evidence and never qualified.
* **Evaluation operator (unchanged).** The CR-0012 operator never decides the review (its HumanPort leaves it open;
  B's approver_authorised refuses its grant). Consequence, stated plainly: **an unattended benchmark trial, and a
  real-model development run, stops at REQUIREMENTS (AWAITING_HUMAN) until a real human records the stakeholder map
  and decides the requirement review.** Owner question (a)/(b)/(c) above remains OPEN.

Tests: tests/dev/test_cp23_requirement_review_flow.py (20): the review opens itself at submission and not while a
member is DRAFT; an OPEN review never unlocks SPEC; missing/evidence-less/bare verdicts refused; agent, operator,
unknown human and agent-claiming-human refused (directory); B refuses the operator's grant; the composed conductor
trial reaches SPEC only through the complete DEVELOPMENT review (review granted before every SPEC grant); an
operator-only trial waits at REQUIREMENTS with the review pending; a conductor decision with a missing verdict, FAIL,
UNVERIFIABLE, blank evidence, a stale set digest, no verdicts, an agent, the operator or an author never reaches SPEC.
Changed fixtures (setup only, no assertion weakened): the verdict helpers of test_cp22d_requirement_review.py,
test_integration_flow.quality_review and test_requirements.py give `{verdict, evidence}`; test_requirements.py composes
the directory port and its approvals stub accepts `authors`; two design-stage tests of test_integration_flow.py
select the design REVIEW approvals by subject type `artifact` (the set's REQUIREMENT_REVIEW is also a REVIEW approval
now present in those projects; the assertions on the design reviews are unchanged); scripted `trial()` composes
`TrialRequirementReviewer` around the operator and records the DEVELOPMENT stakeholder map after P01.

Still open after checkpoint 23:

* No qualified (signed, owner-registered reviewer key) requirement-review path exists; the record's `use` label is set by
  the composing port (DEVELOPMENT for stand-ins, HUMAN otherwise) and no qualified-execution signing gate reads it yet
  (trial_state does not report it). Until the owner decides the evaluation-project question, a qualified trial cannot
  carry a requirement review that counts as qualified evidence.
* The REVIEW approval keeps B's default role for REVIEW (owner); a human with only the reviewer role can record
  verdicts but cannot grant, so the review stays undecided (fail closed). A dedicated reviewer role needs B's port to
  pass `required_role` (not done).
* A review DECIDED whose approval later EXPIRED/STALE/REVOKED with an unchanged set is not reopened (the record is never
  decided twice); the set must change, or the owner must act. The CR-0017 `reopen_undecidable` pattern is not ported.
* The automated reviewer (agent job + calibrated judge), the K5 discovery-report overlay for the stakeholder map, the
  owner-controlled ledger reopening of S1.17.7 and AT-FR-RQ-13: unchanged, OPEN. S1.17.7 is not CANDIDATE_READY.

### Checkpoint 23 fix wave (full review Fruntime-01/02, Fcold-03/04; branch cp23-fe)

Implements the owner decision's "authenticated independent authority" and "human-backed" conditions on a real channel.
S1.17.7 and AT-FR-RQ-13 stay OPEN (not CANDIDATE_READY, not ACCEPTED): the automated reviewer, the K5 discovery-report
overlay and the K4 operations below are not delivered.

* **Human channel (Fruntime-01), the source/test-review pattern.** `tools/reviewer_cli.py requirement-review` (a
  verdict and evidence for every item, confirmation phrase, signed with the person's OWN INDEPENDENT_VERIFIER or
  OWNER_APPROVER key from governance/reviewers/register.json), `stakeholder-map` (OWNER_APPROVER only) and
  `requirement-review-verify`. `asmh.evals.requirement_review.SignedRequirementReview.step(project)` (conductor worker
  on the runner: `QualifiedTrialRunner(requirement_review=...)`; a maintenance job on a K4 deployment) writes the
  packets and ingests the signed files through C: `RequirementsService.record_signed_quality_review` /
  `record_signed_stakeholder_map` verify the signature against `ControlPlane.reviewer_trust` (fail closed when not
  composed), bind it to the CURRENT review (project, review id, set digest recomputed from committed state, binding,
  checklist), take the reviewer from the SIGNER (also a directory human with owner/reviewer role, independent of the
  set) and record `use: HUMAN` with the signed decision kept (`authentication {path: SIGNED_REVIEWER_KEY, signed}`).
  C then settles the REVIEW approval through B as that reviewer (`settle_quality_review`). The SPEC approval is
  granted through the existing K4 `POST .../approvals/{id}:grant` by the bearer token's authenticated human.
* **Label from the authentication path, never from the caller.** The in-process `record_quality_review` /
  `record_stakeholder_map` (principal named by the composing code: conductor ports, test stand-ins) record
  `use: DEVELOPMENT`, `authentication {path: DEVELOPMENT_STAND_IN}`, and refuse `use="HUMAN"` (PolicyDenied).
  `HumanDecision.use` is informational only; `HumanDecision.signed` carries a signed decision through a conductor port.
* **FAIL/UNVERIFIABLE (Fruntime-02).** `settle_quality_review` on DEFECTS denies the REVIEW approval AND the SPEC
  approval of every PROPOSED member with a defect (A02 by the reviewer; Q03 -> DRAFT). The existing CR-0016 SPEC_DENIED
  rework (bounded by MAX_REWORK, then ESCALATED) opens the ELICITATION rework; `spec_denial` findings now carry
  `quality_defects` with the reviewer's evidence and the task context shows them. `revise_draft` clears the
  requirement's `quality_defects`/`quality_review` (the revised set gets a new review). The conductor's
  `pending_human` no longer lists SPEC approvals held by the review gate.
* **Lapsed decided review (Fcold-03).** `open_quality_review` re-asks a DECIDED review whose REVIEW approval
  EXPIRED/REVOKED/STALE (same binding) up to `MAX_REVIEW_REASKS` (3, TBC owner-tunable), then escalates through the
  plane's WaitBounds (`waits` port: project held, one owner ESCALATION, asked once while held; a GRANTED and released
  escalation allows another bounded round). The maintenance job `requirement_review` is the trigger.
* **DEVELOPMENT never qualified (Fcold-04).** `asmh.req.api.qualified_review_problems(view, project, trust)`: the map
  and every review that gates a PROPOSED/APPROVED requirement must be SIGNED + HUMAN, its kept signature must
  re-verify NOW against the register (ACTIVE key) and equal the record (signer = reviewer/recorder, same verdicts /
  map); an APPROVED requirement with no review is a problem. `QualifiedTrialRunner._qualification` adds it to the
  test-review gate, so a trial with a DEVELOPMENT or unverifiable review is never DONE and never signed qualified.

Contract delta (minimal):

* **K2: none. K5 frozen schemas: none.** Controller-internal record fields added: `authentication` on
  `record:requirement_review` and `record:stakeholder_map`. New signed file formats (controller/CLI internal, like
  `asmh-test-review/1`): `asmh-requirement-review-packet/1`, `asmh-requirement-review/1`,
  `asmh-stakeholder-map-packet/1`, `asmh-stakeholder-map/1`.
* **K4: no operation added** (the packaged openapi.yaml must stay byte-identical to design/baseline, test_api_authz).
  Proposed K4 delta for the owner's next baseline amendment (NOT applied): `POST
  /v1/projects/{projectId}/requirement-reviews/{id}:decide` (principal human; roles reviewer, owner; scope project;
  mutating; separation_of_duties; body `api/requirement-review-decision` = {verdicts: {item: {verdict: PASS|FAIL|
  UNVERIFIABLE, evidence: minLength 1}}, notes?}) and `POST /v1/projects/{projectId}/stakeholder-map:confirm`
  (principal human; roles owner; body `api/stakeholder-map-confirm` = {map: [...as the overlay above]}), each with an
  `asmh` CLI verb; the actor is the bearer token's principal and the label HUMAN. Until then the CLI channel is
  reviewer_cli (signed), which FR-IN-03 reachability is claimed for.

Residual (open): a K4-only deployment must compose `SignedRequirementReview.step` as a maintenance job and set
`ControlPlane.reviewer_trust` (no production K4 composition root exists in the repo to wire it); the runner script that
builds `QualifiedTrialRunner` must pass `requirement_review=` (otherwise a qualified trial waits at REQUIREMENTS, fail
closed); a SET-level defect sends every member back, and members the agent does not revise keep their `set ...` defects
until revised; in the SCRIPTED conductor trial the original ELICITATION task stays VERIFYING (no verification plane),
so the CR-0016 rework is only reached on a plane whose stage tasks settle (tested with ended runs). The evaluation
operator question (a)/(b)/(c) remains OPEN.
