---
title: "K2 State machines"
doc_id: ASMH-K2
version: 1.0.0-draft.6
date: 2026-12-10
owner: Platform owner (Prateek)
status: Draft for review (draft.6; release gates not yet passed)
traces: [A-SM-01, A-SM-02, A-SM-03, A-SM-04, A-SM-05, A-SM-06, A-SM-07, A-SM-08, A-SM-09, A-SM-10, A-SM-11, A-VER-11, A-VER-14, A-VER-15]
---

# K2 State machines

The machine-readable source is `state-machines.yaml`; it is normative and drives the table tests and `tools/validate_contracts.py`. Every transition is written to the event log before it takes effect (LLD C02.2). Any transition not listed is illegal and is rejected and logged. Draft.2 adds the project lifecycle machine, task kinds and authorization rules, coupled task and run transitions, cross-machine invariants and the effect registry, and replaces the release machine with a non-circular staging then production lifecycle.

## 1. Project lifecycle

Project lifecycle (owned by C02, driven by C03). States say which task kinds may be authorised; activities overlap and controlled returns are allowed, so this is not a waterfall. Hold is an attribute (on_hold, hold_reason), not a state.

States: INTAKE, DISCOVERY, REQUIREMENTS, RESEARCH, DESIGN, IMPLEMENTATION, VERIFICATION, RELEASE, OPERATIONS, RETIRING, RETIRED. Initial: INTAKE. Terminal: RETIRED.

| Project state | Task kinds allowed |
|---|---|
| INTAKE | DISCOVERY, ELICITATION |
| DISCOVERY | DISCOVERY, ELICITATION, RESEARCH, PLANNING, VERIFICATION_JOB |
| REQUIREMENTS | ELICITATION, RESEARCH, PLANNING, VERIFICATION_JOB |
| RESEARCH | RESEARCH, ELICITATION, PLANNING, VERIFICATION_JOB |
| DESIGN | DESIGN, RESEARCH, ELICITATION, PLANNING, VERIFICATION_JOB |
| IMPLEMENTATION | IMPLEMENTATION, REPAIR, DESIGN, RESEARCH, ELICITATION, PLANNING, VERIFICATION_JOB |
| VERIFICATION | REPAIR, IMPLEMENTATION, PLANNING, RESEARCH, VERIFICATION_JOB |
| RELEASE | REPAIR, PLANNING, VERIFICATION_JOB |
| OPERATIONS | OPERATIONS, REPAIR, PLANNING, RESEARCH, ELICITATION, VERIFICATION_JOB |
| RETIRING | OPERATIONS |
| RETIRED | - |

```mermaid
stateDiagram-v2
  [*] --> INTAKE
  INTAKE --> DISCOVERY: P01
  DISCOVERY --> REQUIREMENTS: P02
  REQUIREMENTS --> RESEARCH: P03
  REQUIREMENTS --> DESIGN: P04
  RESEARCH --> DESIGN: P05
  RESEARCH --> REQUIREMENTS: P06
  DESIGN --> REQUIREMENTS: P06
  IMPLEMENTATION --> REQUIREMENTS: P06
  VERIFICATION --> REQUIREMENTS: P06
  DESIGN --> IMPLEMENTATION: P07
  DESIGN --> RESEARCH: P08
  IMPLEMENTATION --> RESEARCH: P08
  IMPLEMENTATION --> DESIGN: P09
  VERIFICATION --> DESIGN: P09
  IMPLEMENTATION --> VERIFICATION: P10
  VERIFICATION --> IMPLEMENTATION: P11
  VERIFICATION --> RELEASE: P12
  RELEASE --> OPERATIONS: P13
  RELEASE --> VERIFICATION: P14
  OPERATIONS --> REQUIREMENTS: P15
  OPERATIONS --> RETIRING: P16
  INTAKE --> RETIRING: P17
  DISCOVERY --> RETIRING: P17
  REQUIREMENTS --> RETIRING: P17
  RESEARCH --> RETIRING: P17
  DESIGN --> RETIRING: P17
  RETIRING --> RETIRED: P18
```

| ID | From | To | Trigger | Guard | Requires | Couples | Effects |
|---|---|---|---|---|---|---|---|
| P01 | INTAKE | DISCOVERY | request.accepted | owner, risk class and profile set on the project; request text stored as a versioned PROJECT_REQUEST artifact | - | - | planning_task.create(DISCOVERY) |
| P02 | DISCOVERY | REQUIREMENTS | discovery.approved | DISCOVERY approval GRANTED for the current discovery report (greenfield) or the repository baseline index and discovery report (brownfield) | - | - | planning_task.create(ELICITATION) |
| P03 | REQUIREMENTS | RESEARCH | spec.approved | at least one requirement APPROVED and the depth selector returns level 2 or 3 for an approved requirement or open decision | - | - | planning_task.create(RESEARCH) |
| P04 | REQUIREMENTS | DESIGN | spec.approved | at least one requirement APPROVED and no level 2 or 3 research is required | - | - | planning_task.create(DESIGN) |
| P05 | RESEARCH | DESIGN | research.concluded | every required research plan is RESOLVED (C09.10 resolution table): outcome SUFFICIENT with a passing final-synthesis audit; or EXPERT_REVIEW_REQUIRED with a GRANTED REVIEW approval; or INCONCLUSIVE or BUDGET_EXHAUSTED with a GRANTED RISK_ACCEPTANCE approval bound to the plan digest and its unresolved limitations; SOURCE_UNAVAILABLE never resolves; resulting ADRs ACCEPTED | - | - | planning_task.create(DESIGN) |
| P06 | RESEARCH, DESIGN, IMPLEMENTATION, VERIFICATION | REQUIREMENTS | requirement.change_needed | an approved requirement is superseded or withdrawn, a consultation answer changes scope, or research outcome INCONCLUSIVE leads the owner to change scope | - | - | invalidation.fan_out, planning_task.create(ELICITATION) |
| P07 | DESIGN | IMPLEMENTATION | design.compiled | design coverage report for the increment is COMPLETE (every approved criterion maps to an interface, a test obligation and a planned task); ADRs ACCEPTED; architecture checks registered with C13; interface changes of undecidable compatibility REVIEWED; architecture alternative selected by the controller (SR-25, risk class MEDIUM or above) with estimated dimensions REVIEWED | - | - | planning_task.create(PLANNING) |
| P08 | DESIGN, IMPLEMENTATION | RESEARCH | research.needed | depth selector returns level 2 or 3 for a new decision, or failure class INCOMPATIBLE_DEPENDENCY reopened a technology ADR | - | - | planning_task.create(RESEARCH) |
| P09 | IMPLEMENTATION, VERIFICATION | DESIGN | redesign.needed | failure class ARCHITECTURAL_LIMIT, or trace validation found an unimplementable interface | - | - | planning_task.create(DESIGN) |
| P10 | IMPLEMENTATION | VERIFICATION | increment.complete | every IMPLEMENTATION task in release scope SUCCEEDED; capability register shows every in-scope capability VERIFIED; trace validation report has no blocking finding | - | - | verification.enqueue(system) |
| P11 | VERIFICATION | IMPLEMENTATION | verification.failed | system-level verification failed with a repairable class | - | - | planning_task.create(PLANNING) |
| P12 | VERIFICATION | RELEASE | release.candidate_created | system-level verification evidence for the release scope is PASS and CURRENT; an ACTIVE application runtime manifest bound to the current requirements covers every mandatory criterion (FR-VR-36) | - | - | - |
| P13 | RELEASE | OPERATIONS | release.deployed | the release machine reached DEPLOYED (L14) | - | L14 | - |
| P14 | RELEASE | VERIFICATION | release.not_deployed | the release machine reached ROLLED_BACK or FAILED | - | - | planning_task.create(PLANNING) |
| P15 | OPERATIONS | REQUIREMENTS | change_request.accepted | owner accepted a change request for a new increment | - | - | planning_task.create(ELICITATION) |
| P16 | OPERATIONS | RETIRING | decommission.approved | owner approval (ESCALATION kind) for decommissioning; legal holds listed | - | - | planning_task.create(OPERATIONS) |
| P17 | INTAKE, DISCOVERY, REQUIREMENTS, RESEARCH, DESIGN | RETIRING | human.abandon | owner role | - | - | tasks.cancel_all, planning_task.create(OPERATIONS) |
| P18 | RETIRING | RETIRED | retirement.complete | proof-of-deletion records exist for every non-retained data class, credentials and identities revoked, infrastructure decommissioned, archive exported or declined by the owner | - | - | - |

## 2. Task (12 v1.0 states)

Task (exactly the twelve v1.0 states, A-SM-02). Task kinds: VERIFICATION_JOB is the assurance kind (AUTH-4); DISCOVERY, ELICITATION, RESEARCH, PLANNING are pre-specification kinds and may be authorised by the accepted project request; DESIGN, IMPLEMENTATION, REPAIR require approved requirement versions; OPERATIONS requires an incident or a maintenance item plus the affected approved requirements. Attribute suspended_from records the state a SUSPENDED task came from.

States: PENDING, BLOCKED, READY, LEASED, RUNNING, SUSPENDED, VERIFYING, SUCCEEDED, FAILED_RETRYABLE, FAILED_TERMINAL, CANCELLED, INVALIDATED. Initial: PENDING. Terminal: CANCELLED, INVALIDATED.

Task kinds: pre specification: DISCOVERY, ELICITATION, RESEARCH, PLANNING; specification bound: DESIGN, IMPLEMENTATION, REPAIR, OPERATIONS; assurance: VERIFICATION_JOB.

| Rule | Authorization |
|---|---|
| AUTH-1 | Pre-specification kind: authorization_basis.kind is PROJECT_REQUEST (or APPROVED_REQUIREMENTS for RESEARCH bound to a requirement); the request artifact is accepted; the project state allows the kind; role is planner or research; the product workspace is mounted ro; allowed proposal kinds are limited by proposal-kinds.yaml; no side-effect intent and no product dependency.add may be proposed. A RESEARCH task whose plan contains SPIKE or REPRODUCTION nodes runs in the research_experiment profile (trust-zones.yaml): a separate scratch workspace (rw, never merged), product repository read-only, dependencies only through experiment_dependency.add (C19.5 admission, scope SCRATCH), datasets mounted ro by digest from the approved registry, and a separate experiment budget reserved at T03. Spike results become evidence only after the verification controller replays them (C09.9). |
| AUTH-2 | DESIGN, IMPLEMENTATION, REPAIR: authorization_basis.kind is APPROVED_REQUIREMENTS; every requirement_ref is APPROVED and not STALE; for IMPLEMENTATION and REPAIR acceptance_criteria_refs is non-empty and every referenced criterion belongs to a referenced requirement version. |
| AUTH-4 | VERIFICATION_JOB: created only by the verification controller (created_by = service asmh-verification-controller), never by a planner proposal; role verifier; assurance_type selects the execution profile (TEST_AUTHORING test_author, SEMANTIC_JUDGE and CLAIM_CHECK and REQUIREMENT_REVIEW semantic_judge, TRACE_DISCOVERY trace_discovery); inputs are an explicit allow-list per type (TEST_AUTHORING sees approved requirement versions, interface contracts and test obligations, never builder output or candidate code); outputs only through the proposal kinds listed for VERIFICATION_JOB; nothing a job proposes is authoritative until the controller applies the semantic rules (semantic-rules.yaml) and, for TEST_AUTHORING on critical requirements, a TEST_REVIEW approval is GRANTED. |
| AUTH-3 | OPERATIONS: authorization_basis.kind is INCIDENT or MAINTENANCE with the incident or maintenance item ID, plus requirement_refs of the affected components; repairs that change product behaviour are REPAIR tasks under AUTH-2. |

```mermaid
stateDiagram-v2
  [*] --> PENDING
  PENDING --> READY: T01
  BLOCKED --> READY: T01
  PENDING --> BLOCKED: T02
  READY --> BLOCKED: T02
  READY --> LEASED: T03
  LEASED --> RUNNING: T04
  LEASED --> READY: T05
  RUNNING --> VERIFYING: T06
  RUNNING --> SUSPENDED: T07
  VERIFYING --> SUSPENDED: T07
  RUNNING --> READY: T08
  RUNNING --> FAILED_RETRYABLE: T09
  RUNNING --> FAILED_TERMINAL: T10
  LEASED --> FAILED_TERMINAL: T10
  VERIFYING --> FAILED_TERMINAL: T10
  SUSPENDED --> READY: T11
  VERIFYING --> SUCCEEDED: T12
  VERIFYING --> FAILED_RETRYABLE: T13
  FAILED_RETRYABLE --> READY: T14
  FAILED_RETRYABLE --> FAILED_TERMINAL: T15
  FAILED_RETRYABLE --> INVALIDATED: T16
  FAILED_TERMINAL --> READY: T17
  PENDING --> CANCELLED: T18
  BLOCKED --> CANCELLED: T18
  READY --> CANCELLED: T18
  FAILED_RETRYABLE --> CANCELLED: T18
  FAILED_TERMINAL --> CANCELLED: T18
  SUSPENDED --> CANCELLED: T18
  LEASED --> CANCELLED: T19
  RUNNING --> CANCELLED: T19
  VERIFYING --> CANCELLED: T19
  PENDING --> INVALIDATED: T20
  BLOCKED --> INVALIDATED: T20
  READY --> INVALIDATED: T20
  LEASED --> INVALIDATED: T20
  RUNNING --> INVALIDATED: T20
  SUSPENDED --> INVALIDATED: T20
  VERIFYING --> INVALIDATED: T20
  SUCCEEDED --> INVALIDATED: T20
  FAILED_TERMINAL --> INVALIDATED: T20
  READY --> FAILED_TERMINAL: T21
  SUSPENDED --> VERIFYING: T22
```

| ID | From | To | Trigger | Guard | Requires | Couples | Effects |
|---|---|---|---|---|---|---|---|
| T01 | PENDING, BLOCKED | READY | scheduler.evaluate | all depends_on SUCCEEDED; authorization rule (AUTH-1, AUTH-2 or AUTH-3) for the task kind holds; project not on hold and its state allows the kind; no dependent intent unreconciled | - | - | - |
| T02 | PENDING, READY | BLOCKED | scheduler.evaluate | a dependency is not SUCCEEDED, the authorization rule fails (missing or STALE approval), the project is on hold, or a dependent intent is unreconciled | - | - | - |
| T03 | READY | LEASED | scheduler.lease | re-checked in the lease transaction: dependencies still SUCCEEDED, the authorization rule still holds against current requirement and approval versions, the project still allows the kind and is not on hold; a runtime not yet rejected for this task passes local negotiation for required_policies; write-lease free for builder tasks; budget reservation succeeds. If the task's run is SUSPENDED it is resumed (R06) or superseded by a restart (R08) | - | R06, R08 | lease.grant, run.create_or_resume |
| T04 | LEASED | RUNNING | run.started | the coupled run transition carries the current lease token | - | R04, R07 | - |
| T05 | LEASED | READY | run.not_started | the run was REJECTED by the adapter, failed or expired before running; lease-expiry count <= infra limit | - | R02, R13, R14 | lease.revoke, runtime.exclude_if_rejected, expiry.increment |
| T06 | RUNNING | VERIFYING | run.completed | RunResult schema-valid; status COMPLETED; fencing token current; every proposal validated and committed or rejected | - | R12 | verification.enqueue |
| T07 | RUNNING, VERIFYING | SUSPENDED | suspend.requested (budget.exhausted \| approval.ask \| consultation \| loop.detected \| human.pause) | a checkpoint for the run (from RUNNING) or for the verification job (from VERIFYING) was written at the current event sequence; suspended_from is recorded | - | R05 | lease.release, escalation.create |
| T08 | RUNNING | READY | run.expired | lease expired; lease-expiry count <= infra limit. The next lease starts a NEW run from the last checkpoint (restart); an EXPIRED run is never resumed | - | R14 | lease.revoke, expiry.increment |
| T09 | RUNNING | FAILED_RETRYABLE | run.failed | run status FAILED and the diagnosis maps to a retryable recovery class (C13.5) | - | R13 | - |
| T10 | RUNNING, LEASED, VERIFYING | FAILED_TERMINAL | policy.denied \| unrecoverable \| infra.limit | failure class POLICY or non-retryable, or lease-expiry count above infra limit; a live run is cancelled | - | R09, R13, R14, R16 | escalation.create, dependants.block, lease.revoke |
| T11 | SUSPENDED | READY | human.resume \| approval.granted \| budget.raised | suspended_from is RUNNING; the suspension reason is resolved and recorded | - | - | - |
| T12 | VERIFYING | SUCCEEDED | verifier.done | the expected obligation set of the task (C13.2 required_obligations: acceptance criteria, mandatory rubric items, regression scope, constraints, trace checks) is non-empty for IMPLEMENTATION and REPAIR and every expected obligation has signed CURRENT evidence (missing evidence blocks); every mandatory obligation PASS; no monitor match; no unresolved gap; authorization still current | - | - | scheduler.wake, checkpoint.tag_last_good, capability_register.update |
| T13 | VERIFYING | FAILED_RETRYABLE | verifier.done | verification failed with a repairable recovery class; defect-report cap not reached | - | - | defect_report.deliver |
| T14 | FAILED_RETRYABLE | READY | backoff.elapsed | attempt < max_attempts; the current diagnosis recovery action is RETRY, REPAIR, DIAGNOSE or SWITCH_MODEL_OR_STRATEGY | - | - | attempt.increment |
| T15 | FAILED_RETRYABLE | FAILED_TERMINAL | limit.reached | attempt >= max_attempts, defect-report cap reached, REPEATED_FAILURE without an allowed switch, or the current diagnosis recovery action is ESCALATE or SUSPEND (round 4) | - | - | escalation.create, dependants.block |
| T16 | FAILED_RETRYABLE | INVALIDATED | recovery.replan | recovery class REQUIREMENT_MISUNDERSTANDING, INCOMPATIBLE_DEPENDENCY or ARCHITECTURAL_LIMIT, or the current diagnosis recovery action is REPLAN, RESEARCH or REDESIGN (round 4) | - | - | planning_task.create(PLANNING) |
| T17 | FAILED_TERMINAL | READY | human.reopen | ESCALATION approval GRANTED by the owner with a new attempt budget | - | - | attempt.reset |
| T18 | PENDING, BLOCKED, READY, FAILED_RETRYABLE, FAILED_TERMINAL, SUSPENDED | CANCELLED | cancel.request | no live lease; a SUSPENDED run is closed in the same transaction | - | R15 | dependants.block |
| T19 | LEASED, RUNNING, VERIFYING | CANCELLED | cancel.confirmed | run reached CANCELLED (adapter confirmed, or cancel timeout passed with lease and credentials revoked and sandbox destroyed); for VERIFYING the verification job was stopped | - | R11, R16 | dependants.block |
| T20 | PENDING, BLOCKED, READY, LEASED, RUNNING, SUSPENDED, VERIFYING, SUCCEEDED, FAILED_RETRYABLE, FAILED_TERMINAL | INVALIDATED | dependency.new_version | a requirement, decision, code baseline, policy bundle or test suite the task depends on has a new version; live leases revoked first so late results fail the fencing check | - | R09, R11, R15, R16 | lease.revoke, evidence.mark_stale, planning_task.create(PLANNING) |
| T21 | READY | FAILED_TERMINAL | scheduler.evaluate | every registered runtime was rejected for this task by negotiation (NO_COMPLIANT_RUNTIME) | - | - | escalation.create, dependants.block |
| T22 | SUSPENDED | VERIFYING | human.resume \| approval.granted \| budget.raised | suspended_from is VERIFYING; the frozen candidate is still CURRENT; the verification job resumes from its checkpoint | - | - | verification.enqueue |

## 3. ExecutionRun

One attempt of one runtime on one task under one lease. RESUME continues a SUSPENDED session; RESTART is a new run that starts from the last checkpoint (start-request.checkpoint), used after EXPIRED, FAILED during resume, or when the adapter cannot resume.

States: REQUESTED, NEGOTIATING, REJECTED, STARTING, RUNNING, SUSPENDED, RESUMING, CANCELLING, CANCELLED, COMPLETED, FAILED, EXPIRED, SUPERSEDED. Initial: REQUESTED. Terminal: REJECTED, CANCELLED, COMPLETED, FAILED, EXPIRED, SUPERSEDED.

```mermaid
stateDiagram-v2
  [*] --> REQUESTED
  REQUESTED --> NEGOTIATING: R01
  NEGOTIATING --> REJECTED: R02
  NEGOTIATING --> STARTING: R03
  STARTING --> RUNNING: R04
  RUNNING --> SUSPENDED: R05
  SUSPENDED --> RESUMING: R06
  RESUMING --> RUNNING: R07
  SUSPENDED --> SUPERSEDED: R08
  STARTING --> CANCELLING: R09
  RUNNING --> CANCELLING: R09
  RESUMING --> CANCELLING: R09
  RESUMING --> SUPERSEDED: R10
  CANCELLING --> CANCELLED: R11
  RUNNING --> COMPLETED: R12
  STARTING --> FAILED: R13
  RUNNING --> FAILED: R13
  RESUMING --> FAILED: R13
  NEGOTIATING --> EXPIRED: R14
  STARTING --> EXPIRED: R14
  RUNNING --> EXPIRED: R14
  RESUMING --> EXPIRED: R14
  SUSPENDED --> CANCELLED: R15
  REQUESTED --> CANCELLED: R16
  NEGOTIATING --> CANCELLED: R16
```

| ID | From | To | Trigger | Guard | Requires | Couples | Effects |
|---|---|---|---|---|---|---|---|
| R01 | REQUESTED | NEGOTIATING | outbox.runtime.negotiate | - | - | - | runtime.negotiate |
| R02 | NEGOTIATING | REJECTED | negotiation.fail | a required capability is missing or its probe failed | - | T05 | - |
| R03 | NEGOTIATING | STARTING | negotiation.pass | - | - | - | sandbox.create, runtime.start |
| R04 | STARTING | RUNNING | runtime.start_ack | ack idempotency_key and fencing token match the current lease | - | T04 | - |
| R05 | RUNNING | SUSPENDED | task.T07 | checkpoint written | - | T07 | sandbox.pause_or_destroy |
| R06 | SUSPENDED | RESUMING | task.T03 | new lease token; adapter declares resume=session and the checkpoint has an adapter_resume_token | - | T03 | runtime.resume |
| R07 | RESUMING | RUNNING | runtime.resume_ok | token current | - | T04 | - |
| R08 | SUSPENDED | SUPERSEDED | task.T03 | resume not possible (no session resume or no resume token); a new run is created from the checkpoint in the same transaction | - | T03 | sandbox.destroy |
| R09 | STARTING, RUNNING, RESUMING | CANCELLING | cancel.request \| task.T10 \| task.T20 | - | - | T10, T20 (alone: always) | runtime.cancel |
| R10 | RESUMING | SUPERSEDED | runtime.resume_impossible | a new run is created from the checkpoint under the same lease (restart) | - | - | sandbox.destroy, run.create_restart |
| R11 | CANCELLING | CANCELLED | runtime.cancel_ack \| cancel.timeout | on timeout: credentials revoked, lease revoked, sandbox destroyed | - | T19, T20 (alone: if_no_partner with T19) | sandbox.destroy |
| R12 | RUNNING | COMPLETED | runtime.result | status COMPLETED and schema-valid | - | T06 | sandbox.destroy |
| R13 | STARTING, RUNNING, RESUMING | FAILED | runtime.result \| runtime.error | - | - | T05, T09, T10 | sandbox.destroy |
| R14 | NEGOTIATING, STARTING, RUNNING, RESUMING | EXPIRED | lease.expired | - | - | T05, T08, T10 | credentials.revoke, sandbox.destroy |
| R15 | SUSPENDED | CANCELLED | task.T18 \| task.T20 | - | - | T18, T20 | sandbox.destroy |
| R16 | REQUESTED, NEGOTIATING | CANCELLED | cancel.request \| task.T10 \| task.T20 | nothing was started; no sandbox exists | - | T10, T19, T20 | - |

## 4. Release gate (7 v1.0 states)

Gate state is recomputed by the pure function in LLD-C14 on every relevant event; each change is logged as gate.state_changed. NOT_APPLICABLE is reachable only through the applicability rule. Pass rules and stages are in gates.yaml.

States: PENDING, PASS, FAIL, BLOCKED, STALE, NOT_APPLICABLE, WAIVED. Initial: PENDING.

```mermaid
stateDiagram-v2
  [*] --> PENDING
  FAIL --> WAIVED: G06
  PASS --> STALE: G07
  FAIL --> STALE: G07
  WAIVED --> STALE: G07
  PENDING --> STALE: G07
  WAIVED --> FAIL: G08
```

| ID | From | To | Trigger | Guard | Requires | Couples | Effects |
|---|---|---|---|---|---|---|---|
| G01 | * | NOT_APPLICABLE | gate.evaluate | applicability rule false | - | - | - |
| G02 | * | BLOCKED | gate.evaluate | an input dependency failed or is missing | - | - | - |
| G03 | * | PENDING | gate.evaluate | evidence incomplete for the gate's current stage | - | - | - |
| G04 | * | PASS | gate.evaluate | signed, unrevoked, CURRENT evidence satisfies the typed pass_rule: every mandatory item PASS and the weighted score of non-mandatory items >= threshold | - | - | - |
| G05 | * | FAIL | gate.evaluate | a mandatory item FAIL or UNVERIFIABLE, or the threshold missed, with no valid waiver; or waiver expired | - | - | - |
| G06 | FAIL | WAIVED | waiver.activated | every failing item is waivable and covered by an ACTIVE waiver | - | - | - |
| G07 | PASS, FAIL, WAIVED, PENDING | STALE | dependency.new_version | bound requirement, code, policy, test suite or environment changed; the gate's collected evidence is discarded, so G04 needs evidence collected again (draft.3 reviewer 3, AT3-09) | - | - | gate.invalidate_evidence |
| G08 | WAIVED | FAIL | waiver.expired \| waiver.revoked | - | - | - | - |

## 5. Approval

Human approvals. Waivers are a separate entity and machine (waiver). Approval kinds: SPEC, DISCOVERY, TEST_REVIEW, ASK, ESCALATION, REVIEW, STAGING_DEPLOY, RELEASE, POLICY_CHANGE, HARNESS_PROMOTION, RISK_ACCEPTANCE.

States: REQUESTED, GRANTED, DENIED, EXPIRED, STALE, REVOKED. Initial: REQUESTED. Terminal: DENIED, EXPIRED, STALE, REVOKED.

Approval kinds: SPEC, DISCOVERY, TEST_REVIEW, ASK, ESCALATION, REVIEW, STAGING_DEPLOY, RELEASE, POLICY_CHANGE, HARNESS_PROMOTION, RISK_ACCEPTANCE.

```mermaid
stateDiagram-v2
  [*] --> REQUESTED
  REQUESTED --> GRANTED: A01
  REQUESTED --> DENIED: A02
  REQUESTED --> EXPIRED: A03
  GRANTED --> STALE: A04
  REQUESTED --> STALE: A04
  GRANTED --> REVOKED: A05
```

| ID | From | To | Trigger | Guard | Requires | Couples | Effects |
|---|---|---|---|---|---|---|---|
| A01 | REQUESTED | GRANTED | human.grant | approver is a human principal with the required role; separation of duties holds; expected_binds_digest equals the current binds digest | - | - | - |
| A02 | REQUESTED | DENIED | human.deny | the denier holds a role that may decide this approval kind (round 5, N4) | - | - | - |
| A03 | REQUESTED | EXPIRED | clock | expires_at passed (counts as deny for ASK and ESCALATION) | - | - | - |
| A04 | GRANTED, REQUESTED | STALE | dependency.new_version | a bound requirement, artifact, evidence or policy version changed | - | - | - |
| A05 | GRANTED | REVOKED | human.revoke | revoker has the required role | - | - | - |

## 6. Waiver

Gate waiver (A-VER-14). Separate entity from approval; carries authority, reason, accepted risk, compensating controls and expiry.

States: REQUESTED, ACTIVE, DENIED, EXPIRED, REVOKED, STALE. Initial: REQUESTED. Terminal: DENIED, EXPIRED, REVOKED, STALE.

```mermaid
stateDiagram-v2
  [*] --> REQUESTED
  REQUESTED --> ACTIVE: W01
  REQUESTED --> DENIED: W02
  ACTIVE --> EXPIRED: W03
  ACTIVE --> REVOKED: W04
  REQUESTED --> STALE: W05
  ACTIVE --> STALE: W05
```

| ID | From | To | Trigger | Guard | Requires | Couples | Effects |
|---|---|---|---|---|---|---|---|
| W01 | REQUESTED | ACTIVE | human.grant | every item is waivable (K3 section 6); all waiver fields present; approver authority sufficient; approver is human and not the author | - | - | gate.evaluate |
| W02 | REQUESTED | DENIED | human.deny \| rule.non_waivable | human branch: an authenticated session whose principal may decide waivers; rule branch: the waiver names a non-waivable item (round 6) | - | - | - |
| W03 | ACTIVE | EXPIRED | clock | expires_at passed | - | - | gate.evaluate |
| W04 | ACTIVE | REVOKED | human.revoke | the revoker holds a role that may decide waivers (round 5, N4) | - | - | gate.evaluate |
| W05 | REQUESTED, ACTIVE | STALE | dependency.new_version | the waived evidence or release digest changed | - | - | gate.evaluate |

## 7. Requirement

States: DRAFT, PROPOSED, APPROVED, SUPERSEDED, WITHDRAWN. Initial: DRAFT. Terminal: SUPERSEDED, WITHDRAWN.

```mermaid
stateDiagram-v2
  [*] --> DRAFT
  DRAFT --> PROPOSED: Q01
  PROPOSED --> APPROVED: Q02
  PROPOSED --> DRAFT: Q03
  APPROVED --> SUPERSEDED: Q04
  DRAFT --> APPROVED: Q06
  DRAFT --> WITHDRAWN: Q05
  PROPOSED --> WITHDRAWN: Q05
  APPROVED --> WITHDRAWN: Q05
```

| ID | From | To | Trigger | Guard | Requires | Couples | Effects |
|---|---|---|---|---|---|---|---|
| Q01 | DRAFT | PROPOSED | spec.submit | criteria linted; automated review report attached; the linked elicitation report has no BLOCKING ambiguity; every value not traced to a source is an assumption record | - | - | approval.request(SPEC) |
| Q02 | PROPOSED | APPROVED | approval.granted | SPEC approval bound to this version; the approver acknowledged every UNVALIDATED assumption on MANDATORY requirements | - | - | - |
| Q03 | PROPOSED | DRAFT | approval.denied | - | - | - | - |
| Q04 | APPROVED | SUPERSEDED | requirement.new_version_approved | an APPROVED requirement version supersedes this one (draft.3 reviewer 3) | - | - | invalidation.fan_out |
| Q06 | DRAFT | APPROVED | derivation.validated | derived requirement (requirement.derive from a DESIGN task, C10.1): the parent version is APPROVED and CURRENT; the controller found every child criterion traced to a parent criterion with no added behaviour (SR-14); otherwise the child must take Q01 and a SPEC approval | - | - | - |
| Q05 | DRAFT, PROPOSED, APPROVED | WITHDRAWN | human.withdraw | an authenticated principal holding the owner role (draft.3 reviewer 3, AT3-03) | - | - | invalidation.fan_out |

## 8. Side-effect intent

External side effects. Exactly one owner performs each step: a transition records intent.create (in the same transaction); the outbox dispatcher hands intent.execute to the side-effect executor (C02.6), which alone calls the external system; the reconciler only observes.

States: INTENDED, EXECUTING, CONFIRMED, UNKNOWN, MISMATCH, RECONCILED, ABORTED. Initial: INTENDED. Terminal: CONFIRMED, RECONCILED, ABORTED.

```mermaid
stateDiagram-v2
  [*] --> INTENDED
  INTENDED --> EXECUTING: I01
  EXECUTING --> CONFIRMED: I02
  EXECUTING --> UNKNOWN: I03
  UNKNOWN --> CONFIRMED: I04
  UNKNOWN --> ABORTED: I05
  UNKNOWN --> MISMATCH: I06
  MISMATCH --> RECONCILED: I07
  INTENDED --> ABORTED: I08
```

| ID | From | To | Trigger | Guard | Requires | Couples | Effects |
|---|---|---|---|---|---|---|---|
| I01 | INTENDED | EXECUTING | executor.claim | policy ALLOW recorded for this params_digest; fencing token current; no other intent on the same target is EXECUTING or UNKNOWN | - | - | - |
| I02 | EXECUTING | CONFIRMED | external.ok | external response observed by the executor: the executor's receipt for this intent is recorded (draft.3 reviewer 3, AT3-02) | - | - | - |
| I03 | EXECUTING | UNKNOWN | external.timeout \| executor.crash_recovered | - | - | - | reconciler.enqueue |
| I04 | UNKNOWN | CONFIRMED | reconciler.observed_done | the reconciler's receipt records the effect observed PRESENT at the target (draft.3 reviewer 3, AT3-02) | - | - | - |
| I05 | UNKNOWN | ABORTED | reconciler.observed_not_done | CONFIRMED absence only (external-operations.yaml): the target supports authoritative lookup by idempotency key or operation fingerprint, the settle window has elapsed, and two consecutive observations agree. A retry is a NEW intent and is created only if retry_safe holds | - | - | - |
| I06 | UNKNOWN | MISMATCH | reconciler.observed_different | - | - | - | escalation.create |
| I07 | MISMATCH | RECONCILED | human.resolve | an owner resolved the mismatch through an ESCALATION approval bound to the intent, and the resolution records the observed external state (PRESENT or ABSENT) with an observation reference (draft.3 reviewer 2, A2) | - | - | - |
| I09 | UNKNOWN | MISMATCH | reconciler.indeterminate | the target cannot confirm presence or absence (no authoritative lookup, observation inconsistent, or max reconcile attempts reached): stop and escalate; no automatic retry | - | - | escalation.create |
| I08 | INTENDED | ABORTED | policy.denied \| cancel | - | - | - | - |

## 9. Release

Staging authorisation and production release are separate decisions. Pre-staging gates are evaluated before staging; staging produces the level 5 evidence the Operations and Data gates need; all gates and the RELEASE approval are required before production. DEPLOYED requires a CONFIRMED full-rollout intent and a healthy observation window.

States: DRAFT, CANDIDATE, PRE_STAGING_CHECKS, STAGING_AUTHORIZED, DEPLOYING_STAGING, STAGING_VERIFYING, STAGING_VERIFIED, READY_FOR_PRODUCTION_APPROVAL, PRODUCTION_APPROVED, CANARY, PROMOTING, DEPLOYED, ROLLING_BACK, ROLLED_BACK, FAILED. Initial: DRAFT. Terminal: ROLLED_BACK, FAILED.

```mermaid
stateDiagram-v2
  [*] --> DRAFT
  DRAFT --> CANDIDATE: L01
  CANDIDATE --> PRE_STAGING_CHECKS: L02
  PRE_STAGING_CHECKS --> STAGING_AUTHORIZED: L03
  PRE_STAGING_CHECKS --> CANDIDATE: L04
  STAGING_AUTHORIZED --> CANDIDATE: L04
  STAGING_VERIFIED --> CANDIDATE: L04
  READY_FOR_PRODUCTION_APPROVAL --> CANDIDATE: L04
  PRODUCTION_APPROVED --> CANDIDATE: L04
  STAGING_AUTHORIZED --> DEPLOYING_STAGING: L05
  DEPLOYING_STAGING --> STAGING_VERIFYING: L06
  STAGING_VERIFYING --> STAGING_VERIFIED: L07
  STAGING_VERIFIED --> READY_FOR_PRODUCTION_APPROVAL: L08
  READY_FOR_PRODUCTION_APPROVAL --> PRODUCTION_APPROVED: L09
  PRODUCTION_APPROVED --> CANARY: L10
  CANARY --> PROMOTING: L11
  DEPLOYING_STAGING --> ROLLING_BACK: L12
  STAGING_VERIFYING --> ROLLING_BACK: L12
  CANARY --> ROLLING_BACK: L12
  PROMOTING --> ROLLING_BACK: L12
  ROLLING_BACK --> ROLLED_BACK: L13
  PROMOTING --> DEPLOYED: L14
  ROLLING_BACK --> FAILED: L15
  CANDIDATE --> FAILED: L16
  PRE_STAGING_CHECKS --> FAILED: L16
  STAGING_AUTHORIZED --> FAILED: L16
  STAGING_VERIFIED --> FAILED: L16
  READY_FOR_PRODUCTION_APPROVAL --> FAILED: L16
  PRODUCTION_APPROVED --> FAILED: L16
  DEPLOYED --> ROLLING_BACK: L17
```

| ID | From | To | Trigger | Guard | Requires | Couples | Effects |
|---|---|---|---|---|---|---|---|
| L01 | DRAFT | CANDIDATE | build.done | artifacts built by the build service with provenance and SBOM | - | - | - |
| L02 | CANDIDATE | PRE_STAGING_CHECKS | release.evaluate | - | - | - | verification.enqueue(release_pre_staging), gate.evaluate |
| L03 | PRE_STAGING_CHECKS | STAGING_AUTHORIZED | staging.authorized | every applicable PRE_STAGING gate PASS or WAIVED; K3 section 5 verification for the staging target passed; K6 decision for deploy(staging) is ALLOW, or a STAGING_DEPLOY approval is GRANTED and bound to the artifact digests | gates: PRE_STAGING; approvals_or_allow: STAGING_DEPLOY | - | release.freeze_digest |
| L04 | PRE_STAGING_CHECKS, STAGING_AUTHORIZED, STAGING_VERIFIED, READY_FOR_PRODUCTION_APPROVAL, PRODUCTION_APPROVED | CANDIDATE | gate.not_ready \| approval.stale \| approval.revoked \| evidence.stale \| policy.changed | a required gate is FAIL, PENDING or STALE, a bound approval became STALE or REVOKED, bound evidence was revoked, or the policy bundle changed, before any deployment intent exists | - | - | - |
| L05 | STAGING_AUTHORIZED | DEPLOYING_STAGING | deploy.start | staging authorisation (gates, K3 section 5 verification, ALLOW decision or STAGING_DEPLOY approval) still current and the release digests unchanged, checked in this transaction | - | - | intent.create(DEPLOY_STAGING) |
| L06 | DEPLOYING_STAGING | STAGING_VERIFYING | intent.confirmed | DEPLOY_STAGING intent CONFIRMED and the deployed digests observed on the staging target | intents_confirmed: DEPLOY_STAGING | - | verification.enqueue(level5_staging) |
| L07 | STAGING_VERIFYING | STAGING_VERIFIED | staging.checks_passed | signed CURRENT level 5 evidence: smoke, recovery, rollback rehearsal and (when data changes) migration rehearsal PASS, bound to the release digests; CURRENT PASS STAGING product validation session for the release artifacts and no OPEN mandatory defect ticket (FR-VR-37) | evidence_level5: True | - | gate.evaluate |
| L08 | STAGING_VERIFIED | READY_FOR_PRODUCTION_APPROVAL | gates.evaluated | every applicable gate (both stages, including OPERATIONS and DATA) PASS or WAIVED with CURRENT evidence | gates: ALL | - | approval.request(RELEASE) |
| L09 | READY_FOR_PRODUCTION_APPROVAL | PRODUCTION_APPROVED | approval.granted | RELEASE approval GRANTED, bound to artifact digests and evidence IDs; separation of duties | approvals: RELEASE | - | - |
| L10 | PRODUCTION_APPROVED | CANARY | deploy.canary | K3 section 5 verification passed again for the production target | - | - | intent.create(DEPLOY_CANARY) |
| L11 | CANARY | PROMOTING | canary.healthy | DEPLOY_CANARY intent CONFIRMED; health signals within SLO for every canary stage | intents_confirmed: DEPLOY_CANARY | - | intent.create(DEPLOY_FULL) |
| L12 | DEPLOYING_STAGING, STAGING_VERIFYING, CANARY, PROMOTING | ROLLING_BACK | health.breach \| deploy.failed \| staging.checks_failed \| authorization.revoked | - | - | - | intent.create(ROLLBACK) |
| L13 | ROLLING_BACK | ROLLED_BACK | intent.confirmed | ROLLBACK intent CONFIRMED and the previous digests observed on every target | intents_confirmed: ROLLBACK | - | - |
| L14 | PROMOTING | DEPLOYED | deploy.confirmed | DEPLOY_FULL intent CONFIRMED by the executor or reconciler (deployed digest observed on all production targets) and post-deployment health within SLO for the observation window | intents_confirmed: DEPLOY_FULL | P13 | - |
| L15 | ROLLING_BACK | FAILED | intent.mismatch \| intent.aborted | rollback could not be confirmed; SEV1 incident opened | - | - | escalation.create, incident.create |
| L16 | CANDIDATE, PRE_STAGING_CHECKS, STAGING_AUTHORIZED, STAGING_VERIFIED, READY_FOR_PRODUCTION_APPROVAL, PRODUCTION_APPROVED | FAILED | verify.refused \| human.abandon | K3 section 5 refused, or the owner abandoned the candidate | - | - | - |
| L17 | DEPLOYED | ROLLING_BACK | incident.rollback | an open production-health incident of this release requires ROLLBACK (K10 policy for HIGH and CRITICAL risk; round 5) | - | - | intent.create(ROLLBACK) |

## 10. Coupled transitions

A transition with couples: [X] commits atomically with X when both are enabled. A task transition with couples fires alone only when no coupled run transition is enabled and the run is not live. A run transition with couples fires alone only if alone: always, or alone: if_no_partner and none of its alone_partners (default: all coupled task transitions) is enabled; tools/validate_contracts.py explores the product state space of task x execution_run under these couplings and checks the invariants below.

| Task transition | Run transitions it commits with |
|---|---|
| T03 READY → LEASED | R06, R08 |
| T04 LEASED → RUNNING | R04, R07 |
| T05 LEASED → READY | R02, R13, R14 |
| T06 RUNNING → VERIFYING | R12 |
| T07 RUNNING, VERIFYING → SUSPENDED | R05 |
| T08 RUNNING → READY | R14 |
| T09 RUNNING → FAILED_RETRYABLE | R13 |
| T10 RUNNING, LEASED, VERIFYING → FAILED_TERMINAL | R09, R13, R14, R16 |
| T18 PENDING, BLOCKED, READY, FAILED_RETRYABLE, FAILED_TERMINAL, SUSPENDED → CANCELLED | R15 |
| T19 LEASED, RUNNING, VERIFYING → CANCELLED | R11, R16 |
| T20 PENDING, BLOCKED, READY, LEASED, RUNNING, SUSPENDED, VERIFYING, SUCCEEDED, FAILED_RETRYABLE, FAILED_TERMINAL → INVALIDATED | R09, R11, R15, R16 |

## 11. Cross-machine invariants

Checked over the reachable product state space by `validate_contracts.py` (CHK-02 task and run, CHK-10 effects, CHK-11 release).

| ID | Invariant |
|---|---|
| INV-01 | Task LEASED implies its current run is REQUESTED, NEGOTIATING, STARTING, RESUMING or CANCELLING. |
| INV-02 | Task RUNNING implies its current run is RUNNING or CANCELLING (cancel requested, confirmation pending). |
| INV-03 | Task VERIFYING implies its current run is COMPLETED. |
| INV-04 | Task SUSPENDED implies its current run is SUSPENDED (suspended_from RUNNING) or COMPLETED (suspended_from VERIFYING). |
| INV-05 | Task PENDING, BLOCKED, READY, SUCCEEDED or FAILED_RETRYABLE implies no live run (current run absent, terminal, or SUSPENDED awaiting resume or restart); FAILED_TERMINAL additionally allows a CANCELLING run whose lease is already revoked (T10 coupled with R09). |
| INV-06 | Task CANCELLED or INVALIDATED implies the current run is absent, terminal or CANCELLING (late results fail the fencing check). |
| INV-07 | No transition resumes an EXPIRED, FAILED or SUPERSEDED run; recovery after those is a new run from the last checkpoint. |
| INV-08 | Release DEPLOYED implies a CONFIRMED DEPLOY_FULL intent; ROLLED_BACK implies a CONFIRMED ROLLBACK intent. |
| INV-09 | Every gate a release guard requires has its evidence producible in a release state reachable before that guard (no circular prerequisite). |
| INV-10 | Every effect is owned by exactly one module; external effects are performed only by the side-effect executor through an intent. |
| INV-11 | A cancelled task with an EXECUTING or UNKNOWN intent keeps its dependants BLOCKED until the intent is CONFIRMED, ABORTED or RECONCILED. |
| INV-12 | From every reachable task state that is not terminal and not SUCCEEDED, CANCELLED is reachable; from every reachable non-terminal task state, INVALIDATED is reachable (cancel and invalidation are never blocked by the run state); a run that has not started (REQUESTED or NEGOTIATING) is cancelled without starting the runtime (R16). |
| INV-13 | At most one intent per operation fingerprint (kind, target, params_digest) is non-ABORTED; a successor intent exists only if its predecessor was ABORTED by confirmed absence (I05) or the target declares native idempotency (external-operations.yaml). No external operation is performed twice (G20). |
| INV-14 | Task SUCCEEDED implies its expected obligation set was complete and every mandatory obligation had CURRENT signed PASS evidence at the time of T12; for IMPLEMENTATION and REPAIR the set is non-empty (G04). |
| INV-15 | No authoritative status (semantic-rules.yaml derived fields) is ever taken from an agent proposal: it is computed by the control plane or the verification controller from evidence, and a proposal that sets one is rejected (G05). |
| INV-16 | A lease, a deployment intent and an external call are issued only after their authorisation predicates were re-evaluated in the same transaction (G06): a revoked or STALE approval, requirement or evidence observed before that point prevents the action. |
| INV-17 | A transition commits only if every coupled machine either takes an applicable coupled transition in the same transaction or is left in a state that satisfies INV-01..06 (no task READY, SUCCEEDED or FAILED_RETRYABLE with a live or CANCELLING run). Found by the draft.3 random-walk property test: T08 (run.expired) could leave a READY task with a CANCELLING run. |

## 12. Effect registry

A transition only records effects. `in_txn` effects are written in the transition's own transaction; `outbox` effects are dispatched after commit by the outbox dispatcher (LLD C02.8). Exactly one module owns each effect, and only `intent.execute`, run by the side-effect executor, touches an external system.

| Effect | Timing | Owner | Idempotency | External | Single site | Note |
|---|---|---|---|---|---|---|
| `lease.grant` | in_txn | C03.leases | TXN | no | - |  |
| `lease.release` | in_txn | C03.leases | TXN | no | - |  |
| `lease.revoke` | in_txn | C03.leases | TXN | no | - |  |
| `run.create_or_resume` | in_txn | C03.scheduler | TXN | no | - | creates a REQUESTED run (outbox runtime.negotiate) or applies R06/R08 to a SUSPENDED run |
| `run.create_restart` | in_txn | C03.scheduler | TXN | no | - |  |
| `runtime.exclude_if_rejected` | in_txn | C03.scheduler | TXN | no | - |  |
| `runtime.negotiate` | outbox | C11.adapter_manager | KEYED | no | - |  |
| `runtime.start` | outbox | C11.adapter_manager | KEYED | no | yes | idempotency_key = run_id + fencing token; the adapter returns the same start-ack for a repeat (K1 section 4) |
| `runtime.resume` | outbox | C11.adapter_manager | KEYED | no | yes |  |
| `runtime.cancel` | outbox | C11.adapter_manager | KEYED | no | - |  |
| `sandbox.create` | outbox | C19.sandbox_manager | KEYED | no | - |  |
| `sandbox.destroy` | outbox | C19.sandbox_manager | KEYED | no | - |  |
| `sandbox.pause_or_destroy` | outbox | C19.sandbox_manager | KEYED | no | - |  |
| `credentials.revoke` | outbox | C19.broker | KEYED | no | - |  |
| `verification.enqueue` | outbox | C13.controller | KEYED | no | - |  |
| `defect_report.deliver` | outbox | C13.sanitizer | KEYED | no | - |  |
| `gate.evaluate` | outbox | C14.evaluator | KEYED | no | - |  |
| `scheduler.wake` | outbox | C03.scheduler | KEYED | no | - |  |
| `checkpoint.tag_last_good` | outbox | C02.checkpoints | KEYED | no | - |  |
| `capability_register.update` | in_txn | C03.convergence | TXN | no | - |  |
| `attempt.increment` | in_txn | C03.scheduler | TXN | no | - |  |
| `attempt.reset` | in_txn | C03.scheduler | TXN | no | - |  |
| `expiry.increment` | in_txn | C03.scheduler | TXN | no | - |  |
| `dependants.block` | in_txn | C03.scheduler | TXN | no | - |  |
| `escalation.create` | in_txn | C04.approvals | TXN | no | - |  |
| `approval.request` | in_txn | C04.approvals | TXN | no | - |  |
| `evidence.mark_stale` | in_txn | C18.thread | TXN | no | - |  |
| `gate.invalidate_evidence` | in_txn | C14.release_gate | TXN | no | - | drops the STALE gate's collected evidence so that G04 cannot re-PASS on evidence for superseded dependencies (draft.3 reviewer 3, AT3-09) |
| `release.freeze_digest` | in_txn | C14.release_gate | TXN | no | - | records the manifest digest authorised at L03; L05, L10 and L11 require it unchanged (draft.3 reviewer 2, A6) |
| `invalidation.fan_out` | in_txn | C03.replanner | TXN | no | - |  |
| `planning_task.create` | in_txn | C03.planner_queue | TXN | no | - |  |
| `tasks.cancel_all` | in_txn | C03.scheduler | TXN | no | - |  |
| `reconciler.enqueue` | outbox | C02.reconciler | KEYED | no | - |  |
| `incident.create` | in_txn | C16.incidents | TXN | no | - |  |
| `intent.create` | in_txn | C02.intents | TXN | no | - | creates an INTENDED intent and the outbox item intent.execute; refused unless retry_safe holds for the operation fingerprint (INV-13) |
| `intent.execute` | outbox | C02.side_effect_executor | INTENT | yes | yes | the ONLY caller of external systems; never named directly in a transition |
