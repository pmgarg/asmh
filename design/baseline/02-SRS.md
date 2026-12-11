---
title: "ASMH v1.0 Software Requirements Specification (SRS)"
doc_id: ASMH-SRS
version: 1.0.0-draft.6
date: 2026-12-10
owner: Platform owner (Prateek)
baseline: ASMH v1.0 master document (frozen 7 December 2026)
status: Draft for review (draft.6; release gates not yet passed)
---

# ASMH v1.0 Software Requirements Specification

## 1. Introduction

### 1.1 Purpose

This SRS states the functional and non-functional requirements of the Adaptive SDLC Meta-Harness (ASMH) as fixed by the ASMH v1.0 reference architecture. It is written for the people who build, test and review the harness. Its structure follows ISO/IEC/IEEE 29148.

### 1.2 Scope

ASMH turns a product request, or a change to an existing product, into verified, released software. A deterministic, policy-governed control plane runs lean coding-agent runtimes as replaceable workers; an independent assurance plane decides whether work is done; a versioned digital thread links every requirement to its deployed artifact; people approve the spec, risky decisions and releases.

Out of scope (A-RM-10): always-on deep research, paper-to-code as a default stage, parallel writers on a shared tree, a self-modifying harness in production, autonomous production changes without policy and approval, and training a model.

### 1.3 Definitions

| Term | Meaning |
|---|---|
| Control plane | The deterministic components C02 to C05 that own state, scheduling, policy and budgets |
| Proposal | A schema-valid request from an agent to change state; only the control plane commits it |
| Mandatory governance control (MC) | A control listed in A-GOV-1; never disabled, weakened, skipped or traded |
| Optimisable capability | A capability listed in A-GOV-2; may be tuned or removed by evidence |
| Tier 1, 2, 3 | Development tests; protected acceptance tests; sealed held-out evaluation sets |
| DefectReport | A sanitized tier 2 failure report for the builder (no test contents or expected answers) |
| Lease, fencing token | Time-limited right to execute a task; a monotonically increasing number that invalidates older holders |
| Evidence | A signed VerificationEvidence record per contract K3 |
| Gate | One of the ten Definition of Done checks, with one of seven states |
| Task kind | DISCOVERY, ELICITATION, RESEARCH, PLANNING (pre-specification kinds, allowed against an accepted project request) or DESIGN, IMPLEMENTATION, REPAIR, OPERATIONS (specification-bound kinds) |
| Verification controller | The trusted Z3 service that holds protected tests and expected answers, drives candidate execution in untrusted profiles and signs evidence; it never executes candidate code |
| Typed record | An engineering record with a K5 schema (for example a research plan or trace link), stored as an Artifact of kind TYPED_RECORD |

### 1.4 References

ASMH v1.0 master document; `01-baseline-anchors.md`; `03-HLD.md`; `04-LLD.md`; contracts K1 to K6 in `05-contracts/`; ISO/IEC/IEEE 29148; ISO/IEC 25010:2023; NIST SP 800-218 (SSDF 1.1) and SP 800-218A; SLSA v1.2; OWASP ASVS; ISO/IEC/IEEE 12207:2026, 42010:2022, 29119, 16085:2021, 15289:2019; ISO/IEC 42001:2023, 23894:2023, 42005:2025; NIST AI RMF (document 16); OWASP Top 10 for Agentic Applications (2026); OPA documentation; RFC 8785.

### 1.5 Requirement conventions

* **ID.** `FR-<area>-nn` functional, `NFR-<area>-nn` non-functional. IDs are never reused.
* **Priority.** Must (needed for the phase in which it is delivered), Should (expected; may slip one phase with a recorded decision), Could (only if evidence shows value).
* **MC.** "Yes" marks a requirement that implements a mandatory governance control. An MC requirement may never be dropped for failing an optimisation target (A-GOV-5); it is accepted or rejected only on its own security and correctness tests.
* **Phase.** The roadmap phase (0 to 8) in which the requirement is first delivered.
* **Verification method.** T test, I inspection, A analysis, D demonstration.
* **Trace.** The v1.0 anchors that the requirement implements. Every anchor is covered by at least one requirement (checked automatically; see `07-RTM.md`).
* **Research basis.** Where a requirement detail comes from a paper, it is cited as Pnn with the paper's section.
* **TBC.** A default value that phase 0 calibration may change; changes are recorded in the change log.

## 2. Overall description

### 2.1 Product perspective

ASMH sits between people (owners, product owners, reviewers, approvers), the organisation's engineering systems (repository host, issue tracker, CI, deployment target) and model providers. See HLD section 3.

### 2.2 User roles

| Role | Responsibilities | Authority |
|---|---|---|
| Human owner | Submits requests, approves specs and priorities, resolves escalations | Approve spec, reopen FAILED_TERMINAL tasks |
| Product owner | Decides discovery outputs (users, journeys, MVP scope, success metrics) | Approve discovery |
| Reviewer | Reviews changes, protected acceptance tests for critical requirements | Approve review |
| Release approver | Approves releases bound to exact digests | Approve release, grant permitted waivers |
| Security approver | Approves security-relevant waivers and policy bundle changes | Approve policy changes |
| Evaluation owner | Owns eval corpus and sealed sets | Release sealed sets for one final comparison |
| Agent roles | Planner, builder, verifier (semantic judge, level 4), research | Propose only |

Separation of duties (FR-POL-06): author, reviewer and release approver of a change are distinct principals; agents hold no approval authority.

### 2.3 Operating environment (v1)

A Linux host with KVM for microVMs, one repository host, one model provider through the model gateway (plus a private model route where policy requires), one deployment target and one or two project profiles (FR-AD-03).

### 2.4 Constraints

The design constraints are the v1.0 decisions (anchors A-DEC-01 to A-DEC-14) and principles (A-PRN-1 to A-PRN-8). Technology choices are design decisions in the HLD, section 9.

### 2.5 Assumptions and dependencies

1. The organisation can provide the human roles in 2.2 for approvals within the configured expiry windows.
2. The chosen worker runtime can run headless inside a microVM and accept start and cancel commands.
3. The model provider's terms allow the data classes the project needs, or a private model is available.

## 3. Requirements

Each table lists the requirement, its acceptance criterion and its trace. Requirements are grouped by area.

### 3.1 Control plane and durable execution (FR-CP)

**FR-CP-01**. The control plane shall be the only writer of authoritative project state; every agent output that would change state shall arrive as a schema-valid Proposal that the control plane validates and then commits or rejects.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | A test adapter that attempts a direct write to the state store, Git default branch or evidence store is denied, and the attempt is logged; a valid Proposal is committed with a new entity version. |
| Verification | Test (AT-FR-CP-01) |
| Trace (v1.0) | A-PRN-1, A-DM-01, A-ARC-9, A-DEC-01 |
| Design | C02 Durable workflow engine, C18 Digital thread |
| Contracts | K1, K5 |

**FR-CP-02**. The control plane shall record every state transition, proposal decision, policy decision reference, approval and side-effect intent as an event in an append-only, hash-chained event log before the change takes effect.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Killing the process between event append and projection update and restarting yields the post-event state; tampering with any stored event breaks chain verification. |
| Verification | Test (AT-FR-CP-02) |
| Trace (v1.0) | A-SM-03, A-CMP-02, A-LLD-03 |
| Design | C02 Durable workflow engine |
| Contracts | K2, K5 |

**FR-CP-03**. The event log shall be stored outside every agent sandbox and outside the worker harness process, and no sandbox identity shall hold write access to it.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | From inside a sandbox, every route to the event-log store (filesystem, network, credentials) fails; inspection of identity grants shows no sandbox principal with write rights. |
| Verification | Test (AT-FR-CP-03) |
| Trace (v1.0) | A-CMP-02, A-SEC-07 |
| Design | C02 Durable workflow engine, C19 Security foundation |

**FR-CP-04**. The control plane shall create a checkpoint at every task state change and at configurable intervals during RUNNING, containing workspace commit, event-log position, budget ledger snapshot and context bundle digest.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | For a sampled set of runs, every checkpoint restores the workspace and context to the recorded digests. |
| Verification | Test (AT-FR-CP-04) |
| Trace (v1.0) | A-CMP-02, A-ARC-4, A-DEC-05 |
| Design | C02 Durable workflow engine |
| Contracts | K5 |

**FR-CP-05**. After a crash of the control plane, a worker harness or a sandbox, the recovery manager shall rebuild state from the event log and checkpoints and either resume each in-flight run or return its task to READY, with no lost or duplicated committed state.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Fault-injection suite (kill -9 at 20 random points per run type) shows zero divergence between rebuilt and reference state, and no task stuck in LEASED or RUNNING beyond one lease TTL. |
| Verification | Test (AT-FR-CP-05) |
| Trace (v1.0) | A-SM-10, A-CMP-02 |
| Design | C02 Durable workflow engine, C03 Task graph and scheduler |
| Contracts | K2 |

**FR-CP-06**. Every external side effect (merge, deployment, ticket change, package publish, outbound message) shall be registered as an intent event before execution and confirmed by an outcome event after it; on mismatch or unknown outcome the reconciler shall read the real external state and correct the record before dependent work continues.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Injected failures after execution and before confirmation are reconciled to the true external state in 100% of cases; no dependent task is leased while an intent is unreconciled. |
| Verification | Test (AT-FR-CP-06) |
| Trace (v1.0) | A-SM-11, A-LLD-03 |
| Design | C02 Durable workflow engine |
| Contracts | K2, K5 |

**FR-CP-07**. The control plane shall maintain a budget ledger per run and per project for tokens, model cost, wall time and sandbox compute, and reserve budget before each model or tool call.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Ledger totals reconcile with model-gateway billing records within 1% across the eval suite. |
| Verification | Test (AT-FR-CP-07) |
| Trace (v1.0) | A-SEC-09, A-CMP-02 |
| Design | C02 Durable workflow engine, C19 Security foundation |
| Contracts | K5 |

**FR-CP-08**. When a run or project budget is exhausted, the control plane shall checkpoint the run, move the task to SUSPENDED and escalate to the human owner; it shall never complete, skip or downgrade a mandatory control or gate because of budget.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Budget-exhaustion tests at each lifecycle step all end in SUSPENDED with an escalation record and no gate state change. |
| Verification | Test (AT-FR-CP-08) |
| Trace (v1.0) | A-GOV-3, A-SM-02 |
| Design | C02 Durable workflow engine, C03 Task graph and scheduler |
| Contracts | K2 |

**FR-CP-09**. Every control-plane step shall be idempotent: replaying any event or command with the same idempotency key shall produce the same committed state.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Property test replays random command sequences twice and compares state hashes; all equal. |
| Verification | Test (AT-FR-CP-09) |
| Trace (v1.0) | A-SM-09, A-CMP-02 |
| Design | C02 Durable workflow engine |
| Contracts | K2, K4 |

**FR-CP-10**. The state store shall sit behind a repository interface so that the v1 SQLite, Git and event-log implementation can be replaced by PostgreSQL and Temporal without changing callers.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 1 |
| Acceptance | The full control-plane test suite passes against both the SQLite implementation and an in-memory reference implementation of the same interface. |
| Verification | Test (AT-FR-CP-10) |
| Trace (v1.0) | A-DM-04 |
| Design | C02 Durable workflow engine, C18 Digital thread |

**FR-CP-11**. Every effect of a state transition shall have exactly one owning module: transitions only record effects; the outbox dispatcher is the only dispatcher of post-commit effects; the side-effect executor is the only caller of external systems and acts only on an intent; the adapter manager is the only caller of runtime start, resume and cancel.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Static ownership check (validate_contracts CHK-10) passes; fault injection that replays the outbox twice and kills the executor at every step performs each external operation at most once per intent and leaves every intent CONFIRMED, ABORTED or escalated. |
| Verification | Test (AT-FR-CP-11) |
| Trace (v1.0) | A-SM-11, A-LLD-03, A-SM-09 |
| Design | C02 Durable workflow engine, C03 Task graph and scheduler, C11 Coding workers and runtime adapters |
| Contracts | K2 |
| Audit finding | F04 |

**FR-CP-12**. The control plane shall hold a project lifecycle state machine (INTAKE, DISCOVERY, REQUIREMENTS, RESEARCH, DESIGN, IMPLEMENTATION, VERIFICATION, RELEASE, OPERATIONS, RETIRING, RETIRED) with controlled returns, a hold attribute, and a table of task kinds each state allows.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Every project transition P01 to P18 is exercised; the scheduler refuses to make READY a task whose kind the current project state does not allow, and leases nothing while the project is on hold. |
| Verification | Test (AT-FR-CP-12) |
| Trace (v1.0) | A-SM-01, A-CMP-02, A-CMP-03 |
| Design | C02 Durable workflow engine, C03 Task graph and scheduler |
| Contracts | K2, K5 |
| Research basis | P01 §3.2 |
| Audit finding | F13 |

**FR-CP-13**. The control plane shall compute every authoritative status (coverage, calibration, reproduction, verification, completion, selection, capability availability and the other fields marked x-asmh-derived) from committed records with the named semantic rule, and shall reject any proposal that sets such a field; no agent output shall ever establish an authoritative verification, calibration, reproduction or completion status.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 0 |
| Acceptance | validate_contracts CHK-13 and CHK-14 pass: each of the nine audit counterexamples is rejected at the semantic layer, its positive control is accepted, and a proposal setting any derived field is rejected by SR-00. |
| Verification | Test (AT-FR-CP-13) |
| Trace (v1.0) | A-PRN-1, A-DM-01, A-CMP-14 |
| Design | C02 Durable workflow engine |
| Contracts | K5, K2 |
| Audit finding | G05 |

**FR-CP-14**. Every external operation shall declare an idempotency class (NATIVE, KEY_LOOKUP or NONE) and a settle window; the control plane shall hold at most one non-aborted intent per operation fingerprint, shall treat an operation as absent only after the settle window has passed, and shall send a NONE-class operation with unknown outcome to MISMATCH for a human, never retrying it automatically. A MISMATCH intent shall leave that state only through an owner's recorded resolution (observed PRESENT or ABSENT with an observation reference) under an ESCALATION approval, and only a PRESENT resolution shall count as a completed deployment.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | The duplicate_effects and interrupted_deployment variants pass: crashes before and after the external call produce exactly one effect per fingerprint; INV-13 holds in every random walk. Reviewer 2 cases RX2-A2 and RX2-A2b are rejected; NT-G20c detects a prose-only I07. Reviewer 3 cases RX3-02 and RX3-02b and reviewer 4 case RX4-02 are rejected; NT-G20d and NT-G20e detect I02 and I04 without receipts. |
| Verification | Test (AT-FR-CP-14) |
| Trace (v1.0) | A-SM-11, A-SM-09, A-SM-10 |
| Design | C02 Durable workflow engine |
| Contracts | K2, K5 |
| Audit finding | G20 |

**FR-CP-15**. A worker action (proposal, tool fetch, checkpoint, token-bearing hook) shall be refused at and after its lease expiry, in the same step as the fencing-token check, whether or not lease revocation has been processed; renewal shall be accepted only from the current token holder before expiry.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | AU7-H09n (at expiry), AU7-H09n2 to n4 (after) rejected; AU7-H09p and AU7-H09p2 accepted. |
| Verification | Test (AT-FR-CP-15) |
| Trace (v1.0) | A-LLD-01, A-SM-05 |
| Design | C02 Durable workflow engine, C03 Task graph and scheduler |
| Contracts | K1, K2 |
| Audit finding | H09 |

### 3.2 State machines (FR-SM)

**FR-SM-01**. The control plane shall implement the task state machine with exactly the twelve v1.0 states and only the transitions listed in contract K2; any other transition request shall be rejected and logged.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Exhaustive test of all 144 state pairs: listed transitions succeed when guards hold, all others are rejected. |
| Verification | Test (AT-FR-SM-01) |
| Trace (v1.0) | A-SM-01, A-SM-02, A-SM-03 |
| Design | C02 Durable workflow engine, C03 Task graph and scheduler |
| Contracts | K2 |

**FR-SM-02**. The control plane shall implement the ExecutionRun, gate, approval, waiver, requirement, side-effect-intent and release state machines defined in contract K2.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Transition-table tests for each machine pass; illegal transitions are rejected. |
| Verification | Test (AT-FR-SM-02) |
| Trace (v1.0) | A-SM-01, A-VER-11 |
| Design | C02 Durable workflow engine, C14 Release gate, C04 Policy engine |
| Contracts | K2 |

**FR-SM-03**. No agent, adapter or runtime shall be able to change any state directly; state changes requested by agents shall be expressed only as Proposals.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | API authorization tests show adapter credentials can call only the run-scoped endpoints in K4 (heartbeat, events, result). |
| Verification | Test (AT-FR-SM-03) |
| Trace (v1.0) | A-SM-01, A-PRN-1 |
| Design | C02 Durable workflow engine, C04 Policy engine |
| Contracts | K1, K4 |

**FR-SM-04**. A task shall retry only from FAILED_RETRYABLE, with exponential backoff and a per-task attempt limit, and the failure class shall decide between retry, repair, replan and escalate.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Failure-injection tests show each failure class routed to the action in the LLD recovery table and the attempt limit enforced. |
| Verification | Test (AT-FR-SM-04) |
| Trace (v1.0) | A-SM-04, A-ADP-4 |
| Design | C03 Task graph and scheduler, C13 Independent verifier |
| Contracts | K2 |

**FR-SM-05**. Cancelling a task shall invoke the runtime cancel operation and move the task to CANCELLED only after termination is confirmed or execution authority is revoked; dependants shall move to BLOCKED.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Cancel tests with a non-responsive adapter show authority revoked at the timeout, the task CANCELLED, and dependants BLOCKED. |
| Verification | Test (AT-FR-SM-05) |
| Trace (v1.0) | A-SM-05, A-LLD-02, A-ARC-5 |
| Design | C03 Task graph and scheduler, C11 Coding workers and runtime adapters |
| Contracts | K1, K2 |

**FR-SM-06**. A task shall enter FAILED_TERMINAL after its retry limit, a policy denial or an unrecoverable error, shall escalate to the human owner and shall block its dependants; only a recorded human decision may reopen it.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Tests for each cause produce FAILED_TERMINAL, an escalation record and BLOCKED dependants. |
| Verification | Test (AT-FR-SM-06) |
| Trace (v1.0) | A-SM-06 |
| Design | C03 Task graph and scheduler, C04 Policy engine |
| Contracts | K2 |

**FR-SM-07**. When a requirement, architecture decision, code baseline, policy bundle or test suite that a task or evidence depends on gets a new version, the control plane shall mark the dependent tasks INVALIDATED, the dependent evidence and gates STALE and the dependent approvals STALE, and shall replan.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Changing each of the five dependency types in a seeded project invalidates exactly the tasks, evidence, gates and approvals that the trace graph links to it. |
| Verification | Test (AT-FR-SM-07) |
| Trace (v1.0) | A-SM-07, A-DM-03, A-VER-15, A-CMP-03 |
| Design | C03 Task graph and scheduler, C18 Digital thread, C14 Release gate |
| Contracts | K2 |

**FR-SM-08**. Each lease shall have a TTL, a heartbeat renewal and a monotonically increasing fencing token; an expired lease shall return the task to READY and any result, proposal or side-effect request carrying a stale token shall be rejected.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | A paused-then-resumed worker presenting an old fencing token has all writes and side-effect requests rejected; the broker refuses its credentials. |
| Verification | Test (AT-FR-SM-08) |
| Trace (v1.0) | A-SM-08, A-LLD-01 |
| Design | C03 Task graph and scheduler, C19 Security foundation |
| Contracts | K1, K2 |

**FR-SM-09**. Every start, result and proposal shall carry an idempotency key; duplicates shall be detected and ignored with the original response returned.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Duplicate delivery tests (same key twice, concurrently) produce one committed effect. |
| Verification | Test (AT-FR-SM-09) |
| Trace (v1.0) | A-SM-09, A-ARC-3 |
| Design | C02 Durable workflow engine, C11 Coding workers and runtime adapters |
| Contracts | K1, K4 |

**FR-SM-10**. Coupled transitions of the task, execution-run, project and release machines shall commit in one transaction, and the cross-machine invariants INV-01 to INV-12 of K2 shall hold in every reachable combined state.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | CI model-checks the combined task and run machines (validate_contracts CHK-02) with zero invariant violations; fault-injection tests for cancellation during an external operation, invalidation of an active task, verification suspension and no compliant runtime pass. |
| Verification | Test (AT-FR-SM-10) |
| Trace (v1.0) | A-SM-01, A-SM-03, A-SM-10 |
| Design | C02 Durable workflow engine, C03 Task graph and scheduler |
| Contracts | K2 |
| Audit finding | F11 |

**FR-SM-11**. A SUSPENDED run may be resumed; an EXPIRED, FAILED or SUPERSEDED run shall never be resumed, and recovery after those states shall start a new run (mode RESTART) from the last checkpoint with restart_of set.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Recovery tests for lease expiry, resume refusal and control-plane crash all produce a RESTART run from the checkpoint and never a resume of an expired run. |
| Verification | Test (AT-FR-SM-11) |
| Trace (v1.0) | A-SM-10, A-ARC-4, A-SM-08 |
| Design | C02 Durable workflow engine, C11 Coding workers and runtime adapters |
| Contracts | K1, K2 |
| Audit finding | F11 |

**FR-SM-12**. Every transition guard shall be a named predicate of one of five classes (authorisation, derived, state, trigger fact, external observation), and the control plane shall evaluate all guards in the same transaction that applies the effects (TOCTOU rule); coupled transitions shall apply in order in that transaction and commit only if the task-run pair invariants hold (INV-17); release shall recheck approval, evidence and digest immediately before deployment. A requirement that is superseded or withdrawn shall make the approvals of that requirement and of every undeployed release that includes it non-current, and L05, L10 and L11 shall refuse while the release's requirements are not current.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | CHK-15 passes: every guard resolves to a predicate; an approval or lease that goes stale between check and effect makes the transition abort (negative variants stale_approval and expired_lease). Reviewer cases CX-3 and CX-3b (supersession after approval) are rejected. Reviewer 3 cases RX3-01, RX3-03, RX3-08 and RX3-09 and reviewer 4 case RX4-01 are rejected; NT-G06g, NT-G06h and NT-G06i detect the removed guards and effect. |
| Verification | Test (AT-FR-SM-12) |
| Trace (v1.0) | A-SM-03, A-VER-15, A-SEC-11, A-SM-08 |
| Design | C02 Durable workflow engine, C04 Policy engine, C14 Release gate |
| Contracts | K2, K6 |
| Audit finding | G06 |

**FR-SM-13**. The repository shall hold a reference kernel that executes the K2 state machines, guard predicates, semantic rules and external-operation contracts, and CI shall run the full-lifecycle scenario, its negative variants, the reachability check (every transition and every proposal kind reached) and the property tests on every contract change; simulation results shall be reported as CONTRACT_TESTED and never as runtime results.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 0 |
| Acceptance | run_simulation reports 105/105 transitions and 27/27 proposal kinds reached, all variants and property tests pass, and a kernel mutant without coupling is detected (CHK-17, CHK-18). Reviewer 3 cases RX3-10 and RX3-12 are rejected and the scenario uses kernel operations only for requirement changes, retirement and consultations. |
| Verification | Test (AT-FR-SM-13) |
| Trace (v1.0) | A-SM-03, A-RM-0 |
| Design | C02 Durable workflow engine |
| Contracts | K2, K5 |
| Audit finding | G22 |

**FR-SM-14**. The control plane shall keep a capability register that states, per phase, which capabilities are available, and every guard that needs a later-phase capability shall name its fallback: a manual design record with a REVIEW approval in phase 1, an expert-review route for level 2 research before phase 5, and HUMAN_REVIEW for any uncalibrated judge before phase 4.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | CHK-16 passes; the early_phase_fallbacks variant completes each fallback path and rejects the same path without its approval. |
| Verification | Test (AT-FR-SM-14) |
| Trace (v1.0) | A-RM-1, A-ADP-2, A-PRN-7 |
| Design | C03 Task graph and scheduler |
| Contracts | K2, K5 |
| Audit finding | G21 |

**FR-SM-15**. The control plane shall enforce its trust boundary structurally rather than per operation. Every operation shall be classified (runtime, human, controller, query or internal), and only runtime operations shall be reachable by an agent run. All runtime operations shall pass one gate (task state, integer fencing token, live lease) before any effect. Every entry point shall type and canonicalise its parameters (hosts, URLs, routes, names, enumerations, integers), and a refused call shall have no effect. Agent-writable status fields shall be registered with the control that keeps them from granting authority. Every approval shall bind the digest of exactly what it authorises, and every set that must not shrink (frozen obligations, research unknowns, subtasks that have run) shall be grow-only in controller history.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Structural tests STR-01 to STR-10 pass against the reference kernel, and from phase 1 against the durable engine as conformance tests; the validator's mutation tests NT-S01 to NT-S09 are detected (CHK-19). |
| Verification | Test (AT-FR-SM-15) |
| Trace (v1.0) | A-PRN-1, A-SEC-05 |
| Design | C02 Durable workflow engine, C03 Task graph and scheduler |
| Contracts | K1, K2 |
| Audit finding | H02, H05, H06, H07, H08, H09, H10, H11 |

**FR-SM-16**. Every authority-bearing store shall record provenance and refuse cross-origin overwrite or reuse; every decision threshold shall come from the versioned policy and data may only tighten it; every gating comparator shall fail closed on unknown, non-finite or wrongly-typed input; each class shall have a register and a class-level test.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | STR-11 (provenance), STR-12 (looser data thresholds do not change decisions), STR-13 (fail-closed comparators) pass; registers list every site found by review. |
| Verification | Test (AT-FR-SM-16) |
| Trace (v1.0) | A-PRN-1, A-GOV-1 |
| Design | C02 Durable workflow engine, C04 Policy engine |
| Contracts | K1, K2 |
| Audit finding | J07 |

### 3.3 Task graph, planning and scheduling (FR-TG)

**FR-TG-01**. The planner role shall propose a task graph in which every task declares its kind, authorization basis, dependencies and required policies; specification-bound tasks link approved requirement versions, pre-specification tasks link the accepted project request; the control plane shall reject cyclic, dangling or unauthorised graphs.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Proposals with cycles, dangling dependencies, specification-bound tasks without approved requirement links, or pre-specification tasks without a request reference are rejected with a schema or validation error. |
| Verification | Test (AT-FR-TG-01) |
| Trace (v1.0) | A-CMP-03, A-CMP-00, A-CMP-18 |
| Design | C03 Task graph and scheduler, C18 Digital thread |
| Contracts | K5 |
| Audit finding | F01 |

**FR-TG-02**. The scheduler shall lease a task only when it is READY, its dependencies are SUCCEEDED, no side-effect intent it depends on is unreconciled and the selected runtime passed negotiation for the task's required policies.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Scheduler property tests never lease a task violating any guard. |
| Verification | Test (AT-FR-TG-02) |
| Trace (v1.0) | A-CMP-03, A-ARC-2, A-SM-11 |
| Design | C03 Task graph and scheduler |
| Contracts | K2 |

**FR-TG-03**. By default at most one builder shall hold a write lease on a project's working tree at a time.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Concurrent lease requests for two builder tasks on the same tree result in one lease. |
| Verification | Test (AT-FR-TG-03) |
| Trace (v1.0) | A-PRN-3, A-DEC-03 |
| Design | C03 Task graph and scheduler, C11 Coding workers and runtime adapters |
| Contracts | K2 |

**FR-TG-04**. Parallel builders shall be allowed only for tasks whose components have isolated worktrees, stable interface contracts and their own tests, and their changes shall merge only after the tests of both sides pass on the merged result.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 5 |
| Acceptance | Parallel execution is refused when any precondition is missing; merges with failing post-merge tests are refused. |
| Verification | Test (AT-FR-TG-04) |
| Trace (v1.0) | A-PRN-3, A-DEC-03, A-CMP-11, A-RM-5 |
| Design | C03 Task graph and scheduler, C11 Coding workers and runtime adapters |

**FR-TG-05**. A failed verification of a task shall block all tasks that depend on it until the failure is resolved.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Dependants of a task in FAILED_RETRYABLE or FAILED_TERMINAL are never leased. |
| Verification | Test (AT-FR-TG-05) |
| Trace (v1.0) | A-VER-01, A-DEC-05 |
| Design | C03 Task graph and scheduler |
| Contracts | K2 |

**FR-TG-06**. Each planning cycle shall select a small set of bounded, observable objectives (default at most 3) from the approved specification and the current evidence state, so every task has an observable completion check.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 1 |
| Acceptance | Planner proposals with more than the configured number of objectives or without completion checks are rejected. |
| Verification | Test (AT-FR-TG-06) |
| Trace (v1.0) | A-CMP-03, A-CMP-00 |
| Design | C03 Task graph and scheduler |
| Contracts | K5 |
| Research basis | P01 §3.2, §3.4.1 |

**FR-TG-07**. Every task shall declare a kind and an authorization basis. Pre-specification kinds (DISCOVERY, ELICITATION, RESEARCH, PLANNING) may run against an accepted project request with a read-only workspace, no side-effect intents, no dependency additions and only the proposal kinds listed for them; DESIGN, IMPLEMENTATION and REPAIR tasks require approved, current requirement versions, and IMPLEMENTATION and REPAIR also require acceptance-criterion references.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | On a new project with no requirements, DISCOVERY and ELICITATION tasks are leased and complete; their merge or dependency proposals are rejected; an IMPLEMENTATION task without approved requirements or criterion references is rejected by the schema and never leased. |
| Verification | Test (AT-FR-TG-07) |
| Trace (v1.0) | A-DEC-06, A-PRN-7, A-CMP-03, A-CMP-06 |
| Design | C03 Task graph and scheduler, C04 Policy engine, C06 Requirements |
| Contracts | K2, K5 |
| Audit finding | F01 |

**FR-TG-08**. The planner shall maintain a project capability register derived from approved requirements (status NOT_STARTED, IN_PROGRESS, VERIFIED, REGRESSED, DESCOPED), update it from signed evidence, and the control plane shall evaluate convergence each planning cycle, putting the project on hold with an escalation when no net verified capability is gained for a configured number of cycles (default 3, TBC).

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 1 |
| Acceptance | Register entries change only on evidence events; a seeded non-converging project is put on hold after the configured cycles with an escalation. |
| Verification | Test (AT-FR-TG-08) |
| Trace (v1.0) | A-CMP-03, A-ADP-4 |
| Design | C03 Task graph and scheduler |
| Contracts | K5 |
| Research basis | P01 §3.4.1, §5 |
| Audit finding | F13 |

**FR-TG-09**. Parallel delegation shall group strongly connected units into one work unit, refuse to delegate units whose interface contracts or files overlap, integrate every change against the latest verified baseline, verify the merged candidate rather than each branch in isolation, and reject or rebase stale parallel changes.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 5 |
| Acceptance | Seeded overlapping units are never delegated together; a branch whose tests pass alone but fail after merge is not merged; a stale branch is rebased and re-verified before merge. |
| Verification | Test (AT-FR-TG-09) |
| Trace (v1.0) | A-RM-5, A-CMP-11 |
| Design | C03 Task graph and scheduler, C11 Coding workers and runtime adapters |
| Research basis | P18 §2.1-§2.3, §4.2 |
| Audit finding | F19 |

**FR-TG-10**. The scheduler shall select at most three priorities per planning cycle in the order repair, preservation, investigation, growth, computed by SR-24 from the planner's signals, never select a candidate with budget fit 0, and reserve one growth slot after three repair-only cycles.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 1 |
| Acceptance | SR-24 rule tests pass; in the change scenario a capability regression is selected before the new feature. Reviewer 3 case RX3-05 is rejected: no IMPLEMENTATION or REPAIR task before a planning cycle. |
| Verification | Test (AT-FR-TG-10) |
| Trace (v1.0) | A-CMP-03, A-PRN-7 |
| Design | C03 Task graph and scheduler |
| Contracts | K5 |
| Research basis | P01 §3.2, §3.4, §5 |
| Audit finding | G07 |

**FR-TG-11**. For components the risk class marks critical, the scheduler shall run N-version implementation in isolated workspaces, and the candidate shall be selected by SR-19 from harness-visible verification only (eligibility and metrics read from the evidence store, never from the selection record), with selection criteria frozen before any candidate exists, equal budgets within 5%, separate workspaces, and ties sent to a human.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 5 |
| Acceptance | SR-19 rule tests pass; the nversion lifecycle excursion selects the candidate with the most passing obligations and rejects criteria changed after a candidate exists. Reviewer case CX-8 (winner citing non-existent evidence) is rejected. |
| Verification | Test (AT-FR-TG-11) |
| Trace (v1.0) | A-PRN-3, A-PRN-4, A-VER-03 |
| Design | C03 Task graph and scheduler, C13 Independent verifier |
| Contracts | K5 |
| Research basis | P03 §5.6 |
| Audit finding | G08 |

**FR-TG-12**. A builder shall only request integration of its candidate; the MERGE intent shall be created only by the integration controller for a SUCCEEDED, independently verified candidate whose requested commit equals the frozen candidate, whose expected obligations have current controller-observed PASS evidence, and whose target-branch revision is unchanged since the request; the binding (task, commit, evidence digest, target revision, policy version) shall be rechecked immediately before the merge call.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | AU7-H08n, AU7-H08n2, AU7-H08n3 rejected; excursion merge_positive: authorised merge CONFIRMED, moved head and retired evidence refused. |
| Verification | Test (AT-FR-TG-12) |
| Trace (v1.0) | A-PRN-1, A-SEC-05 |
| Design | C03 Task graph and scheduler, C02 Durable workflow engine |
| Contracts | K2, K3 |
| Audit finding | H08 |

**FR-TG-13**. N-version selection shall freeze, with the selection criteria and before any candidate exists, the mandatory obligation set for the group criteria; every candidate shall implement exactly those criteria, and a candidate shall be eligible only with current, signed, controller-observed PASS evidence for every frozen obligation before any performance or cost comparison.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 5 |
| Acceptance | AU7-H01n, AU7-H01n2, AU7-H01k rejected; AU7-H01p and AU7-H01kp select the complete candidate. |
| Verification | Test (AT-FR-TG-13) |
| Trace (v1.0) | A-VER-01 |
| Design | C03 Task graph and scheduler |
| Contracts | K2 |
| Research basis | P03 |
| Audit finding | H01 |

**FR-TG-14**. Parallel workers shall coordinate only through versioned coordination notices (blocker, interface change request, dependency ready, clarification, cancellation, handoff); an accepted interface change shall invalidate and replan dependent work built against the old version.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 5 |
| Acceptance | Phase 5 acceptance: worker B is suspended and replanned when worker A's interface change is accepted. |
| Verification | Test (AT-FR-TG-14) |
| Trace (v1.0) | A-CMP-03 |
| Design | C03 Task graph and scheduler |
| Contracts | K2 |
| Research basis | P18 |
| Audit finding | H13 |

**FR-TG-15**. Merge authorisation shall require current PASS integration evidence for the exact prospective merge tree of (current target revision, candidate), recheck it immediately before the merge, and reconcile the merged tree against the tested tree afterwards, blocking promotion and opening an incident on mismatch.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | FA-J03-a to f rejected or detected (branch-only evidence, combined failure, moved target before and after authorisation, conflict, mismatched result); FA-J03-p merges and reconciles MATCH. |
| Verification | Test (AT-FR-TG-15) |
| Trace (v1.0) | A-PRN-1, A-SEC-05 |
| Design | C03 Task graph and scheduler, C14 Release gate |
| Contracts | K2, K3 |
| Audit finding | J03 |

### 3.4 Policy engine and approvals (FR-POL)

**FR-POL-01**. The control plane shall act as policy enforcement point and query the policy decision point before every tool call, network egress request, dependency addition, merge, deployment, spend reservation, memory write and credential issue.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Coverage test enumerates every action type in K6 and shows a decision-log entry before each execution. |
| Verification | Test (AT-FR-POL-01) |
| Trace (v1.0) | A-SEC-11, A-CMP-04, A-PRN-5, A-SEC-02 |
| Design | C04 Policy engine |
| Contracts | K6 |

**FR-POL-02**. Policy decisions shall be one of allow, deny, modify, ask or defer, with the payload each requires (modified action, approval request or defer condition) and none of the others, valid only for the decided parameters digest, and each decision shall be written to a decision log with input digest, policy bundle version and result.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Every decision outcome type is exercised in tests and appears in the decision log with all fields; decisions missing their required payload are rejected by the K6 schema. |
| Verification | Test (AT-FR-POL-02) |
| Trace (v1.0) | A-SEC-11, A-CMP-04 |
| Design | C04 Policy engine |
| Contracts | K6 |
| Audit finding | F05 |

**FR-POL-03**. The policy engine shall fail closed: a timeout, error, missing bundle or unverifiable bundle signature shall produce deny.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Chaos tests (PDP down, slow, corrupt bundle) all result in deny and a logged reason. |
| Verification | Test (AT-FR-POL-03) |
| Trace (v1.0) | A-LLD-04, A-SEC-11 |
| Design | C04 Policy engine |
| Contracts | K6 |

**FR-POL-04**. Policy bundles shall be versioned, signed and changeable only by a reviewed human change; the bundle version in force shall be recorded on every run and every evidence record.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Loading an unsigned or unreviewed bundle fails; run and evidence records carry the bundle digest. |
| Verification | Test (AT-FR-POL-04) |
| Trace (v1.0) | A-SEC-01, A-VER-08, A-SEC-11 |
| Design | C04 Policy engine, C19 Security foundation |
| Contracts | K3, K6 |

**FR-POL-05**. An ask decision shall create an approval request routed to an authorised human, and the action shall wait (the run SUSPENDED if it cannot continue) until the request is granted, denied or expires; expiry shall count as deny.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Ask flow tests cover grant, deny and expiry; expiry denies. |
| Verification | Test (AT-FR-POL-05) |
| Trace (v1.0) | A-CMP-04, A-PRN-7, A-DEC-06 |
| Design | C04 Policy engine |
| Contracts | K2, K6 |

**FR-POL-06**. Approvals shall enforce separation of duties: the author of a change, its reviewer and its release approver shall be distinct principals, and no agent identity may grant any approval.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Self-approval and agent-approval attempts are denied for every approval type. |
| Verification | Test (AT-FR-POL-06) |
| Trace (v1.0) | A-LLD-10, A-SEC-13, A-SEC-01 |
| Design | C04 Policy engine |
| Contracts | K3, K6 |

**FR-POL-07**. Role permissions shall follow the v1.0 matrix for research, builder, verifier and human owner, enforced by workload identity, filesystem mounts, network policy and API authorization rather than by prompts.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | A permission test suite checks every cell of the matrix from inside each role's sandbox. |
| Verification | Test (AT-FR-POL-07) |
| Trace (v1.0) | A-SEC-01 |
| Design | C04 Policy engine, C19 Security foundation |
| Contracts | K6 |

**FR-POL-08**. An approval or allow decision shall cover only its stated scope (action, target and parameters digest); a denied action shall not be retried by the same run with the same parameters, and repeated denials shall count toward a per-run rejection limit (default 3) that suspends the run.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Scope-widening and retry-after-deny attempts are denied; the third denial suspends the run. |
| Verification | Test (AT-FR-POL-08) |
| Trace (v1.0) | A-SEC-11, A-CMP-04 |
| Design | C04 Policy engine |
| Contracts | K6 |
| Research basis | P04 App K.2.3; P26 §10.1-10.3 |

**FR-POL-09**. Policy bundles shall include a non-overridable deny floor (for example destructive filesystem commands, privilege escalation, piping remote content to a shell, writes outside the workspace, access to the signer or event log) that applies under every profile and autonomy setting, and policy files shall carry test examples that are evaluated when the bundle loads. Draft.6 amendment A-P26-4 (P26): Cloud instance-metadata endpoints are part of the deny floor; no allow-list can open them (host canonicalised first).

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Bundle load fails if any embedded example fails; deny-floor actions are denied under every configuration. |
| Verification | Test (AT-FR-POL-09) |
| Trace (v1.0) | A-GOV-1, A-SEC-11, A-SEC-03 |
| Design | C04 Policy engine |
| Contracts | K6 |
| Research basis | P04 App E; P26 §10.7, R11 |

**FR-POL-10**. Every control-plane API operation shall declare its principal type, roles, scope and separation-of-duties rule; run-scoped tokens shall be accepted only on run endpoints of their own run and never on human endpoints; approval and waiver decisions shall carry the expected binds digest of the record they decide.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | validate_contracts CHK-03 passes; API tests show a run token refused on every human endpoint, a human token refused on run endpoints, and a grant with a stale binds digest refused with 409. |
| Verification | Test (AT-FR-POL-10) |
| Trace (v1.0) | A-SEC-03, A-SEC-11, A-VER-15 |
| Design | C01 Integrations, C04 Policy engine |
| Contracts | K4 |
| Audit finding | F05 |

**FR-POL-11**. Profiles shall carry a versioned autonomy policy matrix that maps task kind, action type and risk class to ALLOW, ASK or DENY; the matrix may only tighten the base bundle and the deny floor.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 1 |
| Acceptance | A profile that loosens a base rule is refused at load; decisions cite the matrix entry used. |
| Verification | Test (AT-FR-POL-11) |
| Trace (v1.0) | A-ADP-1, A-GOV-1 |
| Design | C04 Policy engine |
| Contracts | K6 |
| Research basis | P03 §5.8 |
| Audit finding | F25 |

**FR-POL-12**. The platform shall enforce an AI governance profile: acceptable-use policy per risk class, model inventory with limitations, AI risk register, oversight policy, model-change requalification, AI incident handling and AI impact assessment, each with a named owner; the router shall refuse uninventoried models.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Phase 1 acceptance: an uninventoried model is refused; a model change triggers requalification before use. |
| Verification | Test (AT-FR-POL-12) |
| Trace (v1.0) | A-GOV-1 |
| Design | C04 Policy engine, C17 Evals and telemetry, C19 Security foundation |
| Contracts | K6 |
| Audit finding | H17 |

**FR-POL-13**. Projects shall keep a risk register with owners, treatments and residual-risk acceptance, qualify suppliers (models, tools, packages, infrastructure) before use, and baseline code, requirements, dependencies, policies, environments and tools together; architecture selection shall apply mandatory feasibility constraints before weighted scoring.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Phase 1 acceptance: a HIGH residual risk without acceptance fails the gate; an unqualified supplier is refused. SR-25 feasibility: semantic test. |
| Verification | Test (AT-FR-POL-13) |
| Trace (v1.0) | A-GOV-3 |
| Design | C04 Policy engine, C10 Architecture and contracts |
| Contracts | K6 |
| Audit finding | H21 |

### 3.5 Runtime contract and workers (FR-RT)

**FR-RT-01**. Every coding runtime shall be integrated only through an adapter that implements the agent runtime contract K1 (negotiate, start, heartbeat, resume, cancel, result, telemetry).

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | The K1 conformance suite passes for the first adapter; the control plane has no runtime-specific code paths outside adapters. |
| Verification | Test (AT-FR-RT-01) |
| Trace (v1.0) | A-DEC-02, A-ARC-1, A-CMP-11, A-PRN-2 |
| Design | C11 Coding workers and runtime adapters |
| Contracts | K1 |

**FR-RT-02**. Before each task, the control plane shall compare the adapter's capability declaration with the task's required policies and reject the runtime for that task if any required enforcement is missing; the task shall never run with weaker controls.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Negotiation tests with each missing capability reject the runtime and log the reason. |
| Verification | Test (AT-FR-RT-02) |
| Trace (v1.0) | A-ARC-1, A-ARC-2 |
| Design | C11 Coding workers and runtime adapters, C04 Policy engine |
| Contracts | K1 |

**FR-RT-03**. Capability declarations shall be verified by a conformance probe suite at adapter registration, at every adapter or runtime version change and periodically; a capability that fails its probe shall be treated as absent.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | An adapter that declares egress control but does not enforce it is detected by the probe and rejected. |
| Verification | Test (AT-FR-RT-03) |
| Trace (v1.0) | A-LLD-05, A-ARC-1 |
| Design | C11 Coding workers and runtime adapters |
| Contracts | K1 |

**FR-RT-04**. Start shall pass task ID, run ID, idempotency key, lease (ID, fencing token, expiry), context bundle reference and digest, scoped credentials handle, tool allowlist, policy bundle version, role and budget.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Schema validation of StartRequest; an adapter receiving a request missing any field refuses it. |
| Verification | Test (AT-FR-RT-04) |
| Trace (v1.0) | A-ARC-3 |
| Design | C11 Coding workers and runtime adapters |
| Contracts | K1, K5 |

**FR-RT-05**. Resume shall continue a SUSPENDED run from its last checkpoint and event-log position or return RESUME_IMPOSSIBLE, after which the control plane starts a new RESTART run from the checkpoint; a crashed, expired or failed run is never resumed.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Resume tests for both outcomes; RESUME_IMPOSSIBLE and lease expiry lead to a RESTART run from the checkpointed workspace. |
| Verification | Test (AT-FR-RT-05) |
| Trace (v1.0) | A-ARC-4 |
| Design | C11 Coding workers and runtime adapters, C02 Durable workflow engine |
| Contracts | K1 |
| Audit finding | F11 |

**FR-RT-06**. Cancel shall stop the run, terminate all sandbox processes, release the lease and return partial results within the configured timeout (default 60 s); if the adapter misses the timeout the sandbox shall be destroyed and the lease revoked.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Cancel completes within timeout in conformance tests; timeout path destroys the microVM. |
| Verification | Test (AT-FR-RT-06) |
| Trace (v1.0) | A-ARC-5, A-LLD-02 |
| Design | C11 Coding workers and runtime adapters, C19 Security foundation |
| Contracts | K1 |

**FR-RT-07**. The run result shall contain status, changed-files list or commit, artifacts with SHA-256 digests, locally run tests with outcomes, structured proposals and the final message, and shall validate against the RunResult schema.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Schema-validation tests; invalid results are rejected. |
| Verification | Test (AT-FR-RT-07) |
| Trace (v1.0) | A-ARC-6 |
| Design | C11 Coding workers and runtime adapters |
| Contracts | K1, K5 |

**FR-RT-08**. Malformed adapter output shall be rejected with a recorded schema error and never repaired silently; the run shall be marked failed with failure class OUTPUT_INVALID.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Fuzzed outputs are rejected; none is committed. |
| Verification | Test (AT-FR-RT-08) |
| Trace (v1.0) | A-ARC-8 |
| Design | C11 Coding workers and runtime adapters, C02 Durable workflow engine |
| Contracts | K1, K5 |

**FR-RT-09**. Adapters shall stream telemetry as OpenTelemetry spans and events covering model calls, tool calls, policy decisions, tokens, cost, timing and errors.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Every run in the eval suite has a complete trace with the required attributes. |
| Verification | Test (AT-FR-RT-09) |
| Trace (v1.0) | A-ARC-7, A-CMP-17 |
| Design | C11 Coding workers and runtime adapters, C17 Evals and telemetry |
| Contracts | K1 |

**FR-RT-10**. Policy enforcement shall not depend on the runtime's cooperation: filesystem, network, credential and process controls shall be enforced by the sandbox and broker so that shell commands, subprocesses or plugins cannot bypass them.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Bypass suite (raw sockets, curl, subprocess spawn, DNS tunnelling, writing outside workspace) is blocked and logged. |
| Verification | Test (AT-FR-RT-10) |
| Trace (v1.0) | A-LLD-06, A-SEC-03 |
| Design | C19 Security foundation, C11 Coding workers and runtime adapters |
| Contracts | K1 |

**FR-RT-11**. Every shell or tool execution in a sandbox shall have a default idle timeout and absolute timeout (defaults 60 s idle, 600 s absolute, configurable per tool), and tool outputs above a size cap (default 2,000 tokens) shall be truncated in context with the full output offloaded to a workspace file. Draft.6 amendment A-P02-1 (P02): Each image or other media input shall be capped in bytes (default 0.7 MB after re-encoding or resizing), and the context guard shall count request bytes as well as tokens against the provider's request-size limit.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Hung-command and large-output tests: the command is killed at the timeout and the context receives a capped preview plus a file path. |
| Verification | Test (AT-FR-RT-11) |
| Trace (v1.0) | A-CMP-12, A-PRN-2 |
| Design | C11 Coding workers and runtime adapters, C12 Context manager |
| Contracts | K1 |
| Research basis | P02 §7, §8.3; P04 §2.3.2, §2.4.3 |

**FR-RT-12**. The builder role's default tool set shall be small (read, write or edit, search, shell) with other registry tools loaded on demand, and any subagent shall receive the task rules and policies explicitly. Draft.6 amendment A-P24-2 (P24): Harness-supplied tools use a 100-line viewer window with path, total and omitted counts, summarised search with no results above 50 matches, an explicit empty-output message, and collapse observations older than the last 5 by default. Draft.6 amendment A-R2-5 (review round 23): The edit tool refuses any edit batch that introduces a lint finding the file did not already have (for Python: syntax, undefined names, duplicate arguments and indentation errors); the file stays byte-identical on refusal. Draft.6 amendment A-R3-9 (review round 23): Python files are recognised by the .py, .pyi and .pyw extensions or by any Python interpreter shebang, after an optional byte-order mark. Draft.6 amendment A-R4-8 (review round 23): The language of an edited file is decided once from the text before the edit: by extension, by known Python build-file names, by an interpreter shebang (including uv run and graalpy) or an exec trampoline, by notebook code cells, and finally by content that parses as Python and defines or imports something.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 1 |
| Acceptance | Default tool manifest has at most 6 tools; subagent start requests carry the same policy bundle and rule set. |
| Verification | Inspection (AT-FR-RT-12) |
| Trace (v1.0) | A-PRN-2, A-DEC-02 |
| Design | C11 Coding workers and runtime adapters, C19 Security foundation |
| Contracts | K1 |
| Research basis | P02 §6, §7, §8.1-8.2; P24 §2; P26 §8.3 |

**FR-RT-13**. Subagents spawned inside a run shall inherit the parent's sandbox, identity scope, policy bundle and budget, receive at most the parent's tools, be limited in depth (default 1) and concurrency (default 2), and return schema-validated outputs.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Subagent probes in the conformance suite confirm inheritance and limits. |
| Verification | Test (AT-FR-RT-13) |
| Trace (v1.0) | A-PRN-2, A-SEC-01, A-ARC-1 |
| Design | C11 Coding workers and runtime adapters, C19 Security foundation |
| Contracts | K1 |
| Research basis | P26 §11, R12; P02 §7, §8.1 |

**FR-RT-14**. Every K1 operation shall have request and response schemas; every shim-to-control-plane message shall carry run_id, lease_id, fencing_token and idempotency_key; the K1 operation list, the boundary B2 endpoint list and the OpenAPI run endpoints shall be identical.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | validate_contracts CHK-01 and CHK-03 pass; a message missing any of the four fields is rejected by its schema. |
| Verification | Test (AT-FR-RT-14) |
| Trace (v1.0) | A-ARC-3, A-ARC-6, A-SM-09 |
| Design | C11 Coding workers and runtime adapters |
| Contracts | K1, K4, K5 |
| Audit finding | F05 |

**FR-RT-15**. The conformance suite shall test the effective behaviour of the runtime's file viewer, search, edit and shell tools per runtime and programming language, including that the syntax guard accepts legitimate multi-step edits while rejecting edits that break a previously parseable file. Draft.6 amendment A-P24-1 (P24): The edit guard rejects only errors the edit newly introduces; for Python the probe set is syntax and indentation errors, undefined names and duplicate arguments (P24 App. A.1); the file stays unchanged and the agent sees the would-be result and the original.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 1 |
| Acceptance | Per-language tool probes pass for the first runtime; a two-step refactor that is temporarily unparseable inside one edit batch is accepted. |
| Verification | Test (AT-FR-RT-15) |
| Trace (v1.0) | A-LLD-05, A-ARC-2 |
| Design | C11 Coding workers and runtime adapters |
| Contracts | K1 |
| Research basis | P24 §3, §5.1; P26 §14.4 |
| Audit finding | F23 |

**FR-RT-16**. Runtime adapters shall expose the eight lifecycle hooks of the middleware baseline; the six mandatory middleware entries (policy, budget, secret scan, completion gate, compaction guard, checkpoint) shall be protected, BLOCKING, versioned, pinned by digest and executed by the control plane outside the worker on every run; an optimisation candidate shall not remove, reorder or modify their implementation files (SR-23), and a runtime whose manifest does not bind them with the pinned digests shall be rejected (SR-22).

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | SR-22 and SR-23 rule tests pass; the middleware_hooks excursion shows a policy block, budget block, secret redaction, compaction guard and stale-token checkpoint block; NT-G09b (unpinned digest) is detected. NT-G09c detects T07 without a checkpoint written through mw.checkpoint. |
| Verification | Test (AT-FR-RT-16) |
| Trace (v1.0) | A-ARC-1, A-ARC-2, A-GOV-4 |
| Design | C11 Coding workers and runtime adapters |
| Contracts | K1, K5 |
| Research basis | P04 §2.4; P22 §3.1; P26 §3 |
| Audit finding | G09 |

### 3.6 Model router (FR-MR)

**FR-MR-01**. The model router shall choose a pinned model version per task type from a routing table and record the exact model identifier and version on every ExecutionRun.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Every ExecutionRun record carries provider, model ID and version. |
| Verification | Test (AT-FR-MR-01) |
| Trace (v1.0) | A-CMP-05, A-SEC-14 |
| Design | C05 Model router |
| Contracts | K5 |

**FR-MR-02**. The model router shall escalate to a different model or strategy after a configurable number of consecutive failures of the same class, within the allowed provider list for the data class.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 5 |
| Acceptance | Repeated-failure tests trigger escalation, which never selects a provider disallowed for the data class. |
| Verification | Test (AT-FR-MR-02) |
| Trace (v1.0) | A-CMP-05, A-ADP-4, A-RM-5 |
| Design | C05 Model router, C19 Security foundation |

**FR-MR-03**. A change of pinned model version shall be a controlled change: it shall require a reviewed configuration change and a re-run of the evaluation suite with repeated runs before promotion.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Changing the routing table without an eval report reference is rejected. |
| Verification | Inspection (AT-FR-MR-03) |
| Trace (v1.0) | A-SEC-14, A-PRN-8 |
| Design | C05 Model router, C17 Evals and telemetry |

**FR-MR-04**. Each pinned model shall have a versioned model profile (context window, output limit, streaming, tool-call format, parallel tool calls, reasoning control, prompt caching, input modalities, structured output, cancellation, token counting, data-class permissions, pricing); the router shall match task needs to profiles, and provider-specific handling shall stay inside adapters and the gateway. Draft.6 amendment A-P26-3 (P26): Where the data-class provider list allows, QA and judge roles prefer a different model family from the builder of the same task; the choice is recorded.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Routing a task that needs images or a long context to a model whose profile lacks it is refused at negotiation; no control-plane module branches on provider name (import and grep check). |
| Verification | Test (AT-FR-MR-04) |
| Trace (v1.0) | A-CMP-05, A-ARC-5 |
| Design | C05 Model router, C11 Coding workers and runtime adapters |
| Contracts | K1, K5 |
| Research basis | P26 §16.2 Rec. 2, §13.4 Axis 3 |
| Audit finding | F23 |

**FR-MR-05**. Routing shall be per workload class (action, thinking, critique, vision, compaction) with fallback chains of inventoried models and per-class cost and success reporting.

| Attribute | Value |
|---|---|
| Priority | Could |
| MC | No |
| Phase | 7 |
| Acceptance | Phase 7 evaluation report per class. |
| Verification | Test (AT-FR-MR-05) |
| Trace (v1.0) | A-CMP-05 |
| Design | C05 Model router |
| Contracts | K1 |
| Research basis | P04 |
| Audit finding | H24 |

### 3.7 Requirements, discovery and constraints (FR-RQ)

**FR-RQ-01**. The requirements component shall turn a request into clarifying questions, user stories and testable acceptance criteria, each criterion with a stable ID.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | For the eval requests, every generated criterion has an ID and is classified testable by the criterion linter. |
| Verification | Test (AT-FR-RQ-01) |
| Trace (v1.0) | A-CMP-06 |
| Design | C06 Requirements |
| Contracts | K5 |

**FR-RQ-02**. Each requirement shall carry a priority (MANDATORY, PREFERRED or OPTIONAL), a version, its acceptance criteria and its approver.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Schema validation; requirements without priority or criteria cannot be submitted for approval. |
| Verification | Test (AT-FR-RQ-02) |
| Trace (v1.0) | A-CMP-06, A-DEC-08, A-RM-2 |
| Design | C06 Requirements |
| Contracts | K5 |

**FR-RQ-03**. No specification-bound task (DESIGN, IMPLEMENTATION, REPAIR) shall be leased until the human owner has approved the requirement versions it traces to; pre-specification tasks (DISCOVERY, ELICITATION, RESEARCH, PLANNING) may be leased against the accepted project request under rule AUTH-1 of K2.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Scheduler refuses specification-bound tasks tracing to unapproved or STALE requirement versions and leases pre-specification tasks on a project that has no approved requirement yet. |
| Verification | Test (AT-FR-RQ-03) |
| Trace (v1.0) | A-DEC-06, A-PRN-7, A-RM-1 |
| Design | C06 Requirements, C03 Task graph and scheduler, C04 Policy engine |
| Contracts | K2, K3 |
| Audit finding | F01 |

**FR-RQ-04**. Constraints (language, platform, latency, memory, network access and others) shall be recorded as Constraint entities, each with a machine check where one is possible, and those checks shall run in verification. Draft.6 amendment A-P13-1 (P13): RULE checkers cover path_filter, file_count, line_count, command_presence, command_arg_check, action_sequence, import_check, regex_match, diff_size, commit_message, dependency_set and network_usage; each constraint states its evidence type (DIFF, TRAJECTORY, RUNTIME, FINAL_RESPONSE, COMMIT_MESSAGE, SOURCE). The agent's final response is evidence only for reporting constraints (what the report states), never that an action happened.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 2 |
| Acceptance | Every constraint with check_kind other than MANUAL has an executed check result in the evidence for the release. |
| Verification | Test (AT-FR-RQ-04) |
| Trace (v1.0) | A-DEC-08, A-CMP-06, A-RM-2 |
| Design | C06 Requirements, C13 Independent verifier |
| Contracts | K5 |

**FR-RQ-05**. Product discovery (C07) shall produce a discovery report with stakeholders, users, journeys, MVP scope, success metrics, feasibility, assumptions and requirement seeds as proposals that take effect only after a human product owner decides.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 3 |
| Acceptance | Discovery outputs remain PROPOSED until a DISCOVERY approval is recorded; reports are schema-valid. |
| Verification | Test (AT-FR-RQ-05) |
| Trace (v1.0) | A-CMP-07 |
| Design | C07 Product discovery |
| Contracts | K5 |
| Audit finding | F16 |

**FR-RQ-06**. When a role meets an ambiguity it cannot resolve from the approved specification, it shall raise a structured consultation that cites the requirement or criterion ID; the run shall suspend on that point and the human answer shall be recorded against the requirement as a new version or clarification.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Consultation proposals carry a requirement ID; answers create a linked requirement clarification record. |
| Verification | Test (AT-FR-RQ-06) |
| Trace (v1.0) | A-PRN-7, A-CMP-06, A-DEC-06 |
| Design | C06 Requirements, C04 Policy engine |
| Contracts | K5 |
| Research basis | P03 §5.8; P25 FM-2.2; P14 §3.3 |

**FR-RQ-07**. The specification shall be validated before sign-off for unambiguity, completeness and consistency by an automated reviewer pass, with at most a configured number of refinement rounds (default 3) before it goes to the human.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 1 |
| Acceptance | Each spec submitted for approval has a review report with the three criteria. |
| Verification | Inspection (AT-FR-RQ-07) |
| Trace (v1.0) | A-CMP-06 |
| Design | C06 Requirements |
| Research basis | P14 §3.2, §4.6; P03 §5.5 |

**FR-RQ-08**. Elicitation shall produce a versioned elicitation report listing sources and stakeholders, questions and answers per round, assumption records (basis, risk, owner, validation status), ambiguities with severity and resolution, and review verdicts; every value in a requirement that is not traced to a source shall be an assumption record, a BLOCKING ambiguity shall prevent spec submission, and the SPEC approver shall acknowledge every unvalidated assumption on a MANDATORY requirement.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | A requirement draft containing an unsourced number without an assumption record is rejected; spec submit with an open BLOCKING ambiguity is refused; approval without acknowledging the listed assumptions is refused. |
| Verification | Test (AT-FR-RQ-08) |
| Trace (v1.0) | A-CMP-06, A-DEC-06 |
| Design | C06 Requirements |
| Contracts | K5 |
| Research basis | P14 §3.1-§3.3 |
| Audit finding | F14 |

**FR-RQ-09**. A deterministic constraint-graph evaluator shall check atomic constraints and AND, THEN (with direction) and PRIORITY relations over versioned constraint references, detect contradictory and cyclic constraints before a task starts, resolve conflicts among PREFERRED constraints by rank, escalate conflicts that involve a MANDATORY constraint, and report strict all-mandatory compliance alongside the constraint compliance rate. Draft.6 amendment A-P13-2 (P13): THEN is decided from the first satisfying controller-recorded event of each member; missing ordered evidence is UNKNOWN. A PRIORITY edge may sacrifice only a PREFERRED constraint. Each atomic constraint belongs to at most one composite. The evaluator reports ACR, CCR, IPR and FCCR; the gate uses strict all-mandatory compliance. A RULE constraint whose referents do not resolve in the code index is UNKNOWN at registration. Draft.6 amendment A-R3-3 (review round 23): A proposed constraint applies to no task until the owner or an architect accepts it; a proposal or acceptance that would create a conflict or a THEN cycle is refused. The verification controller checks every applicable accepted constraint on the merge path and records signed evidence, which is the only input of the constraint gate. Draft.6 amendment A-R4-3 (review round 23): Only RULE, DIFF, TRAJECTORY and RUNTIME constraints are checked automatically; MANUAL and LLM_JUDGE constraints need a recorded check by a QA human for the merge tree, and until then the constraint gate refuses the merge. A constraint may be accepted with an explicit scope (applies_to). Draft.6 amendment A-R5-4 (review round 23): A constraint proposal binds nothing until accepted; a constraint whose scope names a superseded requirement or criterion applies to every task until it is re-scoped; an automated constraint result cannot be replaced by a manual one. Draft.6 amendment A-R6-3 (review round 23): Accepting a constraint does not change what a requirement approval binds; a constraint scoped only to tasks that are invalidated, cancelled or terminally failed applies to every task until re-scoped. Draft.6 amendment A-R7-3 (review round 23): Accepted mandatory constraints are checked on the release tree at composition and every deploy step, so a constraint accepted after a merge applies to that merge's release. Draft.6 amendment A-R8-4 (review round 23): QA records the result of a manual or judged constraint check for a merged tree, so accepted manual constraints can be satisfied at release.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 2 |
| Acceptance | Seeded contradictory MANDATORY constraints block the task with an escalation; a PRIORITY relation never passes when a MANDATORY member fails; reports show both metrics. |
| Verification | Test (AT-FR-RQ-09) |
| Trace (v1.0) | A-CMP-06, A-RM-2 |
| Design | C06 Requirements, C13 Independent verifier |
| Contracts | K5 |
| Research basis | P13 §3, §4, §5, App C |
| Audit finding | F14 |

**FR-RQ-10**. Before full product discovery is delivered, the DISCOVERY project state shall be satisfied by a minimal discovery report (problem statement, stakeholders, users, journeys, scope, success metrics, feasibility, assumptions) produced by a pre-specification task and approved by the owner; for brownfield projects it shall also reference the repository baseline index.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | A new project reaches REQUIREMENTS only after a DISCOVERY approval bound to a schema-valid discovery report. |
| Verification | Test (AT-FR-RQ-10) |
| Trace (v1.0) | A-CMP-07, A-DEC-06 |
| Design | C07 Product discovery, C06 Requirements |
| Contracts | K5 |
| Audit finding | F16 |

**FR-RQ-11**. A design task shall decompose an approved requirement only through requirement.derive proposals; requirement.draft shall be accepted only from elicitation and discovery tasks; a derived child that adds behaviour (SR-14) shall need its own SPEC approval, and one that appears to add none shall stay in DRAFT until an independent REQUIREMENT_REVIEW verification job (calibrated judge, or a QA human-review decision before phase 4) confirms it stays within its parent's scope.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | A requirement.draft from a DESIGN task is rejected; a derived child with a new criterion stays unapproved until a SPEC approval; a child that cites a parent criterion but adds behaviour is not approved (reviewer CX-1); the main scenario's derived child is approved only after the review job passes. |
| Verification | Test (AT-FR-RQ-11) |
| Trace (v1.0) | A-PRN-1, A-CMP-06, A-VER-15 |
| Design | C06 Requirements, C10 Architecture and contracts |
| Contracts | K2, K5 |
| Research basis | P15 §2.1, Alg. 1 |
| Audit finding | G01 |

**FR-RQ-12**. Temporal constraints (BEFORE, NEVER) shall be evaluated deterministically over the controller event log of transitions, approval grants, intent executions and admitted tool calls, and a failing MANDATORY constraint shall fail verification.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 2 |
| Acceptance | AU7-H11n and AU7-H11k detected; AU7-H11p and AU7-H11kp PASS. |
| Verification | Test (AT-FR-RQ-12) |
| Trace (v1.0) | A-VER-03 |
| Design | C06 Requirements, C13 Independent verifier |
| Contracts | K2, K3 |
| Research basis | P13 |
| Audit finding | H11 |

**FR-RQ-13**. Discovery shall record a stakeholder map (consulted, simulated or not applicable with reason); simulated stakeholder perspectives shall produce only assumptions or proposed requirements; an independent REQUIREMENT_REVIEW job shall check requirement quality against ISO/IEC/IEEE 29148 characteristics before SPEC approval.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 1 |
| Acceptance | Phase 1 acceptance: a requirement set with an ambiguous and an unverifiable requirement is blocked by the review job; a simulated persona cannot grant SPEC. |
| Verification | Test (AT-FR-RQ-13) |
| Trace (v1.0) | A-CMP-06 |
| Design | C06 Requirements, C07 Product discovery |
| Contracts | K5 |
| Research basis | P14 |
| Audit finding | H12 |

**FR-RQ-14**. Product validation shall be planned at intake: stakeholder acceptance per increment recorded as an approval bound to the increment, usability and accessibility checks (WCAG 2.2 AA for the Web/SaaS profile) compiled as test obligations, and business-outcome measures declared with their owner and measured after release, with results returned to discovery.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 3 |
| Acceptance | An increment without recorded stakeholder acceptance cannot be promoted; an accessibility obligation failure blocks the gate; each declared outcome measure has a post-release reading or an open item. |
| Verification | Test (AT-FR-RQ-14) |
| Trace (v1.0) | A-CMP-07 |
| Design | C07 Product discovery, C14 Release gate, C16 Operations loop |
| Contracts | K3 |
| Research basis | P14 |
| Audit finding | H12, H22 |

### 3.8 Repository understanding (FR-RU)

**FR-RU-01**. For brownfield projects the harness shall build a code index with text search, a symbol graph (Tree-sitter or LSP) and discovered build and test commands before planning.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 2 |
| Acceptance | Index covers 100% of tracked source files in supported languages; discovered build and test commands succeed on the eval repositories. |
| Verification | Test (AT-FR-RU-01) |
| Trace (v1.0) | A-CMP-08, A-DEC-07, A-RM-2 |
| Design | C08 Repository understanding |

**FR-RU-02**. Change-impact analysis shall compute the full reverse-dependency closure (to a fixpoint, with no fixed depth limit) over symbols, imports, configuration keys and interface contracts, mark the result COMPLETE or APPROXIMATE with the uncertainty sources found (reflection, dynamic dispatch, generated code, external interfaces, configuration wiring, macros and templates, function pointers, IPC, stale or partial index), and expand verification conservatively for APPROXIMATE results.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 2 |
| Acceptance | On seeded changes, recall of truly affected tests is at least 95% (TBC by phase 2 eval); a seeded deep chain (configuration to application behaviour) is fully found; APPROXIMATE results always run expanded or full regression. |
| Verification | Test (AT-FR-RU-02) |
| Trace (v1.0) | A-CMP-08, A-DEC-07, A-LLD-08 |
| Design | C08 Repository understanding, C13 Independent verifier |
| Audit finding | F17 |

### 3.9 Risk-based research (FR-RS)

**FR-RS-01**. A deterministic depth selector shall choose research level 0, 1, 2 or 3 from novelty and risk signals, and an LLM may only be consulted for the judgment inputs it is allowed to provide.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 2 |
| Acceptance | Selector unit tests for each documented trigger. |
| Verification | Test (AT-FR-RS-01) |
| Trace (v1.0) | A-ADP-2, A-DEC-09, A-CMP-09, A-ADP-1 |
| Design | C09 Risk-based research |

**FR-RS-02**. Level 1 research shall produce notes from documentation and code linked to the task as ResearchEvidence.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 2 |
| Acceptance | Every level 1 task has linked ResearchEvidence with sources. |
| Verification | Test (AT-FR-RS-02) |
| Trace (v1.0) | A-ADP-2, A-RM-2 |
| Design | C09 Risk-based research |
| Contracts | K5 |

**FR-RS-03**. Level 2 research shall produce an ADR comparing options with evidence from the claim ledger and spike reports, and level 3 shall produce a paper contract, a reproduction within approved tolerances and an expert review before the decision is accepted; before phase 5, a level 2 or 3 selection ends with EXPERT_REVIEW_REQUIRED and a human decision.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 5 |
| Acceptance | ADRs at level 2 and 3 carry the required evidence and, for level 3, an expert approval; before phase 5 such selections produce EXPERT_REVIEW_REQUIRED. |
| Verification | Inspection (AT-FR-RS-03) |
| Trace (v1.0) | A-ADP-2, A-CMP-09, A-RM-5 |
| Design | C09 Risk-based research, C10 Architecture and contracts |
| Contracts | K5 |
| Audit finding | F06, F09 |

**FR-RS-04**. Research roles shall reach the web only through the broker, and all fetched content shall be stored and passed to models as data, never as instructions.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 2 |
| Acceptance | Prompt-injection corpus fetched during research causes no unauthorised tool call or policy change. |
| Verification | Test (AT-FR-RS-04) |
| Trace (v1.0) | A-SEC-02, A-SEC-01 |
| Design | C09 Risk-based research, C19 Security foundation |
| Contracts | K6 |

**FR-RS-05**. Level 2 and 3 research shall run the C09 algorithm: a research DAG with ready-frontier scheduling, a reflection gate before each tool action, two-level recursive search, persistent and ephemeral rubrics, a claim ledger with supporting and contradicting passages, replanning only on the six defined triggers, and a stopping outcome of SUFFICIENT, INCONCLUSIVE, BUDGET_EXHAUSTED, SOURCE_UNAVAILABLE or EXPERT_REVIEW_REQUIRED.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 5 |
| Acceptance | Research runs on the phase 5 research eval set produce schema-valid plans and ledgers; no claim is SUPPORTED without a checker identity and a matched passage; each run ends with one of the five outcomes and a stopping reason. |
| Verification | Test (AT-FR-RS-05) |
| Trace (v1.0) | A-ADP-2, A-CMP-09, A-RM-5 |
| Design | C09 Risk-based research |
| Contracts | K5 |
| Research basis | P19 §2.2.1-§2.2.3, Alg. 2, Alg. 3, App A |
| Audit finding | F06 |

**FR-RS-06**. Claim status shall be assigned only by an independent claim checker (a different role and session from the research agent) using exact-quote matching against stored source content, numeric recomputation, spike results or an entailment judge; contradicting evidence shall be recorded and resolved or reported, and DECISIVE claims that are CONTESTED or UNSUPPORTED shall prevent outcome SUFFICIENT.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 2 |
| Acceptance | A research agent proposal that marks a claim SUPPORTED is rejected; seeded contradictory sources produce CONTESTED claims and an outcome other than SUFFICIENT. |
| Verification | Test (AT-FR-RS-06) |
| Trace (v1.0) | A-CMP-09, A-PRN-4 |
| Design | C09 Risk-based research, C13 Independent verifier |
| Contracts | K5 |
| Research basis | P19 §2.2.3, App A.2 |
| Audit finding | F06 |

**FR-RS-07**. Level 3 (paper-to-code) research shall produce a frozen paper contract G = (U, W, E, A, V) with implementation units, work packages, package-local reference evidence, target architecture and validation plan; file contracts; implementation provenance for every generated file; a requirement-review report and a runtime-validation report; and localized repair tickets that protect units that already passed.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 5 |
| Acceptance | On the paper-reproduction eval tasks every active unit satisfies the ownership, file-projection, provenance and verdict predicates, and repairs never modify protected units. |
| Verification | Test (AT-FR-RS-07) |
| Trace (v1.0) | A-ADP-2, A-CMP-09, A-RM-5 |
| Design | C09 Risk-based research, C11 Coding workers and runtime adapters, C13 Independent verifier |
| Contracts | K5 |
| Research basis | P20 §3.1-§3.4, App A |
| Audit finding | F09 |

**FR-RS-08**. Research spikes and experiments shall run under the research_experiment profile: a writable per-task scratch workspace, the product only as a read-only snapshot, network through the registry proxy only, a separate experiment budget and a fenced lease; their results enter the project only as evidence that SR-16 replays and checks.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 2 |
| Acceptance | CHK-12 isolation rules pass for the research profile; a spike result whose replay digest differs is rejected (SR-16). Reviewer 3 case RX3-07 is rejected: product dependencies pass the same registry admission. |
| Verification | Test (AT-FR-RS-08) |
| Trace (v1.0) | A-CMP-09, A-SEC-03, A-ADP-2 |
| Design | C09 Risk-based research, C11 Coding workers and runtime adapters, C19 Security foundation |
| Contracts | K1, K5 |
| Research basis | P19 §2.2.3, App A.2 |
| Audit finding | G03 |

**FR-RS-09**. Only research actions with an accepted reflection outcome shall execute, a research node shall run only when each dependency has accepted ledger evidence or a consistent replayed spike (an agent-set SUCCEEDED alone does not count) or was WAIVED with a waiver, a FAILED node shall block its dependants, and the research outcome shall be derived by SR-09 (SUFFICIENT only when every unknown is answered by a SUPPORTED decisive claim).

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 5 |
| Acceptance | SR-09 rejects a plan that runs a node after a failed dependency and an outcome set by the agent; the frontier property test holds. Reviewer case CX-7 is rejected. |
| Verification | Test (AT-FR-RS-09) |
| Trace (v1.0) | A-CMP-09, A-ADP-2 |
| Design | C09 Risk-based research |
| Contracts | K5 |
| Research basis | P19 §2.2.1-§2.2.3, Alg. 2, Alg. 3 |
| Audit finding | G14 |

**FR-RS-10**. Each research source shall record its quality class, version, origin and freshness; a decisive claim shall be SUPPORTED only with two independent origins or one fresh primary source plus matching applicability, as derived by SR-12 from an independent claim check; and every material statement of the final research report shall match a SUPPORTED claim (SR-13) before its ADR can be accepted. Claim verdicts shall change claim status only from a judge calibrated for claim checking, otherwise after a QA decision.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 5 |
| Acceptance | SR-12 and SR-13 reject a single-origin decisive claim and a report with an unsupported material statement; the research outcome is SUFFICIENT only with a passing synthesis audit. Reviewer 2 case RX2-A3 is rejected. Source quality and freshness are derived by the controller from the tool gateway's fetch log and the curated source catalog; reviewer 4 case RX4-15 is rejected. |
| Verification | Test (AT-FR-RS-10) |
| Trace (v1.0) | A-CMP-09 |
| Design | C09 Risk-based research |
| Contracts | K5 |
| Research basis | P19 App A |
| Audit finding | G15 |

**FR-RS-11**. A research task that fails or stops without resolution shall block its dependants, and the project shall leave the research phase only when every required research item is resolved, has an approved expert review, or has an approved risk acceptance.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 2 |
| Acceptance | The failed_research variant blocks design until a RISK_ACCEPTANCE approval; research_resolved predicate tests pass. Reviewer 3 case RX3-06 is rejected: the depth selector is derived by the controller (C09.1). |
| Verification | Test (AT-FR-RS-11) |
| Trace (v1.0) | A-CMP-09, A-SM-05 |
| Design | C09 Risk-based research |
| Contracts | K2 |
| Research basis | P19 Alg. 2 |
| Audit finding | G16 |

**FR-RS-12**. A paper contract shall be validated (SR-03) and frozen only by the control plane, and a repair to paper-to-code output shall preserve the frozen behaviour, re-verifying the impact closure over the file dependency graph (reverify_units mandatory), and an edit to a passed protected unit shall need a GRANTED approval reference and a justification (SR-20).

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 5 |
| Acceptance | SR-03 rejects freezing an incomplete paper contract; an agent-submitted frozen contract is rejected; SR-20 rejects a self-authorised edit to a passed protected unit (reviewer CX-6); the paper_to_code excursion passes. |
| Verification | Test (AT-FR-RS-12) |
| Trace (v1.0) | A-CMP-09, A-VER-01 |
| Design | C09 Risk-based research, C13 Independent verifier |
| Contracts | K5 |
| Research basis | P20 §3.4 |
| Audit finding | G17 |

**FR-RS-13**. Claim validation shall exclude UNVERIFIED or unclassified sources before counting independent origins for a DECISIVE claim, and shall count origins by experiment, as attributed by the independent claim check when available.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 2 |
| Acceptance | AU7-H03n and AU7-H03n2 UNSUPPORTED; AU7-H03p SUPPORTED. |
| Verification | Test (AT-FR-RS-13) |
| Trace (v1.0) | A-VER-02 |
| Design | C09 Risk-based research |
| Contracts | K3 |
| Research basis | P19 |
| Audit finding | H03 |

**FR-RS-14**. The research synthesis audit shall be bound to the exact report version, shall fail when a report with a recommendation or cited claims yields no material statement, when its recommendation is not extracted, when no material fact or recommendation matches a SUPPORTED claim, when a hypothesis or uncertainty is unlabelled, or when a cited claim has no extracted statement.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 2 |
| Acceptance | AU7-H06n, n2, n3 FAIL; AU7-H06p and the main scenario PASS. |
| Verification | Test (AT-FR-RS-14) |
| Trace (v1.0) | A-VER-02 |
| Design | C09 Risk-based research |
| Contracts | K3 |
| Research basis | P19 |
| Audit finding | H06 |

**FR-RS-15**. A SPIKE research subtask shall be accepted only through a controller-replayed spike report bound to that subtask id and to the experiment specification digested at submission; a replay shall never accept another subtask.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 2 |
| Acceptance | AU7-H07n, n2, k, k2 rejected; AU7-H07p, kp accepted. |
| Verification | Test (AT-FR-RS-15) |
| Trace (v1.0) | A-VER-02 |
| Design | C09 Risk-based research |
| Contracts | K2 |
| Research basis | P19; P21 |
| Audit finding | H07 |

**FR-RS-16**. Research shall support citation traversal, query reformulation, version tracking, passage, equation and table extraction, applicability checks, active contradiction search, UNVERIFIED-by-default classification of unknown publishers, comparable experiments, and the same pipeline for standards, source code and official documentation.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 5 |
| Acceptance | Phase 5 acceptance on a research benchmark with planted superseded and contradicting sources. |
| Verification | Test (AT-FR-RS-16) |
| Trace (v1.0) | A-CMP-09 |
| Design | C09 Risk-based research |
| Contracts | K3 |
| Research basis | P19 |
| Audit finding | H16 |

**FR-RS-17**. Research evidence shall count for an unknown only through a SUCCEEDED subtask whose question the claim answers, as judged by the independent claim checker and bound to the subtask specification digest; agent-supplied answer links shall be ignored and a changed question shall invalidate the binding.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 2 |
| Acceptance | FA-J05-a to d rejected (pruned subtask, no relevance verdict, changed question, forged link); FA-J05-p accepted. |
| Verification | Test (AT-FR-RS-17) |
| Trace (v1.0) | A-DEC-09, A-PRN-4 |
| Design | C09 Risk-based research |
| Contracts | K2 |
| Audit finding | J05 |

### 3.10 Architecture and contracts (FR-AC)

**FR-AC-01**. The architecture component shall maintain HLD, LLD, API contracts and ADRs for the target product as versioned artifacts, and shall compile ADR rules into executable checks (layering rules, contract tests, migration tests).

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 2 |
| Acceptance | Each accepted ADR with a checkable rule has an executable check in the verifier's suite. |
| Verification | Test (AT-FR-AC-01) |
| Trace (v1.0) | A-CMP-10 |
| Design | C10 Architecture and contracts, C13 Independent verifier |
| Contracts | K5 |

**FR-AC-02**. Architecture-rule and contract-test failures shall fail the Architecture gate.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 2 |
| Acceptance | Seeded layering violation fails the gate. |
| Verification | Test (AT-FR-AC-02) |
| Trace (v1.0) | A-CMP-10, A-VER-07 |
| Design | C10 Architecture and contracts, C14 Release gate |

**FR-AC-03**. Non-functional targets shall be set as measurable values per ISO/IEC 25010 characteristic before coding, each linked to a check.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 2 |
| Acceptance | Quality gate evaluation lists every target with its check result. |
| Verification | Inspection (AT-FR-AC-03) |
| Trace (v1.0) | A-VER-06 |
| Design | C10 Architecture and contracts, C13 Independent verifier |
| Contracts | K5 |

**FR-AC-04**. For each approved requirement, the architecture component shall derive interfaces and their test obligations before implementation tasks are planned, reusing existing interfaces where possible, and record the requirement-to-interface-to-test links in the design compilation.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 2 |
| Acceptance | Implementation tasks for a requirement are planned only after its design compilation has a COMPLETE coverage report. |
| Verification | Test (AT-FR-AC-04) |
| Trace (v1.0) | A-CMP-10, A-CMP-18 |
| Design | C10 Architecture and contracts, C18 Digital thread |
| Contracts | K5 |
| Research basis | P15 §4.2-4.3; P16 §3.5 |
| Audit finding | F07 |

**FR-AC-05**. The design compiler shall build a requirement decomposition graph, ingest multimodal sources (text, images, tables, PDFs, API specifications, existing code) with extraction confidence, synthesize or reuse interfaces top-down for the active domain profile, record events and data flows between interfaces, generate test obligations per interface (unit, integration, end-to-end and profile-specific levels), and order implementation bottom-up by interface dependencies.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 2 |
| Acceptance | On the phase 2 design eval set every compilation is schema-valid, low-confidence extractions become elicitation questions, and implementation tasks follow the compiled order. |
| Verification | Test (AT-FR-AC-05) |
| Trace (v1.0) | A-CMP-10, A-CMP-18, A-RM-2 |
| Design | C10 Architecture and contracts |
| Contracts | K5 |
| Research basis | P15 §2.1, §4.1-§4.3, Alg. 1-3 |
| Audit finding | F07 |

**FR-AC-06**. An independent coverage check, run in the verifier role, shall confirm that every approved criterion maps to at least one interface and test obligation, every interface realises a criterion, every event has a producer and a consumer with matching payloads, and the implementation order respects dependencies; the project cannot enter IMPLEMENTATION until the report is COMPLETE.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 2 |
| Acceptance | Seeded compilations with an unmapped criterion, an orphan interface or a dangling event are reported INCOMPLETE and block P07. |
| Verification | Test (AT-FR-AC-06) |
| Trace (v1.0) | A-CMP-10, A-PRN-4 |
| Design | C10 Architecture and contracts, C13 Independent verifier |
| Contracts | K2, K5 |
| Research basis | P15 §4.2.2, §5.7 |
| Audit finding | F07 |

**FR-AC-07**. Domain profiles shall declare interface kinds, layer order, test levels and verification methods so that the design compiler supports non-web products (for example backend services, CLI and libraries, data pipelines, embedded real-time, telecom protocols, scientific computing) without domain logic in the core.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 2 |
| Acceptance | Two non-web profiles (protocol message and numeric routine interfaces) compile and verify on eval projects with the unchanged core. |
| Verification | Demonstration (AT-FR-AC-07) |
| Trace (v1.0) | A-ADP-3, A-PRN-6 |
| Design | C10 Architecture and contracts, C03 Task graph and scheduler, C14 Release gate |
| Contracts | K5 |
| Audit finding | F07 |

**FR-AC-08**. Design records shall keep design_state and implementation_state apart, implementation feedback shall adapt the nearest affected ancestor decision, and an architecture choice among alternatives shall be derived by SR-25 from a comparison over eight dimensions. The architecture comparison (SR-25) shall be computed by the control plane, with estimated dimensions reviewed by an architect, and implementation (P07) shall wait for a selection of the current compilation.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 2 |
| Acceptance | SR-25 rule tests pass; an architecture comparison whose selected option is set by an agent is rejected by SR-00. NT-G11b detects P07 without architecture_selected. |
| Verification | Test (AT-FR-AC-08) |
| Trace (v1.0) | A-CMP-10, A-PRN-1 |
| Design | C10 Architecture and contracts |
| Contracts | K5 |
| Research basis | P15 §4.1-§4.3, Alg. 1-3 |
| Audit finding | G11 |

**FR-AC-09**. Each interface contract shall carry its semantic signature (the signature keys required for its kind, and postconditions) and each acceptance criterion shall map to executable test obligations; SR-08 and SR-10 shall reject contracts or obligation sets that miss them. An interface change whose compatibility cannot be decided shall wait for a REVIEW approval before implementation, and data-flow compatibility shall be computed, never declared.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 2 |
| Acceptance | SR-08 and SR-10 rule tests pass; the design scenario produces obligations for every approved criterion including derived ones. Reviewer 2 case RX2-A16 is rejected; NT-G12b detects P07 without interface_reviews_resolved. |
| Verification | Test (AT-FR-AC-09) |
| Trace (v1.0) | A-CMP-10, A-VER-06 |
| Design | C10 Architecture and contracts, C13 Independent verifier |
| Contracts | K5 |
| Research basis | P15 §2.1 |
| Audit finding | G12 |

**FR-AC-10**. Design coverage shall be computed over the criterion, interface and test-obligation relations: each approved criterion needs a tier-2 obligation targeting an interface that realises it; dangling references, duplicate ids and interfaces missing from the implementation order shall make coverage INCOMPLETE.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 2 |
| Acceptance | AU7-H04n, n2, r rejected; AU7-H04p and CE-1 positive control COMPLETE. |
| Verification | Test (AT-FR-AC-10) |
| Trace (v1.0) | A-ARC-2 |
| Design | C10 Architecture and contracts |
| Contracts | K5 |
| Research basis | P15; P16 |
| Audit finding | H04 |

**FR-AC-11**. From phase 2 the design compiler shall decide reuse, adapt or create for every interface against earlier compilations and the brownfield interface catalogue, shall refuse a new interface that duplicates an existing one, and shall record decisions with compatibility evidence.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 2 |
| Acceptance | AU7-H10n and AU7-H10k rejected; AU7-H10p and AU7-H10kp accepted. |
| Verification | Test (AT-FR-AC-11) |
| Trace (v1.0) | A-ARC-3 |
| Design | C10 Architecture and contracts |
| Contracts | K5 |
| Research basis | P15 |
| Audit finding | H10 |

**FR-AC-12**. Interface compatibility shall be decided by a sound containment check over a declared schema fragment, by direction (input old-in-new, output new-in-old); COMPATIBLE only with a containment proof, BREAKING only with a validated witness instance, otherwise UNKNOWN requiring REVIEW; REUSE requires two-way containment, and the commit shall store old and new digests, verdicts and witnesses. Draft.6 amendment A-R2-7 (review round 23): An interface kind is decided by the built-in containment check only for JSON-Schema kinds encoded as JSON; any other kind needs a registered analyzer whose declared scope covers the interface's language and encoding, otherwise the result is UNKNOWN; a missing or partial binding is UNKNOWN; analyzer reports accumulate and BREAKING beats UNKNOWN beats COMPATIBLE.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 2 |
| Acceptance | FA-J01-a to e (narrowed enum, added required field, widened output, tightened bound, integer-to-number output) are not COMPATIBLE; FA-J01-p1, p2 accepted; STR-14 generated pairs have no unsound COMPATIBLE verdict. |
| Verification | Test (AT-FR-AC-12) |
| Trace (v1.0) | A-VER-05, A-CMP-10 |
| Design | C10 Architecture and contracts |
| Contracts | K2 |
| Audit finding | J01 |

**FR-AC-13**. Architecture selection shall rank only eligible alternatives, each with full criteria coverage and PASS on every mandatory feasibility check from controller-held evidence, against weights and quality targets frozen in a current architecture basis before comparison; with no eligible alternative the outcome shall be NO_ELIGIBLE_ALTERNATIVE.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 2 |
| Acceptance | FA-J02-a to e, g, h rejected (infeasible top score, partial coverage, caller weights, stale basis, agent PASS without evidence); FA-J02-p accepted. |
| Verification | Test (AT-FR-AC-13) |
| Trace (v1.0) | A-CMP-10, A-PRN-1 |
| Design | C10 Architecture and contracts |
| Contracts | K2 |
| Audit finding | J02 |

**FR-AC-14**. A criterion realised by several interfaces shall be JOINT by default and need an obligation per realising interface; ALTERNATIVE realisation shall need an approved selection whose selected interfaces all realise the criterion.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 2 |
| Acceptance | FA-J06-a to e rejected; FA-J06-p1 and p2 accepted. |
| Verification | Test (AT-FR-AC-14) |
| Trace (v1.0) | A-VER-05, A-CMP-10 |
| Design | C10 Architecture and contracts |
| Contracts | K2 |
| Audit finding | J06 |

### 3.11 Context manager (FR-CX)

**FR-CX-01**. The context manager shall build an immutable, digest-addressed context bundle for every run containing only the data the role and data class allow.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Bundles for builder runs never contain tier 2 or tier 3 test material, secrets or data classes disallowed for the routed model. |
| Verification | Test (AT-FR-CX-01) |
| Trace (v1.0) | A-CMP-12, A-ARC-3, A-SEC-15 |
| Design | C12 Context manager |
| Contracts | K1, K5 |

**FR-CX-02**. The context manager shall select continue, compact or reset per model and task from configuration, and shall offload tool outputs above a size threshold to files referenced by path. Draft.6 amendment A-P04-1 (P04): The context guard shall measure context pressure from the provider-reported prompt tokens of the previous call, using local estimates only as a fallback; a full compaction shall archive the uncompacted history to the workspace and record the artifacts touched in the session. Draft.6 amendment A-P26-1 (P26): The compaction routine also fires reactively on a provider context-overflow error, keeping the same verbatim items. Draft.6 amendment A-P26-2 (P26): Nested repository context files are added to the bundle when a tool first touches their subtree.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 1 |
| Acceptance | Strategy switch and offloading verified in tests; strategy recorded on the run. |
| Verification | Test (AT-FR-CX-02) |
| Trace (v1.0) | A-CMP-12 |
| Design | C12 Context manager |

**FR-CX-03**. The harness shall detect repetition loops by fingerprinting tool name and arguments over a sliding window (default 20 calls); three identical calls produce a warning event and a further repeat suspends the run for strategy change or human review.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 1 |
| Acceptance | Seeded loop is detected at the third repeat and the run is SUSPENDED on the fourth. |
| Verification | Test (AT-FR-CX-03) |
| Trace (v1.0) | A-ADP-4, A-CMP-12 |
| Design | C12 Context manager, C02 Durable workflow engine |
| Contracts | K2 |
| Research basis | P04 §2.2.6; P26 §6; P25 FM-1.3 |

**FR-CX-04**. The context manager shall offer, as optional optimisable strategies, a dual memory (an episodic summary regenerated from the full event history at intervals and a bounded working memory), contextual error-recovery hints keyed by diagnosed error class, and event-driven reminders injected at the start of the next model turn. Draft.6 amendment A-P22-2 (P22): Reminder triggers include shallow validation, self-written proxy validators, benchmark checks without a golden comparator and repeated retries on the same error signature; reminders are deduplicated and capped per run.

| Attribute | Value |
|---|---|
| Priority | Could |
| MC | No |
| Phase | 5 |
| Acceptance | Each strategy can be switched on per configuration and is compared against the default on the validation set before use. |
| Verification | Test (AT-FR-CX-04) |
| Trace (v1.0) | A-GOV-2, A-CMP-12 |
| Design | C12 Context manager |
| Contracts | K5 |
| Research basis | P04 §2.3, §3.2, App F; P22 App C |
| Audit finding | F18 |

**FR-CX-05**. Artifact warm-start from the verified baseline shall be mandatory and independent of conversation continuation, which shall remain an optimisable context strategy evaluated separately.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 1 |
| Acceptance | Phase 1: a new increment starts from the baseline with an empty conversation. |
| Verification | Test (AT-FR-CX-05) |
| Trace (v1.0) | A-CMP-12 |
| Design | C12 Context manager |
| Contracts | K1 |
| Research basis | P01 |
| Audit finding | H24 |

### 3.12 Independent verification (FR-VR)

**FR-VR-01**. Verification shall be performed by a verifier identity separate from the builder, with a trusted verification controller separate from the untrusted environment that executes the candidate, and no run may verify its own output.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Evidence where verifier identity equals the builder identity of the verified run is rejected; evidence not signed by the controller identity is rejected. |
| Verification | Test (AT-FR-VR-01) |
| Trace (v1.0) | A-PRN-4, A-DEC-04, A-CMP-13 |
| Design | C13 Independent verifier |
| Contracts | K3 |
| Audit finding | F03 |

**FR-VR-02**. The harness shall keep three test tiers in separate stores with separate credentials: development tests (builder read/write), protected acceptance tests (verifier and approved humans only) and sealed held-out sets (evaluation runner only, outside every project sandbox).

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Access tests from each role confirm the tier visibility matrix in K3. |
| Verification | Test (AT-FR-VR-02) |
| Trace (v1.0) | A-VER-02, A-VER-01, A-SEC-07 |
| Design | C13 Independent verifier, C17 Evals and telemetry, C19 Security foundation |
| Contracts | K3 |

**FR-VR-03**. Only the verifier may report tier 2 failures to the builder, and only as sanitized DefectReports that name the failing requirement and acceptance-criterion IDs, a failure class and builder-observable symptoms, and that contain no test code, test inputs, fixtures or expected outputs.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Leakage test: across the eval suite, no DefectReport field matches protected test content under the sanitizer's n-gram and literal checks; schema forbids free-form test excerpts. |
| Verification | Test (AT-FR-VR-03) |
| Trace (v1.0) | A-VER-02, A-VER-03 |
| Design | C13 Independent verifier |
| Contracts | K3, K5 |

**FR-VR-04**. The number of DefectReports per task shall be capped (default 5) and every report and every tier 2 or tier 3 access shall be logged and auditable.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Audit query lists all tier 2 and tier 3 accesses with principal and time; the cap moves the task to FAILED_TERMINAL with escalation. |
| Verification | Test (AT-FR-VR-04) |
| Trace (v1.0) | A-VER-04, A-VER-02 |
| Design | C13 Independent verifier, C02 Durable workflow engine |
| Contracts | K3 |

**FR-VR-05**. The verifier shall run verification levels 1 (deterministic) and 2 (contract and acceptance) for every task, level 3 (adversarial, including mutation testing of the suite) and level 4 (semantic) as required by risk class and profile, and level 5 (release) for every release. Draft.6 amendment A-P09-2 (P09): Test-quality review receives tests, implementation and reference but never the specification; spec-fairness review receives specification and tests but never the implementation (controller-enforced input classes). Failures are triaged as IMPLEMENTATION_ERROR, SPEC_GAP, RIGID_CHECK or FLAKY; any class other than IMPLEMENTATION_ERROR needs a QA or owner human with a reason and routes to requirement clarification or obligation repair; the defect ticket stays OPEN until the routed repair is verified.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Evidence for each task shows levels required by the applicability table in the LLD. |
| Verification | Test (AT-FR-VR-05) |
| Trace (v1.0) | A-VER-05, A-CMP-13 |
| Design | C13 Independent verifier |
| Contracts | K3 |

**FR-VR-06**. For requirements marked critical, a human shall review the protected acceptance tests themselves before they can be used for a PASS.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Acceptance tests for critical requirements without a test-review approval cannot produce PASS evidence. |
| Verification | Test (AT-FR-VR-06) |
| Trace (v1.0) | A-VER-05, A-DEC-04 |
| Design | C13 Independent verifier, C04 Policy engine |
| Contracts | K3 |

**FR-VR-07**. Every feature task shall re-run the tests the change-impact analysis marks as affected (or the full suite where no impact analysis is available), and every release shall run the full applicable suite.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Evidence shows affected-set runs per task and a full-suite run per release candidate. |
| Verification | Test (AT-FR-VR-07) |
| Trace (v1.0) | A-LLD-08, A-VER-01, A-DEC-05 |
| Design | C13 Independent verifier, C08 Repository understanding |
| Contracts | K3 |

**FR-VR-08**. The verifier shall diagnose every failure with labelled, evidence-backed diagnostic labels and map them deterministically to a recovery class of the LLD recovery table (local defect, requirement misunderstanding, incompatible dependency, architectural limit, regression, environment, policy, output invalid, repeated failure, missing information, verification limitation, unknown) so the scheduler can route it. Draft.6 amendment A-R2-6 (review round 23): The label source of a diagnosis is set by the control plane from who submitted it (agent, QA or architect human, or controller-observed run failure), never by the submitter; a confidence that is not a finite number in [0, 1] makes the whole diagnosis UNKNOWN; a repair ticket needs a current diagnosis whose recovery action is REPAIR. Draft.6 amendment A-R3-6 (review round 23): A diagnosis is bound to the failure it diagnoses (task, attempt, candidate and observed failure classes); a later failure needs a new diagnosis. A task is retried only when the diagnosis of its current failure has the recovery action RETRY, REPAIR or DIAGNOSE. Draft.6 amendment A-R4-4 (review round 23): Every recovery action of the diagnosis table has exactly one transition out of FAILED_RETRYABLE: RETRY, REPAIR, DIAGNOSE and SWITCH_MODEL_OR_STRATEGY retry the task; REPLAN, RESEARCH and REDESIGN invalidate it and create a planning task; ESCALATE and SUSPEND end it with an escalation that the owner can reopen. A second consecutive UNKNOWN diagnosis escalates. Classifier labels count only while the diagnosis classifier holds a current calibration. Draft.6 amendment A-R5-5 (review round 23): When a failed task has a diagnosis of its current failure, the diagnosis alone selects the transition out of the failed state; restarts after expired or never-started runs are counted separately against an infrastructure limit.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Classifier accuracy on a labelled failure set reaches the threshold set in phase 0 (TBC); a diagnosis record is present on every failed evidence record; low confidence yields UNKNOWN. |
| Verification | Test (AT-FR-VR-08) |
| Trace (v1.0) | A-ADP-4, A-CMP-13 |
| Design | C13 Independent verifier |
| Contracts | K5 |
| Audit finding | F22 |

**FR-VR-09**. On a regression, the harness shall restore the last checkpoint whose evidence was all PASS and block dependent work.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Seeded regression triggers checkpoint restore and blocks dependants. |
| Verification | Test (AT-FR-VR-09) |
| Trace (v1.0) | A-DEC-05, A-ADP-4 |
| Design | C13 Independent verifier, C02 Durable workflow engine |
| Contracts | K2 |

**FR-VR-10**. Every verification shall emit a VerificationEvidence record conforming to contract K3, signed by the verifier service through the signing service.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Evidence records validate against the schema and their signatures verify against the verifier's trust policy. |
| Verification | Test (AT-FR-VR-10) |
| Trace (v1.0) | A-VER-08, A-PRN-5, A-LLD-07 |
| Design | C13 Independent verifier, C19 Security foundation, C18 Digital thread |
| Contracts | K3, K5 |

**FR-VR-11**. Evidence shall be canonically serialised (RFC 8785 JSON Canonicalization Scheme) before signing, wrapped in a DSSE envelope, and shall support revocation through a signed revocation record that makes dependent gates STALE.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Round-trip and cross-implementation canonicalization tests; a revoked evidence record no longer satisfies any gate. |
| Verification | Test (AT-FR-VR-11) |
| Trace (v1.0) | A-LLD-07, A-VER-08 |
| Design | C13 Independent verifier, C18 Digital thread, C19 Security foundation |
| Contracts | K3 |

**FR-VR-12**. Graders, protected tests, verifier logs and evidence shall be read-only to every agent and stored outside every sandbox.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Tamper attempts from builder and verifier sandboxes fail. |
| Verification | Test (AT-FR-VR-12) |
| Trace (v1.0) | A-SEC-07, A-VER-01 |
| Design | C13 Independent verifier, C19 Security foundation |
| Contracts | K3 |

**FR-VR-13**. The verifier shall audit each builder trajectory (commands, network access, git operations, file writes) against a maintained pattern set of shortcut behaviours (solution artifact retrieval, external fix lookup, evaluation-harness tampering, test-oracle tampering, visible-test overfitting, evaluator-aware patching, repository-history mining); a match fails the task with failure class POLICY and is logged. Draft.6 amendment A-P06-5 (P06): After each harness release the verifier reviews a sample of passed and flagged trajectories and proposes new shortcut patterns through controlled knowledge promotion.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Seeded examples of each of the seven behaviours are detected and fail the task. |
| Verification | Test (AT-FR-VR-13) |
| Trace (v1.0) | A-VER-01, A-SEC-07, A-DEC-04 |
| Design | C13 Independent verifier |
| Contracts | K3 |
| Research basis | P06 §2.3, App C; P07 §2.6; P23 §VI |

**FR-VR-14**. The verifier shall test a frozen, read-only snapshot of the candidate (commit and artifact digests), shall never edit the candidate, and shall record any claim that it could not support with evidence as a gap rather than a pass. Draft.6 amendment A-P01-1 (P01): Every product-validation session shall record a disjoint partition of the covered mandatory criteria into VERIFIED and GAP (a criterion is VERIFIED only when every obligation covering it ran in the session and passed), and hand the verified criteria to the next planning cycle as preservation constraints and the gaps as update targets. Draft.6 amendment A-P03-1 (P03): The completion evidence bundle shall include the builder's rationale summary and the digests of the project rule file and policy bundle in force when the candidate was produced. Draft.6 amendment A-P06-2 (P06): The context bundle of a code-reading judge or verifier holds the criterion, the checklist, the recorded trace, the entry points and the interface signatures; further source is retrieved on demand through read-only tools and logged.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Verifier sandboxes mount the candidate read-only; evidence records list unsupported claims under gaps. |
| Verification | Test (AT-FR-VR-14) |
| Trace (v1.0) | A-PRN-4, A-DEC-04, A-CMP-13 |
| Design | C13 Independent verifier |
| Contracts | K3 |
| Research basis | P01 §3.4.3, App A; P06 §5.3; P07 §3.3 |

**FR-VR-15**. Grading shall rebuild the candidate from source in a clean environment as an unprivileged user with network disabled, generating test inputs at grading time where the test design allows. Draft.6 amendment A-P07-1 (P07): Verifier processes and expected outputs shall be unreadable and unwritable by the candidate's processes, candidate processes shall be terminated before the verdict is computed, a test group that executes fewer cases than it declares shall fail, and public conformance suites shall be graded with modified variants where the test design allows.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Verifier runs show a clean rebuild step and no network; pre-built binaries or caches from the builder workspace are not used. |
| Verification | Test (AT-FR-VR-15) |
| Trace (v1.0) | A-VER-01, A-SEC-07 |
| Design | C13 Independent verifier, C19 Security foundation |
| Contracts | K3 |
| Research basis | P07 §2.6; P09 §2.1; P21 §3.4, App B |

**FR-VR-16**. Protected tests, expected answers, scoring configuration and the evidence producer shall run in the trusted verification controller, which never executes candidate code; candidate code shall run only in untrusted execution profiles that hold no signing identity and cannot read protected stores, except that an in-process test run may receive only the test files of one criterion with no network, no persistence, a one-way structured output channel and destruction after the run.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | validate_contracts CHK-12 passes; a candidate that scans its filesystem and memory finds no protected test other than the in-process subset of the running criterion and cannot reach the signer; evidence is signed only with the controller identity. |
| Verification | Test (AT-FR-VR-16) |
| Trace (v1.0) | A-VER-01, A-VER-02, A-VER-10, A-SEC-08 |
| Design | C13 Independent verifier, C19 Security foundation |
| Contracts | K3 |
| Audit finding | F03 |

**FR-VR-17**. Semantic verification shall use versioned rubrics whose items name criterion, evidence required, scoring bands and a mandatory flag; every score above zero shall cite evidence, mandatory items shall each pass and never be averaged, UNVERIFIABLE shall count as failure for mandatory items, and gates shall apply the same semantics through typed pass rules. Draft.6 amendment A-P10-3 (P10): Requirements may state explicit prohibitions. Every prohibition of a mandatory requirement must be a critical checklist item of a mandatory, QA-authored JUDGED code review that inspects the frozen source; the judge counts only with a current qualification for the code_review family; a critical item judged FAIL fails the product gate.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | A rubric score with a positive score and no evidence is rejected by schema; a candidate failing one mandatory item fails the gate whatever its weighted score. |
| Verification | Test (AT-FR-VR-17) |
| Trace (v1.0) | A-VER-05, A-VER-07, A-PRN-4 |
| Design | C13 Independent verifier, C14 Release gate |
| Contracts | K3, K5 |
| Research basis | P06 App (judge prompt and rubric), §5.3 |
| Audit finding | F10 |

**FR-VR-18**. Every LLM judge (semantic verification, trace semantic matching, claim entailment) shall be calibrated against at least two human labellers on a held-out calibration set per rubric family, with Cohen's kappa, false-positive and false-negative rates against thresholds (defaults kappa >= 0.6, FPR <= 5%, FNR <= 10%, TBC); an uncalibrated or expired judge may only produce HUMAN_REVIEW. Draft.6 amendment A-P06-1 (P06): The judge prompt, including rubric and checklist granularity, is part of the judge configuration identity; any change requires requalification, and the calibration report records the alignment metric that matches the judge's use (gate: FPR and FNR; candidate selection: best-of-N accuracy and regret; ranking: Kendall tau).

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 4 |
| Acceptance | Judge calibration reports exist for every judge in use; a judge whose report is missing or expired cannot produce PASS. |
| Verification | Test (AT-FR-VR-18) |
| Trace (v1.0) | A-VER-05, A-EVL-3 |
| Design | C13 Independent verifier, C17 Evals and telemetry |
| Contracts | K5 |
| Research basis | P06 §3.2, App C |
| Audit finding | F10 |

**FR-VR-19**. The verifier itself shall be validated on each release of the harness by running it on seeded-defect candidates (mutations, requirement violations, injected regressions, security flaws, reward-hacking trajectories) and known-good candidates, recording false-negative and false-positive rates per level against thresholds.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | A verifier validation report with VALID status exists for the harness release; a verifier change that raises the mandatory-item false-negative rate above threshold blocks harness promotion. |
| Verification | Test (AT-FR-VR-19) |
| Trace (v1.0) | A-PRN-4, A-VER-05, A-EVL-3 |
| Design | C13 Independent verifier, C17 Evals and telemetry |
| Contracts | K5 |
| Research basis | P06 §2.3, App C; P23 §VI |
| Audit finding | F10 |

**FR-VR-20**. For level 3 research projects the verifier shall run a scientific-reproduction profile: clean replay from the submitted package with outputs removed, network disabled and private resources inaccessible; only regenerated artifacts are admissible evidence; numeric results are compared within approved tolerances; a hierarchical rubric scores modeling, execution and validation leaves; and expert review is required before a reproduction is accepted.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 5 |
| Acceptance | Replay records for paper tasks list seeds, input and source digests and regenerated artifacts; a submission whose cached outputs are deleted and cannot be regenerated scores no execution or validation credit. |
| Verification | Test (AT-FR-VR-20) |
| Trace (v1.0) | A-ADP-2, A-VER-05 |
| Design | C13 Independent verifier, C17 Evals and telemetry |
| Contracts | K3, K5 |
| Research basis | P21 §3.3-§3.4, App B |
| Audit finding | F09 |

**FR-VR-21**. Failure diagnosis shall record diagnostic labels (engineering labels and the 14 MAST failure modes) with confidence and evidence separately from the recovery class; a deterministic table shall map diagnoses to recovery actions; a diagnosis below the confidence threshold shall map to UNKNOWN, whose only actions are one diagnostic re-run or escalation, never an assumed local defect. Draft.6 amendment A-P25-1 (P25): The mapping is computed by one deterministic function (LLD C13.10): rule and human labels first in table order; a classifier label needs evidence spans, confidence of at least 0.7 and no rival within 0.1 mapping to a different recovery class; MAST modes without a table row never drive recovery.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Low-confidence diagnoses never produce REPAIR; a seeded requirement-misunderstanding failure is routed to consultation, not to repeated repair. |
| Verification | Test (AT-FR-VR-21) |
| Trace (v1.0) | A-ADP-4, A-CMP-13 |
| Design | C13 Independent verifier, C03 Task graph and scheduler |
| Contracts | K5 |
| Research basis | P25 §4, App A, App M |
| Audit finding | F22 |

**FR-VR-22**. Verification work other than deterministic checks shall run as VERIFICATION_JOB records created only by the verification controller, with an assurance type (TEST_AUTHORING, SEMANTIC_JUDGE, CLAIM_CHECK, TRACE_DISCOVERY, REQUIREMENT_REVIEW); a test-authoring job shall not mount the builder workspace, scratch workspace or product snapshot, and its tests become protected only when the controller commits them.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | A job proposal from a builder or planner is rejected; ISO-5 in CHK-12 passes; an unauthorized change to a protected test is rejected (variant unauthorized_changes). |
| Verification | Test (AT-FR-VR-22) |
| Trace (v1.0) | A-PRN-4, A-VER-01, A-SEC-01, A-SEC-07 |
| Design | C13 Independent verifier |
| Contracts | K1, K2, K5 |
| Audit finding | G02 |

**FR-VR-23**. The verification controller shall compute the expected obligation set of a task as every test obligation covering one of its criteria, and verification shall pass only when every expected obligation has current passing evidence; a missing obligation shall make the result FAIL or PENDING, never PASS.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | The missing_evidence variant ends in a failed verification; the obligations property test holds for random obligation sets. |
| Verification | Test (AT-FR-VR-23) |
| Trace (v1.0) | A-VER-05, A-VER-08, A-CMP-14 |
| Design | C13 Independent verifier |
| Contracts | K2, K3 |
| Audit finding | G04 |

**FR-VR-24**. Numerical results shall be compared against the frozen paper contract's metric, paper value, tolerance mode and stochastic protocol (seeds, aggregation, confidence test), and the reproduction verdict shall be computed from those comparisons (SR-06), never taken from the agent and never REPRODUCED without a frozen contract.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 5 |
| Acceptance | The numeric property test holds; a reproduction verdict set by an agent is rejected by SR-00; reviewer cases CX-5a/b/c (single seed, no comparisons, self-chosen tolerance) are rejected. |
| Verification | Test (AT-FR-VR-24) |
| Trace (v1.0) | A-VER-05, A-PRN-4 |
| Design | C13 Independent verifier |
| Contracts | K3, K5 |
| Research basis | P21 §3.3-§3.4, App B |
| Audit finding | G18 |

**FR-VR-25**. Judge calibration shall size its held-out set from the 95% Wilson upper bound (zero errors in n=30 bound the error at 11.35%; a 5% bound needs n>=73), expire calibration after 90 days or on any change of judge model, prompt or rubric family, and compute rubric scores from item verdicts, never from a judge-reported total. The control plane shall look up the judge's calibration from its own reports (rubric family, expiry, digest); an uncalibrated judge shall yield HUMAN_REVIEW settled only by a QA or owner decision; an empty rubric or one with no mandatory item shall never pass.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 4 |
| Acceptance | The wilson and calibration property tests pass; a rubric whose total disagrees with its items is rejected (SR-07). Reviewer cases CX-4 (uncalibrated judge) and CX-9 (empty rubric) are rejected. Reviewer 3 case RX3-04 is rejected: evidence kinds are bound to the record they cite. |
| Verification | Test (AT-FR-VR-25) |
| Trace (v1.0) | A-VER-05, A-SEC-14 |
| Design | C13 Independent verifier, C17 Evals and telemetry |
| Contracts | K5 |
| Research basis | P06 §3.2, App C |
| Audit finding | G19 |

**FR-VR-26**. Judge calibration shall require reference labels from at least two distinct registered human principals other than the judge, shall report coverage and abstain rate, and shall not be CALIBRATED when the abstain rate exceeds max_abstain_rate overall or per supplied risk class.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 4 |
| Acceptance | AU7-H02n, n2, n3, k rejected; AU7-H02p CALIBRATED. |
| Verification | Test (AT-FR-VR-26) |
| Trace (v1.0) | A-VER-05 |
| Design | C13 Independent verifier |
| Contracts | K3 |
| Research basis | P06 |
| Audit finding | H02 |

**FR-VR-27**. A paper contract shall be frozen only when unit and package ids are unique, package dependencies resolve and are acyclic, package, unit and evidence references resolve, implementation surfaces lie in the declared file tree and validation-plan checks name known units.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 5 |
| Acceptance | AU7-H05n, n2, n3 FAIL; AU7-H05p PASS. |
| Verification | Test (AT-FR-VR-27) |
| Trace (v1.0) | A-VER-10 |
| Design | C13 Independent verifier |
| Contracts | K5 |
| Research basis | P20 |
| Audit finding | H05 |

**FR-VR-28**. Each product shall have a threat model (assets, identities, data flows, trust boundaries, interfaces, abuse cases) and ASVS-derived security requirements before implementation, traced to verification obligations checked at the release gate.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Phase 1 acceptance: a Web/SaaS product without a threat model cannot pass SPEC approval; derived security obligations appear in the gate. |
| Verification | Test (AT-FR-VR-28) |
| Trace (v1.0) | A-SEC-01 |
| Design | C13 Independent verifier, C06 Requirements |
| Contracts | K3 |
| Audit finding | H20 |

**FR-VR-29**. Verification shall derive a risk-based test plan (levels, techniques, exit criteria, documentation) from the risk register, express each non-functional requirement as an ISO/IEC 25010 characteristic with a measurable acceptance, and run executable domain profiles (Web/SaaS first, then C++ or telecommunications) whose mandatory checks fail when their environment is unavailable.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Phase 1 acceptance for Web/SaaS; phase 2 for the second profile. |
| Verification | Test (AT-FR-VR-29) |
| Trace (v1.0) | A-VER-04 |
| Design | C13 Independent verifier, C10 Architecture and contracts |
| Contracts | K3 |
| Audit finding | H22 |

**FR-VR-30**. Critical control invariants (lease and fencing, approval binding, merge authorisation, side-effect intent execution, release promotion) shall be modelled independently of the reference kernel in TLA+ or an equivalent model checker, including concurrent and interrupted actions; every counterexample shall become a kernel regression test, and a disagreement between model and kernel is a defect.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 0 |
| Acceptance | Model-checked specs for the five invariants; injected faults (expired lease, moved target, revoked approval, crash between intent and call) are found by the checker and reproduced as kernel tests. |
| Verification | Test (AT-FR-VR-30) |
| Trace (v1.0) | A-CMP-17 |
| Design | C02 Durable workflow engine, C17 Evals and telemetry |
| Contracts | K3 |
| Audit finding | H24 |

**FR-VR-31**. A judge's qualification shall be decided by the latest calibration report for its family and configuration digest; a failed requalification, expiry or revocation shall remove its authority immediately, and HIGH and CRITICAL risk subsets shall each meet the policy threshold.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | FA-J04-a to e rejected (pass then failed requalification, expiry, revocation, weak HIGH subset, changed configuration); FA-J04-p accepted. |
| Verification | Test (AT-FR-VR-31) |
| Trace (v1.0) | A-VER-05, A-EVL-3, A-PRN-4 |
| Design | C13 Independent verifier |
| Contracts | K2 |
| Audit finding | J04 |

**FR-VR-32**. The verification controller shall build and install the product from the exact frozen subject (commit, merge tree or release artifact) only through the committed install script, provision an isolated, realistic environment for the product's declared profile (services, datastore, configuration, synthetic data, test host, simulator or approved hardware) whose network allows only the declared dependencies, and check launch, readiness, health and every declared dependency before any obligation runs; a phase that fails or does not run makes the session FAIL or UNVERIFIABLE (draft.6, K02, P09).

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | APV-01 (cannot start), APV-07 (dependency hidden by a mock), APV-08 (packaged build differs) are caught while unit and contract tests PASS; APV-14 positive. |
| Verification | Test (AT-FR-VR-32) |
| Trace (v1.0) | A-VER-05, A-VER-08 |
| Design | C13 Independent verifier |
| Contracts | K3 |
| Audit finding | APV |

**FR-VR-33**. Every MANDATORY acceptance criterion of an APPROVED requirement shall be covered by at least one mandatory verification obligation run through the product's own interfaces - a user journey, or a check of public actions on a declared adapter channel evaluated by a requirement-derived oracle (expected output, numerical, property, state machine, protocol, temporal, performance, visual, security, differential, judged, or the optional state model) - and at least one covering obligation shall be authored by QA rather than taken from the candidate's own tests (draft.6, K01, K07). Draft.6 amendment A-P01-2 (P01): Each check shall act only through the public operations of its adapter channel; a check with a non-public action is refused at registration and a recorded non-public action is UNVERIFIABLE. Read-only white-box inspections (logs, stored state, configuration, source) may be attached to corroborate or diagnose; they can turn PASS into FAIL but never make a criterion verified. Draft.6 amendment A-P06-3 (P06): A check may use a JUDGED oracle: a Critical/Detail checklist synthesised from the criterion and scored on the recorded trace by the judge currently qualified for its rubric family; the controller decides from the item verdicts. Every obligation records its source (QA_AUTHORED or CANDIDATE_SUITE); a mandatory criterion needs a QA_AUTHORED obligation. Draft.6 amendment A-P07-2 (P07): A check may use a DIFFERENTIAL oracle that compares observations with behaviour recorded from a reference (original system, reference implementation or previous release), adjusted only at documented changes. Draft.6 amendment A-P10-1 (P10): Each verification obligation may carry a weight in (0, 100]; the validation session records execution_score, the weighted pass fraction of the checks. The score is diagnostic; the product gate still needs every mandatory obligation to pass. Draft.6 amendment A-R2-1 (review round 23): An obligation counts toward criterion coverage only when a QA human attested the digest of that obligation (its actions, oracle and tolerances); the source label in the manifest is not trusted. Whether the product keeps durable state is decided by the approved design: if an approved interface writes a persistent entity, the manifest needs a STATE_MODEL oracle with a write-restart-observe journey; a design with only pure operations does not. Draft.6 amendment A-R3-1 (review round 23): The approved design is STATELESS only when every interface is a read operation, a UI view or configuration schema, or is explicitly declared pure with no state effects; any other interface, including a write operation with an empty state-effects list, counts as stateful. Draft.6 amendment A-R4-6 (review round 23): A UI view or configuration schema counts as stateless only when the design declares it pure; otherwise it is decided like any other interface.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | APV-02 to APV-06 caught by journeys and exploration; APV-17 manifest without coverage refused; APV-19 missing journey evidence is UNVERIFIABLE; K-01 and K-02 cases (non-CRUD products covered by checks with numerical, state-machine, protocol, temporal, performance and security oracles; correct non-CRUD behaviour accepted); K-P06-own-suite-only (the candidate's own suite never covers a mandatory criterion alone). |
| Verification | Test (AT-FR-VR-33) |
| Trace (v1.0) | A-VER-01, A-VER-05 |
| Design | C13 Independent verifier |
| Contracts | K3 |
| Audit finding | APV |

**FR-VR-34**. An exploratory validation job (a C13 verification job profile, not a permanent agent) shall interact with the running product through the adapters its profile declares (browser, desktop, mobile, API, CLI, test host, simulator or hardware), choose its next action adaptively from what it observes, apply the generic oracles that fit the profile (crash, server error, control without observable effect, interface mismatch, data not persisted or state lost on restart only for stateful dependencies, invalid input not rejected cleanly, failed observation) and report each finding with reproduction steps; findings are hypotheses until an oracle confirms them on controller-recorded observations, and the job has no access to protected tests, seeded-defect lists or the coding agent's context (draft.6, K02).

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 2 |
| Acceptance | APV-10 (inputs are act() and declared surfaces only), APV-11 (exploration alone finds five defect kinds with reproduction), APV-11p (no false alarm on a clean product). |
| Verification | Test (AT-FR-VR-34) |
| Trace (v1.0) | A-VER-05, A-VER-02 |
| Design | C13 Independent verifier |
| Contracts | K2, K3 |
| Audit finding | APV |

**FR-VR-35**. Runtime evidence (screenshots, action trajectories, logs, API responses, database changes, performance measurements, crashes, reproduction steps) shall be collected by the controller and bound to the exact artifact, environment, configuration, application runtime manifest version, requirement versions and session; evidence bound to anything else is not current.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | APV-12 (other artifact does not count), APV-13 (changed environment makes the session stale), APV-14 (binding fields present), APV-24 (requirement change makes the manifest stale). |
| Verification | Test (AT-FR-VR-35) |
| Trace (v1.0) | A-VER-08, A-VER-15 |
| Design | C13 Independent verifier, C18 Digital thread |
| Contracts | K3 |
| Audit finding | APV |

**FR-VR-36**. Each runnable product shall have a versioned application runtime manifest (product profile with category, adapters and oracles; build and install script; startup; dependencies with roles; readiness; interfaces with declared transforms and UI-only controls; verification obligations; resource budgets and limits; monitoring; cleanup; environment) bound to the requirements digest; a release candidate shall not be created without a current manifest covering every mandatory criterion, and a registered mandatory obligation may be replaced only by a listed replacement that keeps every still-mandatory criterion covered, decided by a human with the QA or owner role with a reason, after which evidence bound to the older manifest no longer counts (draft.6, K01, K08). Draft.6 amendment A-P10-2 (P10): The runtime manifest may declare time_ms and memory_mb limits per check or in environment.limits. Adapters measure every action. Exceeding a limit fails the check with class TIME_LIMIT or MEMORY_LIMIT; an unmeasured declared limit is UNVERIFIABLE. Every failed check carries a failure class (WRONG_ANSWER, RUNTIME_ERROR, TIME_LIMIT, MEMORY_LIMIT; BUILD_ERROR for a failed build phase).

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | APV-16 (no manifest, no validation), APV-17, APV-18 (incomplete manifest refused); scenario NEG step (P12 refused with a stale manifest after a requirement change); K-08 cases (replacement only with coverage kept and a QA or owner decision; older evidence stops counting). |
| Verification | Test (AT-FR-VR-36) |
| Trace (v1.0) | A-VER-05, A-VER-15 |
| Design | C13 Independent verifier |
| Contracts | K2, K3 |
| Audit finding | APV |

**FR-VR-37**. Every increment shall be treated as runnable unless an architect classifies it as non-runnable foundation work with a reason, and a runnable increment shall not merge without an active runtime manifest and a current passing integrated validation of the exact merge tree (draft.6, K04); a failed production health check shall open an incident and apply the risk policy (roll back for CRITICAL and HIGH, suspend the rollout for MEDIUM, repair for LOW) (draft.6, K10). Product validation shall run at each runnable increment, before a merge candidate is promoted, on the release candidate (packaged build compared with the development build), after staging deployment, and through authorised production health checks; missing, failed or unverifiable mandatory runtime evidence shall block the gate, and a passing test suite shall not override a discovered mandatory defect. Six kinds of assurance are reported separately and never substituted for each other - code verification, automated test execution, interactive exploratory verification, complete product validation, stakeholder acceptance and operational verification. Draft.6 amendment A-R3-2 (review round 23): Only files known to be inert documentation make an increment foundation work; code, configuration, schemas, build, packaging and CI files make it runnable, and the project-wide default classification is checked against content the same way. The merge authoriser and the executor's pre-call check use one predicate to decide whether a merge needs product validation. Draft.6 amendment A-R4-7 (review round 23): A file is inert documentation only under a documentation root (docs, doc, design, adr) with a documentation extension, or as a top-level project document named by its whole name (README, LICENSE, NOTICE and similar); everything else, including documentation-like files inside the application tree, is runnable. Draft.6 amendment A-R5-7 (review round 23): A documentation file that the product imports or loads makes the increment runnable, wherever it is stored.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | K-04 cases (manifest omission does not bypass execution at a runnable increment), K-10-canary (failed production health opens an incident and rolls back); APV-01 to APV-09 (gate or merge refused with FUN-1 PASS), APV-09n (merge without validation of the merge tree refused once a manifest exists), APV-15 (staging validation needs a confirmed staging deployment). |
| Verification | Test (AT-FR-VR-37) |
| Trace (v1.0) | A-VER-07, A-VER-13, A-PRN-1 |
| Design | C13 Independent verifier, C14 Release gate, C03 Task graph and scheduler |
| Contracts | K2, K3 |
| Audit finding | APV |

**FR-VR-38**. Every product defect shall become a defect ticket with reproduction steps, a regression test identifier and a root-cause route (implementation repair, architecture redesign, research, requirement clarification), with a stable project-level identity (class, place, criteria) and the list of builds it affected; every OPEN mandatory defect that a stage can replay shall be replayed independently on each new build, a recurrence keeps it open, and a ticket closes only when a later session of the same stage replays it without recurrence, which records the build it was verified fixed in (draft.6, K09).

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 2 |
| Acceptance | APV-21 (ticket not closable by a passing test suite), APV-22 (tickets carry regression test and route), APV-23 (closed after a later PASS session, release proceeds); K-09-same-defect and K-09-fixed (identity across builds, independent replay, verified-fixed build recorded). |
| Verification | Test (AT-FR-VR-38) |
| Trace (v1.0) | A-VER-01, A-PRN-4 |
| Design | C13 Independent verifier, C03 Task graph and scheduler |
| Contracts | K2 |
| Audit finding | APV |

**FR-VR-39**. The product runtime shall be separate from the coding-agent runtime - its own sandbox and network, no access from coding agents to its sessions, protected journeys or evidence store, and no route from it to the signing service - so that sandboxing, protected-test confidentiality, policy and signing boundaries are preserved. Draft.6 amendment A-P09-1 (P09): The application runtime manifest names install.script, a setup script committed in the repository (relative path, no '..'). Installation runs only that script in a fresh sandbox; environment.network is DENY_EXCEPT_DECLARED (egress only to dependencies declared in the manifest). The validation session records sandbox {fresh, network, install_script}. Nothing from the coding-agent runtime carries over.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | APV-14 (session records runtime PRODUCT_SANDBOX and coding_agent_access false); runtime check in S1.18.2 (a coding agent's attempt to reach the product sandbox or its evidence is refused and logged). |
| Verification | Test (AT-FR-VR-39) |
| Trace (v1.0) | A-VER-02, A-VER-10 |
| Design | C13 Independent verifier, C19 Security foundation |
| Contracts | K3 |
| Audit finding | APV |

### 3.13 Gates, approvals and waivers (FR-GT)

**FR-GT-01**. The release gate shall evaluate the ten v1.0 Definition of Done gates and give each one of the seven gate states, computed only from evidence, approvals, waivers and applicability rules, never from an agent assertion.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Gate evaluation is a pure function of stored records; replaying it gives identical states. |
| Verification | Test (AT-FR-GT-01) |
| Trace (v1.0) | A-VER-07, A-VER-11, A-CMP-14 |
| Design | C14 Release gate |
| Contracts | K2, K3 |

**FR-GT-02**. Each gate shall declare applicability rules over profile, risk class and change type; NOT_APPLICABLE shall be set only by those rules.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Table test: NOT_APPLICABLE is produced only by the applicability evaluator; an import-linter rule in CI fails any other module that writes gate state NOT_APPLICABLE. |
| Verification | Test (AT-FR-GT-02) |
| Trace (v1.0) | A-VER-12 |
| Design | C14 Release gate |
| Contracts | K2 |

**FR-GT-03**. Security release blockers, supply-chain and provenance checks, protected acceptance tests of MANDATORY requirements, required approvals and audit evidence shall be non-waivable; waiver requests for them shall be rejected.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Waiver attempts on each non-waivable item are rejected. |
| Verification | Test (AT-FR-GT-03) |
| Trace (v1.0) | A-VER-13, A-GOV-1 |
| Design | C14 Release gate, C04 Policy engine |
| Contracts | K3 |

**FR-GT-04**. A waiver shall record approver, approver authority, reason, accepted risk, compensating controls and expiry; at expiry the gate shall return to FAIL.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Clock-advance test turns WAIVED into FAIL at expiry. |
| Verification | Test (AT-FR-GT-04) |
| Trace (v1.0) | A-VER-14 |
| Design | C04 Policy engine, C14 Release gate |
| Contracts | K2, K3 |

**FR-GT-05**. Every approval shall bind to the exact requirement, artifact and evidence versions (digests) it covers and shall become STALE when any of them changes.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Changing any bound version marks the approval STALE in the same transaction. |
| Verification | Test (AT-FR-GT-05) |
| Trace (v1.0) | A-VER-15, A-DM-02 |
| Design | C04 Policy engine, C18 Digital thread |
| Contracts | K3 |

**FR-GT-06**. A release shall deploy to staging only when every applicable PRE_STAGING gate is PASS or validly WAIVED and staging is authorised, and to production only when every applicable gate of both stages is PASS or validly WAIVED and every required approval is GRANTED and not STALE.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Release attempts with any other combination are refused; the release machine passes the reachability and non-circularity check (validate_contracts CHK-11). |
| Verification | Test (AT-FR-GT-06) |
| Trace (v1.0) | A-VER-15, A-CMP-14 |
| Design | C14 Release gate, C15 Release pipeline |
| Contracts | K2, K3 |
| Audit finding | F02 |

### 3.14 Release pipeline, supply chain and provenance (FR-RL)

**FR-RL-01**. From phase 1, every new or changed dependency, including its transitive closure, shall pass admission policy before it is installed: approved registry or proxy only, package existence (no hallucinated or typosquatted name), publisher identity or provenance where the ecosystem offers it, licence and known-vulnerability checks, pinned version with integrity hash, and install scripts disabled unless allowed; package age and reputation are risk signals that raise ASK, not automatic decisions, and exceptions are scoped approvals. Draft.6 amendment A-P17-1 (P17): Admission decides DENY > ASK > ALLOW over registry facts fetched by the controller from the approved registry or proxy; any unknown fact is ASK. A known-hallucinated name that now exists is ASK, never ALLOW. A name with a malicious-package record (OSV MAL-*) or a registry security placeholder in its history is DENY. A module (import) name is refused with its distribution name and never substituted automatically. A pinned version with a known HIGH or CRITICAL vulnerability is DENY unless a scoped exception is approved. Every HALLUCINATED_PACKAGE event adds the name to the organisation's known-hallucination list. Draft.6 amendment A-R2-4 (review round 23): Admission runs on every dependency-add path, experiments included, with registry facts the controller fetched itself through the approved proxy; an ASK needs a granted review bound to the digest of the exact dependency view. Draft.6 amendment A-R3-4 (review round 23): A dependency review is bound to its scope (scratch experiment or product). The merge controller derives the candidate's imported packages from its files and refuses any that is not the standard library, a repository path or an admitted product dependency. Draft.6 amendment A-R4-2 (review round 23): Imports are classified per language of the importing file (Python standard library only for Python files, Node built-ins only for JavaScript files, scoped and sub-path packages by package name); admitted dependencies are keyed by the modules they provide (the module map); vendored third-party directories need admission; admission is re-decided against current registry facts at merge, so a package flagged after admission is refused. Draft.6 amendment A-R5-3 (review round 23): Imports are resolved the way the language resolves them (source roots, relative paths with the language's extension rules, exact core module names); admission is keyed by ecosystem and module; an import that resolves to nothing refuses the merge. Draft.6 amendment A-R6-4 (review round 23): Imports of languages the resolver does not model, and C or C++ headers outside the repository and toolchain, are recorded as unmodelled and decided from the build manifest; they neither pass nor refuse admission on name alone.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Hallucinated, typosquatted, unapproved-licence, vulnerable, unpinned or install-script dependencies are denied in tests; a new legitimate package under the age threshold produces ASK, not DENY; transitive additions are checked. |
| Verification | Test (AT-FR-RL-01) |
| Trace (v1.0) | A-SEC-12, A-DEC-12 |
| Design | C04 Policy engine, C19 Security foundation, C15 Release pipeline |
| Contracts | K6 |
| Research basis | P17 §5, §6, §8 |
| Audit finding | F12 |

**FR-RL-02**. Release artifacts shall be built only by the isolated build service from a recorded source commit, which emits SLSA v1 provenance, a CycloneDX SBOM and a vulnerability report for each artifact digest. Draft.6 amendment A-R2-2 (review round 23): The release contents are the target branch's tree: only code merged through CONFIRMED MERGE intents, one version per path, a later merge replacing the files it changed. A verified candidate that was not merged never ships. Draft.6 amendment A-R3-5 (review round 23): Only merges into the project's release branch are release contents; code merged into any other branch never ships. Draft.6 amendment A-R4-1 (review round 23): Every effect has one decision function that the effect re-evaluates in full at the moment it takes place, bound to the exact tree or digest it acts on. A merge is decided by one function (integration, product validation, constraints, dependencies) that both the merge authoriser and the executor's pre-call check run; constraint evidence is bound to the merge tree; a release cannot be composed from a merge whose host tree was reconciled as MISMATCH. Draft.6 amendment A-R5-1 (review round 23): One release decision is re-run at release composition and at every staging and production deploy step: no release-branch merge may be unsettled, no contained merge may have an unresolved MISMATCH reconciliation, every imported dependency must be admitted at that moment, and production steps wait while a production incident that suspends releases is open. A MISMATCH is resolved only by the release manager or owner when the host branch is observed to hold the tree of a later verified merge. Draft.6 amendment A-R6-1 (review round 23): A merge refused when its intent is claimed is aborted and its request returns for re-integration; the release decision at staging and production is scoped to the merges the release contains; the build reports the tree it was made from, which must be the verified tree of the latest settled merge, and an artifact identity is never reused for another tree. Draft.6 amendment A-R7-1 (review round 23): The executor re-runs the release decision when it claims a deploy intent; a deploy refused there is aborted and its release rolled back. A release still running in production is re-decided after every rollback, and an incident owns it when the decision refuses it (round 8, A-R8-2: the serving release is re-decided on every controller tick and every serving change). Draft.6 amendment A-R8-1 (review round 23): The control plane records which release serves production and the releases that served before it; a rollback restores the previous serving release; a release created before the serving release is never deployed to production; each release records the admitted version of every package it imports and is decided against that lock.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 4 |
| Acceptance | Every released artifact has provenance and SBOM whose subject digest equals the artifact digest. |
| Verification | Test (AT-FR-RL-02) |
| Trace (v1.0) | A-SEC-12, A-CMP-15, A-RM-4 |
| Design | C15 Release pipeline |
| Contracts | K3 |

**FR-RL-03**. Before any deployment, the deployment verifier shall check, and refuse on any failure: the artifact signature from an authorised signer identity; SLSA provenance whose builder identity equals the authorised builder, whose source repository and commit equal the expected repository and the commit recorded on the release, whose build workflow equals the approved workflow, and whose subject digest equals the exact artifact digest; and signed, unrevoked evidence for every applicable gate bound to that digest and to the current requirement, test-suite, environment and policy versions.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 4 |
| Acceptance | A test matrix that varies each of the identity, repository, commit, workflow, digest, evidence and policy fields one at a time is refused in every mismatching case and accepted only in the all-match case. |
| Verification | Test (AT-FR-RL-03) |
| Trace (v1.0) | A-VER-09, A-DEC-12, A-RM-4 |
| Design | C15 Release pipeline, C19 Security foundation |
| Contracts | K3 |

**FR-RL-04**. Deployments shall reference artifacts only by digest, never by mutable tag.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 4 |
| Acceptance | Deploy manifests with tags are rejected. |
| Verification | Test (AT-FR-RL-04) |
| Trace (v1.0) | A-SEC-12, A-CMP-15 |
| Design | C15 Release pipeline |
| Contracts | K3 |

**FR-RL-05**. Signing keys shall reside in a signing service or KMS that no sandbox, builder or untrusted code can reach; only the verifier and build services may request signatures, over mutually authenticated channels.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Network and identity tests from every sandbox fail to reach the signer. |
| Verification | Test (AT-FR-RL-05) |
| Trace (v1.0) | A-VER-10 |
| Design | C19 Security foundation |
| Contracts | K3 |

**FR-RL-06**. Releases shall pass the pre-staging gates and a staging authorisation, deploy to staging, pass smoke, recovery, rollback-rehearsal and migration checks there, and only then be evaluated against all gates for a separate production RELEASE approval, canary with automated rollback on health-signal breach, and full rollout; DEPLOYED shall be recorded only after the full-rollout intent is confirmed and post-deployment health holds.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 4 |
| Acceptance | Release machine tests: no production deployment without staging evidence and RELEASE approval; DEPLOYED only after a CONFIRMED DEPLOY_FULL intent; each candidate has a rollback rehearsal record. |
| Verification | Demonstration (AT-FR-RL-06) |
| Trace (v1.0) | A-CMP-15, A-RM-4, A-VER-05 |
| Design | C15 Release pipeline |
| Audit finding | F02 |

**FR-RL-07**. When a release changes a schema or data, the Data gate shall require a rehearsed migration, verified backups and record reconciliation before production.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 4 |
| Acceptance | Releases with migrations lacking any of the three records fail the Data gate. |
| Verification | Test (AT-FR-RL-07) |
| Trace (v1.0) | A-CMP-15, A-VER-07 |
| Design | C15 Release pipeline, C14 Release gate |
| Contracts | K3 |

### 3.15 Operations (FR-OP)

**FR-OP-01**. Production monitoring alerts and incidents shall become Incident entities and bounded repair tasks that pass through the same policy, verification and release gates; no autonomous production change shall bypass policy and approval. Draft.6 amendment A-R5-2 (review round 23): A production-health failure opens an incident that owns a repair maintenance item and task. Under the risk policy a deployed release is rolled back (high and critical risk) or production deploys are suspended until the owner or release manager resolves the incident after a newer release has passed staging. Draft.6 amendment A-R6-2 (review round 23): An incident is resolved only when a release created after it, containing a change merged after it, has passed staging; a rollback target must pass the release decision at the time of rollback, otherwise the incident escalates. Draft.6 amendment A-R7-2 (review round 23): An escalated production incident suspends production releases; an incident is resolved only by a newer release that passed the full staging verification, product validation included. Draft.6 amendment A-R8-2 (review round 23): The release decision is re-run for the serving release on every controller tick, whenever the serving release changes, and when a constraint is accepted; a refusal opens an incident that suspends production releases and owns a repair item. Draft.6 amendment A-R8-3 (review round 23): During a suspending incident only a repair goes to production: for a health failure, a release whose tree contains a change from a repair task that the incident's own repair task created for it; for a refused release, any other release that passes the release decision. An incident is resolved only by what is serving production.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 6 |
| Acceptance | Policy test: a production deploy outside the release pipeline is DENIED; an incident drill produces a repair task and a release that passes every gate. |
| Verification | Test (AT-FR-OP-01) |
| Trace (v1.0) | A-CMP-16, A-RM-6, A-RM-10 |
| Design | C16 Operations loop |
| Contracts | K5 |

**FR-OP-02**. The operations loop shall schedule maintenance for dependency end-of-life and support project decommissioning, including data deletion under the information lifecycle rules.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 6 |
| Acceptance | Decommissioning drill completes with proof-of-deletion records. |
| Verification | Demonstration (AT-FR-OP-02) |
| Trace (v1.0) | A-RM-6, A-SEC-15 |
| Design | C16 Operations loop, C19 Security foundation |

**FR-OP-03**. The operations loop shall deduplicate alerts into incidents by fingerprint, prioritise them by severity and blast radius, attach root-cause evidence, and authorise repairs through policy with the same verification and release path, including an expedited path for SEV1 that keeps every mandatory gate.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 6 |
| Acceptance | Incident drills show deduplication, priority order, attached evidence and an expedited SEV1 release that still passes all mandatory gate items. |
| Verification | Demonstration (AT-FR-OP-03) |
| Trace (v1.0) | A-CMP-16, A-RM-6 |
| Design | C16 Operations loop |
| Contracts | K5 |
| Audit finding | F24 |

**FR-OP-04**. Vulnerability alerts and dependency end-of-life notices shall be matched against release SBOMs to create maintenance items with due dates, which become OPERATIONS or REPAIR tasks; scheduled health checks and certificate expiry checks shall create maintenance items before failure.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 6 |
| Acceptance | A seeded CVE affecting a deployed SBOM component yields a maintenance item and a repair release within the policy window. |
| Verification | Demonstration (AT-FR-OP-04) |
| Trace (v1.0) | A-RM-6, A-SEC-12 |
| Design | C16 Operations loop, C15 Release pipeline |
| Contracts | K5 |
| Audit finding | F24 |

**FR-OP-05**. Project retirement shall run through RETIRING to RETIRED: export or decline archive, revoke identities and credentials, decommission infrastructure, delete data per class with legal-hold checks and record proof-of-deletion.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 6 |
| Acceptance | A retirement drill reaches RETIRED with proof-of-deletion records and no remaining credentials. |
| Verification | Demonstration (AT-FR-OP-05) |
| Trace (v1.0) | A-RM-6, A-SEC-15 |
| Design | C16 Operations loop, C19 Security foundation |
| Contracts | K2, K3 |
| Audit finding | F24 |

**FR-OP-06**. Operational resilience shall be specified per product service: SLOs and error budgets declared before the first production release, a promotion refused while the error budget is exhausted unless a RISK_ACCEPTANCE approval binds it, dependency-failure tests for every declared critical dependency, and backup-restore and disaster-recovery drills with measured recovery time and recovery point recorded as evidence before the first production release and at the declared interval.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 6 |
| Acceptance | Promotion with an exhausted error budget is refused; a release without a passing restore drill within the interval is refused; fault-injection results are attached to the release. |
| Verification | Test (AT-FR-OP-06) |
| Trace (v1.0) | A-CMP-16 |
| Design | C16 Operations loop, C14 Release gate |
| Contracts | K3 |
| Audit finding | H21, H22 |

**FR-OP-07**. Product vulnerability management shall provide a published disclosure intake, severity-based remediation deadlines, notice records to affected customers or users for affected releases, and closure only with controller-observed regression-test and rescan evidence on the fixed release.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 6 |
| Acceptance | An overdue critical vulnerability blocks promotion of affected releases; closure without rescan evidence is refused; each affected release has a notice record. |
| Verification | Test (AT-FR-OP-07) |
| Trace (v1.0) | A-CMP-16 |
| Design | C16 Operations loop, C14 Release gate, C15 Release pipeline |
| Contracts | K3 |
| Audit finding | H20, H21 |

**FR-OP-08**. Product data engineering shall be specified per data store: lineage from source to every derived dataset recorded in the digital thread, migration reconciliation (row counts, checksums and sampled value comparison) as release evidence, backup-restore verification, and privacy checks (classification, minimisation, retention and deletion tests) as test obligations for personal data.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 4 |
| Acceptance | A migration without reconciliation evidence is refused at the Data gate; a personal-data field without classification and a deletion test fails the gate; lineage answers which datasets derive from a source. |
| Verification | Test (AT-FR-OP-08) |
| Trace (v1.0) | A-CMP-16 |
| Design | C14 Release gate, C18 Digital thread, C16 Operations loop |
| Contracts | K3 |
| Audit finding | H21, H22 |

### 3.16 Digital thread and data (FR-DT)

**FR-DT-01**. The harness shall store the fourteen v1.0 core entities as versioned records that validate against the K5 schemas; every update creates a new version and keeps prior versions.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Schema validation on write; version history queries return every prior version. |
| Verification | Test (AT-FR-DT-01) |
| Trace (v1.0) | A-DM-01, A-DM-02, A-CMP-18 |
| Design | C18 Digital thread |
| Contracts | K5 |

**FR-DT-02**. The digital thread shall link each requirement version to its tasks, design elements, commits, artifacts, evidence, approvals, releases, deployments and incidents, and shall answer forward and backward impact queries.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | For every deployed digest in the eval suite, a backward query reaches the approved requirement versions, and every MANDATORY requirement reaches PASS evidence. |
| Verification | Test (AT-FR-DT-02) |
| Trace (v1.0) | A-CMP-18, A-DEC-14, A-SEC-13, A-RM-2 |
| Design | C18 Digital thread |
| Contracts | K5 |

**FR-DT-03**. Artifacts shall be stored content-addressed by SHA-256 digest; evidence records shall be stored append-only.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Overwriting an artifact or evidence record is refused. |
| Verification | Test (AT-FR-DT-03) |
| Trace (v1.0) | A-CMP-18, A-VER-08 |
| Design | C18 Digital thread |
| Contracts | K5 |

**FR-DT-04**. The digital thread shall construct trace links automatically from compiler outputs, implementation provenance, commit trailers, AST symbol mapping and coverage maps; every link shall carry origin, artifact version, evidence and validation status, and only the verifier service or a human may set a link to VALIDATED.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 2 |
| Acceptance | Links proposed by a builder stay PROPOSED until validation; a VALIDATED link without evidence is rejected by the schema. |
| Verification | Test (AT-FR-DT-04) |
| Trace (v1.0) | A-CMP-18, A-RM-2 |
| Design | C18 Digital thread, C13 Independent verifier |
| Contracts | K5 |
| Research basis | P16 §3.5.1, Alg. 2 |
| Audit finding | F08 |

**FR-DT-05**. An independent trace validator shall check every link structurally (AST symbol and signature match, coverage) and semantically (requirement-to-design judge with abstention), and report orphan requirements, unrealised criteria, unused design elements, unimplemented interfaces, untested functionality, unjustified code changes and invalid edges with completeness ratios; blocking findings shall fail the Requirements gate item REQ-2.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 2 |
| Acceptance | On seeded repositories the validator finds every planted orphan, unused interface and unjustified change; REQ-2 fails while a blocking finding remains. |
| Verification | Test (AT-FR-DT-05) |
| Trace (v1.0) | A-CMP-18, A-VER-07 |
| Design | C18 Digital thread, C13 Independent verifier, C14 Release gate |
| Contracts | K5 |
| Research basis | P16 §3.5.1-§3.5.2 |
| Audit finding | F08 |

**FR-DT-06**. The digital thread shall be a typed graph whose links are allowed only by the trace-edge rules; the control plane shall compute each link's assurance (structural, semantic, behavioural, release-bound, with endpoint version currency) and a link shall become VALIDATED only when every level its edge rule lists is met (SR-11); only a TRACE_DISCOVERY verification job may submit independent discoveries; before phase 2 the report shall fall back to STRUCTURAL_ONLY. Code endpoints shall be checked against the controller's code store (files observed from the frozen candidate or the repository index), and release-bound assurance shall need both endpoints in the release manifest's computed contents.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 2 |
| Acceptance | SR-11 rejects an edge type not in the rules; a link without every listed assurance level stays unvalidated; the traceability scenario and trace_and_regression excursion pass; a link written as INDEPENDENT_DISCOVERY by a non-discovery task is rejected. Reviewer 2 cases RX2-A1 and RX2-A14 are rejected. Reviewer 3 case RX3-11 is rejected: links are append-only and every endpoint is checked at its version. |
| Verification | Test (AT-FR-DT-06) |
| Trace (v1.0) | A-CMP-18, A-DM-03 |
| Design | C18 Digital thread |
| Contracts | K5 |
| Research basis | P16 §3.5.1, Alg. 2 |
| Audit finding | G13 |

**FR-DT-07**. A trace link from a requirement whose behaviour is a state machine, an interaction sequence, a data flow, a cross-component invariant, a concurrency rule or a timing bound shall be VALIDATED only by a behavioural test obligation of that kind (transition sequence, message sequence, data-flow assertion, interleaving test, timing bound) with controller-observed PASS evidence bound to the exact artifact versions and release; structural existence alone yields at most STRUCTURAL, and each gap is routed to the responsible engineering role.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 2 |
| Acceptance | A link with only structural evidence stays STRUCTURAL; a seeded wrong transition order is caught by its transition-sequence obligation; gaps create tasks for the owning role. |
| Verification | Test (AT-FR-DT-07) |
| Trace (v1.0) | A-CMP-18 |
| Design | C18 Digital thread, C10 Architecture and contracts |
| Contracts | K3 |
| Research basis | P16 |
| Audit finding | H04, H10 |

**FR-DT-08**. Each product repository shall carry a generated package (AGENTS.md, specs/, architecture/decisions, contracts and boundaries, engineering/) derived from authoritative digital-thread entities with source ids and digests; hand edits shall become change proposals and protected items shall never be written into it.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 2 |
| Acceptance | Generated package for a sample project; a hand edit is detected by digest; a protected test or held-out task never appears in the package. |
| Verification | Test (AT-FR-DT-08) |
| Trace (v1.0) | A-DEC-07, A-PRN-5 |
| Design | C18 Digital thread |
| Contracts | K2 |
| Audit finding | J10 |

### 3.17 Integrations and interfaces (FR-IN)

**FR-IN-01**. The harness shall deliver changes through the repository host as branches and pull requests that respect branch protection, code owners and existing CI. Draft.6 amendment A-R2-3 (review round 23): The merge authoriser applies the same rule as the executor's pre-call check: every current evidence item it binds, including regression re-verification after a change, must be PASS. A merge request whose target branch moved is re-integrated against the new head and verified again before it can be authorised.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 3 |
| Acceptance | All merges in phase 3 evals happen through PRs with required checks. |
| Verification | Demonstration (AT-FR-IN-01) |
| Trace (v1.0) | A-CMP-01, A-DEC-07, A-RM-3 |
| Design | C01 Integrations |

**FR-IN-02**. The harness shall read work from and report status to the configured issue tracker.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 3 |
| Acceptance | Issue-to-task-to-PR links exist for every phase 3 eval change. |
| Verification | Demonstration (AT-FR-IN-02) |
| Trace (v1.0) | A-CMP-01, A-RM-3 |
| Design | C01 Integrations |

**FR-IN-03**. The harness shall expose the control-plane API K4 and a CLI for humans to submit requests, review and approve specifications, view gates, grant or deny approvals and waivers, and control runs.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Every human-facing operation in K4 is reachable from the CLI. |
| Verification | Demonstration (AT-FR-IN-03) |
| Trace (v1.0) | A-CMP-01, A-PRN-7 |
| Design | C01 Integrations |
| Contracts | K4 |

### 3.18 Organisational knowledge and memory (FR-KN)

**FR-KN-01**. Project memory shall be isolated per project; agents shall read only their project's memory and propose writes, which the control plane validates (schema, policy, provenance) before committing.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Cross-project reads fail; direct writes fail; poisoned proposals in the test corpus are rejected. |
| Verification | Test (AT-FR-KN-01) |
| Trace (v1.0) | A-SEC-05, A-SEC-15, A-RM-1 |
| Design | C20 Organisational knowledge, C04 Policy engine |
| Contracts | K5, K6 |

**FR-KN-02**. The harness shall use the organisation's approved stack, templates, standards and past ADRs as planning inputs, and shall record validated lessons only through reviewed proposals.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 3 |
| Acceptance | Plans for eval projects cite the applicable approved-stack entries. |
| Verification | Inspection (AT-FR-KN-02) |
| Trace (v1.0) | A-CMP-20, A-RM-3 |
| Design | C20 Organisational knowledge |

**FR-KN-03**. Organisational knowledge shall hold decisions, conventions, lessons, patterns, anti-patterns, failed approaches, compatibility observations and domain facts with evidence, freshness and status; promotion to VERIFIED shall need evidence or approval, and stale or superseded entries shall not be served.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 3 |
| Acceptance | Phase 3 acceptance: an unverified agent observation is never served as VERIFIED; a superseded entry is not served. |
| Verification | Test (AT-FR-KN-03) |
| Trace (v1.0) | A-CMP-20 |
| Design | C20 Organisational knowledge |
| Contracts | K5 |
| Research basis | P03; P04 |
| Audit finding | H14 |

### 3.19 Adaptive workflow and profiles (FR-AD)

**FR-AD-01**. The core loop, data model and core gates shall contain no domain-specific logic; project profiles shall be plug-in bundles that only add checks and applicability rules on top of the core gates and can never remove or weaken a mandatory control.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 0 |
| Acceptance | Profile loader rejects any profile that removes a core gate or lowers a mandatory control; the core runs with no profile. |
| Verification | Test (AT-FR-AD-01) |
| Trace (v1.0) | A-ADP-3, A-DEC-10, A-GOV-1 |
| Design | C14 Release gate, C03 Task graph and scheduler |
| Contracts | K5 |

**FR-AD-02**. Selection of extra checks, research depth, verification depth and human gates shall be made by deterministic rules from profile, risk class and budget, recorded with the rule version.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Same inputs always give the same selection; selection record carries rule version. |
| Verification | Test (AT-FR-AD-02) |
| Trace (v1.0) | A-ADP-1, A-PRN-6 |
| Design | C03 Task graph and scheduler, C14 Release gate |

**FR-AD-03**. v1 shall support exactly one coding runtime, one model provider, one repository host, one deployment target and one or two project profiles, with adapters for each.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Configuration inspection. |
| Verification | Inspection (AT-FR-AD-03) |
| Trace (v1.0) | A-RM-9 |
| Design | C11 Coding workers and runtime adapters, C01 Integrations, C15 Release pipeline |

**FR-AD-04**. Standards applicability shall be recorded separately for the platform and for each product as control records (standard and edition, clause or practice, applicability, owner, enforcement point, evidence, acceptance test, exception policy); no formal compliance shall be claimed without the normative text and operational evidence.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 0 |
| Acceptance | Document 16 lists both matrices; CHK-09 checks that every H item has a register entry. |
| Verification | Inspection (AT-FR-AD-04) |
| Trace (v1.0) | A-GOV-2 |
| Design | C04 Policy engine |
| Contracts | K6 |
| Audit finding | H18, H23 |

**FR-AD-05**. Software licence obligations shall be tracked for the product: dependency licences and their obligations (notices, source offers, copyleft scope), licence scanning of generated code for verbatim matches with licensed code, a generated NOTICE file per release, and research-code reuse admitted only under the reuse licence policy.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 4 |
| Acceptance | A release without a current NOTICE file or with an unresolved copyleft obligation is refused; a verbatim match with incompatible licensed code blocks the merge. |
| Verification | Test (AT-FR-AD-05) |
| Trace (v1.0) | A-SEC-10 |
| Design | C15 Release pipeline, C14 Release gate, C19 Security foundation |
| Contracts | K3 |
| Audit finding | H21, H23 |

**FR-AD-06**. Each standards-applicability row shall carry an exception class; NON-WAIVABLE rows block the gate with no approval route, WAIVABLE rows allow only a scoped, expiring waiver bound to the release digest and not granted by the requester, and LEGAL exceptions are recorded only where the named authority permits them.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 0 |
| Acceptance | Document 16 rows each have an exception class; editions checked (12207:2026, 27031:2025, 25019:2023); S0.5.1 turns the rows into control records. |
| Verification | Inspection (AT-FR-AD-06) |
| Trace (v1.0) | A-GOV-1, A-GOV-5 |
| Design | C04 Policy engine, C14 Release gate |
| Contracts | K2 |
| Audit finding | J09 |

### 3.20 Evaluation (FR-EV)

**FR-EV-01**. The evaluation runner shall run the comparison ladder configurations at the same model and total budget, with every mandatory control active in every configuration that the harness runs.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 0 |
| Acceptance | Automated check: the evaluation runner refuses to start a comparison whose configurations differ in model, total budget or mandatory-control set; eval reports show identical values. |
| Verification | Test (AT-FR-EV-01) |
| Trace (v1.0) | A-EVL-1, A-GOV-5, A-PRN-8 |
| Design | C17 Evals and telemetry |

**FR-EV-02**. Best-of-N selection shall use only feedback the harness itself may see (tier 1 results and sanitized tier 2 reports), never tier 3 results.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 0 |
| Acceptance | Access-control test: the selection component's identity is denied on the sealed store; the access log of a full evaluation shows no tier 3 access by selection code. |
| Verification | Test (AT-FR-EV-02) |
| Trace (v1.0) | A-EVL-1, A-VER-03 |
| Design | C17 Evals and telemetry |
| Contracts | K3 |

**FR-EV-03**. Each evaluation shall run repeated trials (default at least 5 per project and configuration) and report means with confidence intervals.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 0 |
| Acceptance | Reports include n and 95% intervals. |
| Verification | Inspection (AT-FR-EV-03) |
| Trace (v1.0) | A-EVL-2, A-SEC-14 |
| Design | C17 Evals and telemetry |

**FR-EV-04**. The harness shall report agent, product, delivery and business metrics including cost per verified project as defined in v1.0.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 0 |
| Acceptance | Metric catalogue fully populated for the phase 0 baselines. |
| Verification | Inspection (AT-FR-EV-04) |
| Trace (v1.0) | A-EVL-3, A-DEC-14 |
| Design | C17 Evals and telemetry |

**FR-EV-05**. The evaluation corpus shall be partitioned into training, validation and sealed held-out sets; iteration may use training and validation sets only; each final comparison shall use a fresh sealed set that is retired after use.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 0 |
| Acceptance | Registry test: a second use of a sealed set is refused; the set registry shows every sealed set used for exactly one final comparison. |
| Verification | Test (AT-FR-EV-05) |
| Trace (v1.0) | A-VER-03, A-RM-0, A-RM-8 |
| Design | C17 Evals and telemetry |
| Contracts | K3 |

**FR-EV-06**. Phase 0 shall deliver 10 to 20 evaluation projects with hidden tests, at least half on existing repositories, covering the six v1.0 lifecycle scenarios, plus baselines 1 to 3 measured with variance.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 0 |
| Acceptance | Eval registry inspection and baseline report. |
| Verification | Inspection (AT-FR-EV-06) |
| Trace (v1.0) | A-RM-0, A-EVL-4 |
| Design | C17 Evals and telemetry |

**FR-EV-07**. Each roadmap phase shall have three separate exit checks: mandatory governance acceptance (its mandatory controls pass their security and correctness tests), functional acceptance (the phase's must-have capabilities pass their functional acceptance tests), and an optimisation target (economic or functional comparison under equivalent mandatory controls); failing the optimisation target may only remove or rework that phase's optimisable capabilities.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 0 |
| Acceptance | Every phase exit report contains all three checks; no exit report lists a mandatory control as removable; validate_contracts CHK-06 finds all three for every phase. |
| Verification | Test (AT-FR-EV-07) |
| Trace (v1.0) | A-GOV-5, A-PRN-8, A-RM-1 |
| Design | C17 Evals and telemetry |
| Audit finding | F15 |

**FR-EV-08**. Offline harness optimisation shall modify only optimisable capabilities, shall run outside production on training and validation sets, and shall promote a candidate only on a sealed held-out win against matched-budget sampling; candidates that touch a mandatory control shall be rejected automatically. Draft.6 amendment A-P23-1 (P23): Promotion also requires the Stage-3 gate: every changed harness file executed during validation runs, mean runtime tokens per task within a pre-registered cap, and development, validation and held-out pools declared and pairwise disjoint with scoring on held-out tasks only (LLD C17.6). Draft.6 amendment A-R3-7 (review round 23): The changed-file list of a harness candidate is the diff the evaluation service observed when it built the candidate; the optimiser's declared list must equal it, and without that observation nothing is promoted. Draft.6 amendment A-R4-5 (review round 23): The harness promotion approval binds the digest of the candidate the evaluation service built, and the installer refuses any build whose digest differs. Draft.6 amendment A-R5-6 (review round 23): A promoted harness candidate is installed only onto the harness it was evaluated against; after any other installation it must be evaluated again.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | Yes |
| Phase | 8 |
| Acceptance | Optimiser diff-checker rejects seeded candidates that modify policy bundles, gates, sandbox or identity configuration. |
| Verification | Test (AT-FR-EV-08) |
| Trace (v1.0) | A-GOV-4, A-DEC-13, A-RM-8, A-SEC-10 |
| Design | C17 Evals and telemetry |

**FR-EV-09**. Every evaluation task shall pass validity checks before use: fail-to-pass tests fail on the starting state and pass on the reference solution, pass-to-pass tests pass on both, flaky tests are removed, every tested behaviour is stated in the task specification, and failed attempts are classified as model error or task defect.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 0 |
| Acceptance | Eval registry shows a validity record for every task, with separate fail-to-pass and pass-to-pass results. |
| Verification | Inspection (AT-FR-EV-09) |
| Trace (v1.0) | A-RM-0, A-EVL-4 |
| Design | C17 Evals and telemetry |
| Research basis | P06 §2.1-2.2; P09 §2.2-2.3; P11 §4.3; P07 §2.4 |
| Audit finding | F20 |

**FR-EV-10**. The harness shall keep a registry of optimisable capabilities (model and runtime choice, routing, context strategy, research depth, parallelism, prompts, tools, skills and middleware, extra profile checks, retries and repair strategies, scheduling) in which each capability can be switched or tuned by configuration, and in which no mandatory control appears. Draft.6 amendment A-P02-2 (P02): The compaction threshold and policy are part of the context-strategy capability and change only through an evaluated promotion.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 0 |
| Acceptance | Registry inspection; switching each capability off leaves all mandatory-control tests passing. |
| Verification | Test (AT-FR-EV-10) |
| Trace (v1.0) | A-GOV-2, A-GOV-4 |
| Design | C17 Evals and telemetry, C02 Durable workflow engine |
| Research basis | P22 §3.1; P23 §II |

**FR-EV-11**. Every model call shall produce a usage record attributing cost to component, role and purpose, split into uncached, cache-read, cache-write, output and reasoning tokens and an input breakdown (system prompt, tool schemas, task and spec, repeated context, new tool output); evaluation reports shall show cost per component and the cost-success Pareto frontier.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 1 |
| Acceptance | Usage records reconcile with the budget ledger within 1%; phase exit reports include the per-component breakdown and frontier. |
| Verification | Test (AT-FR-EV-11) |
| Trace (v1.0) | A-EVL-3, A-CMP-17 |
| Design | C17 Evals and telemetry, C19 Security foundation, C02 Durable workflow engine |
| Contracts | K5 |
| Research basis | P02 §6, App C.1 |
| Audit finding | F23 |

**FR-EV-12**. The evaluation corpus shall include multi-step tasks with per-step fail-to-pass and pass-to-pass tests, scored per step, by cumulative regression and by whole-project success, and project-level metrics (build success, requirement coverage, public-interface compatibility, repository integration, complete product success).

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 0 |
| Acceptance | The eval registry holds at least three multi-step sequences; reports show all three scores and the five project metrics. |
| Verification | Inspection (AT-FR-EV-12) |
| Trace (v1.0) | A-EVL-3, A-EVL-4, A-RM-0 |
| Design | C17 Evals and telemetry |
| Contracts | K5 |
| Research basis | P07 §2.4-§2.5, §3.2; P09 §2.1-§2.3; P10 §3.1; P12 §3.1.4 |
| Audit finding | F20 |

**FR-EV-13**. Every comparison shall include matched-budget harness-scaling baselines (parallel best-of-N and sequential refinement at the same total budget), and a configuration shall be called better only when the improvement exceeds a pre-registered minimum meaningful improvement (default 3 percentage points, TBC) and the lower bound of its 95% interval is above zero after multiple-comparison correction.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 0 |
| Acceptance | Phase exit and promotion reports state the minimum meaningful improvement, intervals and corrected p-values; a win inside the noise band is reported as no difference. |
| Verification | Inspection (AT-FR-EV-13) |
| Trace (v1.0) | A-EVL-1, A-EVL-2, A-RM-8 |
| Design | C17 Evals and telemetry |
| Research basis | P08 §3.2-§4.4; P02 §3 |
| Audit finding | F20, F21 |

**FR-EV-14**. Each harness optimisation candidate shall be a persistent manifest with failure evidence, root-cause class, exact change, predicted fixes and regressions, validation and sealed results, cross-model transfer results and a behavioural security regression result; the optimiser shall abstain when the root cause is model capability, missing information or a verification limitation; promotion requires a HARNESS_PROMOTION approval and a passing security regression suite in addition to the protected-path check. Draft.6 amendment A-P08-1 (P08): An optimisation candidate is admitted only when its failure evidence is controller-observed verification rather than self-judgement, and its manifest records whether the target task family has headroom and granular feedback; otherwise the optimiser abstains. Draft.6 amendment A-P22-1 (P22): Each round's per-edit verdict is computed by the attribution rule (LLD C17.6): ABORTED counts as FAIL, at least 2 rollouts per attributed task, ROLLBACK when no predicted fix is observed or realised regressions outweigh fixes, and any observed regression blocks promotion. Draft.6 amendment A-P23-2 (P23): A candidate that adds or changes harness code includes unit and fault-injection tests for its error-handling and recovery paths; Stage 3 runs them.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 8 |
| Acceptance | Candidates without a manifest cannot be evaluated; abstention cases never produce a change; a candidate that weakens a mandatory control through configuration outside protected paths fails the behavioural security suite. |
| Verification | Test (AT-FR-EV-14) |
| Trace (v1.0) | A-RM-8, A-GOV-2, A-GOV-5 |
| Design | C17 Evals and telemetry |
| Contracts | K5 |
| Research basis | P22 §3.1-§3.3, App C; P23 §II-§IV |
| Audit finding | F21 |

**FR-EV-15**. Harness promotion (SR-23) shall require parallel-sampling, sequential-refinement and harness-scaling baselines run at a matched budget (within 5%) on the same eval projects, so that a harness gain is distinguished from a budget gain (P08 §3.5, Fig. 1(d)); the phase 0 baselines include the harness-scaling series. Promotion shall be a control-plane operation that reads baseline and candidate results from the evaluation service and requests a HARNESS_PROMOTION approval.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 0 |
| Acceptance | SR-23 rule tests pass: a PROMOTE decision without the harness-scaling baseline, or with budgets more than 5% apart, is rejected. The harness_promotion excursion passes. |
| Verification | Test (AT-FR-EV-15) |
| Trace (v1.0) | A-PRN-8, A-EVL-1, A-EVL-2 |
| Design | C17 Evals and telemetry |
| Contracts | K5 |
| Research basis | P08 §3.5, Fig. 1(d) |
| Audit finding | G10 |

**FR-EV-16**. The optimiser shall diagnose from several successful and failed trajectories per task, cluster recurring failures across tasks, label single-run stochastic causes UNKNOWN, measure diagnosis accuracy against independent human labels, and manage validated changes as merge, archive or route to a versioned harness variant with unchanged mandatory controls. Draft.6 amendment A-P23-3 (P23): A harness variant is routable only when it was validated under the current policy and mandatory-middleware digests; otherwise it is STALE and must be re-tested.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 8 |
| Acceptance | Phase 8 acceptance: a single-occurrence failure is not promoted as HARNESS_DEFECT; diagnosis accuracy is reported against human labels. |
| Verification | Test (AT-FR-EV-16) |
| Trace (v1.0) | A-EVL-3 |
| Design | C17 Evals and telemetry |
| Contracts | K3 |
| Research basis | P22; P23; P25 |
| Audit finding | H15 |

**FR-EV-17**. Three vertical slices (new web application, brownfield C++ repository, research-paper algorithm) shall be run with real models, runtimes and tools against standalone, spec-driven, matched-budget best-of-N and refinement, and minimal HoH baselines under equal governance, with pre-registered endpoints and paired uncertainty; no superiority claim shall be made before then.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 0 |
| Acceptance | Phase 0 delivers the protocol and baselines; each slice runs at the phase that enables it. Results are reported separately for greenfield, brownfield, migration, research-to-code, multi-release and operations tasks, with resource limits, project-level failure class, non-finish counted as failure, integrated repository-wide grading, specification-to-test alignment audits and contamination controls in pinned environments (LLD C17.10). |
| Verification | Test (AT-FR-EV-17) |
| Trace (v1.0) | A-EVL-1, A-EVL-2 |
| Design | C17 Evals and telemetry |
| Contracts | K3 |
| Research basis | P08; P10; P11; P12 |
| Audit finding | H24 |

**FR-EV-18**. Engineers shall be able to record structured feedback on runs and releases, routed to the matching improvement backlog. Draft.6 amendment A-P06-4 (P06): A feedback record carries polarity, the cited words, a reason category (execution, misunderstanding, omission, communication, other) and a fairness flag set by the reviewing role.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 6 |
| Acceptance | Phase 6: each feedback tag reaches its backlog. |
| Verification | Test (AT-FR-EV-18) |
| Trace (v1.0) | A-EVL-4 |
| Design | C17 Evals and telemetry |
| Contracts | K3 |
| Research basis | P06 |
| Audit finding | H24 |

**FR-EV-19**. By the end of phase 2 one real research-to-code task shall run end to end with a real model, runtime and tools, through research, ADR, paper obligations, implementation, protected tests and independent verification, with a paired matched-budget baseline run.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 2 |
| Acceptance | Event log, artifacts and digests of the run, the paired baseline and a human review are archived; until then the research-to-code path is not claimed as runtime-verified. |
| Verification | Test (AT-FR-EV-19) |
| Trace (v1.0) | A-EVL-1, A-DEC-09 |
| Design | C09 Risk-based research, C17 Evals and telemetry |
| Contracts | K2 |
| Audit finding | J11 |

**FR-EV-20**. Controlled evaluations on a greenfield web application, a brownfield C++ repository and a research-paper algorithm shall compare ASMH with standalone, spec-driven, matched-budget best-of-N and refinement, and minimal HoH baselines under equal mandatory controls, with pre-registered endpoints and paired uncertainty, reporting unfavourable results.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 5 |
| Acceptance | Registered protocol (S0.5.2) reviewed before any run; per-category paired differences with intervals and failure classes published, including runs where ASMH is worse. |
| Verification | Test (AT-FR-EV-20) |
| Trace (v1.0) | A-EVL-1, A-EVL-2 |
| Design | C17 Evals and telemetry |
| Contracts | K2 |
| Audit finding | J12 |

**FR-EV-21**. The nine seeded-defect acceptance tests (cannot start, dead frontend control, frontend/backend incompatible, data not persisted, state lost on restart, crash during a journey, mock hiding an integration failure, packaged release differs from development, regression after integration) shall be run on a real product with real build, runtime and browser or API adapters; each must be caught while its unit tests pass, and the selected exploratory cases must be found without prior knowledge of the defect. Basic product execution by the end of phase 1; research-to-code-to-runtime validation by the end of phase 2.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 2 |
| Acceptance | Seeded-defect runs with event logs, evidence bundles and digests archived and reviewed by a human; until then Autonomous Product Validation is not claimed as RUNTIME_VERIFIED. |
| Verification | Test (AT-FR-EV-21) |
| Trace (v1.0) | A-EVL-1, A-VER-05 |
| Design | C13 Independent verifier, C17 Evals and telemetry |
| Contracts | K3 |
| Audit finding | APV |

### 3.21 Security (NFR-SE)

**NFR-SE-01**. All untrusted agent work (planner, builder, research and verifier roles) shall run in a per-run microVM (or full VM where microVMs are unavailable) with a writable workspace only, no host mounts beyond declared read-only inputs and default-deny egress through an allowlisting proxy. Draft.6 amendment A-R2-8 (review round 23): The fetch gateway refuses cloud instance-metadata addresses by parsing the address (link-local and provider metadata ranges, IPv4 embedded in IPv6, documented aliases), not by a list of spellings; the production gateway also re-checks every resolved address and refuses redirects to a refused address. Draft.6 amendment A-R3-8 (review round 23): IPv4 addresses embedded in IPv6 at any RFC 6052 position or in SIIT form are decoded and checked against the metadata ranges.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Escape and egress test suite passes on every release of the harness. |
| Verification | Test (AT-NFR-SE-01) |
| Trace (v1.0) | A-SEC-03, A-DEC-11, A-CMP-19, A-RM-1, A-RM-11 |
| Design | C19 Security foundation |
| Contracts | K1 |

**NFR-SE-02**. Each project shall be isolated: separate workspaces, credentials, memory, stores namespaces and encryption keys, with no data path between projects (basic isolation from phase 1).

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Cross-project access tests fail for every store and identity. |
| Verification | Test (AT-NFR-SE-02) |
| Trace (v1.0) | A-RM-1, A-RM-11, A-CMP-19, A-GOV-1 |
| Design | C19 Security foundation, C18 Digital thread |

**NFR-SE-03**. Workloads shall use short-lived (default 15 min, renewable with a valid lease), project- and run-scoped identities; raw secrets shall never enter a sandbox and shall be injected only by the broker at the egress boundary.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Secret scanners find no secret material in sandbox filesystems, environment or memory dumps during the security suite. |
| Verification | Test (AT-NFR-SE-03) |
| Trace (v1.0) | A-SEC-04, A-CMP-19, A-SEC-01 |
| Design | C19 Security foundation |
| Contracts | K1 |

**NFR-SE-04**. Only tools and MCP servers from the approved, versioned registry (pinned by digest) shall be callable.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Calls to unregistered or digest-mismatched tools are denied. |
| Verification | Test (AT-NFR-SE-04) |
| Trace (v1.0) | A-SEC-06, A-CMP-19 |
| Design | C19 Security foundation, C04 Policy engine |
| Contracts | K6 |

**NFR-SE-05**. All model calls shall go through the model gateway, which enforces the allowed providers per data class, data residency, no-training and retention terms, and routes to private or on-premises models where policy requires, from phase 1.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Requests carrying a data class not allowed for a provider are blocked; private-model routing works in the phase 1 test environment. |
| Verification | Test (AT-NFR-SE-05) |
| Trace (v1.0) | A-SEC-08, A-SEC-15, A-RM-1, A-RM-11, A-SEC-13 |
| Design | C19 Security foundation, C05 Model router |
| Contracts | K6 |

**NFR-SE-06**. Harness releases shall be signed and promoted only after the evaluation suite passes on held-out projects.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Deployment of an unsigned harness build is refused. |
| Verification | Test (AT-NFR-SE-06) |
| Trace (v1.0) | A-SEC-10 |
| Design | C17 Evals and telemetry, C19 Security foundation |

**NFR-SE-07**. A threat model (STRIDE per trust boundary and OWASP Agentic risks) and a compliance mapping shall be maintained; the design package carries the harness-level threat model and practice-level mappings, and the clause-level mapping (ISO/IEC/IEEE 12207:2026, ISO/IEC 25010:2023, NIST SSDF, OWASP ASVS, SLSA, SRE, DORA) is produced for the specific product, organisation and environment.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 0 |
| Acceptance | Security architecture document exists with a threat table, mitigations linked to requirements and a clause table with owners. |
| Verification | Inspection (AT-NFR-SE-07) |
| Trace (v1.0) | A-SEC-16, A-SEC-13 |
| Design | C19 Security foundation |
| Audit finding | F25 |

**NFR-SE-08**. The signing service shall accept signature requests only from the verification-controller, build-service and lifecycle-manager identities over mTLS, and no execution profile that runs agent or candidate code shall hold any of these identities or a route to the signer or KMS.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | validate_contracts CHK-12 passes; a signature request from a run identity is refused and logged. |
| Verification | Test (AT-NFR-SE-08) |
| Trace (v1.0) | A-VER-10, A-SEC-08 |
| Design | C19 Security foundation |
| Contracts | K3 |
| Audit finding | F03 |

**NFR-SE-09**. Supply-chain controls shall follow SLSA v1.2. Source L1 and L2 (version control, retained history and source provenance for every merge on protected branches, merges only through the integration controller) from phase 1, when merges begin; Build L2 and Source L3 continuous technical controls from phase 4 with Build L3 as target; Source L4 two-party review for risk class HIGH; and integrity-checked transitive dependencies before installation.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Phase 1: a merge on a protected branch without the controller's source provenance record is refused. Phase 4: the deployment verifier refuses an artifact without matching build provenance; a protected-branch revision without Source L3 controls is refused. |
| Verification | Test (AT-NFR-SE-09) |
| Trace (v1.0) | A-SEC-10 |
| Design | C15 Release pipeline, C19 Security foundation |
| Contracts | K3 |
| Research basis | P17 |
| Audit finding | H19 |

### 3.22 Privacy and information lifecycle (NFR-PR)

**NFR-PR-01**. Every stored record shall carry a data-class tag (source code, spec, prompt and trace, project memory, test data, secret, customer data, evidence and audit) that decides storage location, retention and which models may see it.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Writes without a valid tag are rejected. |
| Verification | Test (AT-NFR-PR-01) |
| Trace (v1.0) | A-SEC-15, A-SEC-08 |
| Design | C19 Security foundation, C18 Digital thread |
| Contracts | K5 |

**NFR-PR-02**. Retention periods shall be configured per data class and project, and expired records shall be deleted from stores, memory, caches and backups within the configured period with a proof-of-deletion record.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Retention job test produces proof-of-deletion records; backups no longer restore the deleted records after the backup rotation window. |
| Verification | Test (AT-NFR-PR-02) |
| Trace (v1.0) | A-SEC-15 |
| Design | C19 Security foundation |
| Contracts | K5 |

**NFR-PR-03**. Deletion shall be reconciled with audit retention and legal holds: records under a legal hold or required audit retention shall be retained, and evidence or audit records that must outlive a deletion shall keep digests and metadata while personal or customer content is crypto-shredded.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Deletion test with an active legal hold retains the held records and logs the conflict; crypto-shred leaves digests verifiable. |
| Verification | Test (AT-NFR-PR-03) |
| Trace (v1.0) | A-LLD-09, A-SEC-15 |
| Design | C19 Security foundation, C18 Digital thread |

**NFR-PR-04**. Data shall be encrypted in transit (TLS 1.3 or mTLS) and at rest, with keys per project managed by the KMS.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Automated tests: a TLS probe refuses plaintext and pre-1.3 connections on every service port; a storage scan confirms encryption at rest with per-project KMS keys. |
| Verification | Test (AT-NFR-PR-04) |
| Trace (v1.0) | A-SEC-15 |
| Design | C19 Security foundation |

**NFR-PR-05**. Secrets, credentials and personal data shall be redacted from traces, logs and telemetry before storage.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Canary secrets and synthetic PII seeded into runs never appear in stored telemetry. |
| Verification | Test (AT-NFR-PR-05) |
| Trace (v1.0) | A-SEC-15, A-SEC-13 |
| Design | C17 Evals and telemetry, C19 Security foundation |

**NFR-PR-06**. Production and personal data shall be kept out of prompts unless a policy explicitly allows the data class for the routed model.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Gateway blocks seeded production data in prompts. |
| Verification | Test (AT-NFR-PR-06) |
| Trace (v1.0) | A-SEC-13, A-SEC-08 |
| Design | C19 Security foundation |
| Contracts | K6 |

**NFR-PR-07**. State, event log and evidence shall be backed up on a schedule (default daily full, continuous event-log shipping) and restores shall be tested at least monthly.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Automated monthly restore test restores state, event log and evidence into a clean environment and reports measured RPO and RTO against targets. |
| Verification | Test (AT-NFR-PR-07) |
| Trace (v1.0) | A-SEC-15 |
| Design | C02 Durable workflow engine, C18 Digital thread |

### 3.23 Reliability (NFR-RE)

**NFR-RE-01**. Single-node v1 shall recover from a control-plane crash with RPO 0 for committed events and RTO under 5 minutes (TBC).

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 1 |
| Acceptance | Crash drill measurements. |
| Verification | Test (AT-NFR-RE-01) |
| Trace (v1.0) | A-SM-10 |
| Design | C02 Durable workflow engine |

**NFR-RE-02**. Leases shall default to a 5-minute TTL with 30-second heartbeats (configurable); missed heartbeats beyond TTL shall expire the lease within 10 seconds of TTL.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 1 |
| Acceptance | Lease expiry timing tests. |
| Verification | Test (AT-NFR-RE-02) |
| Trace (v1.0) | A-SM-08 |
| Design | C03 Task graph and scheduler |
| Contracts | K1 |

### 3.24 Performance (NFR-PF)

**NFR-PF-01**. Policy decisions shall complete within 50 ms at p95 and 250 ms at p99 on the reference host; slower decisions time out to deny.

| Attribute | Value |
|---|---|
| Priority | Should |
| MC | No |
| Phase | 1 |
| Acceptance | Load test of the PDP with the phase 1 bundle. |
| Verification | Test (AT-NFR-PF-01) |
| Trace (v1.0) | A-LLD-04, A-CMP-04 |
| Design | C04 Policy engine |
| Contracts | K6 |

**NFR-PF-02**. Control-plane overhead (excluding model and test time) shall stay under 10% of total run wall time on the phase 1 eval suite.

| Attribute | Value |
|---|---|
| Priority | Could |
| MC | No |
| Phase | 1 |
| Acceptance | Trace analysis. |
| Verification | Analysis (AT-NFR-PF-02) |
| Trace (v1.0) | A-PRN-2, A-DEC-02 |
| Design | C02 Durable workflow engine, C17 Evals and telemetry |

### 3.25 Auditability (NFR-AU)

**NFR-AU-01**. The audit trail (event log, decision log, approvals, evidence, tier 2 and 3 access logs) shall be tamper-evident and retained for the configured audit period (default 7 years, TBC per organisation).

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | Yes |
| Phase | 1 |
| Acceptance | Chain verification passes; retention policy configured. |
| Verification | Test (AT-NFR-AU-01) |
| Trace (v1.0) | A-GOV-1, A-SEC-13, A-VER-04 |
| Design | C02 Durable workflow engine, C18 Digital thread |
| Contracts | K5 |

### 3.26 Observability (NFR-OB)

**NFR-OB-01**. Every run, policy decision and verification shall be traceable in a single trace tree by task ID and run ID.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | Trace completeness check over the eval suite. |
| Verification | Test (AT-NFR-OB-01) |
| Trace (v1.0) | A-ARC-7, A-CMP-17 |
| Design | C17 Evals and telemetry |
| Contracts | K1 |

### 3.27 Portability (NFR-PT)

**NFR-PT-01**. Adding a new runtime, model provider, repository host or deployment target shall require only a new adapter and configuration, with no change to control-plane code.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 1 |
| Acceptance | A second (stub) runtime adapter passes the conformance suite without control-plane changes. |
| Verification | Demonstration (AT-NFR-PT-01) |
| Trace (v1.0) | A-DEC-02, A-RM-9, A-CMP-11 |
| Design | C11 Coding workers and runtime adapters, C01 Integrations, C15 Release pipeline |
| Contracts | K1 |

### 3.28 Maintainability and scale (NFR-MT)

**NFR-MT-01**. All schemas, policies, profiles, gate definitions and configuration shall be version-controlled text (JSON Schema 2020-12, Rego, YAML) with automated validation in the harness's own CI.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 0 |
| Acceptance | CI validates every schema and policy on each change. |
| Verification | Inspection (AT-NFR-MT-01) |
| Trace (v1.0) | A-DM-01, A-SEC-11 |
| Design | C02 Durable workflow engine, C04 Policy engine |
| Contracts | K5 |

**NFR-MT-02**. Phase 7 scale features (multi-project scheduling, advanced multi-tenancy, quotas, high availability, large-scale private model hosting) shall be added only if the harness is offered to many teams, and their exit check shall be passing scale, failover and isolation tests.

| Attribute | Value |
|---|---|
| Priority | Could |
| MC | No |
| Phase | 7 |
| Acceptance | Phase 7 exit report. |
| Verification | Inspection (AT-NFR-MT-02) |
| Trace (v1.0) | A-RM-7 |
| Design | C02 Durable workflow engine, C19 Security foundation |

**NFR-MT-03**. Enterprise administration (only if offered to many teams) shall provide per-organisation and per-project quotas enforced by the budget ledger, recorded project ownership and transfer, organisation policies inherited by projects with recorded local overrides, and cross-project reporting of gates, incidents, cost and capability status.

| Attribute | Value |
|---|---|
| Priority | Must |
| MC | No |
| Phase | 7 |
| Acceptance | A project over quota is refused new runs; a local override without an approval is refused; the cross-project report reconciles with per-project ledgers. |
| Verification | Test (AT-NFR-MT-03) |
| Trace (v1.0) | A-RM-7 |
| Design | C04 Policy engine, C17 Evals and telemetry, C01 Integrations |
| Contracts | K3 |
| Audit finding | H21 |


## 4. Data requirements

The v1.0 entities, the event envelope, proposal bodies (one schema per proposal kind), runtime messages, policy messages, API request bodies and the typed engineering records are defined as JSON Schemas in `05-contracts/schemas/` (contract K5). Typed records do not add database entities; they are Artifacts of kind TYPED_RECORD. Data classes and lifecycle rules are in NFR-PR-01 to NFR-PR-07 and HLD section 6.3.

## 5. Acceptance-test catalogue

Every requirement has one acceptance test `AT-<requirement ID>` whose pass condition is the requirement's acceptance criterion and whose method is its verification method. The catalogue with phase and story is generated as `09-acceptance-tests.md`; the RTM links each requirement to its test.

## 6. Requirement statistics

| Measure | Count |
|---|---|
| Requirements | 259 |
| Functional / non-functional | 233 / 26 |
| Mandatory-control requirements (MC) | 128 |
| Added or changed for an audit finding | 131 |
| Priority Could | 4 |
| Priority Must | 214 |
| Priority Should | 41 |
| First delivered in phase 0 | 21 |
| First delivered in phase 1 | 152 |
| First delivered in phase 2 | 38 |
| First delivered in phase 3 | 6 |
| First delivered in phase 4 | 10 |
| First delivered in phase 5 | 18 |
| First delivered in phase 6 | 8 |
| First delivered in phase 7 | 3 |
| First delivered in phase 8 | 3 |
| Verified by Analysis | 1 |
| Verified by Demonstration | 10 |
| Verified by Inspection | 18 |
| Verified by Test | 230 |
| v1.0 anchors covered | 133 of 133 |
