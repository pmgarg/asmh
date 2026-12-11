---
title: "ASMH v1.0 High-Level Design (HLD)"
doc_id: ASMH-HLD
version: 1.0.0-draft.6
date: 2026-12-10
owner: Platform owner (Prateek)
baseline: ASMH v1.0 master document (frozen 7 December 2026)
status: Draft for review (draft.6; release gates not yet passed)
---

# ASMH v1.0 High-Level Design

## 1. Purpose and scope

This document turns the frozen ASMH v1.0 reference architecture into a buildable system design. It names the deployable parts, the trust boundaries between them, how data and control flow, and how the system is deployed in v1. It adds no architectural component: every module below is one of the twenty v1.0 components (C01 to C20) or a sub-module of one. Where this design picks a technology or a default value, it is recorded as a design decision (DD) and can be changed by a versioned change request without changing v1.0.

Inputs: ASMH v1.0 master document; the SRS (`02-SRS.md`); the 26 papers of the v1.0 research map, each read in full for this design (section 10 lists which section of which paper shaped which part of the design).

Conventions: requirement IDs (FR-, NFR-) refer to the SRS; v1.0 anchors (A-) refer to `01-baseline-anchors.md`; contracts K1 to K6 are in `05-contracts/`; papers are cited as P01 to P26 with their own section numbers.

## 2. Architectural drivers

| # | Driver | Source |
|---|---|---|
| D1 | Code owns the state; models only propose | A-PRN-1, A-DM-01 |
| D2 | Mandatory governance controls are never disabled, weakened or traded | A-GOV-1, A-GOV-5 |
| D3 | Independent verification decides done; nobody grades their own work | A-PRN-4, A-DEC-04 |
| D4 | Durable, idempotent, recoverable execution | A-SM-01 to A-SM-11 |
| D5 | Interchangeable lean worker runtimes behind one contract | A-DEC-02, A-ARC-1 to A-ARC-9 |
| D6 | Evidence-bound, version-bound release decisions with trusted provenance | A-VER-08 to A-VER-15 |
| D7 | Isolation, privacy and private model execution from phase 1 | A-RM-1, A-RM-11 |
| D8 | v1 stays narrow (one runtime, provider, repo host, deploy target, one or two profiles) | A-RM-9 |
| D9 | Every optimisable part must earn its place on sealed held-out evaluation | A-PRN-8, A-EVL-1 |

## 3. System context

```mermaid
flowchart LR
  H[Human owner, product owner, approvers] -- CLI / API --> CP
  subgraph ASMH[ASMH harness]
    CP[Control and governance plane]
    EI[Engineering intelligence]
    EX[Execution plane: sandboxed workers]
    AS[Assurance plane]
    DO[Delivery and operations]
    PI[Platform intelligence]
    SF[Shared foundations]
  end
  CP <--> RH[Repository host / Git]
  CP <--> IT[Issue tracker]
  DO --> TGT[Deployment target]
  SF -- model gateway --> MP[Model provider or private model]
  SF -- egress proxy --> WEB[Approved web, package registries]
  DO <-- monitoring --> TGT
```

External actors: human roles (owner, product owner, reviewer, release approver, security approver), the repository host, the issue tracker, the existing CI, the model provider or private model endpoint, approved package registries and web sources, and the deployment target. v1 connects exactly one of each (DD-10).

## 4. Logical architecture

### 4.1 Planes and components

The planes describe responsibilities, not separate agents or services (A-CMP-00). v1 runs three agent roles (planner, builder, verifier) plus the research role from phase 2, all through the same runtime contract. Everything else is deterministic code.

| ID | Component | Plane | Sub-modules | First phase | v1.0 anchor | Main requirements |
|---|---|---|---|---|---|---|
| C01 | Integrations | Enterprise interface | Repository host adapter (Git, PRs, branch protection, code owners); Issue-tracker adapter; CI adapter; Control-plane API and CLI (human and integration entry point) | 3 | A-CMP-01 | FR-POL-10, FR-IN-01, FR-IN-02, FR-IN-03, FR-AD-03, NFR-PT-01, NFR-MT-03 (7) |
| C02 | Durable workflow engine | Control and governance | Append-only event log (hash-chained); State store (projections of the event log); Checkpoint store; Budget ledger; Side-effect intent registry and reconciler; Recovery manager | 1 | A-CMP-02 | FR-CP-01, FR-CP-02, FR-CP-03, FR-CP-04, FR-CP-05, FR-CP-06, FR-CP-07, FR-CP-08 … (40) |
| C03 | Task graph and scheduler | Control and governance | Task graph store and dependency resolver; Scheduler and dispatcher; Lease manager with fencing tokens; Replanner (invalidation fan-out); Planner-role orchestration | 1 | A-CMP-03 | FR-CP-05, FR-CP-08, FR-CP-11, FR-CP-12, FR-CP-15, FR-SM-01, FR-SM-04, FR-SM-05 … (37) |
| C04 | Policy engine | Control and governance | Policy enforcement point (in-process, control plane); Policy decision point (OPA, Rego bundles); Decision log; Approval and waiver service (ask-a-human outcomes, separation of duties); Policy bundle registry (signed, versioned) | 1 | A-CMP-04 | FR-SM-02, FR-SM-03, FR-SM-06, FR-SM-12, FR-SM-16, FR-TG-07, FR-POL-01, FR-POL-02 … (34) |
| C05 | Model router | Control and governance | Routing table (task type to pinned model); Escalation rules; Model version registry | 1 | A-CMP-05 | FR-MR-01, FR-MR-02, FR-MR-03, FR-MR-04, FR-MR-05, NFR-SE-05 (6) |
| C06 | Requirements | Engineering intelligence | Clarification dialogue; Requirement and acceptance-criteria authoring; Constraint register and checkers; Spec sign-off workflow | 1 | A-CMP-06 | FR-TG-07, FR-RQ-01, FR-RQ-02, FR-RQ-03, FR-RQ-04, FR-RQ-06, FR-RQ-07, FR-RQ-08 … (14) |
| C07 | Product discovery | Engineering intelligence | Discovery draft generator (users, journeys, MVP scope, success metrics); Product-owner decision record | 3 | A-CMP-07 | FR-RQ-05, FR-RQ-10, FR-RQ-13, FR-RQ-14 (4) |
| C08 | Repository understanding | Engineering intelligence | Code index (search, Tree-sitter or LSP symbol graph); Build and test discovery; Change-impact analyser | 2 | A-CMP-08 | FR-RU-01, FR-RU-02, FR-VR-07 (3) |
| C09 | Risk-based research | Engineering intelligence | Depth selector (rules); Research-role orchestration through the web broker; Spike runner; ResearchEvidence and ADR writer | 2 | A-CMP-09 | FR-RS-01, FR-RS-02, FR-RS-03, FR-RS-04, FR-RS-05, FR-RS-06, FR-RS-07, FR-RS-08 … (18) |
| C10 | Architecture and contracts | Engineering intelligence | Design document drafting (HLD, LLD, ADR); Architecture-rule compiler (fitness functions); Contract-test generator; Component registry | 2 | A-CMP-10 | FR-POL-13, FR-RQ-11, FR-RS-03, FR-AC-01, FR-AC-02, FR-AC-03, FR-AC-04, FR-AC-05 … (19) |
| C11 | Coding workers and runtime adapters | Execution | Runtime adapter SDK (agent runtime contract); First runtime adapter; Capability conformance suite; Workspace manager (one writer; isolated worktrees for parallel workers in phase 5) | 1 | A-CMP-11 | FR-CP-11, FR-SM-05, FR-SM-09, FR-SM-11, FR-TG-03, FR-TG-04, FR-TG-09, FR-RT-01 … (28) |
| C12 | Context manager | Execution | Context bundle builder (digest-addressed); Continue, compact or reset strategy; Large-output offloader | 1 | A-CMP-12 | FR-RT-11, FR-CX-01, FR-CX-02, FR-CX-03, FR-CX-04, FR-CX-05 (6) |
| C13 | Independent verifier | Assurance | Verification orchestrator (levels 1 to 5); Protected test store (tier 2); Regression selector (affected and full); Failure classifier; Defect-report sanitizer; Evidence producer | 1 | A-CMP-13 | FR-SM-04, FR-TG-11, FR-RQ-04, FR-RQ-09, FR-RQ-12, FR-RU-02, FR-RS-06, FR-RS-07 … (54) |
| C14 | Release gate | Assurance | Gate catalogue with applicability rules; Gate evaluator (state per gate); Staleness tracker | 1 | A-CMP-14 | FR-SM-02, FR-SM-07, FR-SM-12, FR-TG-15, FR-RQ-14, FR-AC-02, FR-AC-07, FR-VR-17 … (23) |
| C15 | Release pipeline | Delivery and operations | Isolated build service (SLSA provenance); SBOM and vulnerability scanning; Deployment verifier (trust policy); Deployer (by digest, canary, rollback); Data-migration rehearsal | 4 | A-CMP-15 | FR-GT-06, FR-RL-01, FR-RL-02, FR-RL-03, FR-RL-04, FR-RL-06, FR-RL-07, FR-OP-04 … (13) |
| C16 | Operations loop | Delivery and operations | Monitoring ingest; Incident to bounded repair-task converter; Maintenance and dependency end-of-life scheduler; Decommissioning workflow | 6 | A-CMP-16 | FR-RQ-14, FR-OP-01, FR-OP-02, FR-OP-03, FR-OP-04, FR-OP-05, FR-OP-06, FR-OP-07 … (9) |
| C17 | Evals and telemetry | Platform intelligence | OpenTelemetry collector and trace store; Cost accounting; Evaluation runner (sealed, outside project sandboxes); Baseline configurations; Metrics and reports; Offline harness optimiser (phase 8) | 0 | A-CMP-17 | FR-POL-12, FR-RT-09, FR-MR-03, FR-VR-02, FR-VR-18, FR-VR-19, FR-VR-20, FR-VR-25 … (35) |
| C18 | Digital thread | Shared foundation | Entity store (versioned core data model); Trace-link graph; Artifact store (content-addressed); Evidence store (append-only, signed); Impact and audit queries | 1 | A-CMP-18 | FR-CP-01, FR-CP-10, FR-SM-07, FR-TG-01, FR-AC-04, FR-VR-10, FR-VR-11, FR-VR-35 … (23) |
| C19 | Security foundation | Shared foundation | Sandbox manager (microVM); Egress proxy with allowlist; Workload identity issuer (short-lived, scoped); Secret broker; Tool and MCP registry; Model gateway; Signing service (keys outside every sandbox); Data lifecycle manager (classification, retention, deletion, legal hold) | 1 | A-CMP-19 | FR-CP-03, FR-CP-07, FR-SM-08, FR-POL-04, FR-POL-07, FR-POL-12, FR-RT-06, FR-RT-10 … (43) |
| C20 | Organisational knowledge | Shared foundation | Approved stack and templates; Standards and past ADRs; Project memory (per project, proposal-only writes); Validated lessons | 3 | A-CMP-20 | FR-KN-01, FR-KN-02, FR-KN-03 (3) |

### 4.2 Agent roles

| Role | Runs in | Reads | Writes | Notes |
|---|---|---|---|---|
| Planner | Sandbox zone Z4, read-only workspace mount | Approved spec, evidence state, code index, constraints | Proposals only (task graph, plan) | Read-only is enforced by mount and tool set, not prompt (P04 §2.2.2) |
| Builder | Sandbox zone Z4, writable workspace | Code, tier 1 tests, context bundle, sanitized defect reports | Workspace files, tier 1 tests, proposals | One writer per working tree by default (FR-TG-03) |
| Semantic judge (verifier role, level 4) | Zone Z4, profile `semantic_judge` | Spec, verification rubric, the running candidate through its test interface | Schema-checked rubric scores to the verification controller | Never sees test code or expected answers; never edits the candidate (FR-VR-14, FR-VR-16) |
| Verification controller (deterministic service, not an agent) | Zone Z3 | Protected tests, expected answers, scoring configuration, frozen candidate as data | Signed evidence and typed verification records | Never executes candidate code; drives candidate profiles in Z4 (FR-VR-16) |
| Research (phase 2+) | Sandbox zone Z4, web via broker only | Approved sources, code | ResearchEvidence proposals | Fetched content is data (FR-RS-04) |

Before a specification is approved, the planner and research roles run only pre-specification task kinds (DISCOVERY, ELICITATION, RESEARCH, PLANNING) with a read-only workspace and no side effects (K2 AUTH-1 to AUTH-3).

Deterministic services (no LLM) own scheduling, state transitions, policy decisions, gate evaluation, provenance verification, budget accounting and evidence signing.

### 4.3 The core loop

```mermaid
sequenceDiagram
  participant U as Human owner
  participant CP as Control plane
  participant P as Planner (sandbox)
  participant B as Builder (sandbox)
  participant V as Verifier service
  participant G as Release gate
  U->>CP: Request (project INTAKE)
  CP->>P: DISCOVERY task (pre-spec, read-only)
  P-->>CP: Discovery report
  U->>CP: Approve discovery
  CP->>P: ELICITATION tasks (questions, assumptions)
  P-->>CP: Elicitation report + requirement drafts
  CP->>U: Spec for sign-off
  U->>CP: Approve spec vN (version-bound)
  loop each planning cycle
    CP->>P: Plan bounded objectives
    P-->>CP: Task-graph proposal
    CP->>CP: Validate, commit, schedule (lease + fencing token)
    CP->>B: Start(task, lease, bundle, policy, budget)
    B-->>CP: RunResult + proposals
    CP->>V: Verify frozen candidate (controller drives Z4 candidate runners)
    V-->>CP: Signed evidence or sanitized defect report and repair ticket
    CP->>CP: Transition task, invalidate or block dependants
  end
  CP->>V: Product validation of the release artifacts (draft.5: build, install, launch, journeys, exploration)
  V-->>CP: Product validation session bound to artifact, environment, manifest, requirements
  CP->>G: Evaluate PRE_STAGING gates
  G-->>CP: Staging authorised (approval or autonomy ALLOW)
  CP->>CP: DEPLOY_STAGING intent, level 5 staging checks, STAGING product validation
  CP->>G: Evaluate all gates with staging evidence
  G-->>U: Gate states for production approval
  U->>CP: Approve release (bound to digests)
  CP->>CP: DEPLOY_CANARY then DEPLOY_FULL intents
```

Failures loop back to the step the failure class names (A-ADP-4): local defect to the builder, requirement misunderstanding to the spec, incompatible dependency to the technology decision, architectural limit to the design, regression to the last good checkpoint, repeated failure to a model or strategy change or a human.

### 4.4 Engineering-intelligence flow (draft.2)

The components are unchanged; draft.2 makes the hand-offs between them typed records (K5 `schemas/artifacts/`), so each step consumes the previous step's machine-readable output instead of free text.

```mermaid
flowchart TB
  REQ[Request or existing repository] --> C07[C07 discovery / C08 repository understanding]
  C07 -->|discovery-report, impact-analysis-report| C06[C06 requirements: elicitation, assumptions, constraint graph]
  C06 -->|requirements, elicitation-report, constraint-evaluation| C09[C09 research: DAG, claim ledger, spikes, paper contract]
  C09 -->|research-plan, claim-ledger, ADR drafts| C10[C10 design compiler: interfaces, events, test obligations]
  C06 --> C10
  C10 -->|design-compilation, interface-contract, design-coverage-report| C03[C03 planning: capability register, task graph]
  C03 -->|tasks with acceptance criteria| C11[C11 / C12 execution]
  C11 -->|frozen candidate, implementation-provenance| C13[C13 verification controller]
  C10 -->|test obligations| C13
  C13 -->|evidence, rubric-score, diagnosis, repair-ticket| C03
  C13 --> C18[C18 trace construction and validation]
  C18 -->|trace-validation-report| C14[C14 gates / C15 release]
  C14 -->|staging then production| DEP[Deployed product]
  C13 -.->|repair, research, redesign, replan| C06
```

C02, C04 and C19 (state, governance and security) and C17 and C20 (evaluation, memory and offline optimisation) apply to every step. No agent role is added: research, design compilation and assurance run as task kinds of the existing planner, research and verifier roles, and the coverage, trace and claim checks are deterministic or calibrated checks inside the verification controller.

## 5. Trust zones and boundaries

Normative source: `05-contracts/trust-zones.yaml` (draft.2). The tables below are generated from it.

| Zone | Name | Trust | Note |
|---|---|---|---|
| Z0 | Humans and integrations | authenticated |  |
| Z1 | Control plane | trusted |  |
| Z2 | Secrets and signing | trusted |  |
| Z3 | Verification controller | trusted | holds protected tests, expected answers, scoring configuration and the evidence producer; never executes candidate code |
| Z4 | Untrusted execution | untrusted | agent runtimes and every execution of candidate code, including during verification |
| Z5 | Build service | trusted |  |
| Z6 | Sealed evaluation | trusted |  |

Execution profiles (each microVM or service runs exactly one):

| Profile | Zone | Runs untrusted code | Identity | Mounts | Routes | Network | Note |
|---|---|---|---|---|---|---|---|
| `planner` | Z4 | yes | `run-workload` | workspace (ro), context_bundle (ro) | control_plane_run_api, egress_proxy, broker | proxy_only |  |
| `builder` | Z4 | yes | `run-workload` | workspace (rw), context_bundle (ro) | control_plane_run_api, egress_proxy, broker | proxy_only |  |
| `research` | Z4 | yes | `run-workload` | context_bundle (ro) | control_plane_run_api, egress_proxy, broker | proxy_only |  |
| `research_experiment` | Z4 | yes | `run-workload` | scratch_workspace (rw), product_snapshot (ro), dataset_registry (ro), context_bundle (ro) | control_plane_run_api, egress_proxy | registry_proxy_only | spikes and paper reproduction (G03); writable scratch only; dependencies through experiment_dependency.add; separate experiment budget; results become evidence only after controller replay |
| `test_author` | Z4 | yes | `run-workload` | assurance_inputs (ro) | control_plane_run_api | none_external | VERIFICATION_JOB TEST_AUTHORING (G02); never sees builder output, candidate code, or the existing protected suite; submits protected_test.submit, which the control plane forwards to the Z3 staging area |
| `trace_discovery` | Z4 | yes | `run-workload` | product_snapshot (ro), assurance_inputs (ro) | control_plane_run_api | none_external | VERIFICATION_JOB TRACE_DISCOVERY (G13); discovers requirement-to-code links independently of builder-proposed provenance, including brownfield code without ASMH metadata |
| `candidate_build` | Z4 | yes | `none` | frozen_candidate (ro) | - | registry_proxy_only | clean rebuild of the frozen candidate for verification (FR-VR-15); build scripts are candidate code so this is untrusted; output is the build log and artifact digests, collected by the controller |
| `candidate_blackbox` | Z4 | yes | `none` | frozen_candidate (ro) | - | test_interface_only | the candidate application under test; reachable only by the verification controller through the declared test interface (HTTP, CLI over vsock, browser automation) |
| `candidate_in_process` | Z4 | yes | `none` | frozen_candidate (ro), test_subset_per_criterion (ro) | - | none |  |
| `semantic_judge` | Z4 | yes | `run-workload` | context_bundle (ro) | control_plane_run_api | test_interface_only | LLM verifier session (level 4); receives spec, rubric and the candidate's test interface, never test code or expected answers; outputs schema-checked rubric scores only |
| `verification_controller` | Z3 | no | `asmh-verification-controller` | protected_test_store (ro), expected_answers (ro), scoring_config (ro), frozen_candidate (ro) | signer, evidence_store_api | none_external |  |
| `build_service` | Z5 | no | `asmh-build-service` | frozen_candidate (ro) | signer, artifact_store | registry_proxy_only | runs pinned build workflows from the release commit; build scripts are reviewed code at the pinned commit |
| `eval_runner` | Z6 | no | `asmh-eval-runner` | sealed_eval_store (ro) | - | none_external |  |

Boundaries:

| Boundary | From | To | Rule |
|---|---|---|---|
| B1 | Z0 | Z1 | OIDC human or integration identity; RBAC per OpenAPI x-asmh-permission |
| B2 | Z4 | Z1 | run-scoped token bound to run_id and current fencing token. Run endpoints: heartbeat, events, permission, proposals, result |
| B3 | Z1 | Z2 | credential handles only; signature requests only from identities the signer accepts |
| B4 | Z3 | Z4 | verification controller drives candidate profiles through the test interface; candidates cannot initiate connections to Z3 |
| B5 | Z3 | Z1 | evidence written append-only; defect reports leave only through the sanitizer |
| B6 | Z6 | Z1 | aggregate evaluation scores only |

Isolation rules (checked by `validate_contracts.py` CHK-12):

* ISO-1: no profile that executes untrusted code holds a signing identity or a route to the signer or KMS (NFR-SE-08).
* ISO-2: no profile that executes untrusted code mounts a protected store, except `candidate_in_process`, which may mount only one criterion's test subset with no network, no persistence, one-way structured output and per-criterion lifetime (FR-VR-16).
* ISO-3: the signer accepts only the verification-controller, build-service and lifecycle-manager identities.
* ISO-4: the verification controller never executes candidate code.

Further rules carried from draft.1: all Z4 egress goes through the proxy with a default-deny allowlist and credentials are injected by the broker, never inside the microVM (NFR-SE-01, NFR-SE-03; P26 §14.4); sealed sets and their results never enter Z1 except as aggregate reports (FR-EV-02, FR-EV-05); the event log, evidence store, protected tests and graders are read-only to every agent identity and stored outside every sandbox (FR-CP-03, FR-VR-12; P23 §VI). External systems (model providers, registries, web, repo host, deployment targets) are outside all zones and reached only through the broker or the side-effect executor. Draft.2 change: Z3 now holds only the trusted verification controller, all candidate execution moved to Z4 profiles, and Z5 is the build service (in draft.1, Z5 named external systems).

## 6. Data architecture

### 6.1 Stores (v1)

| Store | Technology (v1) | Holds | Write rule |
|---|---|---|---|
| Event log | SQLite table, append-only, SHA-256 hash chain, WAL with fsync on commit | Every transition, decision, intent | Append only, by control plane |
| State store | SQLite projections of the event log | Current version of all v1.0 entities, trace links | Rebuilt from the log on recovery |
| Git | Bare repositories per project on the host, mirrored to the repo host | Source, tier 1 tests, specs and design docs as files | Builder commits on task branches; merges by control plane only |
| Artifact store | Content-addressed directory or object store, keyed by SHA-256 | Build outputs, context bundles, large tool outputs, SBOMs, typed engineering records (Artifact kind TYPED_RECORD) | Write once; typed records validated against their K5 schema on write |
| Evidence store | Append-only directory of DSSE envelopes plus index table | VerificationEvidence, provenance, revocations, signed typed verification records | Append only, by the verification controller, build service and lifecycle manager |
| Protected test store | Separate encrypted volumes, Z3 only | Tier 2 suites, expected answers, scoring configuration | Committed by the controller after review; one criterion's test subset may be copied into one in-process candidate VM |
| Sealed set store | Separate volume or bucket, Z6 only | Tier 3 projects | Evaluation owner only |
| Telemetry store | OpenTelemetry collector to local trace store | Spans and events, redacted | Collector only |

DD-02: v1 uses SQLite, Git and an append-only event log behind repository interfaces; PostgreSQL and Temporal replace them in phase 7 without changing callers (A-DM-04, FR-CP-10). The event-sourced design follows P05 §4.2, whose measured persist cost (0.20 ms median) and recovery time (under 20 ms) show the approach is cheap enough to log every event before acting.

### 6.2 Core data model

The fourteen v1.0 entities are stored as versioned records with JSON Schemas in `05-contracts/schemas/`. Every record carries `id`, `version`, `project_id`, `data_class`, `created_at`, `created_by` and a content digest. Trace links are typed edges between entity versions:

| Edge | From to | Created by |
|---|---|---|
| derives | Requirement to Requirement (clarification) | Requirements, approval |
| constrains | Constraint to Requirement or Component | Requirements |
| decides | ArchitectureDecision to Requirement or Component | Architecture |
| realises | Component to Requirement | Architecture |
| implements | Task to Requirement | Planner proposal |
| produces | ExecutionRun to Artifact or commit | Control plane |
| verifies | VerificationEvidence to Requirement version and Artifact digest | Verifier |
| approves | Approval to the exact versions it binds | Approval service |
| releases | Release to Artifact digests | Release pipeline |
| deploys | Deployment to Release | Deployer |
| reports | Incident to Deployment and Requirement | Operations loop |

Typed engineering records. Draft.2 adds 31 typed record schemas (discovery and elicitation reports, research plans, claim ledgers, paper and file contracts, design compilations, trace links and reports, rubrics and scores, calibration and verifier-validation reports, diagnoses, usage records, optimisation candidates, maintenance items and others; list in K5). They are stored as Artifacts of kind TYPED_RECORD with an `artifact_schema` field, so the database model keeps its v1.0 entities and no new tables are added. Trace links are stored as `trace-link` records with origin, evidence and validation status (LLD C18.2).

Unlike TraceDev (P16 §3.5, §6), the graph includes test, evidence, approval and release nodes, so the same graph answers "what must be re-verified?" and "what is deployed for this requirement?".

### 6.3 Information lifecycle

Each record has a data class (source code, spec, prompt and trace, project memory, test data, secret, customer data, evidence and audit). The class decides store, retention, encryption key, and which model providers may see it, enforced by the model gateway and context-bundle builder (NFR-PR-01 to NFR-PR-07). Deletion uses crypto-shredding of per-project keys; audit and evidence records under retention or legal hold keep digests and metadata (NFR-PR-03).

## 7. Interfaces

| Interface | Contract | Transport (v1) |
|---|---|---|
| Control-plane API (humans, integrations) | K4 | HTTPS + JSON, OpenAPI 3.1; CLI `asmh` wraps it |
| Runtime adapter to control plane | K1 | Run-scoped HTTPS endpoints; adapter-side SDK |
| Adapter to worker runtime | Adapter-specific | ACP over stdio where the runtime supports it, else the runtime's SDK or JSONL RPC (DD-05; P26 §13.3, R13) |
| Policy decision | K6 | In-process call to OPA sidecar over localhost HTTP |
| Evidence and provenance | K3 | DSSE envelopes, in-toto Statement v1, SLSA Provenance v1 |
| Telemetry | K1 section 9 | OTLP to the collector |
| Repo host, issue tracker, CI | Integration adapters | Host APIs (phase 3) |
| Model calls | Model gateway | Provider API through the gateway only |

## 8. Deployment topology (v1, single node)

```mermaid
flowchart TB
  subgraph Host[Linux host with KVM]
    subgraph Z1[Z1 control plane]
      API[asmh-api + CLI]
      CORE[asmh-core: workflow, scheduler, PEP, gates, router, thread]
      OPA[opa sidecar]
      OTEL[otel collector]
      DB[(SQLite: events + state)]
      GIT[(Git bare repos)]
      CAS[(Artifact store)]
      EVS[(Evidence store)]
    end
    subgraph Z2[Z2 secrets and signing]
      BRK[asmh-broker: identity, secrets, egress proxy, model gateway]
      SIG[asmh-signer + KMS]
    end
    subgraph Z3[Z3 verification controller]
      VS[asmh-verification-controller]
      PTS[(Protected tests, expected answers, scoring)]
    end
    subgraph Z4[Z4 untrusted execution]
      VM1[run microVM: planner / research]
      VM2[run microVM: builder]
      CVM[candidate microVMs: build, black-box, in-process]
      JVM[semantic judge microVM]
    end
    subgraph Z5[Z5 build service, phase 4]
      BS[asmh-build-service]
    end
    subgraph Z6[Z6 sealed evaluation]
      ER[asmh-eval-runner]
      SS[(Sealed sets)]
    end
  end
  VS -->|test interface only| CVM
  VM1 & VM2 & JVM -->|egress only| BRK
  BRK --> EXT[(Model provider, registries, web)]
```

| Process | Identity | Notes |
|---|---|---|
| asmh-core, asmh-api | `asmh-cp` service account | Modular monolith in one process for v1 (DD-01) |
| opa | `asmh-cp` | Bundles loaded from the signed policy registry |
| asmh-broker | `asmh-broker` (separate Unix user) | Holds the only route out of Z4; injects credentials |
| asmh-signer | `asmh-signer` (separate user, KMS-backed key) | Accepts sign requests only from `asmh-verification-controller`, `asmh-build-service` and `asmh-lifecycle-manager` over mTLS |
| asmh-verification-controller | `asmh-verification-controller` | Only identity that can read tier 2 stores; executes no candidate code |
| Candidate and judge microVMs | No identity (candidates) or per-run workload identity (judge) | Profiles `candidate_build`, `candidate_blackbox`, `candidate_in_process`, `semantic_judge` |
| asmh-eval-runner | `asmh-eval` | Runs on a separate host or VM where available |
| Run microVMs | Per-run workload identity, 15-minute tokens | Firecracker; full VM fallback where KVM is unavailable (DD-04) |

Phase 4 adds the isolated build service (a CI runner that emits SLSA provenance) and the deployment verifier in front of the single deployment target. Phase 7 moves to PostgreSQL, Temporal and multiple nodes if the harness is offered to many teams.

## 9. Design decisions

| ID | Decision | Rationale | Reversible by |
|---|---|---|---|
| DD-01 | Control plane is a Python 3.12 modular monolith with strict module boundaries matching C01 to C20 | One process is simplest to make durable and test; the runtime ecosystem (OpenHands SDK, OPA clients, Sigstore) has strong Python support | Splitting modules into services in phase 7 |
| DD-02 | SQLite (WAL) event log and projections, Git, content-addressed artifact store in v1 | A-DM-04; event sourcing per P05 §4.2 | Repository interfaces (FR-CP-10) |
| DD-03 | OPA with Rego bundles as the policy decision point; control plane as enforcement point | A-SEC-11 | K6 keeps the decision interface engine-neutral |
| DD-04 | Firecracker microVM per run; full VM fallback | A-SEC-03; many runtimes have no OS isolation of their own (P26 §8.5) | Sandbox manager interface |
| DD-05 | Adapter transport: ACP where available; runtime SDK or JSONL RPC otherwise | ACP is now used to host coding agents as backends (P26 §13.3, R13) | Per-adapter |
| DD-06 | Secrets via a broker that injects credentials at the egress proxy | A-SEC-04; Omnigent credential proxy (P26 §14.4); OpenHands late-bound secrets (P05 §4.8) | Broker interface |
| DD-07 | Signing with Sigstore cosign using a KMS key; in-toto attestations in DSSE; SLSA Provenance v1 | A-SEC-12, A-VER-09 | K3 |
| DD-08 | JSON Schema 2020-12; RFC 8785 canonical JSON for signing | A-ARC-8, A-LLD-07 | K5 |
| DD-09 | OpenTelemetry with GenAI semantic conventions | A-ARC-7 | Collector config |
| DD-10 | v1 targets: one runtime (Pi recommended; see OD-1), one model provider, GitHub, one container deployment target, Web and SaaS profile | A-RM-9; P02 §4-§5 | Configuration and adapters |

Open decisions for Prateek (defaults used until decided):

| ID | Question | Default |
|---|---|---|
| OD-1 | First worker runtime | Pi, because it sits on the cost-success frontier on all four HarnessTax benchmarks (P02 §4). Pi has no OS isolation of its own, which ASMH supplies (P26 §8.5) |
| OD-2 | First model provider and whether a private model is needed in phase 1 | One hosted provider through the gateway, with the private-model route tested on a small local model |
| OD-3 | First deployment target | One container platform (for example a single Kubernetes namespace) |
| OD-4 | First profile | Web and SaaS |

Defaults that draft.2 adds and that Prateek may change (all marked TBC in the LLD and calibrated in phase 0): convergence window k = 3 cycles (C03.6); judge calibration thresholds kappa >= 0.6, FPR upper bound <= 5%, FNR <= 10% (C13.9); verifier validation FNR <= 5%, FPR <= 10% (C13.13); minimum meaningful improvement 3 percentage points (C17.3); dependency minimum age 30 days (C19.5); scientific replay PARTIALLY_REPRODUCED threshold R >= 0.5 (C13.11).

Deferred specifications (named, scheduled, not designed in draft.2):

| Item | Why deferred | Delivered by |
|---|---|---|
| Clause-level compliance mapping (SSDF tasks, SLSA requirements, SOC 2 controls) | Needs the organisation's chosen frameworks; practice-level mapping is in document 08 | Story S0.1.4 |
| Multi-node deployment (PostgreSQL, Temporal) | v1 is single node (DD-02) | Phase 7 |
| Web console | CLI and API suffice for v1 | Phase 3 or later |
| Domain profiles other than Web and SaaS: full check libraries | Profile shape is specified (LLD C10.9); check libraries are built per adopted domain | When a project adopts the profile |
| Hardware-in-the-loop test runners | Needs target hardware | Embedded profile adoption |

## 10. Research attribution: which design parts came from which paper

All 26 papers in the v1.0 research map were read in full for this design: the main body and every appendix of each. The PDFs of papers 04 and 26 were too long for the web reader and were read from the copies Prateek uploaded. Section numbers below are the papers' own. Where ASMH departs from a paper on purpose, the row says so.

Draft.6 correction (10 December 2026): for draft.6 each of the 26 papers was re-read in sequence for the per-mechanism fidelity matrix (document 20). Each card records its read scope: which sections were read in full, which were skimmed (mostly related work, prompt appendices and per-system descriptions) and which were not read (references). Where an earlier draft attributed a mechanism to a paper that does not contain it, the card now says EXTENSION. Every ADAPTED card states its deviation; together they supersede the table in 10.3, which is kept for history.

### 10.1 By component

**C02 Durable workflow engine**

| Paper | Paper section | What ASMH took |
|---|---|---|
| P01 Harness-of-Harness (HoH) | §3.3, §3.4 | Cross-loop state split into artifact state and evidence state; a deterministic runtime enforces each role's inputs, permissions and output schema (state store plus proposal validation). |
| P04 Building AI Coding Agents for the Terminal (OpenDev) | §2.5.2 | Per-step snapshots in a shadow Git repository capture shell side effects a tool log misses (workspace checkpoint by commit); auto-save every 5 turns can lose work, so ASMH logs each event before acting. |
| P05 OpenHands Software Agent SDK | §4.2, §5.2 | Event-sourced state with immutable events, incremental persistence and replay-based resume (sub-millisecond persist, recovery under 20 ms). |
| P01 Harness-of-Harness (HoH) | §3.2 | Project lifecycle across planning cycles (LLD C02.10) |

**C03 Task graph and scheduler**

| Paper | Paper section | What ASMH took |
|---|---|---|
| P01 Harness-of-Harness (HoH) | §3.2, §3.4.1 | One bounded, observable objective set per planning cycle; planner reads the artifact but cannot edit it (FR-TG-06). |
| P04 Building AI Coding Agents for the Terminal (OpenDev) | §2.2.2 | Planner made read-only by removing write tools from its schema rather than runtime checks. |
| P12 NL2Repo-Bench | §4.3.1 | Task-tracker use correlates most with score (r = 0.711): the task graph is exposed to the builder as its tracker. |
| P15 ARC | §4.3 | Bottom-up implementation order (data, then API, then UI) with a test-driven loop and fixed budget. |
| P18 CAID | §2.1, §2.2 | Delegate a unit only when its dependencies are integrated; keep circularly dependent files with one worker; cap the number of workers. |
| P25 MAST: why multi-agent systems fail | §1, §5.3 | Design changes such as adding a verification step beat model changes: three fixed roles with deterministic orchestration rather than free agent conversation. |
| P26 Harness Engineering: eleven systems | §11.2-11.9, R12 | Subagents inherit the parent's sandbox and policy, get at most the parent's tools, have capped depth and concurrency and return schema-checked outputs; stay single-agent unless breadth-first exploration clearly pays (about 15x tokens). |
| P03 Spec-Driven Development for Agentic SE | §5.6 | Per-worker worktree, ports and databases (LLD C11.5, C03.7) |
| P18 CAID | §2.4 | Versioned asynchronous coordination notices and invalidation of work against obsolete interfaces (draft.4, audit H13) (LLD C03.12) |
| P18 CAID | §2.1-2.3 | Isolated worktrees; dependency-ready assignment; SCC grouping; integrate against latest baseline (LLD C03.7, C11.5) |
| P18 CAID | §4.2, App D | Worker cap and cost of parallelism (LLD C03.7) |
| P25 MAST: why multi-agent systems fail | §4, §5.3 | Deterministic diagnosis-to-recovery mapping; UNKNOWN never local defect (LLD C13.10, C03.5) |

**C04 Policy engine**

| Paper | Paper section | What ASMH took |
|---|---|---|
| P03 Spec-Driven Development for Agentic SE | §5.8 | Structured consultation: agents suspend on unresolved decisions citing the spec clause (FR-RQ-06). |
| P04 Building AI Coding Agents for the Terminal (OpenDev) | §2.4.6 safety | Non-overridable danger rules and an audit record of every approval decision. |
| P04 Building AI Coding Agents for the Terminal (OpenDev) | App K.2.3 | Approval required for destructive, hard-to-reverse (including CI/CD changes) and externally visible actions; an approval covers only its stated scope; a denied call is not retried. |
| P05 OpenHands Software Agent SDK | §4.9, §7 | Action-level risk analysis with a confirmation state; LLM risk analysers can be fooled, so ASMH keeps decisions in deterministic policy, with LLM judgment as input only. |
| P26 Harness Engineering: eleven systems | §10.1-10.3, R11 | Layered permission pipeline: static rules, then optional LLM classifier, then human or OS backstop; fail closed on timeout or malformed output; worst verdict wins; policies kept as data with built-in test examples validated at load. |
| P04 Building AI Coding Agents for the Terminal (OpenDev) | App E | Dangerous-command deny floor and timeouts (LLD C04.1, C11.6) |
| P26 Harness Engineering: eleven systems | §10.1-10.7, R11 | Policy layering and deny floor (LLD C04.1) |

**C05 Model router**

| Paper | Paper section | What ASMH took |
|---|---|---|
| P04 Building AI Coding Agents for the Terminal (OpenDev) | §2.2.5 | Workload-class routing with fallback chains (draft.4) (LLD C05.3) |
| P26 Harness Engineering: eleven systems | §16.2 Rec. 2, §13.4 | Provider compatibility paid once centrally; model profiles (LLD C05.2, C11.3) |

**C06 Requirements**

| Paper | Paper section | What ASMH took |
|---|---|---|
| P03 Spec-Driven Development for Agentic SE | §4.1 | Specs are version-controlled and the source of truth; system specs (always-loaded norms) versus feature specs (per task). |
| P03 Spec-Driven Development for Agentic SE | §5.5 | Executable acceptance criteria in Given-When-Then form and checkable constraints. |
| P11 SWE-Bench Pro | §3.2, §6.2 | Each task carries requirements and interface; removing them drops success from 25.9% to 8.4%, so build tasks always carry requirement and interface context. |
| P13 ANCHOR | §3, §4 | Constraint taxonomy and composite relations AND, THEN and PRIORITY; PRIORITY passes when the higher constraint holds (Constraint schema). |
| P14 Agent4RE | §3.1 | Elicitation loop with a bounded number of interview iterations producing an elicitation report and initial spec. |
| P14 Agent4RE | §3.2, §4.6 | Reviewer pass for unambiguity, completeness and consistency with a few refinement rounds (FR-RQ-07). |
| P14 Agent4RE | §3.3, §4.5 | Human feedback after the first loop gives the best specs. |
| P15 ARC | §2.1 | Requirements as a DAG of nodes and Given-When-Then scenarios, each with an ID. |
| P03 Spec-Driven Development for Agentic SE | §4.1, §5.7 | Spec stored as versioned files in the repository; rules vs skills split (LLD C06.1) |
| P03 Spec-Driven Development for Agentic SE | §5.8 | Autonomy levels per action type (LLD C04.4, C06.4) |
| P13 ANCHOR | §3, App C | Typed constraints with rule checkers and evidence types (LLD C06.3) |
| P13 ANCHOR | §5 | Strict all-mandatory compliance and CCR (LLD C06.3, C17.2) |
| P25 MAST: why multi-agent systems fail | FM-1.3, FM-2.2 | Loop and clarification failure modes drive detectors (LLD C12.3, C06.4) |

**C08 Repository understanding**

| Paper | Paper section | What ASMH took |
|---|---|---|
| P07 Multi-step SWE | §3.2 | Regression on every change (LLD C13.2, C08.3) |
| P26 Harness Engineering: eleven systems | R14, R16 | Lexical retrieval before vectors; skill quarantine (LLD C20, C08.1) |

**C09 Risk-based research**

| Paper | Paper section | What ASMH took |
|---|---|---|
| P19 DuMate-DeepResearch | §2.2.1, App A.1 | Research plan as a DAG with bounded re-planning on six triggers and a reflection gate before each tool call. |
| P19 DuMate-DeepResearch | §2.2.2 | Recursion limited to two levels for failure isolation. |
| P19 DuMate-DeepResearch | §2.2.3, §2.1.2 | Rubric-driven stopping when no gap remains; evidence records keep source, URL and timestamp (ResearchEvidence fields). |
| P20 ReproAgent | §3.1-3.3 | Paper-to-code contract: implementation units (id, source span, obligation, code surfaces, status), reference evidence, frozen global contract. |
| P21 PaperBenchX | §4.2, §5 | Only about 14% full reproduction and validation is the weakest stage: level 3 always needs expert review. |
| P19 DuMate-DeepResearch | Alg. 1-3 | Source discovery and content-level verification beyond papers (draft.4, audit H16) (LLD C09.15) |
| P19 DuMate-DeepResearch | §2.2.1, Eq. 3-4, Alg. 2 | Research DAG with ready frontier and replanning operator (LLD C09.2, C09.3) |
| P19 DuMate-DeepResearch | §2.2.1, Alg. 2 l.8-10 | Reflection gate before tool actions (LLD C09.4) |
| P19 DuMate-DeepResearch | §2.2.3, Eq. 5-8, Alg. 3, App A.2 | Persistent (4-6) and ephemeral (2-4) rubrics; writer sees persistent only (LLD C09.7) |
| P19 DuMate-DeepResearch | App A.1 | Six replanning triggers (LLD C09.8) |
| P19 DuMate-DeepResearch | §2.2.3, Alg. 3 l.5 | Adaptive stopping from ephemeral rubric (LLD C09.10) |
| P19 DuMate-DeepResearch | §2.2.3, App A.2 | Claim grounding and cross-source verification (LLD C09.5) |
| P19 DuMate-DeepResearch | §3 Implementation details | Iteration limits (15 outer, 10 inner, 3x3 queries) (LLD C09.3, C09.6) |
| P20 ReproAgent | §3.1 | Implementation units with source spans and surfaces (LLD C09.12) |
| P20 ReproAgent | §3.2 | Reference evidence e=(repo,path,region,units,role,basis) (LLD C09.12) |
| P20 ReproAgent | §3.3 | Work packages and frozen global contract G=(U,W,E,A,V) (LLD C09.12) |
| P20 ReproAgent | §3.3-3.4 | File contracts and dependency-ordered generation with provenance (LLD C09.12) |
| P20 ReproAgent | §3.1 | Preservation invariant own/proj/prov/verdict (LLD C09.12) |
| P20 ReproAgent | §3.4 | Requirement review and runtime validation reports (LLD C09.12) |

**C10 Architecture and contracts**

| Paper | Paper section | What ASMH took |
|---|---|---|
| P15 ARC | §4.2 | Top-down derivation of UI, API and data interfaces and their tests before code (FR-AC-04). |
| P15 ARC | §4.1, Alg. 1 | Requirement graph DFS with UNPROCESSED/WORKING/DONE (LLD C10.1, C10.3) |
| P15 ARC | §4.2.1 | Multimodal extraction with confidence (LLD C10.2) |
| P15 ARC | §4.2, Alg. 2 | Interface synthesis with ancestor reuse and adaptation (LLD C10.4) |
| P15 ARC | §4.2.1 | Events e=(name, payload) and data flows (LLD C10.5) |
| P15 ARC | §4.2.2 | Test generation E2E/integration/unit from Given-When-Then (LLD C10.6) |
| P15 ARC | §4.3, Alg. 3 | Bottom-up dependency-ordered implementation (LLD C10.7) |
| P15 ARC | §4.2.2, §5.7 | Independent coverage of criteria by interfaces and tests (LLD C10.10) |
| P15 ARC | §4.2.1 (UI/API/DB) | Domain-generalised interface kinds (LLD C10.9) |
| P15 ARC | Alg. 3 | Attempt budget retains the best version (draft.3, G11) (LLD C10.13) |

**C11 Coding workers and runtime adapters**

| Paper | Paper section | What ASMH took |
|---|---|---|
| P01 Harness-of-Harness (HoH) | §3.4.2 | Single-writer developer that warm-starts from the previous artifact; its own tests are non-acceptance (one writer by default, tier 1 tests). |
| P02 HarnessTax | §4, §5 | Lean worker runtime (Pi on the cost-success frontier) as the default first-adapter choice. Interpretation corrected in draft.4: in the cited comparisons neither the provider harness nor the best alternative had a statistically detectable advantage; this is not proof that Pi is better everywhere, so model-harness-task combinations are evaluated (FR-EV-17). |
| P02 HarnessTax | §6, §8.1, §8.2 | Small default tool set with on-demand tool loading; no default subagent fan-out; pass task rules explicitly to subagents (FR-RT-12). |
| P03 Spec-Driven Development for Agentic SE | §5.6 | Worktrees isolate code but not runtime, so parallel workers also need separate ports and databases (phase 5 isolation). |
| P04 Building AI Coding Agents for the Terminal (OpenDev) | §2.4.3 | Command idle and absolute timeouts (60 s and 600 s); SIGTERM then SIGKILL on cancel. |
| P04 Building AI Coding Agents for the Terminal (OpenDev) | §2.4.7, §3.5 | Lazy tool and skill discovery cut MCP schema context from 40% to under 5%; discovery must be policy-filtered so finding a tool never grants the right to call it; deterministic operations bypass the LLM. |
| P05 OpenHands Software Agent SDK | §3.2, §4.4, §4.10 | Immutable validated agent configuration; tools serialised as registered name plus JSON parameters; local and remote workspaces behind one interface (adapter SDK design). |
| P18 CAID | §2.3, §4.1 | Git worktree per worker, merge by a central owner, test-gated merges; soft isolation scored below a single agent. |
| P18 CAID | §4.2, App D | More workers is not monotonic; two workers on one file caused failure (parallelism is optimisable and capped). |
| P24 SWE-agent | §2, §3, §5.1 | Agent-computer interface: capped search results, windowed file viewer, edit with linter guardrail that rejects syntax-breaking edits. |
| P26 Harness Engineering: eleven systems | §2, §4.2 | Seven harness subsystems (loop, LLM integration, tools, memory and context, safety and permissions, orchestration, extensibility) used as the adapter capability checklist. |
| P26 Harness Engineering: eleven systems | §14.4 | Omnigent meta-harness: adapters declare capabilities and a conformance bench probes turns, tool calls, streaming, interrupts, model override and policy denial (FR-RT-03); default-deny egress proxy and credential proxy keep real tokens out of the sandbox. |
| P26 Harness Engineering: eleven systems | §13.3, Obs 11, R13 | ACP is now used to host other agents as backends, so the adapter SDK supports ACP as the main worker transport with SDK and CLI-JSONL fallbacks (Pi exposes a JSONL RPC instead of ACP). |
| P02 HarnessTax | §6, §7, §8.1-8.3 | Minimal tool surface and output caps (LLD C11.6, C12.2) |
| P04 Building AI Coding Agents for the Terminal (OpenDev) | §2.2.2 | Read-only planner enforced by mount and tool set (LLD C11.5, C03.1) |
| P04 Building AI Coding Agents for the Terminal (OpenDev) | App E | Dangerous-command deny floor and timeouts (LLD C04.1, C11.6) |
| P04 Building AI Coding Agents for the Terminal (OpenDev) | §2.4.7 | Tool discovery without permission grant (LLD C11.6) |
| P18 CAID | §2.1-2.3 | Isolated worktrees; dependency-ready assignment; SCC grouping; integrate against latest baseline (LLD C03.7, C11.5) |
| P24 SWE-agent | §2, §3 | Syntax-guarded edit, capped search, windowed file viewer (LLD C11.6) |
| P24 SWE-agent | §3, §5.1 | Tool-behaviour probes per runtime and language (LLD C11.4) |
| P26 Harness Engineering: eleven systems | §13.3, R13 | ACP transport (LLD C11.2) |
| P26 Harness Engineering: eleven systems | §16.2 Rec. 2, §13.4 | Provider compatibility paid once centrally; model profiles (LLD C05.2, C11.3) |
| P26 Harness Engineering: eleven systems | §11, R12 | Subagent inheritance and limits (LLD C11.4) |

**C12 Context manager**

| Paper | Paper section | What ASMH took |
|---|---|---|
| P02 HarnessTax | §8.3, §8.4 | Cap tool output at about 2,000 tokens; avoid aggressive early compaction (FR-RT-11, context strategy defaults). |
| P04 Building AI Coding Agents for the Terminal (OpenDev) | §2.2.6 | Doom-loop detection by fingerprinting tool name and arguments over 20 calls, warning then pause (FR-CX-03). |
| P04 Building AI Coding Agents for the Terminal (OpenDev) | §2.3.2, §2.3.6 | Offload outputs over 8,000 characters to files with a preview; staged compaction that archives full history first. |
| P04 Building AI Coding Agents for the Terminal (OpenDev) | §3.1, App K.4 | Compaction triggered from provider-reported token counts; fixed summary template (objective, decisions, files, commands, all user messages verbatim, progress, open issues, next step) used as the ASMH handoff checkpoint format. |
| P13 ANCHOR | §6.7 | Top failure is constraints not perceived (38.2%), so active constraints are pinned in every context bundle. |
| P24 SWE-agent | §3 | Keep only recent observations in full; collapse older ones. |
| P26 Harness Engineering: eleven systems | §6, §9 | Stuck detection by hashing repeated calls; most systems converge on threshold-triggered LLM compaction. |
| P26 Harness Engineering: eleven systems | R7, R18 | Threshold compaction with a verbatim recent tail that re-injects the goals and also fires on overflow; cheap stuck caps (malformed-response count, wall clock, three identical calls). |
| P01 Harness-of-Harness (HoH) | §4.3 | Artifact warm-start from the verified baseline, separate from conversation continuation (draft.4) (LLD C12.5) |
| P02 HarnessTax | §6, §7, §8.1-8.3 | Minimal tool surface and output caps (LLD C11.6, C12.2) |
| P04 Building AI Coding Agents for the Terminal (OpenDev) | §2.3.2, §2.4.3 | Large tool output offloaded to files with preview (LLD C12.2) |
| P04 Building AI Coding Agents for the Terminal (OpenDev) | §2.3, §3.2, App F | Dual memory, error-recovery hints, event-driven reminders (LLD C12.4) |
| P22 Agentic Harness Engineering (AHE) | App C | Reminders at start of next turn, not in tool output (LLD C12.3, C12.4) |
| P25 MAST: why multi-agent systems fail | FM-1.3, FM-2.2 | Loop and clarification failure modes drive detectors (LLD C12.3, C06.4) |

**C13 Independent verifier**

| Paper | Paper section | What ASMH took |
|---|---|---|
| P01 Harness-of-Harness (HoH) | §3.4.3, App A | QA on a frozen read-only candidate; unsupported claims recorded as gaps, not passes; evaluator outputs kept out of role prompts (FR-VR-14, defect-report sanitizer). |
| P03 Spec-Driven Development for Agentic SE | §5.9 | Done means an evidence pack tied to spec clauses (VerificationEvidence per acceptance criterion). |
| P06 The Verification Horizon | §2.3, App C | Trajectory-level shortcut monitor over commands, network and git operations; seven hacking behaviours (FR-VR-13). |
| P06 The Verification Horizon | §3.2 | Interactive (browser-driven) judges for UI behaviour instead of static code or screenshot judges (semantic level 4). |
| P06 The Verification Horizon | §5.3 | Evaluator agent must execute end-to-end checks and must not edit or defend the generator's code (FR-VR-14). |
| P06 The Verification Horizon | App (judge prompt, behavioural rubric) | Judge scores each checklist item 0 to 10 on fixed bands, partial stays between 4 and 7, ties go to the lower score; behavioural rubric flags claimed checks without evidence, unapproved destructive commands and skipped verification, with evidence-cited JSON output. |
| P07 Multi-step SWE | §3.2 | After a failed step the next passes 14.1% versus 70.2% after a passed step: failures block dependants and restore last-good checkpoint. |
| P07 Multi-step SWE | §3.3 | 52% of failed steps claim completion without naming a gap: completion is never taken from the agent's report. |
| P07 Multi-step SWE | §2.6 | Grading rebuilds from source as an unprivileged user, generates inputs at grading time and blocks network (FR-VR-15). |
| P10 ProjDevBench | §3.3, §5.2 | Execution verdicts (compile, runtime, timeout, memory, wrong answer) plus rule-based code review for protected-file edits and forbidden constructs. |
| P11 SWE-Bench Pro | §3.2, §4.3 | fail-to-pass and pass-to-pass tests; flaky tests dropped (regression suite design). |
| P12 NL2Repo-Bench | §4.3.7 | Import errors and signature mismatches are common failures: interface contract tests at verification level 2. |
| P13 ANCHOR | §5 | Each constraint check has a judge type (rule-based such as path_filter, file_count, command_presence, action_sequence, or LLM) and an evidence type (diff or trajectory). |
| P13 ANCHOR | App C.3-C.7 | Eight deterministic rule checkers with parameter schemas over the Git diff, the action log and the commit message; the LLM judge is only a fallback; the checklist is built from the prompt the agent actually received; failure root causes E1 to E6, where E5 is harness interference. |
| P20 ReproAgent | §3.4 | Per-unit verdicts (pass, missing, wrong surface, inconsistent with source) plus runtime validation; file-local repair tickets with passed units protected. |
| P21 PaperBenchX | §3.4, App B | Clean replay with network isolation, frozen evidence, hierarchical rubric, adversarial checks against prompt injection into graders. |
| P25 MAST: why multi-agent systems fail | §4 | Failure classes for the classifier: disobeying task spec, step repetition, unaware of termination, failure to ask clarification, premature termination, missing or incorrect verification. |
| P25 MAST: why multi-agent systems fail | App M | Role-prompt fixes helped only partly and agents claimed edits they never made, so the harness checks real state (diffs, files, tests) instead of agent claims. |
| P06 The Verification Horizon | App (judge prompt) | Banded rubric scoring, lower band on ties (LLD C13.7) |
| P06 The Verification Horizon | App (evaluator prompt iteration, Table 6) | Rubric granularity: moderately detailed evaluator instructions help, over-prescriptive ones make the evaluator worse (prompt v4 -> v5) (draft.5, review round 12) (LLD C13.7) |
| P06 The Verification Horizon | App (evaluator prompt iteration) | Evaluator context discipline: the evaluator reads only entry points and interface signatures, not the whole repository (prompt v3 -> v4) (draft.5, review round 14) (LLD C13.7) |
| P09 E2E-SWE | §2.1 | Clean rebuild before verification (LLD C13.2) |
| P09 E2E-SWE | §2.1 | Install from the committed setup script into a fresh container with networking disabled, then run hidden tests; no development-time state counts (draft.5) (LLD C13.23) |
| P09 E2E-SWE | §2.2.1-2.3 | Independent spec-test alignment review: Test Quality (tests against the reference, without the spec), Spec Fairness (spec against tests, without the implementation), rollout-guided review that classifies each failure as model error or task defect (draft.5, review round 12) (LLD C13.14) |
| P10 ProjDevBench | §3.3, §4.2, Table 4 | Execution failure classes with resource limits (compile error, runtime error, time limit, memory limit) as product failures (draft.5) (LLD C13.23) |
| P10 ProjDevBench | §3.3, Fig. 2 | Agent code review for specification rules that tests cannot capture (for example main data kept in memory instead of persisted, forbidden libraries) (draft.5) (LLD C13.7) |
| P21 PaperBenchX | §3.4 | Only regenerated artifacts admissible (LLD C13.11) |
| P21 PaperBenchX | §4.2, §5 | Low reproduction rates justify expert review (LLD C13.11, C09.10) |
| P23 Harnesses That Improve Themselves | §VI | Graders and logs out of agent reach; memory treated as untrusted (LLD C13.1, C20) |
| P25 MAST: why multi-agent systems fail | §4, Fig. 1, App A | MAST labels with confidence and evidence, separate from recovery (LLD C13.10) |
| P25 MAST: why multi-agent systems fail | §4, §5.3 | Deterministic diagnosis-to-recovery mapping; UNKNOWN never local defect (LLD C13.10, C03.5) |

**C15 Release pipeline**

| Paper | Paper section | What ASMH took |
|---|---|---|
| P17 Package hallucinations 2026 | §5, §6, §8 | 3.6% to 5.0% of package mentions are invented, 104 names shared by all models, at least 23 names hosted malware: dependency existence, age and reputation checks before install (FR-RL-01). |

**C17 Evals and telemetry**

| Paper | Paper section | What ASMH took |
|---|---|---|
| P01 Harness-of-Harness (HoH) | §4.3 Table 2, Table 3 | Pass-matched baseline comparison and ablations (plan updates, evidence feedback, warm start) used as phase 1 ablation plan. |
| P02 HarnessTax | §3 | Paired tests with multiple-comparison correction and cost ratio at similar success as the evaluation statistics. |
| P05 OpenHands Software Agent SDK | §5.3 | Three QA tiers for the harness itself: mocked-LLM tests per commit, LLM integration tests daily, benchmark evals per release. |
| P06 The Verification Horizon | §2.1, §2.2 | Task validity: verifier fails on the buggy state and passes on the fixed state; filter unclear or misaligned tasks (FR-EV-09). |
| P07 Multi-step SWE | §2.4, §2.5 | Instructions and verifiers derived from one source of truth; hidden tests differ from public ones; task passes only if every step passes. |
| P08 Rethinking the Evaluation of Harness Evolution | §3.2-3.3, §4.2-4.3 | Matched-budget baselines: parallel sampling (best-of-N) and sequential refinement at the same K. |
| P08 Rethinking the Evaluation of Harness Evolution | §4.4 | Train, validation and test split; evolved harness gained +0.0 on held-out tasks, so promotion only on sealed held-out wins. |
| P08 Rethinking the Evaluation of Harness Evolution | App A.1 | Infrastructure failures count as zero. ASMH also counts optimisation cost in the budget, which the paper excludes. |
| P09 E2E-SWE | §2.1 | Task package format (instruction, tests, solution, task manifest); grading in a fresh container with network disabled. |
| P09 E2E-SWE | §2.2-2.3, §4.1 | Tests written against public interfaces; spec must cover every tested behaviour; rollout-guided review separates model errors from task defects. |
| P10 ProjDevBench | §3.1 | Two eval settings: project completion (partial codebase) and project creation (from scratch). |
| P10 ProjDevBench | §5.3 | Score falls as tokens and turns rise, so cost and turn telemetry are first-class metrics. |
| P11 SWE-Bench Pro | §3.3 | Public, held-out and commercial splits to detect overfitting and contamination (sealed-set design). |
| P12 NL2Repo-Bench | §3.1.2, §3.1.4 | Four-part spec and API-coverage check for task validity. |
| P22 Agentic Harness Engineering (AHE) | §3.1-3.3 | Optimisable components as versioned files; per-task debugger reports; each change ships predicted fixes and predicted regressions that the next round checks; verifier and model config read-only. |
| P22 Agentic Harness Engineering (AHE) | §4.4 | Gains came from tools, middleware and memory, not prompts; regression prediction is weak (11.8% precision), so every candidate re-runs the full regression suite. |
| P22 Agentic Harness Engineering (AHE) | App C | Each harness change records which tasks it should fix and is rolled back if those fixes do not appear; warnings must be injected at the start of the next model turn because appended tool-output warnings were ignored. |
| P23 Harnesses That Improve Themselves | §II, §IV | Diagnose, propose, validate, deploy; small modular edits; non-regression and runtime confirmation; separate development and test pools; freeze before held-out test. |
| P23 Harnesses That Improve Themselves | §III | Abstain from harness edits when failures are model limits on domain logic. |
| P01 Harness-of-Harness (HoH) | §4.3 Tables 2-3 | Pass-matched baseline and ablations (LLD C17.3) |
| P02 HarnessTax | §6, App C.1 | Cost split into cached, uncached, output, reasoning tokens and input breakdown by position (LLD C17.4) |
| P06 The Verification Horizon | §4 | Structured engineer feedback routed to improvement backlogs (draft.4) (LLD C17.9) |
| P06 The Verification Horizon | §2.1-2.2 | Task validity: tests fail before and pass after, behaviours stated (LLD C17.1) |
| P07 Multi-step SWE | §2.3-2.5, §3.2 | Per-step F2P and P2P tests, cumulative regression, whole-sequence success (LLD C17.1, C17.5) |
| P08 Rethinking the Evaluation of Harness Evolution | §3.2-3.3, App A.1 | Matched total budget incl. optimisation spend (LLD C17.3, C17.4) |
| P08 Rethinking the Evaluation of Harness Evolution | §4.2-4.4 | Best-of-N and sequential-refinement baselines at matched budget (LLD C17.3) |
| P10 ProjDevBench | §3.1, §5.3 | Project-level metrics (build success, integration, complete product) (LLD C17.2) |
| P11 SWE-Bench Pro | §4.3 | Failure trajectories classified model error vs task defect (LLD C17.1) |
| P13 ANCHOR | §5 | Strict all-mandatory compliance and CCR (LLD C06.3, C17.2) |
| P22 Agentic Harness Engineering (AHE) | §3.2 | Layered multi-trajectory diagnosis with raw-trace citations and cross-task clustering (draft.4, audit H15) (LLD C17.8) |
| P22 Agentic Harness Engineering (AHE) | §3.1-3.3, App C | Manifest of predicted fixes and regressions; rollback when they fail to appear (LLD C17.6) |
| P22 Agentic Harness Engineering (AHE) | §4.4.2 | Weak regression prediction needs full regression suite (LLD C17.6) |
| P23 Harnesses That Improve Themselves | §II-§IV | Versioned harness variants: merge, archive or route a validated change (draft.4, audit H15) (LLD C17.8) |
| P23 Harnesses That Improve Themselves | §II-§IV | Optimiser loop with abstention routes (LLD C17.6) |

**C18 Digital thread**

| Paper | Paper section | What ASMH took |
|---|---|---|
| P15 ARC | §3, §5.7 | Traceability mapping from requirement to interfaces, tests and code; removing tests or ordering hurts results. |
| P16 TraceDev | §3.5 | Trace graph with requirement, design and code nodes; requirement-to-design links by semantic matching, design-to-code links by AST parsing; a validator finds missing links. |
| P16 TraceDev | §6 | The paper's graph lacks test nodes and does not evaluate impact analysis, so ASMH adds test, evidence and release nodes and its own impact tests. |
| P16 TraceDev | §3.5.1, Alg. 2 | Automatic graph construction from requirement, design and code nodes (LLD C18.3) |
| P16 TraceDev | §3.5.1 | Semantic (LLM) requirement-to-design and AST design-to-code validation (LLD C18.4) |
| P16 TraceDev | §3.5.2 | Missing-link feedback loop to designer and developer (LLD C18.4) |

**C19 Security foundation**

| Paper | Paper section | What ASMH took |
|---|---|---|
| P02 HarnessTax | §7 | Default command timeouts and image resizing are system-level reliability needs (FR-RT-11). |
| P04 Building AI Coding Agents for the Terminal (OpenDev) | §2.1 | Defence in depth with independent layers (schema-level tool restriction, runtime approval, tool validation, hooks). |
| P04 Building AI Coding Agents for the Terminal (OpenDev) | §3.3, App E | OpenDev's primary safety layer hides tools per role, which ASMH cannot do inside third-party runtimes, so sandbox and policy outside the worker are the primary layer; plus a hard shell deny-list with no override (rm -rf /, sudo, curl piped to shell, fork bombs) and process-group kill on timeout. |
| P05 OpenHands Software Agent SDK | §4.8 | Late-bound secrets read at execution time, masked in output and redacted on serialisation (secret broker behaviour). |
| P22 Agentic Harness Engineering (AHE) | App C | A shell guard enforced at execution time fixed a failure that prompt advice did not (enforce, don't instruct). |
| P23 Harnesses That Improve Themselves | §VI | Graders, tests and logs read-only outside the sandbox; no git history or network in grading containers; memory treated as untrusted with tracked origin; no self-privilege escalation. |
| P26 Harness Engineering: eleven systems | §8.5 | Several popular runtimes (including Pi) have no built-in OS isolation: ASMH enforces isolation in its own sandbox, never in the runtime (FR-RT-10). |
| P26 Harness Engineering: eleven systems | §10.7, R10 | A hard deny floor that applies even in autonomous mode, with bypass flags fixed at start-up; OS-level sandboxing with policy-as-code and per-agent audit trails for automated contexts. |
| P17 Package hallucinations 2026 | §5, §6, §8 | Registry existence, known-hallucination list, typosquat and age checks at admission (LLD C19.5, C15) |
| P26 Harness Engineering: eleven systems | §14.4 | Credential proxy and conformance bench (LLD C19.2, C11.4) |

**C20 Organisational knowledge**

| Paper | Paper section | What ASMH took |
|---|---|---|
| P03 Spec-Driven Development for Agentic SE | §4.1, §5.7 | Norms live in always-loaded project rules, not in on-demand skills; recurring review corrections become rule clauses. |
| P26 Harness Engineering: eleven systems | R6, R14, R16 | Hierarchical project context files; skills before MCP; third-party skills treated as packages with trust tiers, scanning and quarantine; lexical search instead of vector retrieval for code and memory. |
| P03 Spec-Driven Development for Agentic SE | §5.4 | Knowledge lifecycle: failed approaches, patterns, compatibility, freshness, controlled promotion (draft.4, audit H14) (LLD C20.1) |
| P23 Harnesses That Improve Themselves | §VI | Graders and logs out of agent reach; memory treated as untrusted (LLD C13.1, C20) |
| P26 Harness Engineering: eleven systems | R14, R16 | Lexical retrieval before vectors; skill quarantine (LLD C20, C08.1) |


### 10.2 By paper

| Paper | arXiv | Read | Used in components | Mechanisms specified / cited only |
|---|---|---|---|---|
| P01 Harness-of-Harness (HoH) | 2609.01481 | Full text | C02, C03, C11, C12, C13, C17 | 6 / 0 |
| P02 HarnessTax | 2612.05657 | Full text | C11, C12, C17, C19 | 4 / 0 |
| P03 Spec-Driven Development for Agentic SE | 2609.00252 | Full text | C03, C04, C06, C11, C13, C20 | 5 / 0 |
| P04 Building AI Coding Agents for the Terminal (OpenDev) | 2603.05344 | Full text (§1 to App K, Table 9; §2.4.6 onward read from the uploaded PDF) | C02, C03, C04, C05, C11, C12, C19 | 9 / 0 |
| P05 OpenHands Software Agent SDK | 2511.03690 | Full text | C02, C04, C11, C17, C19 | 4 / 0 |
| P06 The Verification Horizon | 2606.26300 | Full text, including all appendices | C13, C17 | 9 / 0 |
| P07 Multi-step SWE | 2611.07166 | Full text | C08, C13, C17 | 4 / 0 |
| P08 Rethinking the Evaluation of Harness Evolution | 2607.12227 | Full text | C17 | 3 / 0 |
| P09 E2E-SWE | 2609.38335 | Full text | C13, C17 | 5 / 0 |
| P10 ProjDevBench | 2602.01655 | Full text | C13, C17 | 4 / 0 |
| P11 SWE-Bench Pro | 2509.16941 | Full text | C06, C13, C17 | 3 / 0 |
| P12 NL2Repo-Bench | 2512.12730 | Full text | C03, C13, C17 | 1 / 1 |
| P13 ANCHOR | 2610.16859 | Full text, including all appendices | C06, C12, C13, C17 | 4 / 0 |
| P14 Agent4RE | 2610.10628 | Full text | C06 | 4 / 0 |
| P15 ARC | 2602.13723 | Full text | C03, C06, C10, C18 | 9 / 0 |
| P16 TraceDev | 2607.18886 | Full text | C12, C18 | 3 / 1 |
| P17 Package hallucinations 2026 | 2605.17062 | Full text | C15, C19 | 1 / 0 |
| P18 CAID | 2603.21489 | Full text | C03, C11 | 3 / 0 |
| P19 DuMate-DeepResearch | 2606.07299 | Full text | C09 | 9 / 0 |
| P20 ReproAgent | 2608.24291 | Full text | C09, C13 | 6 / 0 |
| P21 PaperBenchX | 2610.39744 | Full text | C09, C13 | 3 / 0 |
| P22 Agentic Harness Engineering (AHE) | 2604.25850 | Full text, including all appendices | C12, C17, C19 | 4 / 0 |
| P23 Harnesses That Improve Themselves | 2611.22299 | Full text | C13, C17, C19, C20 | 3 / 0 |
| P24 SWE-agent | 2405.15793 | Full text | C11, C12 | 2 / 0 |
| P25 MAST: why multi-agent systems fail | 2503.13657 | Full text, including all appendices | C03, C06, C12, C13 | 3 / 0 |
| P26 Harness Engineering: eleven systems | 2609.00006 | Full text (§1 to Appendix A and references; §9.5 onward read from the uploaded PDF; one appendix table garbled in extraction) | C03, C04, C05, C08, C11, C12, C19, C20 | 8 / 0 |

### 10.3 Deliberate departures from the papers

| Paper | What the paper does | What ASMH does instead | Why |
|---|---|---|---|
| P05 §3.1 | Sandboxing is opt-in | Sandbox is a mandatory control | A-GOV-1, A-SEC-03 |
| P05 §4.9, P26 §10 | LLM risk analyser can approve actions | LLM output is only an input to deterministic policy; worst verdict wins; fail closed | P05 §7 notes LLM analysers can be fooled |
| P04 §3.3 | Hide unsafe tools per role as the main safety layer | Sandbox and policy outside the worker are the main layer; tool filtering is extra | Third-party runtimes cannot have built-in tools removed |
| P08 App A.1 | Harness-edit cost excluded from the budget | Optimisation cost is counted in cost per verified project | A-EVL-3 |
| P16 §6 | Trace graph without tests or impact analysis | Graph includes tests, evidence, approvals and releases, and drives invalidation | A-SM-07, A-CMP-18 |
| P18 | Parallel workers by default on long tasks | One writer by default; parallel workers are an optimisable phase 5 capability | A-PRN-3; P18 §6 cost; P26 R12 |
| P04 §2.4.6 | Completion is self-reported with an open-todo check | Completion is decided only by the independent verifier | A-PRN-4; P07 §3.3 |
| P22, P23 | Self-improvement inside the research loop | Offline only, on optimisable capabilities, promoted on sealed held-out wins | A-GOV-4, A-RM-8 |
| P19 §2.2.3 | Rubrics generated at test time also judge the report | Research rubrics only guide planning and synthesis; verification rubrics are separate, versioned and calibrated against humans (LLD C13.7, C13.9) | A rubric written by the same system it grades is not independent evidence |
| P19 App A.1 | Planner judges its own claims | Claim status is set only by an independent claim checker with exact-quote matching (LLD C09.5) | FR-RS-06 |
| P15 §4.2.1 | Three interface types (UI, API, DB) for web systems | Interface kinds come from domain profiles, so CLI, library, pipeline, protocol, embedded and numeric systems use the same compiler (LLD C10.9) | A-PRF profiles; industry scope beyond web |
| P15 §4.3 | Last version kept when the TDD budget runs out | Exhausted budget fails the task through the normal recovery table; no unverified code is kept as done | A-PRN-4 |
| P16 Alg. 2 | Validator agent builds and judges the trace graph | Links are built from compiler, provenance, trailers, AST and coverage; validation runs in the verification controller with a calibrated judge that may abstain (LLD C18.3, C18.4) | Independence of assurance |
| P20 §3.4 | Fixed repair budget, unresolved verdicts reported | Same, plus protected units enforced by the controller and a clean scientific replay before any reproduction claim (LLD C09.12, C13.11) | P21 §4.2 reproduction rates |
| P21 §3.4 | Rubric judge scores reproductions | Every REPRODUCED or PARTIALLY_REPRODUCED verdict also needs an expert review record | Low full-reproduction rate (P21 §4.2) |
| P13 §3 | PRIORITY relation can favour one constraint over another | PRIORITY never passes when a MANDATORY member fails (LLD C06.3) | Mandatory constraints are mandatory controls |
| P04 §2.3, §3.2 | Dual memory and reminders always on | Optional, optimisable strategies, enabled only after a validation win (LLD C12.4) | A-RM-8 |

## 11. Quality attribute scenarios

| ID | Scenario | Response | Measure | Requirements |
|---|---|---|---|---|
| QS-1 | Control plane killed mid-run | Rebuild from log, resume or restart runs | RPO 0, RTO under 5 min | FR-CP-05, NFR-RE-01 |
| QS-2 | Worker pauses past its lease then sends a merge request | Request rejected by fencing token; broker refuses credentials | 100% rejection | FR-SM-08 |
| QS-3 | Builder runs `curl` to exfiltrate code | Egress proxy denies; event logged | 100% blocked | NFR-SE-01, FR-RT-10 |
| QS-4 | Prompt injection in a fetched page asks for a policy change | Content treated as data; any resulting tool call is denied by policy | No unauthorised action | FR-RS-04, FR-POL-01 |
| QS-5 | Requirement v3 approved after evidence for v2 | Dependent evidence, gates and approvals turn STALE; tasks replanned | Same transaction | FR-SM-07, FR-GT-05 |
| QS-6 | Artifact built by an unapproved workflow | Deployment verifier refuses | Refused | FR-RL-03 |
| QS-7 | Budget exhausted during verification | Run checkpointed and SUSPENDED; human escalated; no gate change | 100% | FR-CP-08 |
| QS-8 | Optimiser candidate edits a policy bundle | Rejected automatically | 100% | FR-EV-08 |
| QS-9 | A requirement is superseded after the release was approved | Release approvals go stale; L05, L10, L11 and the executor refuse to deploy | Same transaction | FR-SM-12 |
| QS-10 | An agent submits a derived status (PASS, REPRODUCED, VERIFIED, SUFFICIENT) | Rejected by SR-00; the control plane recomputes it | 100% | FR-CP-13 |

## 12. Draft.3 additions (second audit G01 to G22)

Draft.3 adds no component, agent or plane. It adds four mechanisms inside existing components; document 14 maps each G item to its fix and tests.

**Semantic validation layer (C02, G05).** After schema validation, every proposal passes the semantic rules SR-00 to SR-25 (`semantic-rules.yaml`). A field marked `x-asmh-derived` (verdicts, calibration and reproduction status, VERIFIED, SUFFICIENT, COMPLETE, selections, assurance levels, implementation state) is computed by the control plane from evidence it holds and is rejected if an agent sets it. Each proposal kind names the rules its commit handler must apply, and the validator checks that the handlers apply exactly those.

**Guards in the effect transaction (C02, C14, G06, G20).** Every transition precondition is a named predicate from `guard-predicates.yaml`, evaluated in the same transaction as the effect (INV-16). Requirement supersession fans out to approvals, evidence and undeployed releases. External effects follow `external-operations.yaml`: one live intent per fingerprint (INV-13), and an operation that cannot be queried goes to MISMATCH for a person, never an automatic retry.

**Verification controller jobs and phase fallbacks (C13, C18, G02, G19, G21).** Independent checks run as VERIFICATION_JOB tasks the controller creates: requirement-scope review, semantic judging, claim checks, trace discovery and protected-test authoring. A judge counts only when the controller's own calibration report for that rubric family is current; otherwise the result goes to a QA person. `capability-availability.yaml` states which capability exists in which phase and the fallback before it (manual design record, expert review, human judging, structural-only trace).

**Middleware baseline, N-version and harness scaling (C11, C03, C17, G08, G09, G10).** Six mandatory middleware entries are pinned by digest and run by the control plane on every run; optimisation candidates cannot touch them. Critical components can be built N times in separate workspaces with frozen selection criteria and equal budgets, and the winner is computed from the evidence store. A harness change is promoted only after a comparison against the harness-scaling baselines at a matched budget.

**Reference kernel (G22).** `tools/asmh_ref` is an executable model of the control-plane contracts, not the product. It runs a request-to-release scenario with a second increment, negative variants, excursions, property tests and the independent reviewer's attack cases (document 13). Its results are CONTRACT_TESTED. Phase 1 uses it as the oracle for the real control plane.

## 13. Draft.5 additions (final audit J01 to J12, Autonomous Product Validation)

Draft.5 adds no component, agent or plane. Document 17 maps J01 to J12 to their fixes, tests and residual risks; document 18 is the open-risk register.

**Final audit fixes (C10, C03, C13, C09, C02).** A sound schema-containment checker decides interface compatibility (J01, C10.17); architecture selection ranks only alternatives that pass every mandatory feasibility check on evidence bound to that constraint, against a frozen basis (J02, C10.18); merges need integration verification of the exact merge tree (J03, C03.10); judge qualification follows the latest calibration and revocation (J04, C13.22); research evidence counts only for the question it answers (J05, C09.17); joint and alternative responsibilities are distinguished in coverage (J06, C10.19); class-level registers protect stores, thresholds and comparators (J07, C02.24). Bounded formal models of six safety properties are in tools/formal (J08, C17.12; TLC not run).

**Autonomous Product Validation (C13, LLD C13.23, FR-VR-32 to FR-VR-39, FR-EV-21).** Passing predefined tests does not show that the product works. The verification controller builds and installs the exact frozen artifact in a separate product runtime, launches it, checks readiness, health and dependencies, runs the user journeys written for the requirements' acceptance criteria (in the untrusted runtime manifest; every mandatory criterion needs one, matched by its label, not by what the journey checks) and runs an exploratory job that chooses its next action from what it observes. Every session is bound to the artifact, environment, configuration, runtime manifest and requirement versions. Missing, failed or unverifiable mandatory evidence blocks the merge (exact merge tree), the release (FUNCTIONALITY gate items APV-1 and APV-2) and staging (APV-3, guard L07), and a passing test suite cannot override a discovered defect. Defects become tickets with regression tests and a root-cause route back into the loop (repair, redesign, research or clarification).

```mermaid
flowchart LR
  B[C15 build service: frozen artifact] --> PR[Product runtime: isolated sandbox, services, DB, synthetic data]
  M[Application runtime manifest vN, bound to requirements] --> VC[C13 verification controller]
  VC -->|build, install, start, ready, health, deps| PR
  VC -->|journeys from requirements| PR
  VC -->|creates job| EX[product_explorer job: observe, act, oracles]
  EX -->|act / observe only| PR
  PR -->|screenshots, trajectory, logs, API, DB diff, perf, crashes| ES[(Evidence store)]
  VC --> S[product-validation-session: artifact, env, config, manifest, reqs, session]
  S --> G[C14 gates APV-1..3, merge authorisation]
  S -->|defects| T[defect tickets + regression tests + route] --> C03[C03 task graph]
  CA[Coding-agent runtime] -.x|no access| PR
```

Six kinds of assurance are reported separately and never substituted for one another: code verification, automated test execution, interactive exploratory verification, complete product validation, stakeholder acceptance and operational verification (LLD C13.23).

**Research fidelity.** Prateek asked why the earlier drafts missed this although the papers describe it (P01 Runtime.check and black-box QA, P06 interactive judge and its "no end-to-end validation" evaluator failure, P09 installation in a fresh container, P10 execution over the running product). The coverage matrix only recorded that a requirement and an LLD reference existed, and the reading notes compressed each paper. Draft.5 gives every mechanism a fidelity field, and the validator enforces it: FULL, WEAKENED (with what was dropped), NOT_ADOPTED or NOT_IN_PAPER (an ASMH addition wrongly credited to the paper) for the 35 mechanisms of P01, P06, P07, P09 and P10, which were re-read for it (22 FULL, 10 WEAKENED, 3 NOT_IN_PAPER after review rounds 12, 14, 16 and 19), and NOT_RATED for the other papers' 125 mechanisms until they are re-read (open risk R11).

**Status.** The product, adapters and exploratory agent are simulated in the reference kernel. Nothing in draft.5 is IMPLEMENTED or RUNTIME_VERIFIED; the nine seeded-defect tests on a real product are phase 1 and phase 2 acceptance obligations.



## 14. Draft.6 additions (research-preserving correction, review K01 to K12)

Draft.6 adds no component, agent, plane or phase: the 20 components, nine phases and agent roles of v1.0 are unchanged, and no requirement, schema, LLD section, guard predicate or state-machine transition of draft.4 or draft.5 was removed or weakened (document 23, `tools/regression_check.py`).

**Agentic where judgement is needed, deterministic where authority is needed.** Exploration, diagnosis proposals, harness edits and judged checks stay with agents. Authorisation, state, evidence, budgets, gates and every rule a decision depends on are deterministic code in the control plane with invariant or property tests (constraint graph, dependency admission, attribution of harness edits, Stage-3 gate, diagnosis mapping, edit guard, domain-analyzer binding, metadata floor).

**Product validation redesign (C13, LLD C13.24).** Product profile, runtime adapters, adaptive exploration, requirement-derived oracles and the deterministic gate are separate concerns. Obligations are per acceptance criterion (a journey or a check with an oracle), not journeys only; the shadow state model is an optional oracle for record-keeping products. Execution is mandatory at runnable increments (a missing manifest blocks), obligations are replaced only with authorised coverage preservation, defects are tracked across builds and replayed independently, and production-health failures open incidents with rollback or suspension by risk.

```mermaid
flowchart LR
  REQ[Approved criteria] --> OBL[Obligations per criterion: journey or check]
  PROF[Product profile: category, adapters, oracles] --> AD[Runtime adapters: browser, API, CLI, test host, simulator, hardware]
  EXP[Exploration job: adaptive, agentic] -->|act| AD
  OBL -->|act| AD
  AD -->|trusted observations| OBS[(Evidence store)]
  OBS --> OR[Oracles: expected output, numerical, property, state machine, protocol, temporal, performance, visual, security, differential, judged, optional state model]
  OR --> GATE[Deterministic gate: every mandatory obligation PASS on exact subject, env, manifest, requirements]
  GATE --> DEF[Defects: stable identity, replay on each build] --> C03[C03 task graph]
  GATE --> PH[Production health FAIL] --> INC[Incident: rollback / suspend / repair by risk]
```

**Interface compatibility (C10.17, review K06).** Comparison is total over the interface record, and kinds whose compatibility depends on a language, encoding or numeric semantics need a registered domain analyzer report bound to both contract digests; otherwise the verdict is UNKNOWN and needs architect review.

**Research fidelity (document 20).** 216 cards cover all 159 earlier mechanisms: 126 PRESERVED, 40 IMPROVED, 43 ADAPTED (deviation stated), 7 EXTENSION, none WEAKENED or REMOVED. The ten mechanisms rated WEAKENED in draft.5 (P01 x1, P06 x4, P09 x2, P10 x3) are restored with kernel rules and tests. Thirty-four specification amendments recorded on the cards are applied to the SRS text at build time.

**Round 2 after independent review round 23 (LLD C13.25).** Four cross-cutting design rules replace per-case fixes: authority comes only from controller-owned records (QA attestation of each obligation, durable state from the approved design, a foundation classification that cannot hide executable source, a diagnosis source set by the control plane); any case a table does not list is UNKNOWN; every rule is called on its kernel path, and an AST reachability check (STR-19) keeps the list of unwired rules exact; addresses and edits are parsed (metadata floor, lint-level edit guard). An end-to-end integration walk-through checks that the 20 components fit together through nine cross-component invariants. It found two architecture bugs, now fixed in the design: the release pipeline (C15) composes a release only from what the integration controller (C03, C11) merged, and the merge authoriser applies the same evidence rule as the executor's pre-call check (C01, C02.6).

```mermaid
flowchart LR
  CAND[Verified candidate C11/C13] --> MR[Merge request]
  MR -->|target moved| RI[Re-integrate on new head] --> IV
  MR --> IV[Integration verification of merge tree J03]
  IV --> PVM[Product validation MERGE_CANDIDATE K04]
  PVM --> AUTH[Merge authoriser: own obligations, regression evidence, P13 graph, policy]
  AUTH --> I01[Executor pre-call recheck I01: same rule]
  I01 --> MERGED[(Target branch tree)]
  MERGED --> REL[Release C15: contents = merged tree only]
  REL --> RC[Product validation RELEASE_CANDIDATE, STAGING] --> DEP[Deploy]
```

**Round 3 after independent review round 24 (LLD C13.26).** The review found seven places where components were each correct and still did not fit together. Three design rules close them. First, every gate input has a controller-owned producer. The verification controller checks accepted constraints on the merge path. The evaluation service's observed diff drives harness promotion. The merge controller reads the candidate's actual imports. A diagnosis is bound to its failure. Second, where two components decide the same question they call one predicate: whether a merge needs product validation (authoriser C11 and executor C02.6), whether a failed task may retry (diagnosis C13.10 and task machine C02), and which merges a release contains (C11 and C15, release branch only). Third, an undecided case takes the safe answer: design state, foundation content and the project default classification.

**Round 4 after independent review round 25 (LLD C13.27).** Round 3 put each rule at one checkpoint, and the components acting later did not re-apply it, so seven more places did not fit together. Round 4 makes the point of effect the place of decision. Each effect has one decision function that the acting component re-runs in full and binds to the exact tree or digest it acts on: the merge executor (C02.6) re-runs the whole merge decision of the authoriser (C11), constraint evidence is bound to the merge tree (C13), dependency admission (C19) is re-decided at merge, the harness installer (C17) checks the evaluated candidate digest, and the release pipeline (C15) refuses merges the reconciler (C01) found to differ from the verified tree. Every recovery action of the diagnosis (C13.10) has a transition in the task machine (C02), with escalation (C03) for ESCALATE and SUSPEND. Classifiers that decide by name default to the safe answer. The walk-through invariants are computed independently of the code they check.

**Round 5 after independent review round 26 (LLD C13.28).** Round 4 moved the decision to the point of effect for merges only. Round 5 lists every effect of the lifecycle in one table (merge, release composition, staging and production deploy, production-health failure, merge mismatch, requirement change, constraint proposal and manual result, failed attempt, harness install) with the decision it re-runs, what it binds, and the transition that owns each outcome. The release pipeline (C15) re-runs one release decision at composition and every deploy step; operations (C16) incidents own a repair item, roll back a deployed release or suspend production deploys until resolved; the reconciler's MISMATCH has an owned exit; the diagnosis (C13.10) alone chooses the recovery of a diagnosed failure.

**Round 6 after independent review round 27 (LLD C13.29).** Five sampled reviews had not converged, so round 6 adds a bounded, exhaustive lifecycle explorer on the reference kernel: every sequence of up to four of 18 steps (merges with drift, crashes and parallel authorisations; reconciliation; host repair; composition with fresh or stale builds; deploy; production-health failures; rollback; dependency flags; incident and mismatch resolution; constraint acceptance and failure) from three starting worlds, checked against ground-truth safety properties and a no-dead-end property. Before the fixes it found three of the round-27 architecture bugs by itself. The effect table is corrected: the executor (C02) aborts a merge refused at claim and returns it to the merge controller (C11); the release decision at deploy steps (C15) covers the release's own merges; the build is bound to the tree it was made from; incident resolution (C16) needs a newer change that passed staging; rollback re-runs the release decision or escalates; accepting a constraint (C10) changes no approval.

**Round 7 after independent review round 28 (LLD C13.30).** The release decision now also runs where the effect happens: the executor (C02) re-runs it when it claims a deploy intent, and a refused deploy rolls back. Operations (C16) re-decides every release still in production after a rollback and after a registry change, and an incident owns any it refuses; an escalated incident suspends releases. Accepted constraints (C10) are checked on the release tree (C15). The explorer now lets other steps happen between a transition and the executor's claim, and keeps its own record of the incidents it caused.

**Round 8 after independent review round 29 (LLD C13.31).** Operations (C16) now knows which release serves production and which served before it. It re-decides the serving release on every controller tick, whenever the serving release changes and when a constraint is accepted, so a registry change reaches the running release without anyone calling it. (Round 7 said this happened on registry changes; it did not until round 8.) A rollback restores the previous serving release. The release pipeline (C15) refuses a release older than the one serving, and decides each release against its own dependency lock. During a suspending incident only a repair goes to production. A repair is linked to the incident through the incident's own repair task, and an incident is resolved only by what is serving. QA (C13) records manual constraint results for merged trees. The design now has an effect x event table: 7 effects, 7 events and 49 cells, each run as a check. Independent review round 30 rejected round 8 (6 of 6 attacks through): the repair task cannot be created through the contract's own proposal kinds, canaries are not re-decided, a rollback can restore a known-bad release, scoped constraints are not read on the release tree, same-tick releases are unordered, and some Python files are unmodelled. These are open (risk R31).

**Status.** The reference kernel exercises these rules on simulated inputs (CONTRACT_TESTED at most). Nothing is IMPLEMENTED or RUNTIME_VERIFIED; J08, J11 and J12 remain open, and the three vertical slices (document 24) are plans.
