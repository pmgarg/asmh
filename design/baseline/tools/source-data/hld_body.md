---
title: "ASMH v1.0 High-Level Design (HLD)"
doc_id: ASMH-HLD
version: 1.0.0-draft.2
baseline: ASMH v1.0 master document (frozen 7 December 2026)
status: Draft for review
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

{{COMPONENT_TABLE}}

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

{{TRUST_ZONES_TABLE}}

Execution profiles (each microVM or service runs exactly one):

{{PROFILES_TABLE}}

Boundaries:

{{BOUNDARIES_TABLE}}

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

{{ATTRIBUTION_BY_COMPONENT}}

### 10.2 By paper

{{ATTRIBUTION_BY_PAPER}}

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
