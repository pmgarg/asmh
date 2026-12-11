---
title: "ASMH v1.0 baseline anchors"
doc_id: ASMH-ANCHORS
version: 1.0.0-draft.6
date: 2026-12-10
owner: Platform owner (Prateek)
status: Draft for review (draft.6; release gates not yet passed)
---

# ASMH v1.0 baseline anchors

Each row is one traceable statement of the frozen ASMH v1.0 master document, numbered so that every SRS requirement can point to the exact v1.0 text it implements. Anchors marked C1 to C4 are the final freeze clarifications. A-LLD anchors are the implementation details that the v1.0 approval review asked the LLD to record. The anchors paraphrase v1.0; where wording differs, the v1.0 document wins.

| Anchor | v1.0 section | Statement | Covered by |
|---|---|---|---|
| A-DEC-01 | Decisions | Overall shape: deterministic control plane over reused coding agents, not a team of role-playing agents. | FR-CP-01 |
| A-DEC-02 | Decisions | Worker harness is lean (Pi, Codex, Claude Code or OpenHands) through adapters. | FR-RT-01, FR-RT-12, NFR-PF-02, NFR-PT-01 |
| A-DEC-03 | Decisions | One writer by default; isolated parallel workers only for independent modules. | FR-TG-03, FR-TG-04 |
| A-DEC-04 | Decisions | An independent verifier with protected tests, itself checked, decides done. | FR-VR-01, FR-VR-06, FR-VR-13, FR-VR-14 |
| A-DEC-05 | Decisions | Every feature re-runs affected tests; failures block dependent work; last-good checkpoint. | FR-CP-04, FR-TG-05, FR-VR-07, FR-VR-09 |
| A-DEC-06 | Decisions | Humans approve spec and priorities, risky decisions and releases. | FR-TG-07, FR-POL-05, FR-RQ-03, FR-RQ-06, FR-RQ-08, FR-RQ-10 |
| A-DEC-07 | Decisions | Existing code is first-class: repository understanding, impact analysis, PR workflow. | FR-RU-01, FR-RU-02, FR-DT-08, FR-IN-01 |
| A-DEC-08 | Decisions | Explicit priorities and machine-checked constraints. | FR-RQ-02, FR-RQ-04 |
| A-DEC-09 | Decisions | Research always available at depth 0 to 3 chosen by risk; output is an ADR. | FR-RS-01, FR-RS-17, FR-EV-19 |
| A-DEC-10 | Decisions | Generic core; optional plug-in profiles per product type. | FR-AD-01 |
| A-DEC-11 | Decisions | Security: policy-as-code before actions, microVM sandbox, brokered secrets, validated memory. | NFR-SE-01 |
| A-DEC-12 | Decisions | Supply chain: approved registry, pinned hashes, SBOM, signed provenance, deploy by digest. | FR-RL-01, FR-RL-03 |
| A-DEC-13 | Decisions | Self-improvement offline only, promoted on held-out wins against best-of-N. | FR-EV-08 |
| A-DEC-14 | Decisions | Success metric: cost per verified project plus DORA metrics and human review time. | FR-DT-02, FR-EV-04 |
| A-PRN-1 | Design principles | Code owns the state; models make proposals. The control plane validates and commits them. | FR-CP-01, FR-CP-13, FR-SM-03, FR-SM-15, FR-SM-16, FR-TG-12, FR-TG-15, FR-RQ-11, FR-AC-08, FR-AC-13, FR-VR-37 |
| A-PRN-2 | Design principles | Lean workers, rich project layer: project capabilities are skills, services or deterministic functions, not always-on agents. | FR-RT-01, FR-RT-11, FR-RT-12, FR-RT-13, NFR-PF-02 |
| A-PRN-3 | Design principles | One writer by default; parallel writers only with isolated workspaces, stable interfaces and own tests. | FR-TG-03, FR-TG-04, FR-TG-11 |
| A-PRN-4 | Design principles | Nobody grades their own work. | FR-TG-11, FR-RS-06, FR-RS-17, FR-AC-06, FR-VR-01, FR-VR-14, FR-VR-17, FR-VR-19, FR-VR-22, FR-VR-24, FR-VR-31, FR-VR-38 |
| A-PRN-5 | Design principles | Policy before action, evidence after; every result leaves versioned evidence. | FR-POL-01, FR-VR-10, FR-DT-08 |
| A-PRN-6 | Design principles | Research depth, verification depth and human gates scale with novelty, risk and project type. | FR-AC-07, FR-AD-02 |
| A-PRN-7 | Design principles | Humans where mistakes are expensive: spec, priorities, risky architecture, release, anything irreversible. | FR-SM-14, FR-TG-07, FR-TG-10, FR-POL-05, FR-RQ-03, FR-RQ-06, FR-IN-03 |
| A-PRN-8 | Design principles | Every optimisable component earns its place against a plain agent and best-of-N at equal budget, re-checked when models change. | FR-MR-03, FR-EV-01, FR-EV-07, FR-EV-15 |
| A-GOV-1 | Mandatory governance controls | Eight mandatory controls are always on and never disabled, weakened, skipped or traded for benchmark score: isolation, scoped identities and brokered secrets, policy checks, required approvals, audit log and digital thread, mandatory gates and protected tests, privacy and provider policies, supply-chain and provenance checks. | FR-SM-16, FR-POL-09, FR-POL-11, FR-POL-12, FR-GT-03, FR-AD-01, FR-AD-06, NFR-SE-02, NFR-AU-01 |
| A-GOV-2 | Mandatory governance controls | Optimisable capabilities (model, runtime, routing, context strategy, research depth, parallelism, prompts/tools/skills, extra profile checks, retries, scheduling) may be tuned, switched, swapped or removed by evidence. | FR-CX-04, FR-AD-04, FR-EV-10, FR-EV-14 |
| A-GOV-3 | Mandatory governance controls | Budget exhaustion checkpoints, suspends and escalates; never completes by skipping a control or gate. | FR-CP-08, FR-POL-13 |
| A-GOV-4 | Mandatory governance controls | Harness optimisation may change only optimisable capabilities; a candidate touching a mandatory control is rejected automatically. | FR-RT-16, FR-EV-08, FR-EV-10 |
| A-GOV-5 | Build roadmap (clarification C1) | Mandatory controls are never optional: they must pass their security and correctness tests. Only optimisable capabilities may be removed for failing to improve economic or functional performance, and comparisons apply equivalent mandatory controls to every configuration. | FR-AD-06, FR-EV-01, FR-EV-07, FR-EV-14 |
| A-CMP-00 | Components | Planes are responsibilities, not agents or microservices; v1 runs with one model, three roles (planner, builder, verifier) and deterministic tools. | FR-TG-01, FR-TG-06 |
| A-CMP-01 | Components | Integrations: issue tracker, Git and pull requests, branch protection, code owners, existing CI. | FR-IN-01, FR-IN-02, FR-IN-03 |
| A-CMP-02 | Components | Durable workflow engine: checkpoints, restarts, idempotent steps, budgets, cancellation; append-only event log separate from harness and sandbox. | FR-CP-02, FR-CP-03, FR-CP-04, FR-CP-05, FR-CP-07, FR-CP-09, FR-CP-12 |
| A-CMP-03 | Components | Task graph and scheduler: dependencies, blocked work, replanning when a decision is invalidated. | FR-CP-12, FR-SM-07, FR-TG-01, FR-TG-02, FR-TG-06, FR-TG-07, FR-TG-08, FR-TG-10, FR-TG-14 |
| A-CMP-04 | Components | Policy engine: policy-as-code on tool calls, network, dependencies, merges, deploys, spend; allow, deny or ask a human. | FR-POL-01, FR-POL-02, FR-POL-05, FR-POL-08, NFR-PF-01 |
| A-CMP-05 | Components | Model router: picks model by task, escalates on repeated failure, pins model versions. | FR-MR-01, FR-MR-02, FR-MR-04, FR-MR-05 |
| A-CMP-06 | Components | Requirements: clarifying questions, user stories, testable acceptance criteria, priorities and constraints, human sign-off. | FR-TG-07, FR-RQ-01, FR-RQ-02, FR-RQ-04, FR-RQ-06, FR-RQ-07, FR-RQ-08, FR-RQ-09, FR-RQ-11, FR-RQ-13 |
| A-CMP-07 | Components | Product discovery: drafts users, journeys, MVP scope and success metrics for a human product owner to decide. | FR-RQ-05, FR-RQ-10, FR-RQ-14 |
| A-CMP-08 | Components | Repository understanding: code search, symbol graph, build and test discovery, change-impact analysis. | FR-RU-01, FR-RU-02 |
| A-CMP-09 | Components | Risk-based research: depth 0-3 by novelty and risk; output ADR backed by evidence and spikes. | FR-RS-01, FR-RS-03, FR-RS-05, FR-RS-06, FR-RS-07, FR-RS-08, FR-RS-09, FR-RS-10, FR-RS-11, FR-RS-12, FR-RS-16 |
| A-CMP-10 | Components | Architecture and contracts: HLD, LLD, API contracts, ADRs turned into executable checks. | FR-AC-01, FR-AC-02, FR-AC-04, FR-AC-05, FR-AC-06, FR-AC-08, FR-AC-09, FR-AC-12, FR-AC-13, FR-AC-14 |
| A-CMP-11 | Components | Coding workers through adapters; one writer by default; isolated parallel workers when justified. | FR-TG-04, FR-TG-09, FR-RT-01, NFR-PT-01 |
| A-CMP-12 | Components | Context manager: continue, compact or reset by model and task; large outputs offloaded to files. | FR-RT-11, FR-CX-01, FR-CX-02, FR-CX-03, FR-CX-04, FR-CX-05 |
| A-CMP-13 | Components | Independent verifier: five verification levels, protected tests, regression gate, failure classification. | FR-VR-01, FR-VR-05, FR-VR-08, FR-VR-14, FR-VR-21 |
| A-CMP-14 | Components | Release gate: ten-gate Definition of Done computed from evidence, never asserted by an agent. | FR-CP-13, FR-VR-23, FR-GT-01, FR-GT-06 |
| A-CMP-15 | Components | Release pipeline: signed artifacts, SBOM, provenance, deploy by digest, canary, rollback, safe data migrations. | FR-RL-02, FR-RL-04, FR-RL-06, FR-RL-07 |
| A-CMP-16 | Components | Operations loop: monitoring and incidents become bounded repair tasks under policy. | FR-OP-01, FR-OP-03, FR-OP-06, FR-OP-07, FR-OP-08 |
| A-CMP-17 | Components | Evals and telemetry: traces, cost per verified project, baselines, offline tuning on held-out projects. | FR-RT-09, FR-VR-30, FR-EV-11, NFR-OB-01 |
| A-CMP-18 | Components | Digital thread: versioned links from business need to deployment, for impact analysis and audit. | FR-TG-01, FR-AC-04, FR-AC-05, FR-DT-01, FR-DT-02, FR-DT-03, FR-DT-04, FR-DT-05, FR-DT-06, FR-DT-07 |
| A-CMP-19 | Components | Security foundation: sandbox, scoped short-lived identity, secret broker, approved tool registry, model gateway, tenant isolation. | NFR-SE-01, NFR-SE-02, NFR-SE-03, NFR-SE-04 |
| A-CMP-20 | Components | Organisational knowledge: approved stack, templates, standards, past ADRs, validated lessons, ideally from an existing catalog. | FR-KN-02, FR-KN-03 |
| A-ARC-1 | Agent runtime contract | Capability negotiation: adapter declares tools, sandbox type, network controls, policy hooks, resume support, telemetry format, model options; checked against task policies. | FR-RT-01, FR-RT-02, FR-RT-03, FR-RT-13, FR-RT-16 |
| A-ARC-2 | Agent runtime contract | Runtime rejection: a runtime that cannot enforce every required policy is rejected for that task; never run with weaker controls. | FR-TG-02, FR-RT-02, FR-RT-15, FR-RT-16, FR-AC-10 |
| A-ARC-3 | Agent runtime contract | Start takes task ID, idempotency key, execution lease, context bundle, scoped credentials handle, tool allowlist, policy version and budget. | FR-SM-09, FR-RT-04, FR-RT-14, FR-AC-11, FR-CX-01 |
| A-ARC-4 | Agent runtime contract | Resume continues from last checkpoint and event-log position, or reports resume impossible. | FR-CP-04, FR-SM-11, FR-RT-05 |
| A-ARC-5 | Agent runtime contract | Cancel stops the run, releases the lease, terminates sandbox processes and reports partial results within a timeout. | FR-SM-05, FR-RT-06, FR-MR-04 |
| A-ARC-6 | Agent runtime contract | Result collection returns status, changed files or commit, artifacts with digests, local tests run, structured proposals and final message. | FR-RT-07, FR-RT-14 |
| A-ARC-7 | Agent runtime contract | Telemetry streams OpenTelemetry events: model calls, tool calls, policy decisions, tokens, cost, timing, errors. | FR-RT-09, NFR-OB-01 |
| A-ARC-8 | Agent runtime contract | All outputs validated against JSON schemas; malformed output is rejected, never silently repaired. | FR-RT-08 |
| A-ARC-9 | Agent runtime contract | The adapter never holds authoritative state and never commits directly; it returns proposals. | FR-CP-01 |
| A-DM-01 | Core data model | Versioned entities are the authoritative project state; agents propose, the control plane commits. | FR-CP-01, FR-CP-13, FR-DT-01, NFR-MT-01 |
| A-DM-02 | Core data model | Entities: OrganizationPolicy, Project, Requirement, Constraint, ResearchEvidence, ArchitectureDecision, Component, Task, ExecutionRun, Artifact, VerificationEvidence, Approval (with waivers), Release and Deployment, Incident. | FR-GT-05, FR-DT-01 |
| A-DM-03 | Core data model | A gate result is invalidated automatically when its requirement, code, policy or test suite changes. | FR-SM-07, FR-DT-06 |
| A-DM-04 | Core data model | Start with SQLite, Git and an append-only event log; move to PostgreSQL and Temporal for many projects. | FR-CP-10 |
| A-SM-01 | State machine | Every Task and ExecutionRun follows a formal state machine held by the control plane; agents cannot change states. | FR-CP-12, FR-SM-01, FR-SM-02, FR-SM-03, FR-SM-10 |
| A-SM-02 | State machine | Twelve task states: PENDING, BLOCKED, READY, LEASED, RUNNING, SUSPENDED, VERIFYING, SUCCEEDED, FAILED_RETRYABLE, FAILED_TERMINAL, CANCELLED, INVALIDATED. | FR-CP-08, FR-SM-01 |
| A-SM-03 | State machine | Only defined transitions are allowed; each is written to the append-only event log before it takes effect. | FR-CP-02, FR-SM-01, FR-SM-10, FR-SM-12, FR-SM-13 |
| A-SM-04 | State machine | Retries only from FAILED_RETRYABLE with backoff and per-task limit; failure class decides retry, repair, replan or escalate. | FR-SM-04 |
| A-SM-05 | State machine | Cancellation moves a task to CANCELLED through runtime cancel; dependants become BLOCKED. | FR-CP-15, FR-SM-05, FR-RS-11 |
| A-SM-06 | State machine | FAILED_TERMINAL after retry limits, policy denial or unrecoverable error; escalates to a human and blocks dependants. | FR-SM-06 |
| A-SM-07 | State machine | Invalidation: change to a requirement, decision, code, policy or test suite invalidates dependent tasks and evidence, which are replanned. | FR-SM-07 |
| A-SM-08 | State machine | Execution leases are time-limited; an expired lease returns the task to READY and its results are rejected. | FR-SM-08, FR-SM-11, FR-SM-12, NFR-RE-02 |
| A-SM-09 | State machine | Every start carries an idempotency key; duplicate starts or results are detected and ignored; every step is safe to repeat. | FR-CP-09, FR-CP-11, FR-CP-14, FR-SM-09, FR-RT-14 |
| A-SM-10 | State machine | Crash recovery rebuilds state from event log and checkpoints; running tasks resume or restart cleanly. | FR-CP-05, FR-CP-14, FR-SM-10, FR-SM-11, NFR-RE-01 |
| A-SM-11 | State machine | External side effects are recorded as intents before and confirmed after; mismatches are reconciled against real external state before work continues. | FR-CP-06, FR-CP-11, FR-CP-14, FR-TG-02 |
| A-ADP-1 | Adaptive workflow | Same core loop for every project; extra checks chosen by deterministic rules from profile, risk class and budget, with an LLM only for judgment calls. | FR-POL-11, FR-RS-01, FR-AD-02 |
| A-ADP-2 | Adaptive workflow | Research levels 0-3 with defined triggers and outputs; level 1 in phase 2, levels 2-3 in phase 5; level 3 needs expert review. | FR-SM-14, FR-RS-01, FR-RS-02, FR-RS-03, FR-RS-05, FR-RS-07, FR-RS-08, FR-RS-09, FR-VR-20 |
| A-ADP-3 | Adaptive workflow | Project profiles are optional plug-in bundles of extra checks added on top of the core gates; the core contains nothing domain-specific. | FR-AC-07, FR-AD-01 |
| A-ADP-4 | Adaptive workflow | Recovery by failure type: syntax to local repair, misunderstood requirement to spec, incompatible library to technology decision, architectural limit to design, regression to last good checkpoint, repeated failure to model/strategy switch or human. | FR-SM-04, FR-TG-08, FR-MR-02, FR-CX-03, FR-VR-08, FR-VR-09, FR-VR-21 |
| A-VER-01 | Assurance | Builder sees development tests; protected acceptance suite, unreadable and unchangeable by the builder, decides completion; affected tests re-run per feature and failures block dependants. | FR-TG-05, FR-TG-13, FR-RS-12, FR-VR-02, FR-VR-07, FR-VR-12, FR-VR-13, FR-VR-15, FR-VR-16, FR-VR-22, FR-VR-33, FR-VR-38 |
| A-VER-02 | Assurance (clarification C3) | Three separately stored tiers: development, protected acceptance, sealed held-out. Sanitized defect reports from tier 2 may reach the builder for repair without test contents or expected answers; tier 3 gives no task-level feedback. | FR-RS-13, FR-RS-14, FR-RS-15, FR-VR-02, FR-VR-03, FR-VR-04, FR-VR-16, FR-VR-34, FR-VR-39 |
| A-VER-03 | Assurance (clarification C3) | No evaluation leakage: best-of-N selection uses only harness-visible feedback; optimisation uses training and validation sets for iteration and fresh sealed sets for final held-out evaluation. | FR-TG-11, FR-RQ-12, FR-VR-03, FR-EV-02, FR-EV-05 |
| A-VER-04 | Assurance | Access to tiers 2 and 3 is logged and audited. | FR-VR-04, FR-VR-29, NFR-AU-01 |
| A-VER-05 | Assurance | Five verification levels: deterministic, contract, adversarial (incl. mutation testing), semantic (incl. human review of acceptance tests for critical requirements), release. | FR-AC-12, FR-AC-14, FR-VR-05, FR-VR-06, FR-VR-17, FR-VR-18, FR-VR-19, FR-VR-20, FR-VR-23, FR-VR-24, FR-VR-25, FR-VR-26, FR-VR-31, FR-VR-32, FR-VR-33, FR-VR-34, FR-VR-36, FR-RL-06, FR-EV-21 |
| A-VER-06 | Assurance | Non-functional targets set before coding per ISO/IEC 25010, each with a check. | FR-AC-03, FR-AC-09 |
| A-VER-07 | Assurance | Ten Definition of Done gates: requirements, architecture, functionality, regression, quality, security, supply chain, data, compliance, operations. | FR-AC-02, FR-VR-17, FR-VR-37, FR-GT-01, FR-RL-07, FR-DT-05 |
| A-VER-08 | Assurance | Verification evidence contract fields: requirement ID/version, source commit, artifact digest, test suite digest, environment digest, policy version, verifier identity, result, signature. | FR-POL-04, FR-VR-10, FR-VR-11, FR-VR-23, FR-VR-32, FR-VR-35, FR-DT-03 |
| A-VER-09 | Assurance (clarification C2) | Before deployment, verify artifact signature, SLSA provenance and signed evidence, and explicitly that the authorized builder identity, expected source repository and commit, approved build workflow and exact artifact digest match; anything unverified is refused. | FR-RL-03 |
| A-VER-10 | Assurance | Signing keys live in a separate signing service unreachable from untrusted code, builders and sandboxes. | FR-VR-16, FR-VR-27, FR-VR-39, FR-RL-05, NFR-SE-08 |
| A-VER-11 | Assurance | Seven gate states: PASS, FAIL, PENDING, BLOCKED, STALE, NOT_APPLICABLE, WAIVED. | FR-SM-02, FR-GT-01 |
| A-VER-12 | Assurance | Gate applicability is decided by declared rules from profile, risk class and change type, never by an agent. | FR-GT-02 |
| A-VER-13 | Assurance | Non-waivable: security release blockers, supply-chain and provenance checks, protected acceptance tests for mandatory requirements, required approvals, audit evidence. | FR-VR-37, FR-GT-03 |
| A-VER-14 | Assurance | Waivers record approver, authority, reason, accepted risk, compensating controls, expiry; expired waiver turns the gate to FAIL. | FR-GT-04 |
| A-VER-15 | Assurance | Approvals are bound to exact requirement, artifact and evidence versions and go STALE on change; release only when every applicable gate is PASS or validly WAIVED. | FR-SM-07, FR-SM-12, FR-POL-10, FR-RQ-11, FR-VR-35, FR-VR-36, FR-GT-05, FR-GT-06 |
| A-SEC-01 | Security | Role permission matrix (research, builder, verifier, human owner) enforced by control plane and sandbox, not prompts. | FR-POL-04, FR-POL-06, FR-POL-07, FR-RT-13, FR-RS-04, FR-VR-22, FR-VR-28, NFR-SE-03 |
| A-SEC-02 | Security | Prompt injection: fetched content treated as data; policy checks on every tool call. | FR-POL-01, FR-RS-04 |
| A-SEC-03 | Security | Escape: microVM or VM for untrusted work, egress allowlist, no writes outside workspace. | FR-POL-09, FR-POL-10, FR-RT-10, FR-RS-08, NFR-SE-01 |
| A-SEC-04 | Security | Credential theft: short-lived scoped identities; secrets via broker kept out of the sandbox. | NFR-SE-03 |
| A-SEC-05 | Security | Memory or skill poisoning: agents propose memory, skill and lesson updates; control plane validates and commits. | FR-SM-15, FR-TG-12, FR-TG-15, FR-KN-01 |
| A-SEC-06 | Security | Malicious tools: approved, versioned tool and MCP registry. | NFR-SE-04 |
| A-SEC-07 | Security | Verifier tampering: graders and logs read-only, outside the sandbox. | FR-CP-03, FR-VR-02, FR-VR-12, FR-VR-13, FR-VR-15, FR-VR-22 |
| A-SEC-08 | Security | Confidential code: data classification and a model gateway; private or on-premises models where required. | FR-VR-16, NFR-SE-05, NFR-SE-08, NFR-PR-01, NFR-PR-06 |
| A-SEC-09 | Security | Runaway spend: hard budgets per run and per project. | FR-CP-07 |
| A-SEC-10 | Security | Bad harness updates: signed releases promoted only after held-out evals. | FR-AD-05, FR-EV-08, NFR-SE-06, NFR-SE-09 |
| A-SEC-11 | Security | Control plane is the policy enforcement point and a policy engine the decision point (OPA, Rego, decision logs); OWASP Agent Control Standard allow/deny/modify/ask/defer with audit on both sides. | FR-SM-12, FR-POL-01, FR-POL-02, FR-POL-03, FR-POL-04, FR-POL-08, FR-POL-09, FR-POL-10, NFR-MT-01 |
| A-SEC-12 | Security | Every new dependency: approved registry or proxy, licence and vulnerability check, pinned version with hash, isolated CI build, SBOM, signed provenance; deploy exact artifact by digest. | FR-RL-01, FR-RL-02, FR-RL-04, FR-OP-04 |
| A-SEC-13 | Security | Segregation of duties, named approver per change, requirement-to-digest thread; production and personal data kept out of prompts; data residency checked. | FR-POL-06, FR-DT-02, NFR-SE-05, NFR-SE-07, NFR-PR-05, NFR-PR-06, NFR-AU-01 |
| A-SEC-14 | Security | Model versions pinned and recorded per run; upgrades are controlled changes re-tested on evals; pinning is not determinism, so evals use repeated runs. | FR-MR-01, FR-MR-03, FR-VR-25, FR-EV-03 |
| A-SEC-15 | Security | Information lifecycle per data class: classification, retention, deletion with proof, encryption, telemetry redaction, memory access, backup and recovery, model-provider data handling. | FR-CX-01, FR-OP-02, FR-OP-05, FR-KN-01, NFR-SE-05, NFR-PR-01, NFR-PR-02, NFR-PR-03, NFR-PR-04, NFR-PR-05, NFR-PR-07 |
| A-SEC-16 | Security | Standards matrix is reference-level; clause-level compliance mapping is done in detailed design for the specific product, organisation and environment. | NFR-SE-07 |
| A-EVL-1 | Evaluation | Comparison ladder of ten configurations at same model and total budget, best-of-N using only harness-visible feedback. | FR-EV-01, FR-EV-02, FR-EV-13, FR-EV-15, FR-EV-17, FR-EV-19, FR-EV-20, FR-EV-21 |
| A-EVL-2 | Evaluation | Repeat runs to measure variance. | FR-EV-03, FR-EV-13, FR-EV-15, FR-EV-17, FR-EV-20 |
| A-EVL-3 | Evaluation | Four metric levels: agent, product, delivery (five DORA metrics, review time, interventions), business (cost per verified project, escaped defects, maintenance). | FR-VR-18, FR-VR-19, FR-VR-31, FR-EV-04, FR-EV-11, FR-EV-12, FR-EV-16 |
| A-EVL-4 | Evaluation | Eval projects mix public benchmarks with own lifecycle scenarios including greenfield SaaS, large brownfield change, legacy migration, multi-release changing requirements, incident, malicious document or repository. | FR-EV-06, FR-EV-09, FR-EV-12, FR-EV-18 |
| A-RM-0 | Build roadmap | Phase 0: schemas, trust boundaries, profiles, 10-20 eval projects (half brownfield), sealed held-out set, baselines 1-3; exit: baselines measured with variance. | FR-SM-13, FR-EV-05, FR-EV-06, FR-EV-09, FR-EV-12 |
| A-RM-1 | Build roadmap | Phase 1: durable loop, state machine, runtime contract, spec sign-off, single writer, independent verifier, three tiers, regression gate, checkpoints, sandbox, suspending budgets, role permissions, policy checks, basic isolation, scoped identities, memory isolation, privacy, provider policies, private model execution where required, lifecycle basics; exit: beats best-of-N at equal cost on held-out projects with every mandatory control active. | FR-SM-14, FR-RQ-03, FR-KN-01, FR-EV-07, NFR-SE-01, NFR-SE-02, NFR-SE-05 |
| A-RM-2 | Build roadmap | Phase 2: repository understanding, change impact, level 1 research, architecture rules, contract tests, priorities, traceability; exit: fewer architecture and constraint violations on brownfield tasks. | FR-RQ-02, FR-RQ-04, FR-RQ-09, FR-RU-01, FR-RS-02, FR-AC-05, FR-DT-02, FR-DT-04 |
| A-RM-3 | Build roadmap | Phase 3: pull requests, issue tracker, code owners, CI, organisational knowledge and templates; exit: human review time per accepted change goes down. | FR-IN-01, FR-IN-02, FR-KN-02 |
| A-RM-4 | Build roadmap | Phase 4: supply-chain policy, SBOM, signed provenance and evidence, all release gates and states, staging, canary, rollback, data-migration checks; exit: every release traceable, provenance verified before deploy, rollback tested. | FR-RL-02, FR-RL-03, FR-RL-06 |
| A-RM-5 | Build roadmap | Phase 5: research levels 2-3 with ADRs, failure-classified recovery, model routing, isolated parallel workers; exit: higher success or lower cost per verified project than phase 4. | FR-TG-04, FR-TG-09, FR-MR-02, FR-RS-03, FR-RS-05, FR-RS-07 |
| A-RM-6 | Build roadmap | Phase 6: monitoring, incident-to-repair under policy, maintenance, dependency end-of-life, decommissioning; exit: incidents fixed within policy without unsafe production changes. | FR-OP-01, FR-OP-02, FR-OP-03, FR-OP-04, FR-OP-05 |
| A-RM-7 | Build roadmap | Phase 7 (only if offered to many teams): multi-project scheduling, advanced multi-tenancy, quotas, HA, large-scale private model hosting; exit: scale, failover and isolation tests pass. | NFR-MT-02, NFR-MT-03 |
| A-RM-8 | Build roadmap | Phase 8: offline tuning of optimisable capabilities on training projects, promotion only on sealed held-out wins; exit: beats matched-budget sampling on held-out projects. | FR-EV-05, FR-EV-08, FR-EV-13, FR-EV-14 |
| A-RM-9 | Build roadmap | Keep v1 narrow: one runtime, one model provider, one repository host, one deployment target, one or two profiles. | FR-AD-03, NFR-PT-01 |
| A-RM-10 | Build roadmap | Out of scope: always-on deep research, paper-to-code by default, parallel writers on a shared tree, self-modifying harness in production, autonomous production changes without policy and approval, training own model. | FR-OP-01 |
| A-RM-11 | Roadmap summary (clarification C4) | Basic isolation and private execution where policy requires are phase 1 requirements, not enterprise-scale features; only advanced multi-tenancy and large-scale hosting wait for phase 7. | NFR-SE-01, NFR-SE-02, NFR-SE-05 |
| A-LLD-01 | v1.0 approval review | Execution leases use fencing tokens so expired workers cannot perform external actions. | FR-CP-15, FR-SM-08 |
| A-LLD-02 | v1.0 approval review | Cancellation confirms termination or revokes execution authority before work is reallocated. | FR-SM-05, FR-RT-06 |
| A-LLD-03 | v1.0 approval review | Event log: atomic state transitions, event persistence and side-effect reconciliation. | FR-CP-02, FR-CP-06, FR-CP-11 |
| A-LLD-04 | v1.0 approval review | Policy engine fails closed when authorization cannot be established. | FR-POL-03, NFR-PF-01 |
| A-LLD-05 | v1.0 approval review | Runtime capabilities are independently tested, not trusted from declarations alone. | FR-RT-03, FR-RT-15 |
| A-LLD-06 | v1.0 approval review | Agent isolation prevents bypassing policy enforcement through shell commands or subprocesses. | FR-RT-10 |
| A-LLD-07 | v1.0 approval review | Verification evidence defines canonical serialization, signatures and revocation. | FR-VR-10, FR-VR-11 |
| A-LLD-08 | v1.0 approval review | Affected tests run during development; the full applicable suite runs before release. | FR-RU-02, FR-VR-07 |
| A-LLD-09 | v1.0 approval review | Deletion requirements are reconciled with audit retention and legal holds. | NFR-PR-03 |
| A-LLD-10 | v1.0 approval review | Separation of duties between authors, reviewers and release approvers is enforced. | FR-POL-06 |
