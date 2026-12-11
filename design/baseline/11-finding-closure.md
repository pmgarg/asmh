---
title: "Audit finding closure (25 items)"
doc_id: ASMH-CLOSURE
version: 1.0.0-draft.6
date: 2026-12-10
owner: Platform owner (Prateek)
status: Draft for review (draft.6; release gates not yet passed)
---

# Audit finding closure

How draft.2 closes each item of the independent audit's correction register. Each negative test mutates the draft.2 model to reintroduce the defect, and `validate_contracts.py` must detect it; all 157 were detected in the run recorded in `12-validation-report.md`.

Closed: 24. Closed with a recorded deferral: 1. Open: 0.

## Summary

| ID | Priority | Finding | Status | Negative tests |
|---|---|---|---|---|
| F01 | P0 | Project bootstrap and pre-specification task authorization | CLOSED | NT-F01a, NT-F01b, NT-F01c, NT-F01d |
| F02 | P0 | Correct staging and production release state machine | CLOSED | NT-F02a, NT-F02b, NT-F02c, NT-F02d |
| F03 | P0 | Isolate protected tests and trusted signing from untrusted candidate code | CLOSED | NT-F03a, NT-F03b, NT-F03c, NT-F03d, NT-F03e, NT-F03f |
| F04 | P0 | Eliminate duplicate execution ownership and side-effect dispatch | CLOSED | NT-F04a, NT-F04b, NT-F04c, NT-F04d, NT-F04e |
| F05 | P0 | Repair conditional policy and runtime message schemas | CLOSED | NT-F05a, NT-F05b, NT-F05c, NT-F05d, NT-F05e, NT-F05f, NT-F05g, NT-F05h, NT-F05i, NT-F05j, NT-F05k, NT-F05l, NT-K6 |
| F06 | P1 | Complete research DAG, evidence and reflection contracts (DuMate) | CLOSED | NT-F06a, NT-F06b |
| F07 | P1 | ARC-based requirement and interface compilation | CLOSED | NT-F07a, NT-F07b |
| F08 | P1 | Independent traceability graph construction and validation | CLOSED | NT-F08a, NT-F08b |
| F09 | P1 | Paper-to-code and scientific-reproduction contracts | CLOSED | NT-F09a, NT-F09b |
| F10 | P1 | Verifier rubrics, calibration and evidence-grounded decisions | CLOSED | NT-F10a, NT-F10b |
| F11 | P1 | Synchronize task, execution and recovery state machines | CLOSED | NT-F11a, NT-F11b, NT-F11c, NT-F11d |
| F12 | P1 | Minimum dependency security in phase 1 | CLOSED | NT-F12 |
| F13 | P1 | Project-level lifecycle and convergence tracking | CLOSED | NT-F13 |
| F14 | P1 | Requirement elicitation and constraint relation semantics | CLOSED | NT-F14 |
| F15 | P1 | Phase exit criteria and baseline prerequisites | CLOSED | NT-F15a, NT-F15b, NT-MC |
| F16 | P1 | Missing C07 product discovery LLD | CLOSED | NT-F16 |
| F17 | P1 | Conservative repository change-impact analysis | CLOSED | NT-F17 |
| F18 | P2 | Optional dual-memory and contextual recovery strategies | CLOSED | NT-F18 |
| F19 | P2 | Isolated parallel integration protocol | CLOSED | NT-F19 |
| F20 | P2 | Matched-budget, cumulative and project-level benchmarks | CLOSED | NT-F20a, NT-F20b, NT-F20c |
| F21 | P2 | Optimization manifests, abstention and promotion tests | CLOSED | NT-F21a, NT-F21b |
| F22 | P2 | Diagnostic taxonomy and recovery mapping | CLOSED | NT-F22, NT-F22b |
| F23 | P2 | Model capability profiles and detailed cost attribution | CLOSED | NT-F23b, NT-F23 |
| F24 | P2 | Maintenance, retirement and operational LLD | CLOSED | NT-F24 |
| F25 | P2 | Threat model, compliance mapping and deployment specification | CLOSED_WITH_DEFERRAL | NT-F25 |

## Detail

### F01 Project bootstrap and pre-specification task authorization (P0, CLOSED)

| Item | Detail |
|---|---|
| What changed | Task kinds and authorization rules AUTH-1..3 in K2; project lifecycle allows DISCOVERY and ELICITATION from INTAKE; task schema accepts PROJECT_REQUEST only for pre-spec kinds; start-request forces read-only workspace; proposal kinds limited per task kind. |
| Where | state-machines.yaml task.kinds, authorization_rules, project.allowed_task_kinds; schemas/entities/task, runtime/start-request; proposal-kinds.yaml |
| Review round | No gap found by the reviewer beyond the general points. |
| Requirements | FR-TG-07, FR-TG-01, FR-CP-12, FR-RQ-10 |
| LLD sections | C03.1, C03.2, C02.10, C07.2 |
| Negative tests | NT-F01a, NT-F01b, NT-F01c, NT-F01d |
| Residual | None. |

### F02 Correct staging and production release state machine (P0, CLOSED)

| Item | Detail |
|---|---|
| What changed | Release machine L01..L16 separates staging authorisation (PRE_STAGING gates plus STAGING_DEPLOY approval or autonomy ALLOW) from production approval (all gates with level 5 staging evidence plus RELEASE approval); DEPLOYED only after a CONFIRMED DEPLOY_FULL intent; gates carry stage and evidence states. |
| Where | state-machines.yaml release; gates.yaml stage, evidence_states; K3 section 5 |
| Review round | No gap found by the reviewer beyond the general points. |
| Requirements | FR-GT-06, FR-RL-06, FR-RL-03 |
| LLD sections | C14.3, C15 |
| Negative tests | NT-F02a, NT-F02b, NT-F02c, NT-F02d |
| Residual | None. |

### F03 Isolate protected tests and trusted signing from untrusted candidate code (P0, CLOSED)

| Item | Detail |
|---|---|
| What changed | Z3 holds only the verification controller, which never executes candidate code; candidate build, black-box and in-process execution and the semantic judge run in Z4 profiles without signing identity; in-process runs get one criterion's tests with no network or persistence; signer accepts three identities only. |
| Where | trust-zones.yaml zones, profiles, services; K3 sections 2, 8, 12; HLD 5 |
| Review round | No gap found by the reviewer beyond the general points. |
| Requirements | FR-VR-16, NFR-SE-08 |
| LLD sections | C13.1, C13.2, C13.5, C19.1, C19.3 |
| Negative tests | NT-F03a, NT-F03b, NT-F03c, NT-F03d, NT-F03e, NT-F03f |
| Residual | In-process protected tests expose one criterion's assertions to that criterion's candidate run (bounded, logged); black-box is the default. |

### F04 Eliminate duplicate execution ownership and side-effect dispatch (P0, CLOSED)

| Item | Detail |
|---|---|
| What changed | Effect registry with one owner per effect, in_txn or outbox timing, single_site flags; adapter manager is the only caller of runtime start/resume/cancel; outbox dispatcher the only post-commit dispatcher; side-effect executor the only external caller, through intents. |
| Where | state-machines.yaml effect_registry, INV-10; K1 section 1; schemas/events/side-effect-intent |
| Review round | No gap found by the reviewer beyond the general points. |
| Requirements | FR-CP-11, FR-CP-06 |
| LLD sections | C02.2, C02.6, C02.8, C03.2, C11.1 |
| Negative tests | NT-F04a, NT-F04b, NT-F04c, NT-F04d, NT-F04e |
| Residual | None. |

### F05 Repair conditional policy and runtime message schemas (P0, CLOSED)

| Item | Detail |
|---|---|
| What changed | Decision payloads conditional per decision with params_digest; agent decision input requires run, task, task kind and fencing token; every K1 operation has request and response schemas with the shim header; cancel-result terminated const true; approval and waiver states conditional on record type; 15 API request schemas; x-asmh-permission on every operation; B2 = K1 = OpenAPI run endpoints. |
| Where | schemas/policy, runtime, api, entities/approval; openapi.yaml; k1-operations.yaml; K1, K4, K6 |
| Review round | No gap found by the reviewer beyond the general points. |
| Requirements | FR-RT-14, FR-POL-10, FR-POL-02 |
| LLD sections | C02.9, C04.1, C04.3, C04.5, C11.1 |
| Negative tests | NT-F05a, NT-F05b, NT-F05c, NT-F05d, NT-F05e, NT-F05f, NT-F05g, NT-F05h, NT-F05i, NT-F05j, NT-F05k, NT-F05l, NT-K6 |
| Residual | None. |

### F06 Complete research DAG, evidence and reflection contracts (DuMate) (P1, CLOSED)

| Item | Detail |
|---|---|
| What changed | Research plan schema and C09 algorithm: ready frontier, reflection gate, two-level recursion, persistent and ephemeral rubrics, six replan triggers, claim ledger with independent claim checker, spikes, five stopping outcomes, ADR synthesis. |
| Where | schemas/artifacts/research-plan, claim-ledger, spike-report; LLD C09 |
| Review round | No gap found by the reviewer beyond the general points. |
| Requirements | FR-RS-05, FR-RS-06 |
| LLD sections | C09.2, C09.3, C09.4, C09.5, C09.6, C09.7, C09.8, C09.10 |
| Negative tests | NT-F06a, NT-F06b |
| Residual | Full loop is phase 5 (roadmap unchanged); phase 2 runs the single-level form. |

### F07 ARC-based requirement and interface compilation (P1, CLOSED)

| Item | Detail |
|---|---|
| What changed | Design compiler C10: decomposition graph, multimodal extraction with confidence, interface synthesis and reuse, events and data flows, test obligations, dependency order, ADR check compilation, domain profiles, independent coverage check. |
| Where | schemas/artifacts/design-compilation, interface-contract, design-coverage-report, profile-definition; LLD C10 |
| Review round | No gap found by the reviewer beyond the general points. |
| Requirements | FR-AC-05, FR-AC-06, FR-AC-07, FR-AC-04 |
| LLD sections | C10.1, C10.3, C10.4, C10.5, C10.6, C10.7, C10.9, C10.10 |
| Negative tests | NT-F07a, NT-F07b |
| Residual | Check libraries for non-web profiles are built when a project adopts the profile (deferred list). |

### F08 Independent traceability graph construction and validation (P1, CLOSED)

| Item | Detail |
|---|---|
| What changed | Trace links with origin, evidence and validation status; automatic construction from compiler, provenance, trailers, AST and coverage; independent validator in the controller with structural and calibrated semantic checks, orphan and completeness findings. |
| Where | schemas/artifacts/trace-link, trace-validation-report; LLD C18 |
| Review round | No gap found by the reviewer beyond the general points. |
| Requirements | FR-DT-04, FR-DT-05 |
| LLD sections | C18.2, C18.3, C18.4 |
| Negative tests | NT-F08a, NT-F08b |
| Residual | None. |

### F09 Paper-to-code and scientific-reproduction contracts (P1, CLOSED)

| Item | Detail |
|---|---|
| What changed | Paper contract G=(U,W,E,A,V), file contracts, implementation provenance, two validation reports with preservation invariant, repair tickets; scientific replay profile with clean replay, regenerated artifacts only, tolerances with source, hierarchical rubric and expert review. |
| Where | schemas/artifacts/paper-contract, file-contract, implementation-provenance, repro-validation-report, repair-ticket, scientific-replay-record |
| Review round | No gap found by the reviewer beyond the general points. |
| Requirements | FR-RS-07, FR-VR-20 |
| LLD sections | C09.12, C13.11, C13.12 |
| Negative tests | NT-F09a, NT-F09b |
| Residual | Phase 5 delivery per roadmap; every level 3 result needs expert review. |

### F10 Verifier rubrics, calibration and evidence-grounded decisions (P1, CLOSED)

| Item | Detail |
|---|---|
| What changed | Verification rubrics with evidence types and bands; rubric scores require evidence; mandatory items never averaged; judge calibration with kappa, FPR and FNR; verifier validation on seeded defects; typed gate pass rules. |
| Where | schemas/artifacts/verification-rubric, rubric-score, judge-calibration-report, verifier-validation-report; gates.yaml pass_rule; K3 section 11 |
| Review round | No gap found by the reviewer beyond the general points. |
| Requirements | FR-VR-17, FR-VR-18, FR-VR-19 |
| LLD sections | C13.7, C13.8, C13.9, C13.13, C14.1 |
| Negative tests | NT-F10a, NT-F10b |
| Residual | Calibration thresholds are TBC defaults until phase 0 and phase 4 data exist. |

### F11 Synchronize task, execution and recovery state machines (P1, CLOSED)

| Item | Detail |
|---|---|
| What changed | Coupled transitions with alone semantics, RESUMING and SUPERSEDED run states, R16 cancel before start, restart (new run) vs resume; invariants INV-01..12 checked over the product state space. |
| Where | state-machines.yaml task, execution_run, couplings_note, invariants |
| Review round | No gap found by the reviewer beyond the general points. |
| Requirements | FR-SM-10, FR-SM-11 |
| LLD sections | C02.7, C02.11 |
| Negative tests | NT-F11a, NT-F11b, NT-F11c, NT-F11d |
| Residual | None. The first validator run on draft.2 found three more coupling defects (R11 could fire alone and break INV-02 to INV-04; a FAILED_TERMINAL task with a CANCELLING run broke INV-05 as written; invalidation was blocked while a cancel was pending); all three are fixed in the YAML. |

### F12 Minimum dependency security in phase 1 (P1, CLOSED)

| Item | Detail |
|---|---|
| What changed | Phase 1 dependency admission (registry existence, hallucination list, typosquat, minimum age, licence, vulnerabilities, integrity hash) in C19.5 with the PEP; repeated at release. |
| Where | LLD C19.5; K6 dep.add; backlog S1.13.5 |
| Review round | No gap found by the reviewer beyond the general points. |
| Requirements | FR-RL-01 |
| LLD sections | C19.5, C04.1 |
| Negative tests | NT-F12 |
| Residual | Audit statement corrected: FR-RL-01 was already phase 1 in draft.1, but its LLD was under C15 (phase 4); the design now sits in C19.5 and C04. |

### F13 Project-level lifecycle and convergence tracking (P1, CLOSED)

| Item | Detail |
|---|---|
| What changed | Project lifecycle machine (11 states, hold attribute, controlled returns) and capability register with convergence evaluation and stall escalation. |
| Where | state-machines.yaml project; schemas/artifacts/capability-register |
| Review round | No gap found by the reviewer beyond the general points. |
| Requirements | FR-CP-12, FR-TG-08 |
| LLD sections | C02.10, C03.6 |
| Negative tests | NT-F13 |
| Residual | Convergence window k=3 is TBC. |

### F14 Requirement elicitation and constraint relation semantics (P1, CLOSED)

| Item | Detail |
|---|---|
| What changed | Elicitation report with sources, rounds, assumptions, ambiguities and conflicts; unsourced values must be assumptions; constraint-graph evaluator with AND, THEN (direction), PRIORITY, conflict detection and strict all-mandatory metric. |
| Where | schemas/artifacts/elicitation-report, constraint-evaluation; proposals/requirement-draft anyOf |
| Review round | No gap found by the reviewer beyond the general points. |
| Requirements | FR-RQ-08, FR-RQ-09 |
| LLD sections | C06.3, C06.5 |
| Negative tests | NT-F14 |
| Residual | None. |

### F15 Phase exit criteria and baseline prerequisites (P1, CLOSED)

| Item | Detail |
|---|---|
| What changed | Every phase has mandatory, functional and optimisation exit checks; story prerequisites; requirement phase equals earliest story phase; phase 0 uses a minimal compliant benchmark environment; mandatory-control requirements verified by test. |
| Where | backlog.yaml functional_acceptance, prereqs; reqs (8 MC requirements moved to test verification) |
| Review round | No gap found by the reviewer beyond the general points. |
| Requirements | FR-EV-07 |
| LLD sections | C17.1 |
| Negative tests | NT-F15a, NT-F15b, NT-MC |
| Residual | None. |

### F16 Missing C07 product discovery LLD (P1, CLOSED)

| Item | Detail |
|---|---|
| What changed | C07 inputs, eleven-step algorithm, discovery report schema, approval and error handling; minimal phase 1 path. |
| Where | schemas/artifacts/discovery-report; LLD C07 |
| Review round | No gap found by the reviewer beyond the general points. |
| Requirements | FR-RQ-05, FR-RQ-10 |
| LLD sections | C07.1, C07.2, C07.3, C07.4 |
| Negative tests | NT-F16 |
| Residual | None. |

### F17 Conservative repository change-impact analysis (P1, CLOSED)

| Item | Detail |
|---|---|
| What changed | Fixpoint closure without depth limit over references, config keys, interfaces, generated code and coverage; uncertainty kinds with expansion; COMPLETE vs APPROXIMATE; scope SELECTED, EXPANDED or FULL_SUITE enforced by schema. |
| Where | schemas/artifacts/impact-analysis-report |
| Review round | No gap found by the reviewer beyond the general points. |
| Requirements | FR-RU-02 |
| LLD sections | C08.3 |
| Negative tests | NT-F17 |
| Residual | None. |

### F18 Optional dual-memory and contextual recovery strategies (P2, CLOSED)

| Item | Detail |
|---|---|
| What changed | Episodic summary regenerated from full history plus bounded working memory; error-recovery hints keyed by diagnosis label; event-driven reminders at the start of the next turn; optional and optimisable. |
| Where | optimisable-capabilities.yaml context keys |
| Review round | No gap found by the reviewer beyond the general points. |
| Requirements | FR-CX-04 |
| LLD sections | C12.4 |
| Negative tests | NT-F18 |
| Residual | Enabled only after a validation win (phase 5). |

### F19 Isolated parallel integration protocol (P2, CLOSED)

| Item | Detail |
|---|---|
| What changed | CAID protocol: SCC grouping, overlap refusal, integration against the latest verified baseline, merged-candidate verification, stale change rejection. |
| Where | LLD C03.7 |
| Review round | No gap found by the reviewer beyond the general points. |
| Requirements | FR-TG-09, FR-TG-04 |
| LLD sections | C03.7, C11.5 |
| Negative tests | NT-F19 |
| Residual | Phase 5. |

### F20 Matched-budget, cumulative and project-level benchmarks (P2, CLOSED)

| Item | Detail |
|---|---|
| What changed | Eval manifest with settings and per-step, cumulative and project metrics; matched-budget best-of-N and sequential baselines; minimum meaningful improvement with corrected intervals; long-horizon protocol. |
| Where | schemas/artifacts/eval-manifest; backlog S0.3.8, S0.3.9 |
| Review round | No gap found by the reviewer beyond the general points. |
| Requirements | FR-EV-12, FR-EV-13 |
| LLD sections | C17.1, C17.3, C17.5 |
| Negative tests | NT-F20a, NT-F20b, NT-F20c |
| Residual | None. |

### F21 Optimization manifests, abstention and promotion tests (P2, CLOSED)

| Item | Detail |
|---|---|
| What changed | Harness optimisation candidate manifest; abstention for model capability, missing information and verification limitation; transfer and security regression results; promotion only with sealed win and approval. |
| Where | schemas/artifacts/harness-optimization-candidate; optimisable-capabilities.yaml |
| Review round | No gap found by the reviewer beyond the general points. |
| Requirements | FR-EV-14, FR-EV-08 |
| LLD sections | C17.6 |
| Negative tests | NT-F21a, NT-F21b |
| Residual | Phase 8. |

### F22 Diagnostic taxonomy and recovery mapping (P2, CLOSED)

| Item | Detail |
|---|---|
| What changed | Diagnosis record with engineering and MAST labels, confidence and evidence; deterministic mapping table; UNKNOWN only to DIAGNOSE or ESCALATE; recovery table covers every failure class. |
| Where | schemas/artifacts/diagnosis; common failureClass |
| Review round | No gap found by the reviewer beyond the general points. |
| Requirements | FR-VR-21 |
| LLD sections | C13.10, C03.5 |
| Negative tests | NT-F22, NT-F22b |
| Residual | None. |

### F23 Model capability profiles and detailed cost attribution (P2, CLOSED)

| Item | Detail |
|---|---|
| What changed | Versioned model profiles with negotiation of model features; usage records with cache and reasoning split and input breakdown by component, role and purpose. |
| Where | schemas/artifacts/model-profile, usage-record; K1 section 12 |
| Review round | No gap found by the reviewer beyond the general points. |
| Requirements | FR-MR-04, FR-EV-11 |
| LLD sections | C05.2, C17.4, C11.3 |
| Negative tests | NT-F23b, NT-F23 |
| Residual | None. |

### F24 Maintenance, retirement and operational LLD (P2, CLOSED)

| Item | Detail |
|---|---|
| What changed | Alert deduplication and prioritisation, root-cause evidence, expedited SEV1 path with all gates, maintenance items from SBOM matching, retirement through RETIRING to RETIRED with proofs. |
| Where | schemas/artifacts/maintenance-item; state-machines.yaml project P16..P18 |
| Review round | No gap found by the reviewer beyond the general points. |
| Requirements | FR-OP-03, FR-OP-04, FR-OP-05 |
| LLD sections | C16.1, C16.3, C16.4, C16.5 |
| Negative tests | NT-F24 |
| Residual | Phase 6. |

### F25 Threat model, compliance mapping and deployment specification (P2, CLOSED_WITH_DEFERRAL)

| Item | Detail |
|---|---|
| What changed | Document 08: assets, STRIDE per boundary B1..B6 plus egress, content and optimiser, practice-level SSDF and SLSA mapping, v1 deployment specification. |
| Where | 08-security-architecture.md |
| Review round | No gap found by the reviewer beyond the general points. |
| Requirements | NFR-SE-07 |
| LLD sections | C19.1, C19.3 |
| Negative tests | NT-F25 |
| Residual | Clause-level compliance mapping deferred to story S0.1.4 (depends on the organisation's chosen frameworks). |

