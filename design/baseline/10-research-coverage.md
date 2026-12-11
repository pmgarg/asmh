---
title: "ASMH v1.0 research coverage matrix"
doc_id: ASMH-RCM
version: 1.0.0-draft.6
date: 2026-12-10
owner: Platform owner (Prateek)
status: Draft for review (draft.6; release gates not yet passed)
---

# Research coverage matrix (26 papers)

For each paper of the v1.0 research map: its contribution, every mechanism ASMH uses with the paper section, and where that mechanism is specified: SRS requirement, HLD component, LLD section, contract or schema, backlog stories and acceptance tests. Draft.3 status ladder: **SPECIFIED** means the mechanism is designed end to end (requirement, LLD, contract, story, acceptance test). **CONTRACT_TESTED** means it is also executed by the reference kernel (`tools/asmh_ref`) and the listed executable checks pass (document 13). **IMPLEMENTED** and **RUNTIME_VERIFIED** need product code and a real runtime run; none exists yet, so both counts are zero. **DEFERRED** names a later phase. **CITED_ONLY** means the paper supports a value or a choice but no mechanism is built from it, so it does not count as implemented. Techniques ASMH deliberately does not adopt are listed with the reason. Source: `tools/source-data/research-coverage.yaml`, checked by `validate_contracts.py` CHK-09.

## Summary

| Paper | Specified | Contract Tested | Implemented | Runtime Verified | Deferred | Cited Only | Not adopted |
|---|---|---|---|---|---|---|---|
| P01 Harness-of-Harness (HoH) | 6 | 3 | 0 | 0 | 0 | 0 | 1 |
| P02 HarnessTax | 4 | 0 | 0 | 0 | 0 | 0 | 1 |
| P03 Spec-Driven Development for Agentic SE | 5 | 2 | 0 | 0 | 0 | 0 | 1 |
| P04 Building AI Coding Agents for the Terminal (OpenDev) | 9 | 1 | 0 | 0 | 0 | 0 | 2 |
| P05 OpenHands Software Agent SDK | 4 | 0 | 0 | 0 | 0 | 0 | 2 |
| P06 The Verification Horizon | 9 | 3 | 0 | 0 | 0 | 0 | 1 |
| P07 Multi-step SWE | 4 | 0 | 0 | 0 | 0 | 0 | 0 |
| P08 Rethinking the Evaluation of Harness Evolution | 3 | 1 | 0 | 0 | 0 | 0 | 1 |
| P09 E2E-SWE | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| P10 ProjDevBench | 4 | 0 | 0 | 0 | 0 | 0 | 0 |
| P11 SWE-Bench Pro | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| P12 NL2Repo-Bench | 1 | 0 | 0 | 0 | 0 | 1 | 1 |
| P13 ANCHOR | 4 | 1 | 0 | 0 | 0 | 0 | 1 |
| P14 Agent4RE | 4 | 0 | 0 | 0 | 0 | 0 | 0 |
| P15 ARC | 9 | 9 | 0 | 0 | 1 | 0 | 1 |
| P16 TraceDev | 3 | 1 | 0 | 0 | 0 | 1 | 1 |
| P17 Package hallucinations 2026 | 1 | 0 | 0 | 0 | 0 | 0 | 1 |
| P18 CAID | 3 | 2 | 0 | 0 | 0 | 0 | 1 |
| P19 DuMate-DeepResearch | 9 | 6 | 0 | 0 | 0 | 0 | 1 |
| P20 ReproAgent | 6 | 4 | 0 | 0 | 0 | 0 | 0 |
| P21 PaperBenchX | 3 | 3 | 0 | 0 | 0 | 0 | 1 |
| P22 Agentic Harness Engineering (AHE) | 4 | 0 | 0 | 0 | 0 | 0 | 1 |
| P23 Harnesses That Improve Themselves | 3 | 0 | 0 | 0 | 0 | 0 | 1 |
| P24 SWE-agent | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| P25 MAST: why multi-agent systems fail | 3 | 0 | 0 | 0 | 0 | 0 | 1 |
| P26 Harness Engineering: eleven systems | 8 | 1 | 0 | 0 | 0 | 0 | 1 |
| **Total (26 papers)** | **119** | **37** | **0** | **0** | **1** | **2** | **21** |

## P01 Harness-of-Harness (HoH) (arXiv 2609.01481)

Contribution: Planner, single-writer developer and independent QA over a frozen candidate, with artifact and evidence state split across loops. Read: Full text.

| Mechanism | Paper section | SRS | HLD | LLD | Contract | Stories | Acceptance tests | Executable checks | Status |
|---|---|---|---|---|---|---|---|---|---|
| Artifact warm-start from the verified baseline, separate from conversation continuation (draft.4) | §4.3 | FR-CX-05 | C12 | C12.5 | K1 | S1.17.8 | AT-FR-CX-05 | - | SPECIFIED |
| Bounded, locally complete objectives per planning cycle; planner reads but cannot edit the artifact | §3.2, §3.4.1 | FR-TG-06 | C03 | C03.6 | K2 | S1.2.4 | AT-FR-TG-06 | - | SPECIFIED |
| Artifact state vs evidence state; deterministic runtime enforces role inputs, permissions, output schema | §3.3, §3.4 | FR-CP-01, FR-CP-02 | C02, C18 | C02.2, C02.9 | K2, events/proposal.schema.json | S1.1.1, S1.1.2 | AT-FR-CP-01, AT-FR-CP-02 | - | SPECIFIED |
| QA on a frozen read-only candidate; unsupported claims recorded as gaps | §3.4.3, App A | FR-VR-14 | C13 | C13.2 | K3 | S1.9.1 | AT-FR-VR-14 | - | SPECIFIED |
| Capability reopen record and convergence across cycles | §3.4.1, §5 | FR-TG-08 | C03 | C03.6 | artifacts/capability-register.schema.json | S1.2.10 | AT-FR-TG-08 | SR-17, scenario:change | CONTRACT_TESTED |
| Project lifecycle across planning cycles | §3.2 | FR-CP-12 | C02, C03 | C02.10 | K2 | S1.2.8 | AT-FR-CP-12 | - | SPECIFIED |
| Pass-matched baseline and ablations | §4.3 Tables 2-3 | FR-EV-01 | C17 | C17.3 | artifacts/eval-manifest.schema.json | S0.3.4, S0.3.5, S0.3.7, S1.15.1, S1.15.2 | AT-FR-EV-01 | - | SPECIFIED |
| Risk-sensitive priority selection: repair before preservation before investigation before growth, at most three, growth slot after three repair-only cycles (draft.3, G07) | §3.2, §3.4, §5 | FR-TG-10 | C03 | C03.6 | artifacts/capability-register.schema.json | S1.16.6 | AT-FR-TG-10 | SR-24, scenario:change, scenario:second_increment | CONTRACT_TESTED |
| Runtime.check: deterministic build and execution checks of the frozen candidate, then black-box observation through ordinary inputs and rendered outputs, white-box logs for diagnosis; a criterion is verified only by candidate-bound records (draft.5) | §3.4.3, Alg. 1, App (QA Tester prompt) | FR-VR-32, FR-VR-33, FR-VR-35 | C13, C18 | C13.23 | K3, artifacts/product-validation-session.schema.json | S1.18.1, S1.18.3 | AT-FR-VR-32, AT-FR-VR-33, AT-FR-VR-35 | APV-01, APV-02, APV-14, APV-19 | CONTRACT_TESTED |

Not adopted:

* Warm-start of the developer from the previous artifact as a fixed rule: Kept as an optimisable context strategy (C12.2), not a fixed mechanism; evidence in P01 is from one benchmark family

## P02 HarnessTax (arXiv 2612.05657)

Contribution: Lean runtimes sit on the cost-success frontier; harness cost structure (prefix vs accumulated context) and matched statistics. Read: Full text.

| Mechanism | Paper section | SRS | HLD | LLD | Contract | Stories | Acceptance tests | Executable checks | Status |
|---|---|---|---|---|---|---|---|---|---|
| Lean runtime as default first adapter | §4, §5 | FR-AD-03 | C01, C11, C15 | C11.2 | K1 | S1.6.2 | AT-FR-AD-03 | - | SPECIFIED |
| Minimal tool surface and output caps | §6, §7, §8.1-8.3 | FR-RT-11, FR-RT-12 | C11, C12, C19 | C11.6, C12.2 | K1 | S1.6.2 | AT-FR-RT-11, AT-FR-RT-12 | - | SPECIFIED |
| Cost split into cached, uncached, output, reasoning tokens and input breakdown by position | §6, App C.1 | FR-EV-11 | C02, C17, C19 | C17.4 | artifacts/usage-record.schema.json | S1.14.4 | AT-FR-EV-11 | - | SPECIFIED |
| Paired sign-flip tests with Holm correction, bootstrap intervals | §3 | FR-EV-13 | C17 | C17.3 | artifacts/eval-manifest.schema.json | S0.3.9 | AT-FR-EV-13 | - | SPECIFIED |

Not adopted:

* Choosing the provider's own harness for each provider: P02 found no statistically detectable advantage for the provider harness or the best alternative in its comparisons (not proof that any one runtime is better everywhere); ASMH keeps one adapter contract (K1) and evaluates model-harness-task combinations

## P03 Spec-Driven Development for Agentic SE (arXiv 2609.00252)

Contribution: Spec-driven development: versioned specs in the repo, rule files vs skills, human-in-the-loop levels, parallel isolation. Read: Full text.

| Mechanism | Paper section | SRS | HLD | LLD | Contract | Stories | Acceptance tests | Executable checks | Status |
|---|---|---|---|---|---|---|---|---|---|
| N-version eligibility against a frozen, identical mandatory obligation set (draft.4, audit H01) | §5.6 | FR-TG-13 | C03 | C03.8 | K2 | S5.4.1 | AT-FR-TG-13 | AU7-H01n, AU7-H01p, AU7-H01k, AU7-H01kp | CONTRACT_TESTED |
| Knowledge lifecycle: failed approaches, patterns, compatibility, freshness, controlled promotion (draft.4, audit H14) | §5.4 | FR-KN-03 | C20 | C20.1 | K5 | S3.3.1 | AT-FR-KN-03 | - | SPECIFIED |
| Spec stored as versioned files in the repository; rules vs skills split | §4.1, §5.7 | FR-RQ-01 | C06 | C06.1 | entities/requirement.schema.json | S1.7.1 | AT-FR-RQ-01 | - | SPECIFIED |
| Review loop before implementation | §5.5 | FR-RQ-07 | C06 | C06.1 | artifacts/elicitation-report.schema.json | S1.7.1 | AT-FR-RQ-07 | - | SPECIFIED |
| Autonomy levels per action type | §5.8 | FR-POL-11, FR-RQ-06 | C04, C06 | C04.4, C06.4 | K6 | S1.4.6, S1.7.3 | AT-FR-POL-11, AT-FR-RQ-06 | - | SPECIFIED |
| Per-worker worktree, ports and databases | §5.6 | FR-TG-04 | C03, C11 | C11.5, C03.7 | K1 | S5.1.1 | AT-FR-TG-04 | - | SPECIFIED |
| N-version implementation of critical components in isolated workspaces with frozen selection criteria and equal budgets (draft.3, G08) | §5.6 | FR-TG-11 | C03, C13 | C03.8 | K5 | S5.3.1 | AT-FR-TG-11 | SR-19, excursion:nversion, property:selection, CX-8 | CONTRACT_TESTED |

Not adopted:

* Spec tooling of specific vendors (spec-kit, Kiro): Tool choice, not a mechanism; ASMH generates spec files from entities

## P04 Building AI Coding Agents for the Terminal (OpenDev) (arXiv 2603.05344)

Contribution: Terminal agent engineering: read-only planner, staged compaction, output offloading, loop detection, safety layers, tool discovery. Read: Full text (§1 to App K, Table 9; §2.4.6 onward read from the uploaded PDF).

| Mechanism | Paper section | SRS | HLD | LLD | Contract | Stories | Acceptance tests | Executable checks | Status |
|---|---|---|---|---|---|---|---|---|---|
| Workload-class routing with fallback chains (draft.4) | §2.2.5 | FR-MR-05 | C05 | C05.3 | K1 | S7.2.1 | AT-FR-MR-05 | - | SPECIFIED |
| Read-only planner enforced by mount and tool set | §2.2.2 | FR-TG-07 | C03, C04, C06, C11 | C11.5, C03.1 | K1, runtime/start-request.schema.json | S1.2.7 | AT-FR-TG-07 | - | SPECIFIED |
| Loop and doom-loop detection | §2.2.6 | FR-CX-03 | C02, C12 | C12.3 | K1 | S1.8.3 | AT-FR-CX-03 | - | SPECIFIED |
| Large tool output offloaded to files with preview | §2.3.2, §2.4.3 | FR-RT-11 | C11, C12 | C12.2 | K1 | S1.6.2 | AT-FR-RT-11 | - | SPECIFIED |
| Staged compaction and handoff template | §3.1, App K.4 | FR-CX-02 | C12 | C12.2 | runtime/context-bundle.schema.json | S1.8.2 | AT-FR-CX-02 | - | SPECIFIED |
| Dual memory, error-recovery hints, event-driven reminders | §2.3, §3.2, App F | FR-CX-04 | C12 | C12.4 | runtime/context-bundle.schema.json | S5.1.5 | AT-FR-CX-04 | - | SPECIFIED |
| Approval persistence keyed by parameters | App K.2.3 | FR-POL-08 | C04 | C04.1 | K6 | S1.4.3 | AT-FR-POL-08 | - | SPECIFIED |
| Dangerous-command deny floor and timeouts | App E | FR-POL-09 | C04, C11 | C04.1, C11.6 | K6 | S1.4.2 | AT-FR-POL-09 | - | SPECIFIED |
| Tool discovery without permission grant | §2.4.7 | FR-RT-12 | C11, C19 | C11.6 | K1 | S1.6.2 | AT-FR-RT-12 | - | SPECIFIED |
| Unified lifecycle hooks; mandatory middleware protected, blocking and enforced outside the worker (draft.3, G09) | §2.4 | FR-RT-16 | C11 | C11.7 | K1, artifacts/middleware-manifest.schema.json | S1.16.7 | AT-FR-RT-16 | SR-22, SR-23, excursion:middleware_hooks, NT-G09b | CONTRACT_TESTED |

Not adopted:

* Hiding tools per role as the main safety layer: Third-party runtimes cannot drop built-in tools; sandbox and policy outside the worker are the main layer (HLD 10.3)
* Self-reported completion with open-todo check: Completion is decided by the independent verifier (A-PRN-4)

## P05 OpenHands Software Agent SDK (arXiv 2511.03690)

Contribution: Event-sourced agent SDK with immutable configuration, late-bound secrets and security analysers. Read: Full text.

| Mechanism | Paper section | SRS | HLD | LLD | Contract | Stories | Acceptance tests | Executable checks | Status |
|---|---|---|---|---|---|---|---|---|---|
| Event-sourced state with persist-before-act | §4.2, §5.2 | FR-CP-02, FR-CP-05 | C02, C03 | C02.1, C02.7 | K2 | S1.1.1, S1.1.2, S1.3.2 | AT-FR-CP-02, AT-FR-CP-05 | - | SPECIFIED |
| Immutable versioned configuration | §3.2 | FR-CP-09 | C02 | LLD-0.4 | K5 | S1.1.1 | AT-FR-CP-09 | - | SPECIFIED |
| Late-bound secrets outside the sandbox | §4.8 | NFR-SE-03 | C19 | C19.2 | K1 | S1.5.2, S1.5.3 | AT-NFR-SE-03 | - | SPECIFIED |
| Pluggable runtime with conformance | §3.2, §4.4, §4.10 | FR-RT-01, FR-RT-03 | C11 | C11.2, C11.4 | K1 | S1.6.1, S1.6.3 | AT-FR-RT-01, AT-FR-RT-03 | - | SPECIFIED |

Not adopted:

* LLM risk analyser approving actions: LLM output only feeds deterministic policy; worst verdict wins (P05 §7 limitations; HLD 10.3)
* Opt-in sandboxing: Sandbox is a mandatory control (A-GOV-1)

## P06 The Verification Horizon (arXiv 2606.26300)

Contribution: Verification horizon: verifier strength bounds agent progress; reward hacking patterns; interactive and rubric judges. Read: Full text, including all appendices.

| Mechanism | Paper section | SRS | HLD | LLD | Contract | Stories | Acceptance tests | Executable checks | Status |
|---|---|---|---|---|---|---|---|---|---|
| Structured engineer feedback routed to improvement backlogs (draft.4) | §4 | FR-EV-18 | C17 | C17.9 | K3 | S6.2.1 | AT-FR-EV-18 | - | SPECIFIED |
| Calibration with independent labellers and abstention coverage (draft.4, audit H02) | judge appendix | FR-VR-26 | C13 | C13.21 | artifacts/judge-calibration-report.schema.json | S4.5.1 | AT-FR-VR-26 | AU7-H02n, AU7-H02n2, AU7-H02p, AU7-H02k | CONTRACT_TESTED |
| Reward-hacking trajectory patterns monitored | §2.3, App C | FR-VR-13 | C13 | C13.6 | K3 | S1.9.4 | AT-FR-VR-13 | - | SPECIFIED |
| Interactive judge for UI and semantic checks | §3.2 | FR-VR-08, FR-VR-18 | C13, C17 | C13.4, C13.9 | artifacts/judge-calibration-report.schema.json | S1.9.5, S4.3.1 | AT-FR-VR-08, AT-FR-VR-18 | - | SPECIFIED |
| Judge must exercise the product and not edit or defend code | §5.3 | FR-VR-14, FR-VR-17 | C13, C14 | C13.7 | artifacts/rubric-score.schema.json | S1.9.1, S1.9.8 | AT-FR-VR-14, AT-FR-VR-17 | - | SPECIFIED |
| Banded rubric scoring, lower band on ties | App (judge prompt) | FR-VR-17 | C13, C14 | C13.7 | artifacts/verification-rubric.schema.json | S1.9.8 | AT-FR-VR-17 | - | SPECIFIED |
| Task validity: tests fail before and pass after, behaviours stated | §2.1-2.2 | FR-EV-09 | C17 | C17.1 | artifacts/eval-manifest.schema.json | S0.3.2 | AT-FR-EV-09 | - | SPECIFIED |
| Verifier validation on seeded defects | §2.3, App C | FR-VR-19 | C13, C17 | C13.13 | artifacts/verifier-validation-report.schema.json | S1.9.9 | AT-FR-VR-19 | - | SPECIFIED |
| Calibration set sized from the 95% Wilson bound; metrics and status computed from confusion counts (draft.3, G19) | §3.2, App C | FR-VR-25 | C13, C17 | C13.9 | K5 | S4.4.1 | AT-FR-VR-25 | SR-02, CE-2, property:wilson, property:calibration, CX-4, variant:early_phase_fallbacks | CONTRACT_TESTED |
| Evaluator must run end-to-end validation, not only function-level tests: globally broken repositories (import errors, dependency conflicts) otherwise score high (draft.5) | App (evaluator prompt iteration v1->v2) | FR-VR-32, FR-VR-37 | C03, C13, C14 | C13.23 | K3 | S1.18.1, S1.18.4, S2.8.2 | AT-FR-VR-32, AT-FR-VR-37 | APV-01, APV-07, APV-09 | CONTRACT_TESTED |
| Rubric granularity: moderately detailed evaluator instructions help, over-prescriptive ones make the evaluator worse (prompt v4 -> v5) (draft.5, review round 12) | App (evaluator prompt iteration, Table 6) | FR-VR-17 | C13, C14 | C13.7 | K3 | S1.9.8 | AT-FR-VR-17 | - | SPECIFIED |
| Evaluator context discipline: the evaluator reads only entry points and interface signatures, not the whole repository (prompt v3 -> v4) (draft.5, review round 14) | App (evaluator prompt iteration) | FR-VR-14 | C13 | C13.7 | K3 | S1.9.1 | AT-FR-VR-14 | - | SPECIFIED |

Not adopted:

* Training-time reward shaping with the verifier: ASMH does not train models (A-RM-10)

## P07 Multi-step SWE (arXiv 2611.07166)

Contribution: Multi-step SWE: per-step fail-to-pass and pass-to-pass tests, cumulative regressions, cheating behaviours. Read: Full text.

| Mechanism | Paper section | SRS | HLD | LLD | Contract | Stories | Acceptance tests | Executable checks | Status |
|---|---|---|---|---|---|---|---|---|---|
| Per-step F2P and P2P tests, cumulative regression, whole-sequence success | §2.3-2.5, §3.2 | FR-EV-12 | C17 | C17.1, C17.5 | artifacts/eval-manifest.schema.json | S0.3.8 | AT-FR-EV-12 | - | SPECIFIED |
| Regression on every change | §3.2 | FR-VR-07 | C08, C13 | C13.2, C08.3 | artifacts/impact-analysis-report.schema.json | S1.9.1 | AT-FR-VR-07 | - | SPECIFIED |
| Git-history and upstream-patch cheating patterns | §2.6 | FR-VR-13, FR-VR-15 | C13, C19 | C13.6, C13.2 | K3 | S1.9.1, S1.9.4 | AT-FR-VR-13, AT-FR-VR-15 | - | SPECIFIED |
| Completion not self-reported | §3.3 | FR-VR-14 | C13 | C13.2 | K3 | S1.9.1 | AT-FR-VR-14 | - | SPECIFIED |

## P08 Rethinking the Evaluation of Harness Evolution (arXiv 2607.12227)

Contribution: Harness-evolution evaluation must match budgets and compare against scaling baselines. Read: Full text.

| Mechanism | Paper section | SRS | HLD | LLD | Contract | Stories | Acceptance tests | Executable checks | Status |
|---|---|---|---|---|---|---|---|---|---|
| Matched total budget incl. optimisation spend | §3.2-3.3, App A.1 | FR-EV-01, FR-EV-11 | C02, C17, C19 | C17.3, C17.4 | artifacts/usage-record.schema.json | S0.3.4, S0.3.5, S0.3.7, S1.14.4, S1.15.1, S1.15.2 | AT-FR-EV-01, AT-FR-EV-11 | - | SPECIFIED |
| Best-of-N and sequential-refinement baselines at matched budget | §4.2-4.4 | FR-EV-13 | C17 | C17.3 | artifacts/eval-manifest.schema.json | S0.3.9 | AT-FR-EV-13 | - | SPECIFIED |
| Infrastructure failures counted as failures | App A.1 | FR-EV-03 | C17 | C17.3 | artifacts/eval-manifest.schema.json | S0.3.4 | AT-FR-EV-03 | - | SPECIFIED |
| Promotion through the kernel: matched-budget comparison against parallel sampling, sequential refinement and harness-scaling baselines, then a HARNESS_PROMOTION approval (the real baseline runs are phase 0 work) (draft.3, G10) | §3.5, Fig. 1(d) | FR-EV-15 | C17 | C17.7 | K5 | S0.4.3 | AT-FR-EV-15 | SR-23, excursion:harness_promotion | CONTRACT_TESTED |

Not adopted:

* Excluding harness-edit cost from the budget: ASMH counts it (A-EVL-3; HLD 10.3)

## P09 E2E-SWE (arXiv 2609.38335)

Contribution: End-to-end project tasks from requirements with environment packages and validity checks. Read: Full text.

| Mechanism | Paper section | SRS | HLD | LLD | Contract | Stories | Acceptance tests | Executable checks | Status |
|---|---|---|---|---|---|---|---|---|---|
| Task package format (instruction, hidden tests, reference, environment) | §2.1 | FR-EV-06 | C17 | C17.1 | artifacts/eval-manifest.schema.json | S0.3.1 | AT-FR-EV-06 | - | SPECIFIED |
| Project-creation setting and project metrics | §2.2-2.3, §4.1 | FR-EV-12, FR-EV-09 | C17 | C17.1, C17.5 | artifacts/eval-manifest.schema.json | S0.3.2, S0.3.8 | AT-FR-EV-12, AT-FR-EV-09 | - | SPECIFIED |
| Clean rebuild before verification | §2.1 | FR-VR-15 | C13, C19 | C13.2 | K3 | S1.9.1 | AT-FR-VR-15 | - | SPECIFIED |
| Install from the committed setup script into a fresh container with networking disabled, then run hidden tests; no development-time state counts (draft.5) | §2.1 | FR-VR-32, FR-VR-39 | C13, C19 | C13.23 | K3 | S1.18.1, S1.18.2 | AT-FR-VR-32, AT-FR-VR-39 | APV-08, APV-14 | SPECIFIED |
| Independent spec-test alignment review: Test Quality (tests against the reference, without the spec), Spec Fairness (spec against tests, without the implementation), rollout-guided review that classifies each failure as model error or task defect (draft.5, review round 12) | §2.2.1-2.3 | FR-VR-05 | C13 | C13.14 | K3 | S1.9.1, S1.9.6 | AT-FR-VR-05 | - | SPECIFIED |

## P10 ProjDevBench (arXiv 2602.01655)

Contribution: Project-level benchmark with build, integration and complete-product success. Read: Full text.

| Mechanism | Paper section | SRS | HLD | LLD | Contract | Stories | Acceptance tests | Executable checks | Status |
|---|---|---|---|---|---|---|---|---|---|
| Project-level metrics (build success, integration, complete product) | §3.1, §5.3 | FR-EV-12 | C17 | C17.2 | artifacts/eval-manifest.schema.json | S0.3.8 | AT-FR-EV-12 | - | SPECIFIED |
| Executable acceptance over the running product | §3.3, §5.2 | FR-VR-05 | C13 | C13.4 | K3 | S1.9.1, S1.9.6 | AT-FR-VR-05 | - | SPECIFIED |
| Execution failure classes with resource limits (compile error, runtime error, time limit, memory limit) as product failures (draft.5) | §3.3, §4.2, Table 4 | FR-VR-32, FR-VR-36 | C13 | C13.23 | artifacts/application-runtime-manifest.schema.json | S1.18.1 | AT-FR-VR-32, AT-FR-VR-36 | - | SPECIFIED |
| Agent code review for specification rules that tests cannot capture (for example main data kept in memory instead of persisted, forbidden libraries) (draft.5) | §3.3, Fig. 2 | FR-VR-17 | C13, C14 | C13.7 | K3 | S1.9.8 | AT-FR-VR-17 | - | SPECIFIED |

## P11 SWE-Bench Pro (arXiv 2509.16941)

Contribution: Long-horizon brownfield tasks with requirement clarity, interface preservation and failure attribution. Read: Full text.

| Mechanism | Paper section | SRS | HLD | LLD | Contract | Stories | Acceptance tests | Executable checks | Status |
|---|---|---|---|---|---|---|---|---|---|
| Brownfield change setting with public-interface compatibility | §3.3 | FR-EV-12 | C17 | C17.5 | artifacts/eval-manifest.schema.json | S0.3.8 | AT-FR-EV-12 | - | SPECIFIED |
| Requirement statements and interface specs given with each task | §3.2, §6.2 | FR-RQ-02 | C06 | C06.2 | entities/requirement.schema.json | S1.7.1 | AT-FR-RQ-02 | - | SPECIFIED |
| Failure trajectories classified model error vs task defect | §4.3 | FR-EV-09 | C17 | C17.1 | artifacts/eval-manifest.schema.json | S0.3.2 | AT-FR-EV-09 | - | SPECIFIED |

## P12 NL2Repo-Bench (arXiv 2512.12730)

Contribution: Library-from-spec generation with project-level test suites. Read: Full text.

| Mechanism | Paper section | SRS | HLD | LLD | Contract | Stories | Acceptance tests | Executable checks | Status |
|---|---|---|---|---|---|---|---|---|---|
| Library-from-spec task and public-interface metric | §3.1.2, §3.1.4 | FR-EV-12 | C17 | C17.5 | artifacts/eval-manifest.schema.json | S0.3.8 | AT-FR-EV-12 | - | SPECIFIED |
| Long-horizon planning needs explicit task graph | §4.3.1 | FR-TG-01 | C03, C18 | C03.1 | K2 | S1.2.4 | AT-FR-TG-01 | - | CITED_ONLY |

Not adopted:

* Single-shot whole-repository generation: ASMH plans bounded tasks; NL2Repo results show single-shot generation fails at scale (§4.3)

## P13 ANCHOR (arXiv 2610.16859)

Contribution: Constraint adherence: typed constraints with AND, THEN and PRIORITY relations, rule checkers, strict all-item metric. Read: Full text, including all appendices.

| Mechanism | Paper section | SRS | HLD | LLD | Contract | Stories | Acceptance tests | Executable checks | Status |
|---|---|---|---|---|---|---|---|---|---|
| Trajectory-level temporal constraints (BEFORE, NEVER) over the controller event log (draft.4, audit H11) | §3-§6 | FR-RQ-12 | C06, C13 | C06.6 | K2, K3 | S2.7.2 | AT-FR-RQ-12 | AU7-H11n, AU7-H11p, AU7-H11k, AU7-H11kp | CONTRACT_TESTED |
| Typed constraints with rule checkers and evidence types | §3, App C | FR-RQ-04 | C06, C13 | C06.3 | entities/constraint.schema.json | S2.2.1 | AT-FR-RQ-04 | - | SPECIFIED |
| AND, THEN (with order) and PRIORITY evaluation; conflict detection | §3, §4 | FR-RQ-09 | C06, C13 | C06.3 | artifacts/constraint-evaluation.schema.json | S2.2.5 | AT-FR-RQ-09 | - | SPECIFIED |
| Strict all-mandatory compliance and CCR | §5 | FR-RQ-09 | C06, C13, C17 | C06.3, C17.2 | artifacts/constraint-evaluation.schema.json | S2.2.5 | AT-FR-RQ-09 | - | SPECIFIED |
| Constraints pinned because not-perceived is the main failure | §6.7 | FR-CX-01 | C12 | C12.1, C12.4 | runtime/context-bundle.schema.json | S1.8.1 | AT-FR-CX-01 | - | SPECIFIED |

Not adopted:

* PRIORITY overriding a mandatory constraint: Mandatory constraints are never traded (HLD 10.3)

## P14 Agent4RE (arXiv 2610.10628)

Contribution: Agentic requirements engineering: elicitation rounds, review criteria, human feedback. Read: Full text.

| Mechanism | Paper section | SRS | HLD | LLD | Contract | Stories | Acceptance tests | Executable checks | Status |
|---|---|---|---|---|---|---|---|---|---|
| Stakeholder map, simulated stakeholder perspectives as hypotheses, independent requirement-quality review (draft.4, audit H12) | §3.1 | FR-RQ-13 | C06, C07 | C06.7 | K5 | S1.17.7 | AT-FR-RQ-13 | - | SPECIFIED |
| Elicitation rounds with bounded questions; assumptions recorded | §3.1 | FR-RQ-08 | C06 | C06.1, C06.5 | artifacts/elicitation-report.schema.json | S1.7.4 | AT-FR-RQ-08 | - | SPECIFIED |
| Automated review for unambiguity, completeness, consistency, testability | §3.2, §4.6 | FR-RQ-07 | C06 | C06.1 | artifacts/elicitation-report.schema.json | S1.7.1 | AT-FR-RQ-07 | - | SPECIFIED |
| Human feedback after first loop | §3.3, §4.5 | FR-RQ-06, FR-RQ-08 | C04, C06 | C06.4 | K6 | S1.7.3, S1.7.4 | AT-FR-RQ-06, AT-FR-RQ-08 | - | SPECIFIED |

## P15 ARC (arXiv 2602.13723)

Contribution: ARC: compile multimodal requirement documents into interfaces, events, tests and dependency-ordered code. Read: Full text.

| Mechanism | Paper section | SRS | HLD | LLD | Contract | Stories | Acceptance tests | Executable checks | Status |
|---|---|---|---|---|---|---|---|---|---|
| Architecture eligibility: frozen basis, full coverage and mandatory feasibility before weighted comparison (draft.5, J02) | §4.2, §4.3 | FR-AC-13 | C10 | C10.18 | K2 | S2.7.9 | AT-FR-AC-13 | FA-J02-a, FA-J02-b, FA-J02-p | CONTRACT_TESTED |
| Joint and alternative interface responsibilities in relational coverage (draft.5, J06) | §4.2.2 | FR-AC-14 | C10 | C10.19 | K2 | S2.7.8 | AT-FR-AC-14 | FA-J06-a, FA-J06-p1, FA-J06-p2 | CONTRACT_TESTED |
| Sound interface compatibility by direction with witness-checked BREAKING verdicts; REUSE needs two-way containment (draft.5, J01) | §4.2.1, Alg. 2 | FR-AC-12 | C10 | C10.17 | K2 | S2.7.8 | AT-FR-AC-12 | FA-J01-a, FA-J01-ak, FA-J01-p1, STR-14 | CONTRACT_TESTED |
| Requirement graph DFS with UNPROCESSED/WORKING/DONE | §4.1, Alg. 1 | FR-AC-05 | C10 | C10.1, C10.3 | artifacts/design-compilation.schema.json | S2.4.1, S2.4.2 | AT-FR-AC-05 | - | SPECIFIED |
| Multimodal extraction with confidence | §4.2.1 | FR-AC-05 | C10 | C10.2 | artifacts/design-compilation.schema.json | S2.4.1, S2.4.2 | AT-FR-AC-05 | - | SPECIFIED |
| Interface synthesis with ancestor reuse and adaptation | §4.2, Alg. 2 | FR-AC-05 | C10 | C10.4 | artifacts/interface-contract.schema.json | S2.4.1, S2.4.2 | AT-FR-AC-05 | - | SPECIFIED |
| Events e=(name, payload) and data flows | §4.2.1 | FR-AC-05 | C10 | C10.5 | artifacts/interface-contract.schema.json | S2.4.1, S2.4.2 | AT-FR-AC-05 | - | SPECIFIED |
| Test generation E2E/integration/unit from Given-When-Then | §4.2.2 | FR-AC-04, FR-AC-05 | C10, C18 | C10.6 | artifacts/design-compilation.schema.json | S2.2.4, S2.4.1, S2.4.2 | AT-FR-AC-04, AT-FR-AC-05 | - | SPECIFIED |
| Bottom-up dependency-ordered implementation | §4.3, Alg. 3 | FR-AC-04 | C10, C18 | C10.7 | K2 | S2.2.4 | AT-FR-AC-04 | - | SPECIFIED |
| Independent coverage of criteria by interfaces and tests | §4.2.2, §5.7 | FR-AC-06 | C10, C13 | C10.10 | artifacts/design-coverage-report.schema.json | S2.4.3 | AT-FR-AC-06 | - | SPECIFIED |
| Domain-generalised interface kinds | §4.2.1 (UI/API/DB) | FR-AC-07 | C03, C10, C14 | C10.9 | artifacts/profile-definition.schema.json | S2.4.4 | AT-FR-AC-07 | - | SPECIFIED |
| Design state separate from implementation state; implementation state derived from evidence (draft.3, G11) | Alg. 1 | FR-AC-08 | C10 | C10.13 | artifacts/design-compilation.schema.json | S2.6.3 | AT-FR-AC-08 | SR-00, SR-08, NT-G11, scenario:second_increment | CONTRACT_TESTED |
| Basic interface discovery, reuse, adaptation and creation against earlier compilations and the brownfield interface catalogue (draft.4, audit H10; moved to phase 2) | Alg. 2 | FR-AC-11 | C10 | C10.15 | artifacts/design-compilation.schema.json | S2.7.1 | AT-FR-AC-11 | AU7-H10n, AU7-H10p, AU7-H10k, AU7-H10kp | CONTRACT_TESTED |
| Ancestor interface search in an organisation-wide library across projects | Alg. 2 | FR-AC-08 | C10 | C10.13 | artifacts/design-compilation.schema.json | S2.6.3 | AT-FR-AC-08 | - | DEFERRED |
| Relational criterion -> interface -> test coverage (draft.4, audit H04) | §4.2.2 | FR-AC-10 | C10 | C10.16 | artifacts/design-coverage-report.schema.json | S2.7.1 | AT-FR-AC-10 | AU7-H04n, AU7-H04p, AU7-H04r, CE-1 | CONTRACT_TESTED |
| Breaking-change policy: schema compatibility of interface-contract updates, normalised-signature duplicate guard (draft.3, G11) | Alg. 2 | FR-AC-08 | C10 | C10.4, C10.5 | artifacts/interface-contract.schema.json | S2.6.3 | AT-FR-AC-08 | SR-08, scenario:second_increment | CONTRACT_TESTED |
| Attempt budget retains the best version (draft.3, G11) | Alg. 3 | FR-AC-08 | C10 | C10.13 | artifacts/design-compilation.schema.json | S2.6.3 | AT-FR-AC-08 | - | SPECIFIED |
| Executable test obligations and interface signature semantics (draft.3, G12) | §2.1 | FR-AC-09 | C10, C13 | C10.14 | artifacts/design-compilation.schema.json | S2.6.4 | AT-FR-AC-09 | SR-08, SR-10, CE-9, scenario:design | CONTRACT_TESTED |
| Requirement decomposition by requirement.derive with behaviour-adding children sent to SPEC approval (draft.3, G01) | §2.1, Alg. 1 | FR-RQ-11 | C06, C10 | C10.1 | K2 | S1.16.9 | AT-FR-RQ-11 | SR-14, scenario:design | CONTRACT_TESTED |

Not adopted:

* Keeping the last code version when the TDD budget runs out: Unverified code is never marked done (HLD 10.3)

## P16 TraceDev (arXiv 2607.18886)

Contribution: TraceDev: traceability graph from requirements to design to code; missing-link feedback. Read: Full text.

| Mechanism | Paper section | SRS | HLD | LLD | Contract | Stories | Acceptance tests | Executable checks | Status |
|---|---|---|---|---|---|---|---|---|---|
| Automatic graph construction from requirement, design and code nodes | §3.5.1, Alg. 2 | FR-DT-04 | C13, C18 | C18.3 | artifacts/trace-link.schema.json | S2.5.1 | AT-FR-DT-04 | - | SPECIFIED |
| Semantic (LLM) requirement-to-design and AST design-to-code validation | §3.5.1 | FR-DT-05 | C13, C14, C18 | C18.4 | artifacts/trace-validation-report.schema.json | S2.5.2 | AT-FR-DT-05 | - | SPECIFIED |
| Missing-link feedback loop to designer and developer | §3.5.2 | FR-DT-05 | C13, C14, C18 | C18.4 | artifacts/trace-validation-report.schema.json | S2.5.2 | AT-FR-DT-05 | - | SPECIFIED |
| Graph as compressed context | §3.5.1 | FR-CX-01 | C12 | C12.1 | runtime/context-bundle.schema.json | S1.8.1 | AT-FR-CX-01 | - | CITED_ONLY |
| Typed trace graph: edge rules and assurance levels required for VALIDATED links (draft.3, G13) | §3.5.1, Alg. 2 | FR-DT-06 | C18 | C18.5 | artifacts/trace-link.schema.json | S2.6.5 | AT-FR-DT-06 | SR-11, scenario:traceability, excursion:trace_and_regression | CONTRACT_TESTED |

Not adopted:

* Validator agent both building and judging links: Validation runs in the independent controller with calibrated, abstaining judge (HLD 10.3)

## P17 Package hallucinations 2026 (arXiv 2605.17062)

Contribution: Package hallucination rates and defences. Read: Full text.

| Mechanism | Paper section | SRS | HLD | LLD | Contract | Stories | Acceptance tests | Executable checks | Status |
|---|---|---|---|---|---|---|---|---|---|
| Registry existence, known-hallucination list, typosquat and age checks at admission | §5, §6, §8 | FR-RL-01 | C04, C15, C19 | C19.5, C15 | K6, proposals/dependency-add.schema.json | S1.13.5 | AT-FR-RL-01 | - | SPECIFIED |

Not adopted:

* Model fine-tuning to reduce hallucinated packages: ASMH does not train models

## P18 CAID (arXiv 2603.21489)

Contribution: CAID: asynchronous isolated delegation with dependency-aware assignment and integration. Read: Full text.

| Mechanism | Paper section | SRS | HLD | LLD | Contract | Stories | Acceptance tests | Executable checks | Status |
|---|---|---|---|---|---|---|---|---|---|
| Integrated-result verification of the exact merge tree before promotion, with post-merge reconciliation (draft.5, J03) | §2.4 | FR-TG-15 | C03, C14 | C03.13 | K2, K3 | S1.17.12 | AT-FR-TG-15 | FA-J03-a, FA-J03-b, FA-J03-p | CONTRACT_TESTED |
| Versioned asynchronous coordination notices and invalidation of work against obsolete interfaces (draft.4, audit H13) | §2.4 | FR-TG-14 | C03 | C03.12 | K2 | S5.4.3 | AT-FR-TG-14 | - | SPECIFIED |
| Verified integration: merge only by the integration controller for the verified candidate, rechecked before the call (draft.4, audit H08) | §2.4-§2.5 | FR-TG-12 | C02, C03 | C03.10 | K2, K3 | S1.17.1 | AT-FR-TG-12 | AU7-H08n, AU7-H08n2, AU7-H08n3, excursion:merge_positive | CONTRACT_TESTED |
| Isolated worktrees; dependency-ready assignment; SCC grouping; integrate against latest baseline | §2.1-2.3 | FR-TG-04, FR-TG-09 | C03, C11 | C03.7, C11.5 | K2 | S5.1.1, S5.1.4 | AT-FR-TG-04, AT-FR-TG-09 | - | SPECIFIED |
| Worker cap and cost of parallelism | §4.2, App D | FR-TG-09 | C03, C11 | C03.7 | K2 | S5.1.4 | AT-FR-TG-09 | - | SPECIFIED |

Not adopted:

* Parallel workers by default: One writer by default; parallelism is optimisable in phase 5 (HLD 10.3)

## P19 DuMate-DeepResearch (arXiv 2606.07299)

Contribution: DuMate deep research: DAG plan with ready frontier, reflection gate, two-level recursion, persistent and ephemeral rubrics. Read: Full text.

| Mechanism | Paper section | SRS | HLD | LLD | Contract | Stories | Acceptance tests | Executable checks | Status |
|---|---|---|---|---|---|---|---|---|---|
| Evidence bound to the exact subtask question by an independent relevance verdict (draft.5, J05) | §2.2, Alg. 2 | FR-RS-17 | C09 | C09.17 | K2 | S2.7.10 | AT-FR-RS-17 | FA-J05-a, FA-J05-b, FA-J05-p | CONTRACT_TESTED |
| Evidence eligibility before origin counting; report-version-bound synthesis audit; per-subtask spike binding (draft.4, audits H03, H06, H07) | Alg. 2-3 | FR-RS-13, FR-RS-14, FR-RS-15 | C09 | C09.15, C09.16 | K3 | S2.7.3 | AT-FR-RS-13, AT-FR-RS-14, AT-FR-RS-15 | AU7-H03n, AU7-H03p, AU7-H06n, AU7-H06p, AU7-H07k, AU7-H07kp | CONTRACT_TESTED |
| Source discovery and content-level verification beyond papers (draft.4, audit H16) | Alg. 1-3 | FR-RS-16 | C09 | C09.15 | K3 | S5.4.4 | AT-FR-RS-16 | - | SPECIFIED |
| Research DAG with ready frontier and replanning operator | §2.2.1, Eq. 3-4, Alg. 2 | FR-RS-05 | C09 | C09.2, C09.3 | artifacts/research-plan.schema.json | S5.2.1, S5.2.2 | AT-FR-RS-05 | - | SPECIFIED |
| Reflection gate before tool actions | §2.2.1, Alg. 2 l.8-10 | FR-RS-05 | C09 | C09.4 | artifacts/research-plan.schema.json | S5.2.1, S5.2.2 | AT-FR-RS-05 | - | SPECIFIED |
| Two-level recursive search | §2.2.2 | FR-RS-05 | C09 | C09.6 | artifacts/research-plan.schema.json | S5.2.1, S5.2.2 | AT-FR-RS-05 | - | SPECIFIED |
| Persistent (4-6) and ephemeral (2-4) rubrics; writer sees persistent only | §2.2.3, Eq. 5-8, Alg. 3, App A.2 | FR-RS-05 | C09 | C09.7 | artifacts/research-plan.schema.json | S5.2.1, S5.2.2 | AT-FR-RS-05 | - | SPECIFIED |
| Six replanning triggers | App A.1 | FR-RS-05 | C09 | C09.8 | artifacts/research-plan.schema.json | S5.2.1, S5.2.2 | AT-FR-RS-05 | - | SPECIFIED |
| Adaptive stopping from ephemeral rubric | §2.2.3, Alg. 3 l.5 | FR-RS-05 | C09 | C09.10 | artifacts/research-plan.schema.json | S5.2.1, S5.2.2 | AT-FR-RS-05 | - | SPECIFIED |
| Claim grounding and cross-source verification | §2.2.3, App A.2 | FR-RS-06 | C09, C13 | C09.5 | artifacts/claim-ledger.schema.json | S2.3.2 | AT-FR-RS-06 | - | SPECIFIED |
| Iteration limits (15 outer, 10 inner, 3x3 queries) | §3 Implementation details | FR-RS-05 | C09 | C09.3, C09.6 | artifacts/research-plan.schema.json | S5.2.1, S5.2.2 | AT-FR-RS-05 | - | SPECIFIED |
| Reflection gating and dependency-success semantics; derived research outcome (draft.3, G14) | §2.2.1-§2.2.3, Alg. 2, Alg. 3 | FR-RS-09 | C09 | C09.14 | K5 | S5.3.2 | AT-FR-RS-09 | SR-09, CE-3, property:frontier, CX-7 | CONTRACT_TESTED |
| Source quality, independent claim check and final synthesis audit (draft.3, G15) | App A | FR-RS-10 | C09 | C09.14 | K5 | S5.3.3 | AT-FR-RS-10 | SR-12, SR-13 | CONTRACT_TESTED |
| Research stopping and project transition consistency (draft.3, G16) | Alg. 2 | FR-RS-11 | C09 | C09.14 | K2 | S2.6.2 | AT-FR-RS-11 | variant:failed_research | CONTRACT_TESTED |
| Isolated experiment execution with controller replay (draft.3, G03) | §2.2.3, App A.2 | FR-RS-08 | C09, C11, C19 | C09.14 | K1, K5 | S2.6.1 | AT-FR-RS-08 | SR-16, property:replay | CONTRACT_TESTED |

Not adopted:

* Test-time rubrics used as the grade of the report: Research rubrics guide only; verification rubrics are separate and calibrated (HLD 10.3)

## P20 ReproAgent (arXiv 2608.24291)

Contribution: ReproAgent: paper-to-code with implementation units, reference evidence, frozen global contract, file contracts, provenance, two validation reports and repair tickets. Read: Full text.

| Mechanism | Paper section | SRS | HLD | LLD | Contract | Stories | Acceptance tests | Executable checks | Status |
|---|---|---|---|---|---|---|---|---|---|
| Paper-contract graph integrity at freeze: unique ids, resolving and acyclic packages, resolving evidence, file projection (draft.4, audit H05) | §3.1 | FR-VR-27 | C13 | C13.18 | artifacts/paper-contract.schema.json | S5.4.2 | AT-FR-VR-27 | AU7-H05n, AU7-H05n2, AU7-H05n3, AU7-H05p | CONTRACT_TESTED |
| Implementation units with source spans and surfaces | §3.1 | FR-RS-07 | C09, C11, C13 | C09.12 | artifacts/paper-contract.schema.json | S5.2.3 | AT-FR-RS-07 | - | SPECIFIED |
| Reference evidence e=(repo,path,region,units,role,basis) | §3.2 | FR-RS-07 | C09, C11, C13 | C09.12 | artifacts/paper-contract.schema.json | S5.2.3 | AT-FR-RS-07 | - | SPECIFIED |
| Work packages and frozen global contract G=(U,W,E,A,V) | §3.3 | FR-RS-07 | C09, C11, C13 | C09.12 | artifacts/paper-contract.schema.json | S5.2.3 | AT-FR-RS-07 | - | SPECIFIED |
| File contracts and dependency-ordered generation with provenance | §3.3-3.4 | FR-RS-07 | C09, C11, C13 | C09.12 | artifacts/file-contract.schema.json, artifacts/implementation-provenance.schema.json | S5.2.3 | AT-FR-RS-07 | - | SPECIFIED |
| Preservation invariant own/proj/prov/verdict | §3.1 | FR-RS-07 | C09, C11, C13 | C09.12 | artifacts/repro-validation-report.schema.json | S5.2.3 | AT-FR-RS-07 | - | SPECIFIED |
| Requirement review and runtime validation reports | §3.4 | FR-RS-07 | C09, C11, C13 | C09.12 | artifacts/repro-validation-report.schema.json | S5.2.3 | AT-FR-RS-07 | - | SPECIFIED |
| Repair tickets protecting passed units | §3.4, App E Alg. 2 | FR-RS-07 | C09, C11, C13 | C09.12, C13.12 | artifacts/repair-ticket.schema.json | S5.2.3 | AT-FR-RS-07 | SR-20, CX-6, excursion:paper_to_code | CONTRACT_TESTED |
| Paper-contract freeze validation (draft.3, G17) | §3.2-§3.3 | FR-RS-12 | C09, C13 | C13.18 | K5 | S5.3.4 | AT-FR-RS-12 | SR-03, CE-4, excursion:paper_to_code | CONTRACT_TESTED |
| Behavioural preservation over the impact closure; protected-region edits need authorisation (draft.3, G17) | §3.4 | FR-RS-12 | C09, C13 | C13.18 | K5 | S5.3.4 | AT-FR-RS-12 | SR-20 | CONTRACT_TESTED |

## P21 PaperBenchX (arXiv 2610.39744)

Contribution: PaperBenchX: clean replay, regenerated artifacts only, hierarchical rubric over modeling, execution and validation. Read: Full text.

| Mechanism | Paper section | SRS | HLD | LLD | Contract | Stories | Acceptance tests | Executable checks | Status |
|---|---|---|---|---|---|---|---|---|---|
| Clean replay with outputs removed, network off | §3.4, App B | FR-VR-20, FR-VR-15 | C13, C17, C19 | C13.11 | artifacts/scientific-replay-record.schema.json | S1.9.1, S5.2.4 | AT-FR-VR-20, AT-FR-VR-15 | - | SPECIFIED |
| Only regenerated artifacts admissible | §3.4 | FR-VR-20 | C13, C17 | C13.11 | artifacts/scientific-replay-record.schema.json | S5.2.4 | AT-FR-VR-20 | - | SPECIFIED |
| Numeric tolerances with stated source | §3.3 | FR-VR-20 | C09, C13, C17 | C13.11, C09.12 | artifacts/paper-contract.schema.json | S5.2.4 | AT-FR-VR-20 | SR-06, property:numeric | CONTRACT_TESTED |
| Hierarchical rubric, R=Σw·s, full rate R>0.9 | §3.4, §4.2 | FR-VR-20 | C13, C17 | C13.11 | artifacts/scientific-replay-record.schema.json | S5.2.4 | AT-FR-VR-20 | SR-07, CE-8, property:rubric | CONTRACT_TESTED |
| Low reproduction rates justify expert review | §4.2, §5 | FR-VR-20, FR-RS-03 | C09, C10, C13, C17 | C13.11, C09.10 | K3 | S5.1.3, S5.2.4 | AT-FR-VR-20, AT-FR-RS-03 | - | SPECIFIED |
| Numeric comparison modes and computed reproduction verdict (draft.3, G18) | §3.3-§3.4, App B | FR-VR-24 | C13 | C13.17 | K3, K5 | S5.3.5 | AT-FR-VR-24 | SR-06, CE-7, property:numeric, CX-5a, CX-5b, CX-5c, excursion:paper_to_code | CONTRACT_TESTED |

Not adopted:

* Fully automatic reproduction verdicts: Expert review required for any positive verdict (HLD 10.3)

## P22 Agentic Harness Engineering (AHE) (arXiv 2604.25850)

Contribution: Agentic harness engineering: diagnose, change one capability, predict fixes and regressions, roll back. Read: Full text, including all appendices.

| Mechanism | Paper section | SRS | HLD | LLD | Contract | Stories | Acceptance tests | Executable checks | Status |
|---|---|---|---|---|---|---|---|---|---|
| Layered multi-trajectory diagnosis with raw-trace citations and cross-task clustering (draft.4, audit H15) | §3.2 | FR-EV-16 | C17 | C17.8 | K3 | S8.2.1 | AT-FR-EV-16 | - | SPECIFIED |
| Manifest of predicted fixes and regressions; rollback when they fail to appear | §3.1-3.3, App C | FR-EV-14, FR-EV-10 | C02, C17 | C17.6 | artifacts/harness-optimization-candidate.schema.json | S0.2.2, S8.1.2 | AT-FR-EV-14, AT-FR-EV-10 | - | SPECIFIED |
| Weak regression prediction needs full regression suite | §4.4.2 | FR-EV-14 | C17 | C17.6 | artifacts/harness-optimization-candidate.schema.json | S8.1.2 | AT-FR-EV-14 | - | SPECIFIED |
| Reminders at start of next turn, not in tool output | App C | FR-CX-03, FR-CX-04 | C02, C12 | C12.3, C12.4 | K1 | S1.8.3, S5.1.5 | AT-FR-CX-03, AT-FR-CX-04 | - | SPECIFIED |

Not adopted:

* Online self-modification during project work: Offline only with sealed promotion (A-GOV-4)

## P23 Harnesses That Improve Themselves (arXiv 2611.22299)

Contribution: Self-improving harnesses: loop structure, memory as untrusted, protected graders. Read: Full text.

| Mechanism | Paper section | SRS | HLD | LLD | Contract | Stories | Acceptance tests | Executable checks | Status |
|---|---|---|---|---|---|---|---|---|---|
| Versioned harness variants: merge, archive or route a validated change (draft.4, audit H15) | §II-§IV | FR-EV-16 | C17 | C17.8 | K3 | S8.2.1 | AT-FR-EV-16 | - | SPECIFIED |
| Optimiser loop with abstention routes | §II-§IV | FR-EV-14 | C17 | C17.6 | artifacts/harness-optimization-candidate.schema.json | S8.1.2 | AT-FR-EV-14 | - | SPECIFIED |
| Graders and logs out of agent reach; memory treated as untrusted | §VI | FR-VR-12, FR-KN-01 | C04, C13, C19, C20 | C13.1, C20 | K3 | S1.12.3, S1.9.2 | AT-FR-VR-12, AT-FR-KN-01 | - | SPECIFIED |

Not adopted:

* Self-edited graders: Graders are protected stores (ISO-2)

## P24 SWE-agent (arXiv 2405.15793)

Contribution: SWE-agent agent-computer interface: windowed viewer, capped search, syntax-guarded edit. Read: Full text.

| Mechanism | Paper section | SRS | HLD | LLD | Contract | Stories | Acceptance tests | Executable checks | Status |
|---|---|---|---|---|---|---|---|---|---|
| Syntax-guarded edit, capped search, windowed file viewer | §2, §3 | FR-RT-12 | C11, C19 | C11.6 | K1 | S1.6.2 | AT-FR-RT-12 | - | SPECIFIED |
| Tool-behaviour probes per runtime and language | §3, §5.1 | FR-RT-15 | C11 | C11.4 | K1 | S1.6.7 | AT-FR-RT-15 | - | SPECIFIED |

## P25 MAST: why multi-agent systems fail (arXiv 2503.13657)

Contribution: MAST: 14 failure modes of multi-agent systems in three categories. Read: Full text, including all appendices.

| Mechanism | Paper section | SRS | HLD | LLD | Contract | Stories | Acceptance tests | Executable checks | Status |
|---|---|---|---|---|---|---|---|---|---|
| MAST labels with confidence and evidence, separate from recovery | §4, Fig. 1, App A | FR-VR-21 | C03, C13 | C13.10 | artifacts/diagnosis.schema.json | S1.9.10 | AT-FR-VR-21 | - | SPECIFIED |
| Deterministic diagnosis-to-recovery mapping; UNKNOWN never local defect | §4, §5.3 | FR-VR-21 | C03, C13 | C13.10, C03.5 | artifacts/diagnosis.schema.json | S1.9.10 | AT-FR-VR-21 | - | SPECIFIED |
| Loop and clarification failure modes drive detectors | FM-1.3, FM-2.2 | FR-CX-03, FR-RQ-06 | C02, C04, C06, C12 | C12.3, C06.4 | K1 | S1.7.3, S1.8.3 | AT-FR-CX-03, AT-FR-RQ-06 | - | SPECIFIED |

Not adopted:

* LLM annotator as sole diagnosis source: Rule labels first, calibrated classifier second (C13.10)

## P26 Harness Engineering: eleven systems (arXiv 2609.00006)

Contribution: Cross-system study of eleven harnesses: isolation, policy, ACP, credential proxy, provider compatibility, recommendations R1-R18. Read: Full text (§1 to Appendix A and references; §9.5 onward read from the uploaded PDF; one appendix table garbled in extraction).

| Mechanism | Paper section | SRS | HLD | LLD | Contract | Stories | Acceptance tests | Executable checks | Status |
|---|---|---|---|---|---|---|---|---|---|
| OS isolation supplied by the harness | §8.5 | NFR-SE-01 | C19 | C19.1 | K1 | S1.5.1, S1.5.2 | AT-NFR-SE-01 | - | SPECIFIED |
| Policy layering and deny floor | §10.1-10.7, R11 | FR-POL-08, FR-POL-09 | C04 | C04.1 | K6 | S1.4.2, S1.4.3 | AT-FR-POL-08, AT-FR-POL-09 | - | SPECIFIED |
| Credential proxy and conformance bench | §14.4 | NFR-SE-03, FR-RT-03 | C11, C19 | C19.2, C11.4 | K1 | S1.5.2, S1.5.3, S1.6.3 | AT-NFR-SE-03, AT-FR-RT-03 | - | SPECIFIED |
| ACP transport | §13.3, R13 | FR-RT-01 | C11 | C11.2 | K1 | S1.6.1 | AT-FR-RT-01 | - | SPECIFIED |
| Provider compatibility paid once centrally; model profiles | §16.2 Rec. 2, §13.4 | FR-MR-04 | C05, C11 | C05.2, C11.3 | artifacts/model-profile.schema.json | S1.6.8 | AT-FR-MR-04 | - | SPECIFIED |
| Subagent inheritance and limits | §11, R12 | FR-RT-13 | C11, C19 | C11.4 | K1 | S1.6.3 | AT-FR-RT-13 | - | SPECIFIED |
| Lexical retrieval before vectors; skill quarantine | R14, R16 | FR-KN-01, FR-RU-01 | C04, C08, C20 | C20, C08.1 | K5 | S1.12.3, S2.1.1 | AT-FR-KN-01, AT-FR-RU-01 | - | SPECIFIED |
| Compaction by provider token counts; wall-clock caps | R7, R18 | FR-CX-02, FR-CX-03 | C02, C12 | C12.2, C12.3 | K1 | S1.8.2, S1.8.3 | AT-FR-CX-02, AT-FR-CX-03 | - | SPECIFIED |
| Middleware stack with turn, price and token limits and completion checks as protected baseline entries (draft.3, G09) | §3 Signal 2 | FR-RT-16 | C11 | C11.7 | K1, artifacts/middleware-manifest.schema.json | S1.16.7 | AT-FR-RT-16 | SR-22, excursion:middleware_hooks | CONTRACT_TESTED |

Not adopted:

* Vector index by default: Only if it beats lexical retrieval on a held-out set (R8, R16)

