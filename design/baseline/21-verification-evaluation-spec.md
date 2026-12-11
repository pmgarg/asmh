---
title: ASMH verification and evaluation specification (draft.6)
doc_id: ASMH-VES
version: 1.0.0-draft.6
date: 2026-12-10
owner: Platform owner (Prateek)
status: Draft for review (draft.6; release gates not yet passed)
---

# Verification and evaluation specification (draft.6)

This document gathers in one place how ASMH decides that work is correct (verification and product validation, component C13), how ASMH itself is evaluated (C17), and how the deterministic mechanisms of the design are tested before any real build exists. It is a reading guide over the SRS, LLD and contracts: where it and they differ, the SRS and LLD win. Nothing here claims that a real product has been validated: every result below comes from the reference kernel (`tools/asmh_ref`) on simulated inputs, so it is CONTRACT_TESTED at most.

## 1. Kinds of assurance

ASMH reports six kinds of assurance separately and never lets one stand in for another (FR-VR-37):

| Kind | What it shows | Where |
|---|---|---|
| Code verification | build, static analysis, type checks, architecture fitness, protected-region and dependency checks | C13 levels 0 to 2 (LLD C13.2, C13.4) |
| Automated test execution | protected and candidate tests on a frozen read-only snapshot, rebuilt in a clean sandbox | C13.3, FR-VR-14, FR-VR-15 |
| Interactive exploratory verification | an exploration job drives the running product and reports hypotheses | C13.24, FR-VR-34 |
| Complete product validation | every mandatory obligation PASS on the exact subject, environment, manifest and requirement versions | C13.23, C13.24, FR-VR-32 to FR-VR-39 |
| Stakeholder acceptance | a human decision bound to the evidence it relied on | C14 gates, C04 approvals |
| Operational verification | staging checks, canary and production health, with incident and rollback | C16, FR-VR-37, K10 |

## 2. Verification pipeline (C13)

The verification controller is trusted and runs outside every worker; candidates run untrusted (LLD C13.1). Levels 0 to 5 are selected by risk and task kind (C13.4). Graders, protected tests, verifier logs and evidence are read-only to every agent and stored outside every sandbox (FR-VR-12). The verifier tests a frozen candidate, never edits it, and records unsupported claims as gaps (P01, FR-VR-14). Defect reports pass through a sanitiser before they reach the builder, so protected tests do not leak (C13.8).

**Judges.** Model-backed judges are used only where no executable oracle exists (visual quality, semantic UX, code review against prohibitions). A judge is calibrated against independent labellers, sized by the 95% Wilson bound, requalified on a schedule and suspended on a credible failed or invalid requalification (C13.9, C13.21, C13.22). The controller decides from the judge's item verdicts deterministically: no qualified judge gives UNVERIFIABLE, a critical item FAIL gives FAIL, detail items never decide (P06, LLD C13.24).

**Diagnosis.** Failures are labelled (engineering labels and the 14 MAST modes) with confidence and evidence; one deterministic function maps labels to a recovery action, rule labels first; UNKNOWN only diagnoses and escalates, never repairs a guessed cause (P25, C13.10).

## 3. Product validation (C13.23, C13.24)

The product validation design separates five concerns: product profile, runtime adapters, adaptive exploration, oracles and the deterministic gate. The requirements are FR-VR-32 to FR-VR-39 as amended in draft.6.

* **Obligations per acceptance criterion.** Each mandatory criterion of an approved requirement is covered by a journey or a check (channel, public actions, oracle), at least one of them authored by QA. Candidate tests never cover a criterion alone.
* **Oracles.** EXPECTED_OUTPUT, NUMERICAL, PROPERTY, STATE_MACHINE, PROTOCOL, TEMPORAL, PERFORMANCE, VISUAL, SECURITY, DIFFERENTIAL, JUDGED and the optional STATE_MODEL. Each returns PASS, FAIL or UNVERIFIABLE; anything it cannot evaluate is UNVERIFIABLE.
* **Black box first.** Check actions are limited to the channel's public operations. White-box inspection (logs, database, probes, source) may corroborate or contradict a verdict but never passes a criterion alone (P01).
* **Execution limits.** Checks carry weights, time and memory limits and failure classes; the execution score is diagnostic, the gate needs every mandatory obligation (P10).
* **Fresh install.** Install runs only from the committed script in a fresh sandbox with network limited to declared dependencies (P09).
* **Runnable boundaries.** Every increment is runnable unless an architect classifies it as foundation work; a runnable increment cannot merge without an active manifest and a current PASS of the exact merge tree (K04).
* **Defects.** Stable identity across builds, independent replay on each build, closure only after a replay without recurrence (K09). Production-health failures open an incident and apply rollback, suspension or repair by risk (K10).
* **Seeded-defect acceptance.** The nine seeded-defect tests requested on 9 December (cannot start, dead control, front and back end incompatible, no persistence, state lost on restart, crash in a journey, mock hides an integration failure, packaged differs from development, regression after integration) are APV-01 to APV-09; they pass on the simulated product only.

## 4. Evaluation of ASMH itself (C17)

* **Comparison protocol (C17.3).** Same model, same total budget including optimisation spend, same mandatory controls; at least 5 trials per project and configuration; infrastructure failures count as zero; paired analysis with multiple-comparison correction; a configuration is better only above the pre-registered minimum meaningful improvement.
* **Baselines (C17.7, C17.14).** Matched-budget parallel best-of-N, sequential refinement and harness scaling; a standalone coding agent, a spec-driven agent and a minimal planner, developer and QA orchestration.
* **Metrics (C17.2).** Task success, strict constraint compliance, recovery rate, cost per verified project, per-step and cumulative regression, project-level build, coverage, interface and integration success, escaped defects, human intervention.
* **Harness optimisation (C17.6, C17.8).** Offline only, on optimisable keys, one key per candidate. Each candidate is a manifest with predicted fixes and regressions; the next round's attribution keeps or rolls back each edit (P22). Promotion needs the paired SR-23 win against matched-budget baselines, the Stage-3 gate (changed code executed, runtime tokens within the cap, disjoint development, validation and held-out pools; P23), a passing behavioural security suite and a HARNESS_PROMOTION approval. Variants validated under an older policy are STALE until re-tested.
* **Vertical slices (document 24).** Three planned slices (web application, brownfield C++, scientific algorithm) with correct and defective variants and pre-registered endpoints.

## 5. How the deterministic mechanisms are tested

The brief of 10 December asks for invariants, formal models and property tests for deterministic mechanisms, and asks to stop growing the simulated application. Draft.6 adds no new simulated product; each new rule is a pure function or a small kernel operation with example cases and a seeded property test:

| Mechanism | Function | Property test |
|---|---|---|
| Constraint graph (P13) | `semantic.evaluate_constraint_graph`, `constraint_graph_conflicts` | 600 random graphs |
| Dependency admission (P17) | `admission.admit` | 800 random registry views |
| Edit attribution (P22) | `semantic.attribute_manifest` | 800 random rounds |
| Stage-3 gate (P23) | `semantic.stage3_gate` | 500 random observations |
| Builder tools (P24) | `aci.apply_edits`, `replace_unique`, `view`, `search` | 1,000 random files and edits |
| Diagnosis mapping (P25) | `semantic.map_diagnosis` | 1,500 random label sets |
| Domain analyzers (K06) | `semantic.domain_verdict`, `Kernel.record_compat_analysis` | 500 random interfaces |
| Oracles (K01, P06, P07, P10) | `oracles.evaluate`, `run_checks` | example cases per type |
| Wiring of rules into kernel paths (round 2) | STR-19 AST reachability over kernel.py, surface.py and predicates.py; `semantic.WIRING_EXEMPT` | every public rule reached or listed with a category; stale entries fail |
| Component integration (round 2) | `integration_walk.py`: participation of the 20 components and cross-component invariants X1 to X9 on the main lifecycle | the main lifecycle (two releases, a requirement change, a repair) and flow B (accepted constraint, admitted dependency, non-release branch, documentation-only merge, diagnosed retry; X10 to X14); a failure is an architecture bug |

Earlier suites stay in every build: the structural tests STR-01 to STR-19 (including generative faulty products and the ajv differential test), six bounded formal models M1 to M6 with seeded faults (C17.12; TLA+ text only, TLC not run), and the regression suites of review rounds 7 to 21. The architecture regression check (`tools/regression_check.py`) compares draft.6 with draft.4 and draft.5 and fails on any lost requirement, lowered mandatory control, schema, LLD section, guard or transition.

## 6. Limits

* The product, adapters, explorer and judges are simulated; no real product has been launched (J11, J12 open; APV is not RUNTIME_VERIFIED).
* Formal models are bounded and were not model-checked with TLC (J08 open).
* Property-test generators were written by the author of the rules (risk R18); the independent review samples them.
* External analyzers and tools named in the LLD are examples; each must be qualified before registration (risk R17).
