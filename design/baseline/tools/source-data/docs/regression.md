---
title: ASMH architecture regression report (draft.4, draft.5, draft.6)
doc_id: ASMH-REGRESSION
version: x
status: x
---

# Architecture regression report: draft.4, draft.5 and draft.6

Prateek's brief of 10 December 2026 sets draft.4 as the regression baseline and draft.5 as the functional baseline: draft.6 may add and correct, but must not lose or silently weaken anything either baseline had. This report answers that in three parts: the frozen architecture, the structural contents of the design, and every research mechanism.

## 1. Frozen architecture

| Property | Draft.4 | Draft.5 | Draft.6 |
|---|---|---|---|
| Components | 20 | 20 | 20 (unchanged ids) |
| Phases | 9 | 9 | 9 |
| Planes and agent roles | v1.0 | v1.0 (product validation added as a C13 job profile, not an agent) | v1.0 (no new agent or plane; exploration and judged checks are C13 job profiles) |
| State machines and transitions | 13 machines, 105 transitions | 13, 105 | 13, 105 |

## 2. Structural contents

Computed by `tools/regression_check.py` (output `work/regression-structural.json`). The check fails if any requirement id disappears, a mandatory-control flag is lowered, a priority changes, or a schema file, LLD section, guard predicate or state-machine transition disappears.

| Item | Draft.4 | Draft.5 | Draft.6 | Lost against draft.4 | Lost against draft.5 |
|---|---|---|---|---|---|
| Requirements | 239 | 259 | 259 (34 amended in text) | 0 | 0 |
| Mandatory-control requirements | 113 | 128 | 128 | 0 lowered | 0 lowered |
| Priority changes | | | | 0 | 0 |
| JSON Schemas | 121 | 128 | 128 (fields added: interface binding, check weights and limits, failure classes, prohibitions) | 0 | 0 |
| LLD sections | 164 | 176 | 177 (C13.24 added; draft.6 paragraphs in 11 sections) | 0 | 0 |
| Guard predicates | 96 | 99 | 99 | 0 | 0 |
| State-machine transitions | 105 | 105 | 105 | 0 | 0 |
| Reference-kernel lines (tools/asmh_ref) | 8,929 | 15,396 | about 17,000 | | |

## 3. Functional changes

**Draft.4 to draft.5.** Final-audit fixes J01 to J07 in the kernel (sound schema containment, mandatory feasibility, judge requalification, evidence closure), bounded formal models M1 to M6 (J08), standards update (J09), specified slices and evaluations (J10 to J12), and Autonomous Product Validation (C13.23, FR-VR-32 to FR-VR-39) with nine seeded-defect tests on a simulated product. Review rounds 11 to 21 fixed bypasses each round.

**Draft.5 to draft.6.** Draft.5 validated every product as a record-keeping web application (journeys plus a shadow state model). Draft.6 keeps every draft.5 control and test and generalises them:

* Product validation: profile, adapters, oracle registry (12 types, the shadow model now optional), obligations per criterion, runnable-increment enforcement, versioned replacement, cross-build defects, production health to incident (K01, K02, K04, K07 to K10).
* Interface compatibility: domain analyzers bound to contract digests, UNKNOWN otherwise (K06).
* Research fidelity: the ten draft.5 WEAKENED mechanisms restored (P01 runtime check, P06 judge and checklist items, P09 fresh install and disjoint review, P10 weights, limits, failure classes and prohibition review) and new mechanisms from P13, P17, P22 to P26 made executable.
* Nothing removed: the draft.5 APV-01 to APV-24 and the round-21 attacks still run; the draft.5 shadow model still runs where a profile declares STATE_MODEL. Behaviourally this is a weakening against draft.5 that the first version of this report did not state: the profile comes from the untrusted manifest, so a stateful product can omit STATE_MODEL, and independent review round 23 showed a product that persists nothing reaching DEPLOYED that way (RV23-K07-b to d, risk R20). Draft.6 round 2: durable state is now decided by the approved design (STATEFUL designs need a STATE_MODEL restart journey whatever the manifest says), and coverage counts only QA-attested obligations, so this weakening is closed in the kernel (not yet reviewed).

## 4. Mechanism-level comparison

The table below lists every fidelity card with its draft.4, draft.5 and draft.6 realisation (generated from `tools/source-data/fidelity`). A WEAKENED or REMOVED verdict would need Prateek's approved change proposal; draft.6 has none. Where draft.4 or draft.5 had no realisation (a mechanism earlier drafts missed), the draft.4 or draft.5 column says so.

{{REGRESSION_TABLE}}

## 5. What this report does not show

It compares designs and reference-kernel behaviour. It does not show that any of the three drafts works on a real product, and it does not replace an independent review. The test suites cited run on simulated inputs.
