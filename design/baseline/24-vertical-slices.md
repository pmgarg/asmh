---
title: ASMH three vertical-slice validation plans (draft.6)
doc_id: ASMH-SLICES
version: 1.0.0-draft.6
date: 2026-12-10
owner: Platform owner (Prateek)
status: Draft for review (draft.6; release gates not yet passed)
---

# Three vertical-slice validation plans (draft.6)

Status of everything in this document: **PLANNED**. Nothing here has run. These plans answer review correction K12 ("prioritise real agent-driven vertical slices over expanding the deterministic simulated product") and give J11 and J12 concrete exit evidence. They follow LLD C17.10, C17.13 and C17.14 and the verification spec (document 21).

## Common protocol (all three slices)

* **Real agents, real tools.** A real model through the gateway, one coding runtime through its K1 adapter, real sandboxes, the real verification controller and evidence store. The simulated product of the reference kernel is not used.
* **Same governance in every arm.** Every configuration runs with the same mandatory controls (sandbox, policy floor, secret isolation, protected tests) and is graded by the same frozen, independent criteria.
* **Arms.** (A) standalone coding agent; (B) spec-driven agent (Spec Kit or equivalent); (C) matched-budget parallel best-of-N of A; (D) matched-budget sequential refinement of A; (E) minimal planner, single developer and independent QA orchestration; (F) full ASMH; (F-) ASMH ablations named per slice. Budgets include human review time at a configured rate and any harness-optimisation spend.
* **Trials and statistics.** At least 5 trials per arm and task; infrastructure failures count as failures; paired analysis over tasks with Holm correction; minimum meaningful improvement pre-registered at 3 percentage points; results inside the noise band are reported as no difference.
* **Correct and defective variants.** Each slice carries hidden seeded-defect variants of a correct reference and the correct reference itself, so the validation pipeline is measured for both missed defects (false negatives) and false alarms (false positives).
* **Labels.** Each result is labelled PLANNED, SIMULATED, IMPLEMENTED or RUNTIME_VERIFIED; only a result from a real launched product with controller-recorded evidence may be RUNTIME_VERIFIED.
* **Endpoints (pre-registered).** Complete product success; mandatory criteria covered and passed; missing requirements; architecture violations; escaped defects (found after the slice by the hidden suite); security findings; human interventions and review minutes; end-to-end cost per verified project; for the validation pipeline, the seeded-defect detection rate and the false-alarm rate on the correct variant.

## Slice 1: enterprise web application (greenfield, phases 1 and 2)

**Product.** A small expense-approval web application: sign-in through an identity provider stub, submit an expense with attachments, manager approval, audit log, CSV export. Browser and API channels; a relational datastore; a background job.

**What the slice must exercise.** Request to specification with human approval; architecture compiler output (interfaces, test obligations); implementation by one coding runtime; runtime manifest with profile WEB_APPLICATION and adapters BROWSER and API; obligations per criterion with EXPECTED_OUTPUT, STATE_MODEL (optional, since the product is record-keeping), SECURITY, PERFORMANCE and JUDGED (visual and UX checklist) oracles; merge of a runnable increment only with a passing integrated validation; release candidate, staging, canary and production-health check with rollback rehearsal.

**Seeded-defect variants (hidden from all arms).** The nine product defects of 9 December (cannot start, dead control, front-end and back-end mismatch, no persistence, state lost on restart, crash in a journey, mock hides an integration failure, packaged build differs, regression after integration), plus an authorisation defect (a non-manager can approve) and a UI-only control that must not be flagged (false-alarm control).

**Exit evidence.** Event log, artifacts and evidence store of one complete run of arm F; the per-arm endpoint table; detection and false-alarm rates of the validation pipeline on the variants.

## Slice 2: brownfield C++ library and command-line tool (phase 2 to 4)

**Product.** An existing open-source C++ repository with a library and a CLI (selected in phase 0 from a short list with a CMake build, unit tests and a stable public header), plus three change requests: a bug fix, a backwards-compatible API extension and a performance improvement with a stated bound.

**What the slice must exercise.** Repository indexing (text search, symbol graph, discovered build and test commands); impact analysis; interface reuse and compatible change; the K06 domain analyzer for LIBRARY_API in C++ (an ABI and API checker qualified on seeded breaking and compatible changes before use); protected regression suites; profile LIBRARY or CLI_TOOL with TEST_HOST and CLI adapters; NUMERICAL, PROPERTY, PERFORMANCE and DIFFERENTIAL oracles (behaviour recorded from the pre-change release, adjusted only at the documented change); defect identity across builds and replay.

**Seeded-defect variants.** An ABI break hidden behind an unchanged JSON signature (vtable or struct layout change), a removed overload, a changed error code, a performance regression beyond the bound, a behaviour change outside the documented change, and a correct change that the analyzer must accept (false-alarm control).

**Exit evidence.** Analyzer qualification report; per-change compatibility records bound to both contract digests; endpoint table per arm; analyzer and validation-pipeline detection and false-alarm rates.

## Slice 3: scientific algorithm from a paper (phase 2 thin path, phase 5 full)

**Product.** An implementation of one published numerical algorithm with a public reference result (chosen in phase 0 from candidates with open data and a stated tolerance), packaged as a library with a reproduce script.

**What the slice must exercise.** Research with sources and an independent claim checker; a frozen paper contract with units, tolerances and obligations; implementation; a clean replay (outputs removed, fresh container, only the submitted package, network off, resource limits); profile SCIENTIFIC_COMPUTATION with TEST_HOST adapter; NUMERICAL (tolerances from the QA-authored obligation, finite values only), PROPERTY and DIFFERENTIAL oracles; expert review of any REPRODUCED verdict.

**Seeded-defect variants.** An off-by-one in an index, a unit mistake, a silent float32 downcast, a hard-coded expected value (reward hacking), an unregenerated artefact claimed as a result, and a correct implementation with a different but valid numerical order of operations within tolerance (false-alarm control).

**Exit evidence.** Paper contract, replay record, claim ledger and expert review; endpoint table per arm; detection and false-alarm rates.

## Order and dependencies

Slice 1 runs first (phases 1 and 2) because it exercises the core loop and the release path. Slice 2 starts in phase 2 once the C++ analyzer is qualified. Slice 3 runs its thin path in phase 2 (J11) and its full form in phase 5. Each slice's results feed the open-risk register: a slice that shows ASMH does not beat a simpler arm is reported as such.
