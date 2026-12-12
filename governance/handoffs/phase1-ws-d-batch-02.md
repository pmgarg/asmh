# Phase 1, workstream D, batch 2: obligation sets, verification jobs, diagnosis (S1.16.4, S1.16.3, S1.9.10)

Status: CANDIDATE_READY (builder handoff; no self-acceptance). Branch `phase1/ws-d-batch-02`, stacked on
`phase1/ws-d-batch-01` (PR 19) which is stacked on `phase1/ws-a-core` (PR 18). S1.9.8 (rubrics) planned for this
batch is HELD: LLD C13.7 rule 4 and SR-07 / the reference kernel disagree on the weighted score; CR-0007 is PROPOSED
and the owner's decision is pending (AGENTS.md: stop the affected change).

## Stories

| Story | Acceptance (backlog) | Delivered | Evidence |
|---|---|---|---|
| S1.16.4 Expected obligation sets; fail verification on any missing obligation (FR-VR-23) | missing_evidence variant fails verification; obligations property test passes. | `asmh/verify/obligations.py` | `tests/dev/test_verify_obligations_jobs.py` (missing_evidence, candidate-only, empty set, stale and other-candidate evidence; 1,500-case property vs `asmh_ref.semantic.derive_obligations`) |
| S1.16.3 VERIFICATION_JOB creation by the controller; TEST_AUTHORING isolation (ISO-5) (FR-VR-22) | Job proposals from other roles are rejected; the test author cannot mount workspace, scratch or product snapshot. | `asmh/verify/jobs.py` | same file (every assurance type, four other principals refused, planner `task_graph.update` refused, eight forbidden stores, exact mode/network/identity, AUTH-4 input allow-list) |
| S1.9.10 Diagnosis records and deterministic recovery mapping with UNKNOWN (FR-VR-21) | Low-confidence diagnoses never route to REPAIR. | `asmh/verify/diagnosis.py` | `tests/dev/test_verify_diagnosis.py` (table identical to the reference; 1,500-case property equal to `asmh_ref.semantic.map_diagnosis`; malformed confidence fails closed; record recheck refuses a forged recovery) |

## What the code does

* **Obligations (C13.15, C13.16, SR-10).** Expected set = compiled test obligations covering a task criterion (all
  mandatory: the compilation schema has no flag; tier 2 needs CONTROLLER_OBSERVED) plus obligations frozen at lease
  (never dropped or weakened). Derivation counts only CURRENT observations of the current candidate; a candidate-
  reported result never satisfies a controller-observed obligation; an empty set is never complete (INV-14).
  `verification_outcome` returns FAIL on any missing or non-PASS mandatory obligation and the T12 guard values
  `obligations_complete`, `mandatory_obligations_pass`. `check_obligation_set` refuses records whose derived fields
  disagree or that are not produced by the controller.
* **Verification jobs (C13.14, AUTH-4).** `order_verification_job` builds a K5-valid task only for the controller
  service principal; `refuse_job_proposal` refuses VERIFICATION_JOB or ASSURANCE_ORDER tasks from anyone else;
  `check_mount_plan` compares a sandbox plan with the job's trust-zones profile (exact stores and modes, network,
  identity; protected stores always refused; for TEST_AUTHORING workspace, scratch, product snapshot and frozen
  candidate named explicitly); `assurance_inputs_bundle` admits only approved requirement versions, interface
  contracts and test obligations, each with a digest.
* **Diagnosis (C13.10, P25).** Same table and rules as the reference `map_diagnosis`; UNKNOWN only to DIAGNOSE.

## Checks run (local, 2026-12-12)

* New tests: 54 passed. `lint-imports` kept, `pyflakes` clean, gate-state writer check PASS, phase plan check PASS.
* Full dev suite: see the commit message and CI on the PR.

## Research fidelity

P25 (MAST taxonomy, §4 and Fig. 1): diagnosis separate from recovery, MAST FM-1.1 to FM-3.3 labels, the five modes
without a row recorded only; preserved as in the draft.6 card (C13.10), verified by differential test against the
card's reference implementation.

## Not in this batch / wiring left

* T12 guards calling `verification_outcome` (transition engine guard registry, WS-A S1.16.1).
* The sandbox manager (C19, WS-B) must call `check_mount_plan` before starting any job; this batch proves the rule,
  not the enforcement point. Protected test admission (SR-15) of `protected_test.submit` is S1.9.2 (next batch).
* LLM classifier labels need a calibrated classifier (C13.9 / S1.17.13); without one only RULE and HUMAN labels
  drive recovery.
* S1.9.8 rubrics: after the CR-0007 decision.
