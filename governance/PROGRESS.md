# Implementation progress (durable record for the next session)

Trust the repository, not this summary: re-run `tools/verify_baseline.py`, `implementation/check_inventory.py` and
the test suite before relying on anything below (implementation/prompts/05-resume.md).

* Baseline: 1.0.0-draft.6, tag `baseline/1.0.0-draft.6` (commit 74a12fa). Verified 2026-12-11.
* **Every score of phase 0 is descriptive only and decides nothing (quarantined 27 December 2026, P0EV-01, owner decision 31):**
  the phase 0 grader ran the hidden tests in the process of the candidate. This holds for the CR-0006 baseline, its regrade, the
  multi-step report and the FR-EV-04 table, wherever this file names them (S0.3.5, S0.4.3). See
  `candidates/cr-0006-baseline/QUARANTINE.md`; remeasured at S1.15.2. The acceptance records themselves are unchanged.
* Inventory reconciliation: `governance/inventory-reconciliation.json` (exact match on all counts; no mismatches).
* Environment: `governance/environment.md`. Plan: `governance/plans/phase0-plan.md`. CRs: `governance/change-requests/`.
* Phase 0: ACCEPTED by the owner 2026-12-12 17:26 UTC at `9d81885123b800d93592b9c1dd63251f06d7e61e` (tree
  `c75e10d8d67da186f3559c368640a20803fab371`). Exit decision CRITERIA_MET from 20 owner-signed evidence records
  (INDEPENDENT_VERIFIER `owner-independent-verifier`), re-verified by the builder against the public register; all 23
  phase 0 stories ACCEPTED. Record: `governance/phase-exits/phase-0/ACCEPTANCE.md`. Carried forward: R05, R08, R31,
  residual grader-integrity risk, S1.15.2 remeasurement (incl. the 5 CR-0006 Clarification 1 metrics), SEALED-2
  unconsumed, no slice runtime-qualified, C14/waiver/production/release/deploy/ops restrictions.
* Phase 1: in progress (owner go-ahead 2026-12-12; workstreams A-D, plan `governance/plans/`).

| Batch | Stories | State | Handoff |
|---|---|---|---|
| 1 | S0.1.1, S0.1.2, S0.1.3, S0.1.5 | CANDIDATE_READY (awaiting independent review; review at phase0/batch-02 head, see addendum) | governance/handoffs/batch-01.md |
| 2a | S0.4.1, S0.4.2 | CANDIDATE_READY (CI run 48714671533 green, 157/157 NTs) | governance/handoffs/batch-02a.md |
| 2b | S0.2.1, S0.2.2 | CANDIDATE_READY (CR-0002, CR-0003 approved; CI run 48719126296 green) | governance/handoffs/batch-02b.md |
| 3 | S0.3.4, S0.3.6, S0.3.9 | CANDIDATE_READY (CI run 48722798433 green) | governance/handoffs/batch-03.md |
| review-01 | corrections IR01-IR08 to batches 1-3 | merged to `main` (PR 2, `eaa211e`); stories stay CANDIDATE_READY | governance/handoffs/review-01-fixes.md |
| 4 | S0.3.1, S0.3.2, S0.3.3, S0.3.8 | CANDIDATE_READY (merged to `main`, PR 4 `9842d4f`; CI run 48765516781) | governance/handoffs/batch-04.md |
| 7a | S0.5.1, S0.5.4 | CANDIDATE_READY (merged to `main`, PR 5 `d26a53c`; CI run 48778795759 on `f7aa798`) | governance/handoffs/batch-07a.md |
| 7b | S0.5.3 | CANDIDATE_READY (same PR); TLC 13/13 faults found, R31 reproduced | governance/handoffs/batch-07b.md |
| 7c | S0.1.4, S0.5.2 | CANDIDATE_READY (same PR); both need owner review before acceptance / before any run | governance/handoffs/batch-07c.md |
| review-02 | corrections IR09-IR17 to batches 4 and 7 | merged to `main` (PR 6, `b630530`); stories stay CANDIDATE_READY | governance/handoffs/review-02-fixes.md |
| review-03 | relevance gaps, CR-0004, CR-0005, review rate, runner admission, Z6 ingestion | CANDIDATE_READY on `phase0/review-03-fixes` (PR pending owner merge) | governance/handoffs/review-03-fixes.md |
| 5, 6 | S0.3.7 (KVM), S0.3.5 / S0.4.3 (model key) | S0.3.7 IN_PROGRESS on `phase0/s0.3.7`: microVM isolation verified on the owner's KVM runner (no-network and gateway-only runs, run 48842217096); a real trial through the gateway still needs the model key. S0.3.5 / S0.4.3 BLOCKED (model key and budget) | governance/handoffs/s0.3.7-isolation.md |
| CR-0006 | S0.3.5, S0.4.3, S0.3.7 | CANDIDATE_READY on `phase0/cr-0006-baselines`: descriptive pipeline baseline on Claude Haiku 5.5, 11 public tasks x 4 configurations x 5 trials, one environment digest, USD 1.98 of 5.50 (runs 48873889308, 48878798478); SR-23 promotion check | governance/handoffs/cr-0006-baseline.md |
| owner 2026-12-12 | S0.1.4, S0.5.2, reviewer register | S0.1.4 APPROVED by the owner with documentation updates (applied); OI-3/OI-4 closed, protocol v2 awaiting digest approval, no slice runtime-qualified; INDEPENDENT_VERIFIER key registered | governance/handoffs/phase0-owner-decisions-2026-12-12.md |
| closure | all 23 phase 0 stories | ACCEPTED (owner 2026-12-12 17:26 UTC; CRITERIA_MET at `9d81885`, 20 signed records re-verified, tests/dev/test_phase0_closure.py) | governance/phase-exits/phase-0/ACCEPTANCE.md |

Independent re-review of batches 1-3 at `main` `eaa211e` (relayed by the owner 2026-12-11 10:34 UTC; the reviewer's
record is theirs, not reproduced here): 8.8/10. IR02-IR06 and IR08 corrected within current scope; IR01 partial
(CR-0004 non-boolean floors must be resolved before real benchmark execution); IR07 partial (reviewer identity and
credential separation open). Carried obligations: hard pre-execution budget enforcement (C02.5, phase 1) and trusted
production evidence resolution. No story accepted; phase 0 is not accepted until all applicable acceptance
obligations are independently satisfied.

Open owner decisions: KVM host, model spend limit, independent reviewer identity, CR-0004 (must be resolved before real
benchmark execution). CR-0001 APPROVED and CR-0003 Erratum 1 CONFIRMED (owner, 2026-12-11 10:35 UTC). Repository: pmgarg/asmh, branch protection on.

Independent review 02 of batches 4 and 7 at `main` `d26a53c` (relayed by the owner 2026-12-11 12:29 UTC): keep the
architecture; corrections IR09-IR17. SEALED-1 retired as CONTAMINATED (repository public); its tasks are PUBLIC_DEV.
No final sealed evaluation on exposed tasks. Fresh held-out tasks, relevance reviews, CR-0004, CR-0005 and the review
rate are owner items (see governance/handoffs/review-02-fixes.md). IR07, R05, R08, R31 stay open.

Independent review 03 of `main` `b630530` (owner relay 2026-12-11 13:51 UTC) with owner decisions: ChatGPT is the
independent source reviewer (authenticated credential still to be established); held-out tasks authored outside the
repository (builder has no access); CR-0004 approved with amendments; CR-0005 approved; review rate USD 75/hour
(sensitivity 50/100); five-task protocol descriptive only; waivers stay unauthorised until C14. See
governance/handoffs/review-03-fixes.md.


**2026-12-11 14:35 UTC, CR-0004 policy register.** Owner approved (decision card) `governance/policies/asmh-trust-policy-v1.json` and `asmh-dependency-admission-v1.json`, both restatements of draft.6 FR-VR-10, FR-RL-01..05 and NFR-SE-09. Entries added to `asmh/core/contracts/approved-policies.json` with approved_by and decision_ref; complete configurations carrying these documents now validate, tampered or unregistered ones stay refused. No C14 signed owner record exists yet; the decision card is the evidence. Branch phase0/policy-approval.

**2026-12-11, review 04 corrections** (branch phase0/review-04-fixes, stacked on PR 8): reviewer provisioning/signing CLI with synthetic-key tests, task fixes (itsdangerous, rate-limiter, tenacity; 11/11 VALID, 159 admitted tests), sealed single-use reservation inside `run_comparison`, v2 policy drafts awaiting owner approval. Handoff `governance/handoffs/review-04-fixes.md`; digests `governance/reviews/review-04/task-inventory.md`. CANDIDATE_READY, not accepted.

**2026-12-11 14:52 UTC:** PR 7 (review 03 fixes) merged as d10f132; PR 8 (CR-0004 policy register) merged as 1d9b730.

**2026-12-11 15:54 UTC, policy v3 ACTIVE.** Owner approved trust v3 (sha256:aab8c6b6...) and dependency admission v3 (sha256:b6b74c38...) for Phase 0 development and configuration validation after ChatGPT review; registered ACTIVE, v1 SUPERSEDED (kept for audit), v2 never registered. Two implementation acceptance conditions recorded on the v3 entry; they need policy text changes, drafted as dependency admission v4 (sha256:762fe1aa..., awaiting approval). PR 9 merged as 7d64311.

**2026-12-11, reviewer credential integration** (branch phase0/reviewer-integration, stacked on PR 10): CONFIRMED relevance only from an owner-confirmed signed record verified with the reviewer register and keys; unsigned review files can no longer make a task eligible (UNSIGNED); public build shows SIGNED_UNVERIFIED; Z6 admissions verify signed records and take author keys from the register. CANDIDATE_READY, not accepted.

**2026-12-11 16:15 UTC:** owner approved dependency admission v4 (sha256:762fe1aa...); registered ACTIVE, v3 SUPERSEDED (branch phase0/policy-v4, stacked on PR 11).

**2026-12-11 17:17-19:54 UTC:** PR 11 merged (80aa787), PR 12 merged (dependency admission v4 ACTIVE), PR 13 merged (da2e066; S0.3.7 microVM isolation on the owner's KVM runner), PR 14 merged (first real agent trial through the gateway, USD 0.0047, key not leaked).

**2026-12-11 20:55 UTC, CR-0006 approved** (cheap-model descriptive pipeline baseline in Phase 0; full baselines remeasured at S1.15.2). Run 48878798478 COMPLETE, USD 1.913 (plus 0.063 calibration). S0.3.5, S0.4.3, S0.3.7 CANDIDATE_READY on PR 15 (438f6ed). Handoff `governance/handoffs/cr-0006-baseline.md`.

**2026-12-12 04:38 UTC, independent Phase 0 exit review 05 of 438f6ed: CRITERIA_NOT_MET** (IR18 grader isolation, IR19 cumulative regression and project metrics in the real executor, IR20 SR-23 fail closed, IR21 signed independent evidence, reviewer separation, owner reviews, exact-candidate CI). Corrections on the same branch; handoff `governance/handoffs/review-05-fixes.md`. Phase 0 is not accepted; Phase 1 is not authorised.

**2026-12-12 07:54-07:58 UTC, owner decisions.** Parallel microVM trials approved (PR 17, `phase0/parallel-trials`,
stacked on PR 16). Deadline: all nine phases within 20 days. Phase 1 starts now while phase 0 closes in parallel;
phase 0 acceptance, the review 05 verdict and the phase 1 gate are unchanged. Phase 1 runs as four workstreams (A core
state, transitions, scheduler; B policy, security, evidence and digital thread; C runtime adapters, requirements,
context, API, router; D independent verification and gates) plus EXIT, on the delivery plan
https://claude.ai/artifact/BoRZJQCtT23amsHrMLMWmJ.

## Phase 0 closure (tracked separately)

Authorisation to develop phase 1 is not phase 0 acceptance. Phase 0 stays NOT ACCEPTED until the review 05 findings
(IR18-IR21) are independently resolved and the owner confirms; open independent-evidence obligations: authenticated
reviewer records, reviewer separation, owner reviews (S0.1.4, protocol OI-3/OI-4), exact-candidate CI on the merged
commit, Anthropic key rotation. PRs 16 and 17 carry the review 05 corrections and the multi-step rerun.

## Phase 1 status rules (owner review 2026-12-12 09:34 UTC)

* Story states: IMPLEMENTED (code and tests on the workstream branch), CANDIDATE_READY (full traceability: backlog
  requirement ids, acceptance tests path::test, code refs, candidate commit SHA and its CI run), ACCEPTED (independent
  verification by someone other than the builder; never set on a workstream branch). Checked by
  `tools/check_phase_plan.py` in CI.
* Before phase 1 exit, reconcile all 105 stories, the 152 phase 1 requirements, the research-mechanism obligations
  (fidelity cards) and the applicable open risks.
* 2026-12-31 is a delivery checkpoint, not a claim of production readiness. Phase 7 (multi-node, PostgreSQL,
  Temporal) is a designed extension. Release, deploy and operations stay disabled at runtime (`asmh/core/enablement.py`)
  and in CI until phases 4 and 6 deliver their controls; R31 stays OPEN.
* Model spend: one owner-approved aggregate cap across all workstreams and runners (pending owner decision).

## Phase 1

Story ownership: `governance/plans/phase1-workstreams.json` (105 stories: A 26, B 27, C 24, D 25, EXIT 3), checked in
CI by `tools/check_phase_plan.py` (one owner per story; CANDIDATE_READY needs tests and a handoff on the owner's
branch; phases 2-8 stay NOT_STARTED; R31 open; `phase1/ws-*` branches change only their own packages; `asmh/release`
and `asmh/ops` disabled until phases 4 and 6).

| Batch | Stories | State | Handoff |
|---|---|---|---|
| WS-A 1 | S1.1.1, S1.1.3 | CANDIDATE_READY on `phase1/ws-a-core` (PR 18, stacked on PR 17) | governance/handoffs/phase1-ws-a-batch-01.md |
| WS-A 2 | S1.1.2 | CANDIDATE_READY on `phase1/ws-a-core` (PR 18) | governance/handoffs/phase1-ws-a-batch-02.md |
| WS-A 3 | S1.1.5, S1.1.4 | S1.1.5 CANDIDATE_READY; S1.1.4 IN_PROGRESS (sandbox-manager mount refusal is workstream B) | governance/handoffs/phase1-ws-a-batch-03.md |
| WS-A 4 | S1.2.2, S1.3.3 | CANDIDATE_READY on `phase1/ws-a-core` (PR 18) | governance/handoffs/phase1-ws-a-batch-04.md |
| WS-A 5 | S1.2.3 (+ S1.2.7, S1.2.8 parts) | S1.2.3 CANDIDATE_READY; S1.2.7, S1.2.8 IN_PROGRESS | governance/handoffs/phase1-ws-a-batch-05.md |
| WS-A 6 | S1.2.8 (+ AUTH-3/AUTH-4 and K5 reference forms in S1.2.3/S1.2.7) | S1.2.8 CANDIDATE_READY; S1.2.7 IN_PROGRESS | governance/handoffs/phase1-ws-a-batch-06.md |
| WS-A 7 | S1.2.4, S1.2.7 | IMPLEMENTED on `phase1/ws-a-core` (PR 18) | governance/handoffs/phase1-ws-a-batch-07.md |
| WS-C 1 | S1.6.1, S1.6.6 | CANDIDATE_READY on `phase1/ws-c-adapters` (PR 20) (from `phase1/ws-a-core` ecdf9ab) | governance/handoffs/phase1-ws-c-batch-01.md |
| WS-C 2 | S1.6.3, S1.6.4 | S1.6.4 CANDIDATE_READY; S1.6.3 IN_PROGRESS (subagent probe, FR-RT-13) on `phase1/ws-c-conformance` (PR 22) | governance/handoffs/phase1-ws-c-batch-02.md |
| WS-C 3 | S1.8.1, S1.8.2, S1.8.3, S1.17.8 | CANDIDATE_READY on `phase1/ws-c-context` | governance/handoffs/phase1-ws-c-batch-03.md |
| WS-C 4 | S1.6.5, S1.6.8, S1.14.4 | CANDIDATE_READY on `phase1/ws-c-router` | governance/handoffs/phase1-ws-c-batch-04.md |
| WS-C 5 | S1.7.1, S1.7.3, S1.7.4, S1.16.9, S1.17.7 CANDIDATE_READY; S1.7.2, S1.7.5 IN_PROGRESS (integration with WS-A/WS-B) | on `phase1/ws-c-requirements` | governance/handoffs/phase1-ws-c-batch-05.md |

**2026-12-12, workstream D batch 1** (branch `phase1/ws-d-batch-01`, stacked on `phase1/ws-a-core`): S1.11.1 gate
applicability rules and pure evaluator, S1.11.2 non-waivable enforcement and waiver expiry, S1.11.3 version-bound
approvals and staging/production readiness, in `asmh/gates`. CANDIDATE_READY, not accepted. Handoff
`governance/handoffs/phase1-ws-d-batch-01.md`.

**2026-12-12, workstream D batch 2** (branch `phase1/ws-d-batch-02`, stacked on batch 1): S1.16.4 obligation sets,
S1.16.3 verification jobs and the TEST_AUTHORING profile, S1.9.10 diagnosis mapping, in `asmh/verify`.
CANDIDATE_READY, not accepted. S1.9.8 held on CR-0007 (PROPOSED). Handoff `governance/handoffs/phase1-ws-d-batch-02.md`.

**2026-12-12, workstream D batch 3** (branch `phase1/ws-d-batch-03`, stacked on batch 2): S1.9.3 defect-report
sanitizer with cap, S1.9.4 trajectory monitor (seven shortcut behaviours). CANDIDATE_READY, not accepted. Handoff
`governance/handoffs/phase1-ws-d-batch-03.md`.
