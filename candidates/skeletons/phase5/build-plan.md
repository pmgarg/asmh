# Phase 5 build plan: adaptive engineering (skeleton workstream S-2)

Status: PLAN. Builder preparation only, written 2026-12-14 on branch `skeleton/phase5-adaptive` from `main` af97e7a.
Phase 5 is NOT authorised (governance/plans authorises phases 0, 1 and 2). No ledger entry changes; every phase 5
story stays NOT_STARTED until the owner authorises the phase. The architecture is frozen: this plan maps stories to
the baseline, it does not redesign anything.

Sources (all under `design/baseline/`): 06-backlog.md (Phase 5, E5.1 to E5.4), 07-rtm.csv, 09-acceptance-tests.md,
04-LLD.md (C03.7, C03.8, C03.10, C03.12, C03.13, C05.1, C05.2, C09.1 to C09.17, C12.4, C13.11, C13.12, C13.17,
C13.18, C17.10, C17.14), 05-contracts (K2, K5, semantic-rules.yaml, capability-availability.yaml), and the reference
kernel `design/baseline/tools/asmh_ref/` (executable specification; port the logic, never import it).

## Phase gate (backlog)

* Mandatory: parallel workers inherit sandbox, policy and budget; all earlier mandatory tests pass.
* Functional: research engine (levels 2 and 3), paper-contract pipeline, scientific replay, failure-classified
  recovery, model routing and parallel integration pass their functional acceptance tests.
* Optimisation (tracked separately, not blocking): higher success or lower cost per verified project than phase 4
  under equivalent mandatory controls.

## Prerequisites from earlier phases (check before starting)

| Needed | Delivered by | Where today |
|---|---|---|
| Integration controller, merge authorisation, exact merge-tree verification (C03.10, C03.13) | phase 1 S1.17.x (A) | `asmh/sched/integration/controller.py` |
| Diagnosis and recovery mapping (C13.10) | phase 1 (D) | `asmh/verify/diagnosis.py` |
| Routing table and pinned routes (C05.1 FR-MR-01/03), model profiles (C05.2) | phase 1 (C) | `asmh/router/routing.py`, `asmh/router/profiles.py` |
| Context strategy, compaction, loop detector (C12.2, C12.3) | phase 1 (C) | `asmh/context/strategy.py`, `asmh/context/loop.py` |
| Research level 1, claim ledger statuses PROPOSED only (C09.1, C09.5 in part) | phase 2 P2-3 (S2.3.x) | `asmh/research/` (P2-3 branch `phase2/ws-w3-*`) |
| Design compiler call edges and data flows (C10) for SCC grouping | phase 2 P2-1 (S2.4.x) | `asmh/arch/` |
| Impact analysis (C08.3) for merged-candidate regression selection | phase 2 P2-1 (S2.1.x) | `asmh/repo/` |
| Calibrated judge (C13.9; `calibrated_judge` capability, phase 4 S4.3.1) | phase 4 | not built; claim checker and requirement review need it |
| SR-23 promotion check (sealed comparison) | phase 0 S0.4.3 | `asmh/evals/promotion.py` |
| Evaluation runner, protocol, stats (C17.1 to C17.3) | phase 0 | `asmh/evals/runner.py`, `protocol.py`, `stats.py` |
| Runtime enablement gate (`RUNTIME_PHASE`, R31) | phase 1 | `asmh/core/enablement.py` (raise only by reviewed change) |

Capability availability (`asmh/arch/contracts/capability-availability.yaml`, CHK-16): `research_level2` and
`nversion` become available in phase 5 (stories S5.1.3 and S5.2.1 per the yaml). Their fallbacks
(EXPERT_REVIEW_ROUTE; one version plus TEST_REVIEW) must keep working until the capability is AVAILABLE in the
capability register (S5.3.6).

## Story map

Columns: story, LLD, requirement (MC = mandatory control), K5 records, files (skeleton on this branch -> final
owner package), acceptance (backlog text + AT pass condition), reference-kernel source to port, depends on.

### E5.1 Adaptive capabilities

| Story | LLD | Req | Records | Files | Acceptance | Port from | Depends on |
|---|---|---|---|---|---|---|---|
| S5.1.1 (L) Isolated parallel workers, worktrees, test-gated merges | C03.7 (delegate step), C11.5 | FR-TG-04 | task, execution-run | `asmh/sched/parallel/workers.py` (A) + C11 worktree/ports/DB per worker (C) | Preconditions enforced; failing merges refused. AT-FR-TG-04: parallel execution refused when any precondition (isolated worktree, stable interface contract, own tests) is missing; merge with failing post-merge tests refused | `lifecycle.py` (`impl_task`, merge flow) | C03.10/C03.13 (phase 1), C11.5 workspaces |
| S5.1.2 (M) Model escalation on repeated failure | C05.1 (phase 5 paragraph) | FR-MR-02 | model-profile, execution-run | `asmh/router/escalation.py` (C) | Escalation respects data-class providers. AT-FR-MR-02: repeated-failure tests trigger escalation that never selects a provider disallowed for the data class | n/a (rule: 2 consecutive failures of the same recovery class -> next fallback entry the data class and model needs allow) | C13.10 recovery classes, `router/routing.py` allowlists |
| S5.1.3 (L) Research levels 2 and 3, ADRs, reproduction tolerances, expert review | C09.1, C09.10, C09.11, C09.12 | FR-RS-03 | research-plan, claim-ledger, research-report, paper-contract, proposals/adr-draft, entities/architecture-decision | `asmh/research/deep/adr.py` (+ depth selector levels 2/3) | Level 3 ADRs carry expert approval. AT-FR-RS-03 (Inspection): level 2/3 ADRs carry evidence; level 3 an expert approval; before phase 5 selections give EXPERT_REVIEW_REQUIRED | `semantic.py: sr04_adr` | S5.2.1, S5.2.2, S5.3.3; P2-3 level 1 |
| S5.1.4 (L) Parallel integration protocol: SCC grouping, interface-conflict check, merged-candidate verification, stale rebase | C03.7, C03.13 | FR-TG-09 | integration-verification | `asmh/sched/parallel/integration.py` (A) | No merge without merged-candidate verification. AT-FR-TG-09: seeded overlapping units never delegated together; branch passing alone but failing after merge not merged; stale branch rebased and re-verified | LLD C03.7 pseudo-code; `lifecycle.py: merge_positive` | S5.1.1, C08.3 impact selection, C10 call edges |
| S5.1.5 (M) Optional context strategies: dual memory, error-recovery hints, event reminders | C12.4 | FR-CX-04 | (config key `context.strategy`), diagnosis labels | `asmh/context/optional_strategies.py` (C) | Each strategy compared on the validation set before enabling. AT-FR-CX-04: switchable per configuration, compared against default on the validation set | n/a | C12.2, C13.10 labels, C17 validation set |

### E5.2 Research and scientific reproduction engine

| Story | LLD | Req | Records | Files | Acceptance | Port from | Depends on |
|---|---|---|---|---|---|---|---|
| S5.2.1 (L) Research DAG, ready frontier, reflection gate, two-level search, replanning triggers | C09.2, C09.3, C09.4, C09.6, C09.8 | FR-RS-05 | research-plan | `asmh/research/deep/plan.py`, `frontier.py` | Plans schema-valid; replans cite one of the six triggers. AT-FR-RS-05: research eval set yields schema-valid plans and ledgers; no claim SUPPORTED without checker identity and matched passage; each run ends with one of five outcomes and a stopping reason | `semantic.py: sr09_research_plan, derive_outcome` | P2-3 level 1 loop |
| S5.2.2 (M) Persistent and ephemeral rubrics, stopping outcomes | C09.7, C09.10, C09.14 (G16 table) | FR-RS-05 | research-plan (rubrics, outcome) | `asmh/research/deep/rubrics.py` | Every run ends with an outcome and stopping reason (outcome derived; agents write only IN_PROGRESS) | `semantic.py: derive_outcome` | S5.2.1 |
| S5.2.3 (L) Paper contract pipeline: units, work packages, reference evidence, file contracts, provenance, two reports, repair tickets | C09.12, C13.12 | FR-RS-07 | paper-contract, file-contract, implementation-provenance, repro-validation-report, repair-ticket | `asmh/research/paper/contract.py`, `generate.py`, `repair.py` | Preservation invariant holds per unit; protected units untouched by repair. AT-FR-RS-07: own(u), proj(u), prov(u) non-empty and verdict(u) in Y for every active unit | `semantic.py: validate_before_freeze, sr03_paper_contract`; `lifecycle.py: paper_to_code` | C04.8 licence check, S5.3.4 |
| S5.2.4 (L) Scientific-reproduction verification profile: clean replay, tolerances, hierarchical rubric, expert review | C13.11 | FR-VR-20 | scientific-replay-record | `asmh/verify/scientific/replay.py` (D) | Non-regenerable cached outputs earn no credit. AT-FR-VR-20: replay records list seeds, input and source digests and regenerated artifacts; deleted-and-not-regenerated outputs score no execution or validation credit | `semantic.py: derive_replay, sr06_replay` | Z4 candidate_build/blackbox isolation (phase 1 verify/microvm), S5.3.5 |

### E5.3 N-version, research execution semantics, paper-to-code checks

| Story | LLD | Req | Records | Files | Acceptance | Port from | Depends on |
|---|---|---|---|---|---|---|---|
| S5.3.1 (M) N-version for critical components with SR-19 selection | C03.8 | FR-TG-11 | nversion-selection | `asmh/sched/nversion.py` (A) | nversion excursion passes against the real scheduler. AT-FR-TG-11: SR-19 rule tests; selects candidate with most passing obligations; rejects criteria changed after a candidate exists; CX-8 rejected | `semantic.py: derive_selection, sr19_selection`; `lifecycle.py: nversion`; `reviewer_counterexamples.py` CX-8 | S5.1.1 worktrees/ports/DB |
| S5.3.2 (M) Reflection gating, dependency-success semantics (SR-09) | C09.4, C09.14 (G14), C09.16 | FR-RS-09 | research-plan, spike-report | `asmh/research/deep/frontier.py` | SR-09 tests pass; node after failed dependency not run. AT-FR-RS-09: CX-7 rejected; frontier property test | `semantic.py: sr09_research_plan, derive_spike, sr16_spike`; `audit7_counterexamples.py` H07 | S5.2.1 |
| S5.3.3 (M) Source quality, independent claim check, final synthesis audit (SR-12, SR-13) | C09.5, C09.14 (G15), C09.15 (H03, H06), C09.17 | FR-RS-10 | claim-ledger, research-report | `asmh/research/deep/claims.py` | Single-origin decisive claims and unsupported report statements rejected. AT-FR-RS-10: RX2-A3, RX4-15 rejected; quality/freshness derived from gateway fetch log + curated catalog | `semantic.py: derive_claim, sr12_claims, derive_report_audit, sr13_report`; `audit7_counterexamples.py` H03, H06; `reviewer2_counterexamples.py` RX2-A3; `reviewer4_counterexamples.py: b15_source_identity` | calibrated judge (phase 4) for entailment; gateway fetch log (C19.2) |
| S5.3.4 (M) Paper-contract freeze validation, behavioural preservation (SR-03, SR-20) | C13.18 | FR-RS-12 | paper-contract, repair-ticket | `asmh/research/paper/contract.py` (freeze), `repair.py` (admit) | SR-03 and SR-20 tests pass. AT-FR-RS-12: incomplete contract not frozen; agent-submitted frozen contract rejected; self-authorised protected edit (CX-6) rejected; paper_to_code excursion passes | `semantic.py: validate_before_freeze, sr03_paper_contract, derive_reverify, sr20_repair` | S5.2.3 |
| S5.3.5 (S) Numeric tolerance comparison, computed reproduction verdict (SR-06) | C13.17 | FR-VR-24 | scientific-replay-record | `asmh/verify/scientific/numeric.py` (D) | Numeric property test passes; agent-set verdicts rejected (SR-00). AT-FR-VR-24: CX-5a/b/c (single seed, no comparisons, self-chosen tolerance) rejected | `semantic.py: derive_replay, sr06_replay`; CX-5 | S5.3.4 frozen contract |
| S5.3.6 (S) Retire the expert-review research fallback once level 2 is available; keep it as an option | C03.9, capability-availability.yaml | FR-SM-14 | capability-register | `asmh/research/deep/adr.py` (route), capability register entry | Register shows level 2 research AVAILABLE; expert route still accepted with a REVIEW approval. AT-FR-SM-14: CHK-16; early_phase_fallbacks variant | `negatives.py: early_phase_fallbacks` | S5.1.3, `asmh/arch/capabilities.py` |

### E5.4 Draft.4 audit corrections (phase 5)

| Story | LLD | Req | Records | Files | Acceptance | Port from | Depends on |
|---|---|---|---|---|---|---|---|
| S5.4.1 (M) N-version frozen obligation set | C03.8, C03.10 (RV9 frozen_obligations) | FR-TG-13 (MC) | nversion-selection, obligation-set | `asmh/sched/nversion.py` | AU7-H01 cases pass. AT-FR-TG-13: H01n, H01n2, H01k rejected; H01p, H01kp select the complete candidate | `audit7_counterexamples.py` H01 (lines 21 to 46) | S5.3.1 |
| S5.4.2 (M) Paper-contract graph integrity at freeze | C13.18 (draft.4 paragraph) | FR-VR-27 (MC) | paper-contract | `asmh/research/paper/contract.py` | AU7-H05 cases pass. AT-FR-VR-27: H05n, n2, n3 FAIL; H05p PASS | `audit7_counterexamples.py` H05 (lines 102 to 123) | S5.3.4 |
| S5.4.3 (L) Versioned worker coordination notices | C03.12, C03.4 (T20 fan-out) | FR-TG-14 | coordination.notice (NO K5 schema yet) | `asmh/sched/parallel/coordination.py` (A) | Obsolete-interface work suspended and replanned. AT-FR-TG-14: worker B suspended and replanned when A's interface change is accepted. Backlog: write the coordination.notice JSON Schema first and check it with the validator | n/a (kernel has only the invalidation fan-out) | OPEN ITEM OI-5.1 below |
| S5.4.4 (L) Research discovery and content-level verification | C09.15 (H16) | FR-RS-16 | research-plan (replans), claim-ledger | `asmh/research/deep/discovery.py` | Planted superseded and contradicting sources are found. AT-FR-RS-16: research benchmark with planted superseded and contradicting sources | n/a | S5.3.3 |
| S5.4.5 (L) Vertical slice 3: research-paper algorithm with clean replay | C17.10, C17.13 | FR-EV-17 | eval-manifest, scientific-replay-record | `asmh/evals/research_slice.py` (A/EXIT) | Numerical results replayed independently within frozen tolerances. SLICE-3 = Al-Mohy and Higham 2009 matrix exponential (owner OI-3, 2026-12-12) | n/a | all E5.2 and E5.3 |
| S5.4.6 (L) Controlled evaluations against baselines (J12) | C17.14 | FR-EV-20, FR-EV-17 | eval-manifest, usage-record | `asmh/evals/research_slice.py` (runs via existing runner) | Pre-registered protocol; paired differences with intervals per category, unfavourable results included. AT-FR-EV-20 | `asmh/evals/protocol.py`, `stats.py` (existing) | S5.4.5; protocol digest owner approval; paid runs only through A's reservations |

## Skeleton on this branch (fail closed)

Every function below raises `asmh.core.api.Unavailable` (503, fail closed) with `story`, `phase=5` and `operation`
extensions. Nothing is exported from any `api.py`, nothing imports these modules, and they count toward no
acceptance criterion (AGENTS.md: a tracked stub). `tests/dev/test_phase5_skeleton.py` proves that every declared
operation refuses, that each module's declared K5 record schemas exist and their baseline examples validate and
parse into the generated model, and that no production module imports a skeleton.

| File | Operations | K5 records |
|---|---|---|
| `asmh/sched/parallel/workers.py` | `check_parallel_preconditions`, `delegate_unit` | task |
| `asmh/sched/parallel/integration.py` | `plan_parallel`, `integrate_branch` | integration-verification |
| `asmh/sched/parallel/coordination.py` | `submit_notice`, `route_interface_change` | (none; OI-5.1) |
| `asmh/sched/nversion.py` | `open_nversion`, `select_candidate` | nversion-selection, obligation-set |
| `asmh/router/escalation.py` | `escalate` | model-profile |
| `asmh/research/deep/plan.py` | `plan_check`, `replan` | research-plan |
| `asmh/research/deep/frontier.py` | `ready_frontier`, `reflect`, `run_research` | research-plan, spike-report |
| `asmh/research/deep/rubrics.py` | `persistent_rubric`, `ephemeral_rubric`, `derive_outcome` | research-plan |
| `asmh/research/deep/claims.py` | `check_claim`, `audit_report` | claim-ledger, research-report |
| `asmh/research/deep/discovery.py` | `traverse_citations`, `track_versions`, `search_contradictions` | research-plan, claim-ledger |
| `asmh/research/deep/adr.py` | `select_depth`, `synthesise_adr`, `route_expert_review` | research-report |
| `asmh/research/paper/contract.py` | `prepare_units`, `plan_packages`, `validate_before_freeze`, `freeze_paper_contract` | paper-contract, file-contract |
| `asmh/research/paper/generate.py` | `generate_files` | implementation-provenance |
| `asmh/research/paper/repair.py` | `validate_and_repair`, `admit_repair_ticket` | repro-validation-report, repair-ticket |
| `asmh/context/optional_strategies.py` | `dual_memory_bundle`, `recovery_hint`, `reminders` | diagnosis |
| `asmh/verify/scientific/replay.py` | `replay` | scientific-replay-record |
| `asmh/verify/scientific/numeric.py` | `compare`, `derive_reproduction` | scientific-replay-record |
| `asmh/evals/research_slice.py` | `run_research_slice`, `run_controlled_evaluation` | eval-manifest, usage-record |

Final package ownership when phase 5 opens follows the phase 1 split: A owns `sched/`, C owns `router/`, `context/`,
D owns `verify/`, A/EXIT owns `evals/`; `research/` goes to whichever thread the owner assigns (P2-3 builds level 1
there in phase 2). Moving a skeleton file is allowed; changing its refusal into behaviour is the story's work.

## Build order (dependency order, one small batch at a time)

1. **Batch 5a, pure rules first (deterministic, no LLM; SI-01 rule 1):** S5.3.5 numeric comparison + SR-06,
   S5.3.4/S5.4.2 `validate_before_freeze` + SR-03 + SR-20, S5.3.1/S5.4.1 SR-19 with frozen obligation sets,
   S5.3.2 SR-09 frontier + SR-16 spike binding, S5.3.3 SR-12/SR-13. All are ports of `asmh_ref/semantic.py` with the
   AU7, CX and RX cases as tests. Cheapest batch; no model spend.
2. **Batch 5b, scheduler:** S5.1.1 preconditions + worktree/port/DB isolation, S5.1.4 plan_parallel (Tarjan SCC,
   conflict marks, greedy critical path, `max_workers` 2) + integrate_branch on the phase 1 integration controller,
   S5.4.3 coordination notices (after OI-5.1), S5.3.1 nversion excursion against the real scheduler.
3. **Batch 5c, router and context:** S5.1.2 escalation (2 consecutive same-class failures), S5.1.5 optional
   strategies behind `context.strategy` (off by default).
4. **Batch 5d, research engine:** S5.2.1, S5.2.2, S5.1.3, S5.3.6, S5.4.4. Planner/reflect/inner search are LLM
   steps; everything around them (plan_check, frontier, triggers, outcome, eligibility) is deterministic.
   Use the cheapest adequate model for inner search (SI-01 rule 6) and record usage per component (rule 11).
5. **Batch 5e, paper-to-code:** S5.2.3 prepare/plan/generate/validate-and-repair, S5.2.4 replay profile.
6. **Batch 5f, evidence:** S5.4.5 SLICE-3 replay, S5.4.6 controlled evaluations (paid; through A's reservations,
   each run under USD 5; protocol digest owner-approved before any run).
7. **Exit:** phase 5 exit report from `governance/exit-reports/templates`, cumulative regression, owner decision.

## Open items for next week

* **OI-5.1 (design gap, needs a CR):** S5.4.3 requires a K5 JSON Schema for `coordination.notice` (LLD C03.12) before
  code. `design/` and `asmh/schemas/k5/` are forbidden paths; the schema must come through a CR and an approved
  overlay (as CR-0002/CR-0003 did). The skeleton names the C03.12 fields in its docstring only.
* **OI-5.2:** capability-availability.yaml lists `nversion` under story S5.2.1 while the backlog puts N-version in
  S5.3.1. Record as an observation; ask the owner whether a clarification CR is wanted before S5.3.6 updates the
  register.
* **OI-5.3:** the claim checker (S5.3.3) and requirement review (S5.2.3) need the calibrated judge (phase 4
  S4.3.1). Until then they must route to HUMAN_REVIEW per capability-availability.yaml (`calibrated_judge`).
* **OI-5.4:** TBC values to confirm with the owner when the phase opens: `max_workers` 2, N-version `n` 2,
  escalation after 2 failures, T_max 15, reflection rounds 2, depth 3, repair budget 3, R thresholds 0.9 and 0.5.
* Paid runs: only S5.4.5/S5.4.6 need model spend; estimate per run before reserving.

## Batch 2 status (2026-12-15, branch `skeleton/phase5-rules`)

Batch 5a's deterministic rules are ported, still with no ledger change and nothing enabled at runtime:

| Rule | Production function | Gated operation (refuses below runtime phase 5) |
|---|---|---|
| numeric comparison, SR-03 freeze validation, SR-06 verdict, SR-20 preservation | `asmh/verify/scientific/rules.py` | `numeric.compare`, `numeric.derive_reproduction` |
| SR-19 N-version selection with frozen obligation set | `asmh/sched/nversion_rules.py` | `nversion.select_candidate` |
| SR-09 frontier and outcome, SR-12 claims, SR-13 audit, SR-16 spike replay | `asmh/research/deep/rules.py` | `frontier.ready_frontier`, `rubrics.derive_outcome`, `claims.check_claim`, `claims.audit_report` |

Proof: `tests/dev/test_phase5_rules.py` swaps the production functions into the frozen reference kernel and runs its
own counterexample suites on them (AU7-H01, H03, H05, H06, H07 incl. kernel paths; CX-5 to CX-8; RX2-A3; RX4-15):
all pass; a control with accept-everything stubs fails the same suites; differential property tests for the numeric,
spike and re-verification rules. Production forms that differ on purpose: RFC 8785 record digests for subtask specs,
security-module host canonicalisation, an unknown numeric mode fails closed.

Still open in 5a: the C09.16 binding of a spike report to the subtask definition it answered (controller records,
built with the RESEARCH proposal path); `research/paper/*` operations stay refusing until `asmh.verify.api` exports the
SR-03/SR-20 functions (D owns that file); the CLAIM_CHECK entailment needs the calibrated judge (phase 4).
CR drafts for OI-5.1 and OI-6.1: `candidates/skeletons/cr-drafts/`.
