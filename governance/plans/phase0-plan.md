# Phase 0 execution plan (Contracts and evals)

Baseline 1.0.0-draft.6 (ZIP sha256 `ff623908…5f72`, tree `d5572679…6fd1`). 23 stories, 21 first-delivered
requirements, 6 of them mandatory controls (FR-AD-01, FR-CP-13, FR-EV-01, FR-EV-02, FR-EV-05, FR-EV-07). Derived from the backlog and RTM by `tools/gen_phase_plan.py`; the frozen backlog is unchanged.

## Exit checks (06-backlog.md, verbatim intent)
* **Mandatory:** schemas, policy bundle skeleton and trust boundaries validate in CI; tier-separation and sealed-set
  access controls pass their tests; the minimal compliant benchmark environment (S0.3.7) passes its isolation tests.
* **Functional:** eval corpus registered with validity records (separate F2P/P2P), multi-step tasks and project
  metrics; runner reproduces a known reference result; validator CHK-00..CHK-12 and all negative tests green in CI.
* **Optimisation:** baselines 1-3 with variance on 10-20 eval projects (half brownfield) in the same benchmark
  environment for every configuration.

## Story inventory
| Story | Reqs (MC) | LLD / contracts | Prerequisites | Research cards | Acceptance (backlog) |
|---|---|---|---|---|---|
| S0.1.1 Create harness repo with module layout (LLD-0.1), import-linter contract and CI | NFR-MT-01 (-) | LLD-C02 LLD-C04 / K5 | - | - | CI fails on a forbidden cross-module import. |
| S0.1.2 Commit K5 JSON Schemas, examples and validation tests; generate Pydantic models | NFR-MT-01 (-) | LLD-C02 LLD-C04 / K5 | - | - | All schemas pass metaschema and example validation in CI; negative examples rejected. |
| S0.1.3 Commit K2 state-machine YAML and generated transition-table tests | NFR-MT-01 (-) | LLD-C02 LLD-C04 / K5 | - | - | Table-driven tests exist for every machine (implementations follow in phase 1). |
| S0.1.4 Write the security architecture: threat model (OWASP Agentic Top 10), trust zones, clause-level compliance map | NFR-SE-07 (-) | LLD-C19 / - | - | - | Document reviewed by Prateek; every clause row has an owner and a requirement link. |
| S0.1.5 Cross-contract validator (validate_contracts.py) with negative tests for every audit defect, run in CI | NFR-MT-01 (-) | LLD-C02 LLD-C04 / K5 | - | - | CHK-00 to CHK-12 green; every negative test detected. |
| S0.2.1 Profile bundle format with additive-only validation; Web and SaaS profile v0 | FR-AD-01 (MC) | LLD-C14 LLD-C03 / K5 | - | - | Loader rejects a profile that removes a core gate or loosens a mandatory control. |
| S0.2.2 Optimisable-capability registry with switches; mc flag in config schema | FR-EV-10 (-) | LLD-C17 LLD-C02 / - | - | P02#01, P02#02, P02#05, P04#05, P22#06, P22#07, P23#06 | Registry lists every A-GOV-2 capability; no mandatory control appears. |
| S0.3.1 Assemble 10 to 20 eval projects in task-package format (half brownfield, six v1.0 scenarios) | FR-EV-06 (-) | LLD-C17 / - | - | P09#01 | Registry has the projects with hidden tests and scenario tags. |
| S0.3.2 Task validity pipeline (fail-before, pass-after, flake removal, spec covers tests) | FR-EV-09 (-) | C17.1 / - | - | P06#07, P09#02, P10#02, P11#03, P11#05, P21#09 | Every registered task has a validity record. |
| S0.3.3 Set registry: training, validation, sealed sets; Z6 storage and access logging | FR-EV-05 (MC), FR-EV-02 (MC) | LLD-C17 / K3 | - | P01#09, P08#04, P11#04 | Sealed-set use recorded once; selection code has no tier 3 access. |
| S0.3.4 Evaluation runner with repeated trials, matched budget and statistics | FR-EV-01 (MC), FR-EV-03 (-) | C17.3 / - | - | P01#09, P08#01, P08#03, P18#08 | Report shows n, means, 95% intervals and paired tests. |
| S0.3.5 Baselines 1 to 3 (plain agent, best-of-N with harness-visible feedback, sequential refinement) in the minimal compliant benchmark environment | FR-EV-01 (MC), FR-EV-02 (MC), FR-EV-04 (-) | C17.3 / -; LLD-C17 / -; LLD-C17 / K3 | FR-EV-05, FR-EV-09 | P01#09, P08#01, P18#08 | Baseline report with variance; phase 0 exit. |
| S0.3.6 Metric catalogue and phase exit-report template with mandatory and optimisation checks | FR-EV-04 (-), FR-EV-07 (MC) | LLD-C17 / - | - | - | Template has both check sections; mandatory controls cannot be listed as removable. |
| S0.3.7 Minimal compliant benchmark environment: microVM per trial, default-deny egress with a model-provider allowlist, no credentials in the VM, sealed store separation; same profile for every configuration | FR-EV-01 (MC) | C17.3 / - | - | P01#09, P08#01, P18#08 | Isolation tests pass; every configuration in the baseline report used the same environment digest. |
| S0.3.8 Multi-step and project-level eval tasks with per-step, cumulative-regression and whole-project scoring | FR-EV-12 (-) | C17.1 / K5 | - | P07#01, P09#02, P10#01, P11#01, P12#01 | At least three multi-step sequences registered; reports show the three scores and five project metrics. |
| S0.3.9 Statistics: matched-budget scaling baselines, minimum meaningful improvement, corrected intervals | FR-EV-13 (-) | C17.3 / - | - | P02#04, P08#02, P23#08 | Report template rejects a claimed win inside the noise band. |
| S0.4.1 Commit semantic-rules.yaml and x-asmh-derived annotations; run SR-00..SR-25 and the nine audit counterexamples in CI | FR-CP-13 (MC) | C02.12 / K5 K2 | - | - | CHK-13 and CHK-14 pass in CI; each counterexample is rejected and its positive control accepted. |
| S0.4.2 Commit the reference kernel (tools/asmh_ref) and run the lifecycle simulation, variants, reachability and property tests in CI | FR-SM-13 (-) | C02.14 / K2 K5 | - | - | CI fails if any transition or proposal kind becomes unreachable, a variant fails, or the coupling mutant is not detected. |
| S0.4.3 Add the harness-scaling series to the phase 0 baselines and the SR-23 promotion check | FR-EV-15 (-) | LLD-C17 / K5 | - | P08#02 | The baseline report has parallel-sampling, sequential-refinement and harness-scaling series at matched budget; SR-23 tests pass. |
| S0.5.1 Standards control records for platform and product (document 16 as data) | FR-AD-04 (-) | LLD-C04 / K6 | - | - | Every applicable control has owner, enforcement point, evidence and test; no compliance claim. |
| S0.5.2 Vertical-slice evaluation protocol and baselines (standalone, spec-driven, best-of-N, refinement, minimal HoH) | FR-EV-17 (-) | LLD-C17 / K3 | - | - | Pre-registered endpoints and paired analysis plan reviewed before any run. |
| S0.5.3 Independent formal model (TLA+ or equivalent) of lease, approval, merge, intent and release invariants | FR-VR-30 (-) | C17.11 / K3 | - | - | Injected faults found by the model checker and reproduced as kernel regression tests. |
| S0.5.4 Standards exception classes and edition updates (final audit J09) | FR-AD-06 (-) | LLD-C04 LLD-C14 / K2 | - | - | Every row of document 16 has an exception class; NON-WAIVABLE rows have no approval route in the gate; editions re-checked. |

## Dependency-ordered batches
Backlog prerequisites (only S0.3.5 declares any: FR-EV-05, FR-EV-09) plus additional engineering dependencies
recorded here, not written into the backlog:

| Batch | Stories | Depends on | Status |
|---|---|---|---|
| 1 Contracts foundation | S0.1.1, S0.1.2, S0.1.3, S0.1.5 | - | CANDIDATE_READY (this handoff) |
| 2 Semantic rules, kernel, profiles | S0.4.1, S0.4.2, S0.2.1, S0.2.2 | batch 1 (schemas, validator CI); CR-0001 for S0.4.2 wording | Next ready |
| 3 Evaluation statistics and reporting | S0.3.6, S0.3.9, S0.3.4 | batch 1 (K5 eval-manifest, usage-record schemas) | Ready after batch 2 |
| 4 Evaluation corpus | S0.3.1, S0.3.2, S0.3.3, S0.3.8 | batch 3 runner; real brownfield repos from GitHub; Z6 sealed store (S0.3.3) | Ready (needs repo access to public projects) |
| 5 Benchmark environment | S0.3.7 | **KVM host** (absent here) | BLOCKED |
| 6 Baselines | S0.3.5, S0.4.3 | S0.3.2, S0.3.3, S0.3.7, **model API key and budget** | BLOCKED |
| 7 Standards, security, protocol, formal model | S0.5.4, S0.5.1, S0.1.4, S0.5.2, S0.5.3 | owner review (S0.1.4, S0.5.2); licensed standards texts for clause level (R08); TLC jar | Ready to draft; acceptance needs owner |

## Phase 0 risks to act on (open-risk register; phase column includes 0)
* **R05** run TLC on the TLA+ models (S0.5.3), add kernel/runtime tests for the three gaps.
* **R07** pre-registered controlled evaluations (S0.5.2) reporting unfavourable results.
* **R08** licensed clause mapping in S0.5.1; no compliance claim until then.
* **R11, R15, R16, R18, R20, R23** keep every attack suite and structural test in CI (S0.4.2 nightly full validator),
  widen generators by class; these are regression obligations, not closable in phase 0.
* **R19** requirement text includes appended amendments; the implementation reads the amended SRS (validator applies
  `amendments.py`).
* **R02** a fresh independent review per release.
* **R31** (phase 1+) release/repair/rollback gaps: no release, deploy or operations path is enabled in phase 0.

## Owner decisions needed
1. Code repository location (asked in the phase 1 planning thread; one answer serves both).
2. A KVM-capable Linux host or CI runner for S0.3.7 (and the phase 1 sandbox).
3. A model-provider API key as a CI/environment secret plus a spend limit for baseline runs.
4. An independent reviewer identity (separate session and credentials) for acceptance verdicts.
5. Review of S0.1.4 (security architecture) and S0.5.2 (evaluation protocol) when drafted.
6. CR-0001 (FR-SM-13 transition count).
