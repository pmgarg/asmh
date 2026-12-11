# Candidate handoff - Phase 0 batch 3 (S0.3.4, S0.3.6, S0.3.9 CANDIDATE_READY; nothing accepted)

* Baseline 1.0.0-draft.6 (unchanged). Approved CRs: CR-0002, CR-0003. Proposed: CR-0001.
* Branch `phase0/batch-03` (contains batches 1, 2a, 2b). CI evidence: run 48722798433 on `8fb0736`, 12/12 jobs
  green (3,845 dev tests, 0 skipped; validator 20/20 checks, 157/157 negative tests). Logs in `candidates/batch-03/`.
* Stories: S0.3.4 (FR-EV-01 **mandatory control**, FR-EV-03), S0.3.6 (FR-EV-04, FR-EV-07 **mandatory control**),
  S0.3.9 (FR-EV-13). Research basis: P02 §3 (paired tests, Holm), P08 §4.4 and App A.1 (matched-budget baselines,
  infrastructure failures count as zero). Risks: R07 (pre-registered evaluations) is served by the spec digest,
  not closed.

## Requirement -> code -> test
| Item | Code | Evidence |
|---|---|---|
| S0.3.4 "Report shows n, means, 95% intervals and paired tests" | `asmh/evals/runner.py` (`run_comparison`, `render_markdown`), `asmh/evals/stats.py` | `tests/dev/test_eval_runner.py::test_report_has_n_means_intervals_paired_tests_and_matched_values` |
| FR-EV-01 refuses comparisons differing in model, total budget or mandatory-control set; reports show identical values | `preflight` (mandatory-control set = digest of the 20 mc keys; all must be set) | 5 refusal cases + missing mandatory key; no trial runs after a refusal |
| FR-EV-03 >= 5 trials per project and configuration | `preflight` | trials=4 refused |
| C17.3 infrastructure failures count as zero; SI-01 #8 budget cap | `run_comparison` | infra failure scored 0; overspending executor capped at the total budget, later trials BUDGET_EXHAUSTED and scored 0 |
| Phase 0 functional exit "runner reproduces a known reference result" | same | fixed outcome table gives hand-computed means, exact sign-flip p = 2/4096 and Holm 6/4096 |
| S0.3.9 "Report template rejects a claimed win inside the noise band" | `asmh/evals/exit_report.py::check_exit_report`, `stats.verdict` | claimed BETTER with +0.02 (MMI 0.03) refused; NO_DIFFERENCE accepted; Hypothesis property: BETTER implies mean > MMI and corrected lower bound > 0 |
| FR-EV-13 matched-budget baselines in every comparison | `preflight` requires BEST_OF_N and SEQUENTIAL_REFINEMENT configurations | refusal tests |
| SR-23 paired bound (for the later optimiser) | `stats.paired_lower_bound_t` | equals reference `semantic.paired_lower_bound` to 1e-12 |
| S0.3.6 "Template has both check sections; mandatory controls cannot be listed as removable" | `asmh/evals/contracts/phase-exit-report.schema.json` (three sections, no waiver field), `tools/gen_exit_templates.py` -> `governance/exit-reports/templates/phase-0..8.json` | mc key, requirement id, gate item and unknown name refused as removable; optimisable capability accepted; templates in sync |
| FR-EV-04 metric catalogue | `asmh/evals/contracts/metric-catalogue.yaml` (C17.2 agent, multi-step, project, product, delivery incl. five DORA, business incl. cost per verified project; C17.4 + SI-01 #11 cost telemetry) | catalogue loads and validates; populating it for the baselines is S0.3.5 |

## Builder interpretations
1. Statistics: per-task means over trials; percentile bootstrap over tasks (B = 10,000, fixed seed); paired sign-flip
   test (exact up to 16 tasks, seeded Monte Carlo above); Holm for p-values, Bonferroni for intervals.
2. Verdict rule taken literally from FR-EV-13: BETTER iff mean improvement > MMI and corrected lower bound > 0. The
   stricter SR-23 promotion rule (lower bound >= MMI) is a separate function for C17.6.
3. The phase exit-report schema is builder-defined (no K5 schema exists). Mandatory items are the phase's MC
   requirements; functional items its Must non-MC requirements.
4. The test executor is a deterministic double: it verifies the runner protocol only. Real trial executors (plain
   agent, best-of-N, sequential refinement) are S0.3.5, blocked on model access and the S0.3.7 environment.

## Limitations
* FR-EV-04 "fully populated for the phase 0 baselines" and the phase 0 optimisation target need S0.3.5.
* Sealed-set accounting (FR-EV-05) is S0.3.3 (batch 4).
* SI-01: deterministic code only; no LLM involved.
