# FR-EV-04 reconciliation (phase 0 exit review): builder evidence, not a verdict

Every metric marked `phase0_baseline: true` in the metric catalogue (27), from retained records only. No model call, no new trial, nothing estimated. Sources are DESCRIPTIVE (CR-0006) and are never pooled: each has its own environment digest.

| Source | Run | What | Environment |
|---|---|---|---|
| R1 | [48878798478](https://github.com/pmgarg/asmh/actions/runs/48878798478) | CR-0006 baseline, original grading | `sha256:712f4fe01938…` |
| R2 | [48933278735](https://github.com/pmgarg/asmh/actions/runs/48933278735) | isolated regrade of R1 single-step tasks | `sha256:cb93f7dd2f92…` |
| R3 | [48933288088](https://github.com/pmgarg/asmh/actions/runs/48933288088) | corrected multi-step executor | `sha256:885e580c43fe…` |

Token and cache counts: host-written gateway usage logs of R1 and R3, read on the owner's runner by `tools/usage_summary.py` in run [48991882568](https://github.com/pmgarg/asmh/actions/runs/48991882568) (no model spend). Every sample's call count and charged spend matched its report record (0 problems).

Summary: {'NONE_BY_CONSTRUCTION': 2, 'RECOVERED': 20, 'UNAVAILABLE': 5}. The 5 UNAVAILABLE metrics are deferred to S1.15.2 by CR-0006 Clarification 1 (owner approval 2026-12-12 15:31 UTC).

| Metric | Status | Source | plain_agent | best_of_n | sequential_refinement | harness_scaling |
|---|---|---|---|---|---|---|
| `agent.constraint_adherence_ccr` | UNAVAILABLE | n/a | n/a | n/a | n/a | n/a |
| `agent.constraint_adherence_strict` | UNAVAILABLE | n/a | n/a | n/a | n/a | n/a |
| `agent.cost_per_run_usd` | RECOVERED | R1 | 0.0058 | 0.0088 | 0.0066 | 0.0136 |
| `agent.cost_per_run_usd` | RECOVERED | R3 | 0.0084 | 0.0155 | 0.0087 | 0.0235 |
| `agent.recovery_rate` | RECOVERED | R3 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| `agent.task_success` | RECOVERED | R1 | 0.8727 | 0.6545 | 0.8727 | 0.7091 |
| `agent.task_success` | RECOVERED | R2 | 0.8571 | 0.7143 | 0.8571 | 0.8286 |
| `agent.task_success` | RECOVERED | R3 | 0.9000 | 0.8500 | 0.9000 | 0.8000 |
| `business.cost_per_verified_project_usd` | RECOVERED | R2 | 0.00486 | 0.009558 | 0.006336 | 0.013819 |
| `business.cost_per_verified_project_usd` | RECOVERED | R3 | 0.009369 | 0.018252 | 0.009627 | 0.029332 |
| `cost.cache_efficiency` | RECOVERED | R1 | 0.8723 | 0.8471 | 0.8641 | 0.8595 |
| `cost.cache_efficiency` | RECOVERED | R3 | 0.8067 | 0.8083 | 0.8244 | 0.8237 |
| `cost.llm_invocations` | RECOVERED | R1 | 10.4/trial | 26.0/trial | 12.1/trial | 37.2/trial |
| `cost.llm_invocations` | RECOVERED | R3 | 13.8/trial | 32.3/trial | 14.5/trial | 52.2/trial |
| `cost.pareto_frontier` | RECOVERED | R1 (frontier: plain_agent) | 0.873 @ $0.320 | 0.655 @ $0.483 | 0.873 @ $0.363 | 0.709 @ $0.747 |
| `cost.pareto_frontier` | RECOVERED | R3 (frontier: plain_agent) | 0.900 @ $0.169 | 0.850 @ $0.310 | 0.900 @ $0.173 | 0.800 @ $0.469 |
| `cost.retry_overhead` | RECOVERED | R1 | 0.0000 | 0.4995 | 0.0000 | 0.0000 |
| `cost.retry_overhead` | RECOVERED | R3 | 0.0000 | 0.4973 | 0.0000 | 0.0000 |
| `cost.tokens_per_component` | RECOVERED | R1 | in 1,248 / cw 497,508 / cr 3,406,768 / out 446,632 | in 2,094 / cw 738,606 / cr 4,104,904 / out 699,609 | in 1,498 / cw 623,421 / cr 3,973,125 / out 489,958 | in 3,250 / cw 1,288,008 / cr 7,901,670 / out 1,013,828 |
| `cost.tokens_per_component` | RECOVERED | R3 | in 660 / cw 308,134 / cr 1,289,109 / out 234,322 | in 1,272 / cw 488,346 / cr 2,065,114 / out 456,925 | in 690 / cw 279,524 / cr 1,315,129 / out 250,259 | in 2,034 / cw 814,929 / cr 3,817,775 / out 658,136 |
| `cost.usd_per_component` | RECOVERED | R1 | 0.3197 | 0.4834 | 0.3628 | 0.7473 |
| `cost.usd_per_component` | RECOVERED | R3 | 0.1686 | 0.3103 | 0.1733 | 0.4693 |
| `delivery.human_review_time` | NONE_BY_CONSTRUCTION | R1 | 0 | 0 | 0 | 0 |
| `delivery.human_review_time` | NONE_BY_CONSTRUCTION | R2 | 0 | 0 | 0 | 0 |
| `delivery.human_review_time` | NONE_BY_CONSTRUCTION | R3 | 0 | 0 | 0 | 0 |
| `delivery.interventions` | NONE_BY_CONSTRUCTION | R1 | 0 | 0 | 0 | 0 |
| `delivery.interventions` | NONE_BY_CONSTRUCTION | R2 | 0 | 0 | 0 | 0 |
| `delivery.interventions` | NONE_BY_CONSTRUCTION | R3 | 0 | 0 | 0 | 0 |
| `multistep.cumulative_regression` | RECOVERED | R3 | 0.0500 | 0.0000 | 0.0500 | 0.0500 |
| `multistep.per_step_success` | RECOVERED | R3 | 0.9667 | 0.9500 | 0.9667 | 0.9333 |
| `multistep.whole_sequence_success` | RECOVERED | R3 | 0.9000 | 0.8500 | 0.9000 | 0.8000 |
| `product.architecture_violations` | UNAVAILABLE | n/a | n/a | n/a | n/a | n/a |
| `product.hidden_acceptance_pass_rate` | RECOVERED | R2 | 0.9155 | 0.8169 | 0.9577 | 0.9127 |
| `product.hidden_acceptance_pass_rate` | RECOVERED | R3 | 0.9747 | 0.9701 | 0.9747 | 0.9655 |
| `product.nfr_targets_met` | UNAVAILABLE | n/a | n/a | n/a | n/a | n/a |
| `product.regression_rate` | RECOVERED | R2 | 0.0000 | 0.0000 | 0.0000 | 0.0000 |
| `product.regression_rate` | RECOVERED | R3 | 0.0500 | 0.0000 | 0.0500 | 0.0500 |
| `product.security_defects` | UNAVAILABLE | n/a | n/a | n/a | n/a | n/a |
| `project.build_success` | RECOVERED | R2 | 1.000 (n=35) | 1.000 (n=35) | 1.000 (n=35) | 1.000 (n=35) |
| `project.build_success` | RECOVERED | R3 | 1.000 (n=20) | 1.000 (n=20) | 1.000 (n=20) | 1.000 (n=20) |
| `project.complete_product_success` | RECOVERED | R2 | 0.857 (n=35) | 0.714 (n=35) | 0.857 (n=35) | 0.829 (n=35) |
| `project.complete_product_success` | RECOVERED | R3 | 0.900 (n=20) | 0.850 (n=20) | 0.900 (n=20) | 0.800 (n=20) |
| `project.public_interface_compatibility` | RECOVERED | R2 | 1.000 (n=30) | 1.000 (n=30) | 1.000 (n=30) | 1.000 (n=30) |
| `project.public_interface_compatibility` | RECOVERED | R3 | 1.000 (n=20) | 1.000 (n=20) | 1.000 (n=20) | 1.000 (n=20) |
| `project.repo_integration` | RECOVERED | R2 | 0.800 (n=25) | 0.760 (n=25) | 1.000 (n=25) | 0.800 (n=25) |
| `project.repo_integration` | RECOVERED | R3 | 1.000 (n=5) | 1.000 (n=5) | 1.000 (n=5) | 1.000 (n=5) |
| `project.requirement_coverage` | RECOVERED | R2 | 0.9524 | 0.8667 | 0.9524 | 0.9467 |
| `project.requirement_coverage` | RECOVERED | R3 | 0.9743 | 0.9542 | 0.9743 | 0.9410 |

Notes per metric (definitions used, limits) are in `fr-ev-04-reconciliation.json`. R1 was graded before the IR18/IR19 corrections; R2 and R3 after them. Infrastructure cost (the owner's runner) is not metered.
