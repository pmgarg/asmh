# Evaluation report phase0-pipeline-baseline (DESCRIPTIVE, COMPLETE)

Pre-registered spec sha256:1a02ec91b1199046d053192f803cf24f00bc33e87d646afc5ba7b2ca1f4b4790. Model claude-haiku-5-5, total budget 1.25 USD per configuration (including optimisation spend), mandatory controls sha256:aac5614e77911ef4caa08474e9cf1894622f568375a07357284a4493cfa7f069 (identical in every configuration). 5 trials per task, 11 tasks. Minimum meaningful improvement 0.03. Budget enforcement: settlement-checked (hard cap before spending is the executor's and gateway's).

Benchmark environment: sha256:712f4fe01938b7bce493316204dbc542269f28b2d1f71ea022c3b0b92aefa098.

| Configuration | Role | n tasks | n trials | Mean | 95% interval | Spend USD | Infra failures |
|---|---|---|---|---|---|---|---|
| plain_agent | PLAIN_AGENT | 11 | 55 | 0.8727 | [0.6909, 1.0000] | 0.32 | 0 |
| best_of_n | BEST_OF_N | 11 | 55 | 0.6545 | [0.3818, 0.8909] | 0.48 | 0 |
| sequential_refinement | SEQUENTIAL_REFINEMENT | 11 | 55 | 0.8727 | [0.6909, 1.0000] | 0.36 | 0 |
| harness_scaling | HARNESS_SCALING | 11 | 55 | 0.7091 | [0.4364, 0.9636] | 0.75 | 0 |

Paired comparisons (paired sign-flip, Holm-corrected; intervals Bonferroni-corrected):

| Candidate | Baseline | Mean difference | Corrected 95% interval | p | p (Holm) | Verdict |
|---|---|---|---|---|---|---|
| plain_agent | best_of_n | +0.2182 | [+0.0182, +0.4909] | 0.1250 | 0.3750 | NOT_QUALIFIED |
| plain_agent | harness_scaling | +0.1636 | [+0.0000, +0.4000] | 0.2500 | 0.5000 | NOT_QUALIFIED |
| plain_agent | sequential_refinement | +0.0000 | [+0.0000, +0.0000] | 1.0000 | 1.0000 | NOT_QUALIFIED |

## Per-task mean score (5 trials each)

| Task | plain_agent | best_of_n | sequential_refinement | harness_scaling |
|---|---|---|---|---|
| boltons-strutils-releases | 0.8 | 0.0 | 0.8 | 0.0 |
| colorama-truecolor | 1.0 | 1.0 | 1.0 | 1.0 |
| expense-approval | 1.0 | 1.0 | 1.0 | 1.0 |
| invoice-incident | 1.0 | 1.0 | 1.0 | 1.0 |
| isodate-stdlib-tz | 1.0 | 1.0 | 1.0 | 1.0 |
| itsdangerous-key-rotation | 1.0 | 1.0 | 1.0 | 1.0 |
| md-table-injection | 1.0 | 1.0 | 1.0 | 1.0 |
| more-itertools-histogram | 1.0 | 0.0 | 1.0 | 0.8 |
| notes-saas | 1.0 | 0.8 | 1.0 | 1.0 |
| rate-limiter | 0.8 | 0.4 | 0.8 | 0.0 |
| tenacity-backoff-incident | 0.0 | 0.0 | 0.0 | 0.0 |

## Spend and in-trial budget refusals

| Configuration | Spend USD | Trials with a model call refused by the per-trial cap |
|---|---|---|
| plain_agent | 0.3197 | 3 of 55 |
| best_of_n | 0.4834 | 17 of 55 |
| sequential_refinement | 0.3628 | 2 of 55 |
| harness_scaling | 0.7473 | 17 of 55 |

Total model spend 1.9131 USD (cap 5.00).

## SR-23 promotion check on this report

```
{
 "rule": "SR-23",
 "decision": "REJECT",
 "errors": [
  "SR-23: report purpose 'DESCRIPTIVE'; only an ACCEPTANCE comparison can promote",
  "SR-23: paired difference vs BEST_OF_N has lower bound -0.0957, below the minimum meaningful improvement 0.03",
  "SR-23: paired difference vs SEQUENTIAL_REFINEMENT has lower bound 0.0000, below the minimum meaningful improvement 0.03",
  "SR-23: paired difference vs HARNESS_SCALING has lower bound -0.1134, below the minimum meaningful improvement 0.03"
 ],
 "lower_bounds": {
  "BEST_OF_N": -0.09570780158940986,
  "SEQUENTIAL_REFINEMENT": 0.0,
  "HARNESS_SCALING": -0.11340666281453016
 },
 "mmi": 0.03
}
```
