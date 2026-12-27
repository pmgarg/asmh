# CR-0006 pipeline baseline: S0.3.5, S0.4.3 and S0.3.7 completion (builder handoff, NOT acceptance)

> **Quarantined, 27 December 2026 (P0EV-01, owner decision 31): every score below is descriptive only and decides nothing.** The
> phase 0 grader ran the hidden tests in the process of the candidate. See `candidates/cr-0006-baseline/QUARANTINE.md`; the
> remeasurement is S1.15.2.

Status: CANDIDATE_READY for S0.3.5, S0.4.3, S0.3.7. Branch `phase0/cr-0006-baselines`. Builder evidence only;
independent verification still required. Phase 0 is not accepted by this handoff.

## Scope (CR-0006, approved by the owner 2026-12-11 20:27 UTC; spend decision 20:55 UTC)
A cheap descriptive pipeline baseline: Claude Haiku 5.5 (`claude-haiku-5-5`, Anthropic upstream), all 11 public
development tasks, the four baseline configurations at matched model and budget, 5 trials, every trial in its own
microVM on the owner's KVM runner, hidden tests graded on the host. Purpose DESCRIPTIVE: no comparison, promotion or
acceptance claim, never reused as the phase 1 baseline (S1.15.2 re-measures under the phase 1 controls).

## Runs (all on the owner's runner, workflow kvm-bench-env.yml)
| Run | What | Spend |
|---|---|---|
| [48871969401](https://github.com/pmgarg/asmh/actions/runs/48871969401) | rebuilt trial image: MICROVM_NO_NETWORK + MICROVM_GATEWAY_ONLY | 0 |
| [48873889308](https://github.com/pmgarg/asmh/actions/runs/48873889308) | calibration, one plain sample per task (cap 0.50) | 0.0628 |
| [48878798478](https://github.com/pmgarg/asmh/actions/runs/48878798478) | baseline, 220 trials / 275 microVMs, 6 h (cap 5.00) | 1.9131 |
| [48929247626](https://github.com/pmgarg/asmh/actions/runs/48929247626) | report.json printed from the runner, SHA-256 checked | 0 |

Owner-approved total cap USD 5.50 (0.50 + 5.00); actual USD 1.976.

## Result (candidates/cr-0006-baseline/report.md; report.json digest verifies, status COMPLETE)
| Configuration | Mean | 95% interval (bootstrap over tasks) | Spend USD |
|---|---|---|---|
| plain_agent | 0.873 | [0.691, 1.000] | 0.32 |
| best_of_n (2 samples) | 0.655 | [0.382, 0.891] | 0.48 |
| sequential_refinement (2 rounds) | 0.873 | [0.691, 1.000] | 0.36 |
| harness_scaling (2 self-review turns) | 0.709 | [0.436, 0.964] | 0.75 |

* One environment digest for every configuration and trial: sha256:712f4fe0... (S0.3.7 ac). No budget violation, no
  infrastructure failure, no timeout, provider key never found in guest output.
* Reading (descriptive): the per-trial allocation is USD 0.0227 (cap / 4 / 55). Best-of-N splits it over two samples
  and harness scaling spends it on extra turns, so on the three dearest tasks (boltons, more-itertools, rate-limiter)
  their calls hit the per-trial cap (17 of 55 trials each had a call refused, against 3 for plain and 2 for
  refinement) and those tasks scored lower. That is a property of this very small matched budget, not of the methods.
* tenacity-backoff-incident scored 0 in all 20 trials of all configurations. Other brownfield tasks graded through the
  same offline Docker grader scored 1.0, and the reference solution passes the eval-corpus CI job, so the grader path
  works; the per-test outcomes are not in the report, so whether the agent made no fix or a wrong one is not shown.
  Open item for the reviewer and for S1.15.2.

## S0.4.3 SR-23 promotion check (new)
`asmh/evals/promotion.py` `sr23_promotion(report, candidate)`: PROMOTE only from a COMPLETE, ACCEPTANCE report whose
digest verifies (`runner.verify_report_digest`; `UNDIGESTED_KEYS` names the keys outside the digest), with all three
matched-budget baselines (BEST_OF_N, SEQUENTIAL_REFINEMENT, HARNESS_SCALING) within 5%, at least 10 paired tasks,
every Bonferroni-corrected paired lower bound >= MMI (policy may raise it, never lower it), and no changed file on a
mandatory-control path. Tests: tests/dev/test_sr23_promotion.py (8), including the real report (REJECT: descriptive).

## Other changes on this branch
* Gateway `Price` has an optional long-prompt tier (Haiku 5.5: 0.10/0.50, 0.50/2.50 above 100K tokens); the worst
  case uses the tier its bound falls in, actual cost uses the reported prompt size. bench_env trial price updated.
* `tools/pipeline_baseline.py`: plan / calibrate / run; `tools/print_baseline_report.sh` prints a report whole.
* Trial rootfs: task test dependencies (pytest, freezegun, tornado; hashed) in /opt/venv; tornado's bundled test key
  accepted by the isolation probe only at its path and fingerprint.

## Limits (not hidden)
* Harness scaling is one point (2 self-review turns), not a multi-point series; parallel sampling is N=2.
* Budget enforcement is settlement-checked by the runner and capped by the gateway per call; one model, one runner.
* All tasks are PUBLIC_DEV (contaminated for final claims); fresh held-out tasks remain an owner item.
