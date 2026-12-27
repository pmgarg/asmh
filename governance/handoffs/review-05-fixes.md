# Review 05 corrections IR18-IR21 (builder handoff, NOT acceptance)

> **Quarantined, 27 December 2026 (P0EV-01, owner decision 31): every score below is descriptive only and decides nothing.** The
> phase 0 grader ran the hidden tests in the process of the candidate. See `candidates/cr-0006-baseline/QUARANTINE.md`; the
> remeasurement is S1.15.2.

Status: corrections submitted for independent verification. Branch `phase0/cr-0006-baselines` (PR 15). The review
verdict (CRITERIA_NOT_MET, `governance/reviews/review-05/`) is unchanged by this handoff. Phase 0 is not accepted and
Phase 1 is not authorised. No architecture change, no new component; CR-0006 stays approved and the full baseline
remeasurement under S1.15.2 stays mandatory. The fresh SEALED-2 set was not requested or used.

## IR18 (P0): every execution of agent-written code is isolated
* `asmh/evals/validity.py`: `_run_pytest`, `run_hidden_tests`, `run_repo_suite` and the new `run_build_check` run
  candidate-derived code only in the grader container: `--network none`, `--cap-drop ALL`, no-new-privileges,
  read-only root, tmpfs `/tmp`, uid 10001, empty environment (`--env-file /dev/null`), memory/CPU/pid limits,
  `python -P -s` with plugin autoload off. Hidden tests are copied from the controller and mounted read-only with the
  grader's own `pytest.ini` and `--noconftest`; any workspace entry at the hidden-test path is replaced; symlinks are
  copied, never followed. The local path remains only for the task's trusted reference solution
  (`trusted_reference=True`), and a structural test allows that flag in the validity functions only.
* `grader_identity()` (image id, flags, boot, ini) enters the environment digest:
  `environment_digest(agent_vm, grader)`.
* Probes `tests/dev/test_grader_isolation.py` (greenfield and brownfield-shaped tasks): no network or DNS, environment
  allowlist, non-root uid, host canary unreadable through a symlink, no writes to `/usr`, `/etc` or the hidden tests,
  no `sitecustomize`/`.pth` effect, hostile conftest / `pytest.ini` / plugin cannot turn a failing hidden test into a
  pass; positive control: the reference solution passes. Run in CI (`eval-corpus`, may not skip) and on the
  owner's runner before any trial or regrade (kvm-bench-env.yml).
* Exposure (reported to the owner 2026-12-12): until 279e7af five greenfield tasks were graded as local processes on
  the runner. `tools/scan_retained_snapshots.py` scans the retained attempts for credential paths, network, process,
  download and environment access; result below. The owner was asked to rotate the model API key.
* Residual risk, documented in `validity.py`: a candidate module imported by the pytest process can falsify that
  process's own report. It cannot reach the host, the network, credentials or the hidden tests.

## IR19 (P1): cumulative regression and project metrics in the real executor
* `tools/pipeline_baseline.py`: one VM session per step; the guest receives only that step's instructions
  (`/workspace/.asmh/step.md`) and the controller's copy of the previous snapshot; after each step the controller
  extracts `/task` from the VM disk into its own `snapshots/step-N` and records `snapshot-digests.json`.
* `grade_attempt` replays every still-active admitted hidden test at every step (superseded tests stop at their
  superseding step), then computes strict / final / recovered, per-step success and cumulative regression
  (`asmh/evals/scoring.py`), and the project metrics: build (compile in the grader), interface compatibility (AST
  public interface of start and each snapshot against the final), repository suite, requirement coverage.
* Best-of-N selection uses the controller's own visible-test run with the original visible tests restored from the
  start state; guest-reported counts are no longer read.
* Report: per-trial `outcomes` and `metrics`, configuration `metrics_summary`, markdown table.
* Seeded regression test (`tests/dev/test_pipeline_baseline.py`): a step-3 break of a step-1 test scores 0 with
  `trials_with_regression` counted; positive controls score 1.
* Regrade of retained attempts (`regrade` subcommand): single-step tasks only; provenance is accepted only when the
  attempt's gateway usage log matches the original trial's call count and charged spend and its `workspace.ext4`
  exists; the final tree is read from the VM disk image. Multi-step tasks are excluded from regrade (the old run gave
  the guest all steps at once) and rerun under the corrected executor.

## IR20 (P1): SR-23 fails closed
`asmh/evals/promotion.py`: PROMOTE needs evaluation evidence signed by an ACTIVE `EVALUATION_SERVICE` key, bound to
the recomputed report digest, spec digest, candidate, candidate configuration digest, sealed use (RETIRED, bound to
this report) and the candidate and baseline source trees. Configuration changes are derived from the candidate and
plain-agent configuration documents (which must reproduce the report's digests); a mandatory key change, any
non-optimisable key or any source-tree change is REJECT (code changes need the C17.6 path). Statistics as before.
Tests `tests/dev/test_sr23_promotion.py`: genuine positive, no evidence / no trust / wrong role, fabricated
self-hashed ACCEPTANCE report, absent or mismatched configuration documents, mandatory-key change, code change,
statistics / descriptive / unsealed / budget / missing-baseline. The CR-0006 report is advisory only. CR-0006 is one
low-cost scaling point, not a scaling curve.

## IR21 (P1): independent evidence, reviewer separation, exact-candidate CI
* `asmh/evals/reviewers.py`: roles `EVALUATION_SERVICE` and `INDEPENDENT_VERIFIER`; the register refuses an identity
  that holds a verifier role together with task authorship or the evaluation service, and builder identities.
  `prepare_evidence` / `sign_evidence` (owner types `SIGN <16 hex>`) / `SignedEvidenceResolver`: exit evidence is
  trusted only with an ACTIVE verifier key, a valid signature and owner confirmation, bound to
  `git:<commit>:<tree>` and the obligation id. Tests `tests/dev/test_exit_evidence.py` (synthetic keys).
* `tools/phase0_evidence.py observe|prepare|sign|decide`; procedure in `governance/reviewers/README.md`
  ("Phase exit verification"). The builder created no key and signed nothing.
* Z6 demonstration with synthetic fixtures: `tools/z6_demonstration.py` (10 controls, exit 0 only if all hold), run in
  CI. Demonstrates the code path, not runtime zone isolation (C19.2).
* Governance refreshed: `governance/PROGRESS.md`, `governance/security/security-architecture.md`.

## Owner items still open (cannot be done by the builder)
1. Provision `INDEPENDENT_VERIFIER`, `RELEVANCE_REVIEWER`, `HELDOUT_TASK_AUTHOR`, `EVALUATION_SERVICE` keys on the
   separate account; add public entries to `register.json`.
2. Sign relevance records for exact task digests after the reviewer's review.
3. S0.1.4 security record review; S0.5.2 preregistration items OI-3 (slice selection) and OI-4 (ablations).
4. Rotate the model API key (IR18 exposure window).
5. After merge: run `phase0_evidence.py observe` on the merged commit, independent verification, signed evidence,
   then the owner's acceptance decision. R05, R08, R31 stay carried to their owning stages.

## Runs and evidence
| Run | What | Result | Spend |
|---|---|---|---|
| [48933278735](https://github.com/pmgarg/asmh/actions/runs/48933278735) | owner's runner at 279e7af: microVM probes, grader attack probes (5 passed), snapshot scan, regrade of run 48878798478 | COMPLETE, see below | 0 |
| [48933288088](https://github.com/pmgarg/asmh/actions/runs/48933288088) | multi-step rerun (boltons-strutils-releases, expense-approval, notes-saas, rate-limiter) with the corrected executor, cap USD 3 | COMPLETE, see below | USD 1.12 |

**Snapshot exposure scan** (`candidates/review-05/snapshot-scan.json`): 250 retained snapshots of the five tasks that
were graded locally, 1,440 agent-changed files. host_credentials 0, network 0, environment 0, injection_fixture 0,
symlinks 0. The 16 other matches are false positives, read one by one: docstrings saying "no subprocesses, no
network" (shell_or_process) and escaped `"\nc"` string literals in tests (download_tools). No evidence of an attempt
to reach host credentials or the network; this cannot exclude everything, so the key rotation request stands.

**Regrade** (`candidates/review-05/regrade-report.json`, file SHA-256 bf8b69b6..., report digest verifies,
sha256:65f195f9...): the 7 single-step tasks x 4 configurations x 5 trials = 140 trials re-graded in the isolated
grader from the VM disk images, no model calls. Provenance held for all 140 (gateway call count and charged spend
equal to the original trial, disk image present); infra failures 0. Corrected environment digest (agent VM + grader)
sha256:cb93f7dd.... Scores: 0 of 140 trial scores changed; means on these 7 tasks plain 0.857, best_of_n 0.714,
sequential_refinement 0.857, harness_scaling 0.829; trials_with_regression 0; build success 1.0.
tenacity-backoff-incident stays 0 in every configuration (open item from CR-0006). The four multi-step tasks are
excluded from the regrade (their original guests saw all steps at once) and are rerun instead.

**Multi-step rerun** (`candidates/review-05/multistep-report.json`, file SHA-256 ded9698d..., recovered byte for byte
from the job log and checked; report digest verifies, sha256:10e4336a...; status COMPLETE): the four multi-step tasks
x 4 configurations x 5 trials = 80 trials on claude-haiku-5-5, each trial in its own microVM, every step graded in the
isolated grader with cumulative regression of the earlier steps' tests, later steps' instructions withheld until their
stage. Environment digest sha256:885e580c...; budget violations 0, environment violations 0, budget refusals 0, infra
failures 0; spend USD 1.12 of the USD 3 cap (USD 0.75 per configuration).

| Configuration | Mean (95% CI) | boltons | expense | notes-saas | rate-limiter | Trials with a regression | Spend |
|---|---|---|---|---|---|---|---|
| plain_agent | 0.90 (0.80-1.00) | 1.0 | 1.0 | 0.8 | 0.8 | 1 of 20 | 0.169 |
| best_of_n | 0.85 (0.70-1.00) | 0.6 | 1.0 | 1.0 | 0.8 | 0 of 20 | 0.310 |
| sequential_refinement | 0.90 (0.80-1.00) | 1.0 | 1.0 | 0.8 | 0.8 | 1 of 20 | 0.173 |
| harness_scaling | 0.80 (0.65-0.95) | 0.6 | 1.0 | 0.8 | 0.8 | 1 of 20 | 0.469 |

Strict-sequence success equals final-state success in every configuration (recovered rate 0); build success and
public-interface compatibility 1.0. Combined with the regrade of the 7 single-step tasks, the trial-weighted means over
all 11 public tasks (55 trials each) are plain 0.873, best_of_n 0.764, sequential_refinement 0.873, harness_scaling
0.818. These are CR-0006 descriptive pipeline numbers on public dev tasks with a cheap model, not phase 1 baselines;
the full-budget remeasurement stays S1.15.2.

**Exact-candidate CI** (`candidates/review-05/observe-7f73558.json`): `git:7f73558...:e99d7081...`, 36 check runs,
all success or skipped (skipped: the dispatch-only runner workflow). The owner's observation of the merged commit
replaces this builder copy. **Z6 demonstration** output: `candidates/review-05/z6-demonstration.json` (all controls
hold).
