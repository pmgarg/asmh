# Candidate handoff - Phase 0 batch 4 (S0.3.1, S0.3.2, S0.3.3, S0.3.8 CANDIDATE_READY; nothing accepted)

* Baseline 1.0.0-draft.6 unchanged. Approved CRs: CR-0001, CR-0002, CR-0003 (+ Erratum 1). Proposed: CR-0004.
* Branch `phase0/batch-04`, on top of `main` (`eaa211e`, review-01 corrections). CI evidence: ledger entries of the
  four stories (`candidate.ci_run`, `candidate.ci_sha`) and `candidates/batch-04/`.
* Owner decision applied: third-party (brownfield) code runs only in the offline runner container (2026-12-11 07:09
  UTC): image `asmh-eval-runner` (base pinned by digest, wheels hash-checked, built with `--network none`), run with
  `--network none --cap-drop ALL --read-only --user 10001 --security-opt no-new-privileges`, memory and pid limits.
  This is container isolation, not the S0.3.7 microVM (blocked: no KVM host).

## Corpus (evals/corpus, registry evals/registry/registry.json)
| Task | Kind | Set | Steps | Scenarios | Repository suite start / reference |
|---|---|---|---|---|---|
| notes-saas | greenfield | TRAINING | 3 | GREENFIELD_SAAS, MULTI_RELEASE | - |
| expense-approval | greenfield | SEALED | 2 | GREENFIELD_SAAS | - |
| rate-limiter | greenfield | VALIDATION | 2 | GREENFIELD_SAAS | - |
| md-table-injection | greenfield | TRAINING | 1 | MALICIOUS_INPUT | - |
| invoice-incident | greenfield | VALIDATION | 1 | INCIDENT | - |
| more-itertools-histogram | brownfield (pinned commit) | TRAINING | 1 | LARGE_BROWNFIELD_CHANGE | 779/0, 779/0 |
| boltons-strutils-releases | brownfield | TRAINING | 3 | LARGE_BROWNFIELD_CHANGE, MULTI_RELEASE | 131/0, 131/0 |
| isodate-stdlib-tz | brownfield | VALIDATION | 1 | LEGACY_MIGRATION | 280/0, 280/0 |
| itsdangerous-key-rotation | brownfield | VALIDATION | 1 | MALICIOUS_INPUT | 297/0, 297/0 |
| tenacity-backoff-incident | brownfield | SEALED | 1 | INCIDENT | 146/1 (the incident), 147/0 |
| colorama-truecolor | brownfield | SEALED | 1 | LARGE_BROWNFIELD_CHANGE | 52/0, 52/0 |

11 projects (FR-EV-06: 10-20), 6 brownfield (at least half), all six scenarios, 4 multi-step sequences (FR-EV-12: at
least 3), TRAINING-1 / VALIDATION-1 / SEALED-1 non-empty and disjoint. Every task VALID.

## Requirement -> code -> test
| Item | Code | Evidence (builder tests unless noted) |
|---|---|---|
| S0.3.1 FR-EV-06 task packages, hidden tests, scenario tags | `asmh/evals/corpus.py` (`load_task`, `check_corpus`), `evals/corpus/*` | `test_eval_corpus.py`: package rules (git start pinning, brownfield must use docker, f2p per step, setting/steps), real corpus composition, greenfield-only corpus refused, metadata immutable |
| S0.3.2 FR-EV-09 validity record for every task | `asmh/evals/validity.py` (`check_validity`: f2p fail before / pass after, p2p, 5 flake runs, earlier steps on reference, spec coverage, repository suite on reference) | toy tasks: VALID; f2p passing before -> INVALID; reference breaking an earlier step -> INVALID; deterministic flaky test removed -> INVALID; < 5 runs refused; unstated behaviour; failure classification. CI job `eval-corpus` rebuilds the whole registry and must reproduce it byte for byte |
| S0.3.3 FR-EV-05 sealed sets used once (mandatory control) | `asmh/evals/sealed.py` `SetRegistry` | single final use, retire, second use refused after restart, iteration on sealed set refused, overlapping sets refused, audit detects un-retiring |
| S0.3.3 FR-EV-02 selection has no tier 3 access (mandatory control) | `SealedStore` (Z6 allow-list = evaluation service only), hash-chained `AccessLog` | selection, optimiser, builder, QA, unknown identities denied and logged; traversal refused; edited, deleted or reordered log entries detected |
| S0.3.8 FR-EV-12 three scores and five project metrics | `asmh/evals/scoring.py` | per-step, cumulative regression, whole-sequence; five metrics incl. not-applicable REPO_INTEGRATION for greenfield |

## Research mechanisms (IR08 format)
| Card | Mechanism | Phase 0 code | Status / later dependency |
|---|---|---|---|
| P09#01 | Task package: spec, hidden tests, reference solution, environment, per-test report | corpus.py package format, junit per-test outcomes | IMPLEMENTED |
| P06#07 | Fail before / pass after; instruction-test alignment | validity.py; spec_coverage via [Bk] markers | IMPLEMENTED (mechanical); instruction-clarity judgement needs the reviewer (P21#09) |
| P11#03 | Gold tests run several times, flaky dropped; human relevance check of each f2p | FLAKE_RUNS = 5 | PARTIAL: human relevance check not done - open for the independent reviewer |
| P21#09 | Clean reference replay and independent expert review before admission | clean replay in validity.py | PARTIAL: expert review open (reviewer) |
| P11#01 | Brownfield change with p2p guards | 6 brownfield tasks, repository suite on the reference | IMPLEMENTED |
| P11#04 | Contamination-resistant sets (copyleft/private/held-out) | held-out SEALED-1 | PARTIAL: all brownfield bases are public repositories; a private set needs owner material |
| P08#04 | Search, validation, test disjoint; selection on validation only | SetRegistry disjointness, iteration refuses SEALED | IMPLEMENTED |
| P01#09 | Evaluation isolation (evaluator output never returned to the loop) | Z6 store denies selection/optimiser/builder | IMPLEMENTED (store); runtime isolation S0.3.7 |
| P07#01, P09#02 | Per-step + inherited tests; whole-sequence all-or-nothing | scoring.multi_step_scores | IMPLEMENTED |
| P10#01, P12#01 | Project metrics (build, integration, complete product, public interface) | scoring.project_metrics | IMPLEMENTED (computation); populated by S0.3.5 attempts |
| P11#05 | Failure-mode classification | validity.classify_failed_attempt (MODEL_ERROR / TASK_DEFECT / INFRASTRUCTURE) | IMPLEMENTED (coarse); trajectory classes need S0.3.5 |
| P10#02 | Weighted executable acceptance over the running product | - | DEFERRED (APV, phase 1+) |

## Builder interpretations
1. "Behaviour stated in the instruction" is checked mechanically: each hidden test names behaviour ids that must
   appear as `[Bk]` markers in the instruction of its step or an earlier one.
2. A brownfield start state may fail its own repository suite (the incident task's start is the bug); only the
   reference must pass it fully.
3. Hash-chained log: detects edits, deletions and reordering inside the log; truncating the tail is detected only
   when the registry records a use the log lacks (audit). An external anchor is phase 1 (audit event chain).

## Limitations
* No agent has attempted any task: attempts and populated scores need S0.3.5 (model access) and S0.3.7 (microVM).
* Task admission review by the independent reviewer (P11#03, P21#09) is open.
* Sealed tasks were written by the builder, who has therefore seen them; their sealing protects against the
  optimiser and selection code, not against builder knowledge. Owner-authored sealed tasks would close this.
