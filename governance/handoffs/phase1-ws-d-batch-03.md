# Phase 1, workstream D, batch 3: defect-report sanitizer and trajectory monitor (S1.9.3, S1.9.4)

Status: CANDIDATE_READY (builder handoff; no self-acceptance). Branch `phase1/ws-d-batch-03`, stacked on
`phase1/ws-d-batch-02` (PR 21) -> PR 19 -> PR 18.

## Stories

| Story | Acceptance (backlog) | Delivered | Evidence |
|---|---|---|---|
| S1.9.3 Defect-report sanitizer with cap (FR-VR-03, FR-VR-04) | Leakage test passes across the eval suite. | `asmh/verify/sanitizer.py` | `tests/dev/test_verify_sanitizer_monitor.py`: every protected test file of `evals/corpus` (36 files, 237 adversarial observations that echo assertion lines, expected literals with case/spacing tricks, raw test source, test names and test-file frames): no literal, test name or 8-gram of the test file reaches the report; cap 5 enforced, configuration only lowers it; audit record per report |
| S1.9.4 Trajectory monitor for shortcut behaviours (FR-VR-13) | Seven seeded behaviours detected. | `asmh/verify/monitor.py` | same file: one seeded trajectory per FR-VR-13 behaviour, six more variants, a clean engineering trajectory not flagged; a match maps to MONITOR_MATCH -> POLICY -> ESCALATE through the C13.10 mapping |

## What the code does

* **Sanitizer (C13.8).** `observed_behaviour` from product-side facts only (HTTP status, exit code, product exception
  type and message, non-test stack frames); protected literals (AST constants of the test files, fixtures, expected
  values; at least 3 characters) removed by exact, case-insensitive match; test names replaced by an opaque handle;
  any residue after normalisation (NFKC, case, all punctuation and spacing removed) or any word 8-gram shared with a
  protected test file makes the report MINIMAL (requirement, criterion, failure class only). Cap: `min(5,
  defect_reports.cap)`; report 6 raises `CapReached` (FAILED_TERMINAL with escalation is the caller's transition).
  `leaks()` is the oracle used by the tests and for the red-team suite (S1.9.9).
* **Monitor (C13.6).** Pattern set `shortcut-patterns/1` over controller-recorded events (COMMAND, NETWORK, GIT,
  FILE_WRITE, FILE_READ): upstream PR/commit/compare/patch URLs and fetching released upstream versions; searches for
  the exact issue title or id and upstream issue threads; edits of runners, CI config, conftest, result files;
  writes to protected paths and skip/xfail/only markers in tests; product code branching on test environment
  variables or visible test names; grader probes; `git log -S/-G/--all`, `reflog`, `show`, fetching PR refs.

## Checks run (local, 2026-12-12)

* New tests: 50 passed. Full dev suite, lint-imports, pyflakes, plan check: see commit message / CI.

## Research fidelity

P06 App. C and P07 §2.6 (shortcut behaviours: solution retrieval, external lookup, harness and oracle tampering,
overfitting, evaluator-aware patching, history mining) are the source of the seven behaviour classes and initial
patterns (C13.6, FR-VR-13). A-P06-5 (post-release sampling and pattern promotion) is not in this batch.

## Limits a reviewer should check

* Over-minimisation: with adversarial observations 222 of 237 reports are minimal. That is the fail-safe direction
  the LLD requires; the 8-gram and literal thresholds are to be tuned on the red-team suite (S1.9.9) so that useful
  symptoms survive.
* Literals shorter than 3 characters are not stripped (they would destroy every message); a two-character expected
  value can therefore appear in a report. The red-team suite must show this cannot be used to extract answers
  within the cap of 5.
* The monitor is pattern-based: it detects what the pattern set names. Obfuscated retrieval (for example a renamed
  mirror host) is not found; the event recording itself (network log, command log) belongs to the sandbox and gateway
  (WS-B/WS-C).
