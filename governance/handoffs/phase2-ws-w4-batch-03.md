# Phase 2 workstream w4, batch 3: product validation of command-line C++ products (S2.7.4 groundwork)

Builder evidence only; not reviewed, not accepted; ledger unchanged. New files only.

## What
* `asmh/verify/cli_runtime.py`: `CliSandbox`, the CLI adapter behind the same `act()` contract as the web product sandbox, so
  `run_lifecycle`, `oracles.run_checks` (channel CLI) and `ProductValidationService` run unchanged (`runner=cli_runner()`).
  Build runs the manifest's build command on a copy of the frozen snapshot in a digest-pinned gcc 14.4 image (no network, no
  capabilities, uid 10001, memory/cpu/pid limits); install runs the committed install script from the frozen snapshot in a fresh
  container (package for RELEASE_CANDIDATE, build tree for the development build); every `cli` action runs in a fresh container
  through a controller-compiled measuring runner (wall time, peak RSS, exit code, signal, timeout measured inside the container);
  output over 1 MiB is marked truncated and never judged; crash and timeout are DOWN (RUNTIME_ERROR, TIME_LIMIT); declared
  dependencies are UNKNOWN (UNVERIFIABLE). `cli_isolated` checks the recorded separation (digest-pinned image required).
* `tests/dev/product_sample_cpp/repo`: `numstat`, a small C++ library + CLI with unit tests, build and install scripts.
* `tests/dev/test_cli_product.py` (18): manifest registration (unattested checks never cover), separation rules, unit tests pass
  on the correct product and on all 6 seeded variants, adapter measurement and fail-closed cases, the correct product PASSES
  INCREMENT and RELEASE_CANDIDATE, and each seeded defect is caught with the matching oracle and failure class: wrong answer
  (EXPECTED_OUTPUT, DIFFERENTIAL), crash on empty input (RUNTIME_ERROR), changed error code, behaviour change outside scope
  (DIFFERENTIAL vs the recorded reference), performance regression (time limit TIME_LIMIT and PERFORMANCE p95), packaging
  difference at RELEASE_CANDIDATE (PACKAGING_DIFFERENCE).
* `asmh/verify/images/cxx/pull.sh`: pulls the pinned toolchain image (refuses an unpinned one).

## Result (2026-12-15, this container): `ASMH_REQUIRE_GRADER=1 uv run pytest -q tests/dev/test_cli_product.py` -> 18 passed in 113 s.
lint-imports kept; pyflakes clean; check_phase_plan PASS.

## Asks
* A (CI owner): add before the grader tests, next to the browser image step:
  `if [ -f asmh/verify/images/cxx/pull.sh ]; then bash asmh/verify/images/cxx/pull.sh; fi` (about 2.1 GB image). Without it the
  CLI tests fail in CI under ASMH_REQUIRE_GRADER=1 (they are not skipped there, by design).
* D, finding W4-D2: `manifest.py` accepts a mandatory journey whose action step is `cli` or `device` (ACT_STEPS), but
  `journeys.run_journeys` has no `cli`/`device` step and records "unknown step", so such a journey always FAILs. It fails
  closed (no bypass), but a CLI product cannot use journeys; checks (and `observe` steps) work. Either run `cli` steps like `api`
  steps or refuse them at registration; same for `device`.

## Not yet (S2.7.4 proper)
simdjson v3.9.4 slice qualification (offline build with cmake, pinned dependencies) is EXIT's qualification item; the K06 C++
ABI/API analyzer (LIBRARY_API) and the TEST_HOST adapter (`call`) for libraries are not built; the explorer job has no CLI
exploration (boundary arguments and inputs) yet.
