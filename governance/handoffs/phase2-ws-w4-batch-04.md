# Phase 2 workstream w4, batch 4: TEST_HOST adapter for C++ library products (S2.7.4 / SLICE-2 groundwork)

Builder evidence only; not reviewed, not accepted; ledger unchanged. Order set by A (2026-12-15 17:51 UTC): TEST_HOST adapter
first, then the C++ API/ABI analyzer, then CLI exploration.

## What
* `asmh/verify/testhost_runtime.py`: `TestHostSandbox`, the TEST_HOST adapter (profile LIBRARY, public op `call`) behind the same
  `act()` contract, so `run_lifecycle`, `oracles.run_checks` and `ProductValidationService(runner=testhost_runner())` run
  unchanged. Build and install are the CLI sandbox's (frozen snapshot, committed install script, pinned gcc image, no network,
  no capabilities, uid 10001). START compiles a CONTROLLER-GENERATED host against the INSTALLED headers and libraries only (a
  package missing a header fails START). Each `call` runs in a fresh container through the measuring runner; the call itself is
  timed inside the host (`latency_ms` = `cost_ms`; process start-up excluded); outcomes RETURNED (result), EXCEPTION (demangled
  type + what), CRASH, TIMEOUT, EXITED; `result` and `exception` always present so an oracle on them decides.
  The host is generated from `interfaces.library` only (headers, link, std, functions {name, symbol, params}); every manifest
  string reaching the C++ source is pattern-checked (`library_problems`) so the manifest cannot inject code; parameter types come
  from a closed set; arguments are type-checked before any container starts (`call_problems`).
* `asmh/verify/cli_runtime.py`: `_exec` split into `_measure(path, args, stdin, timeout)` (same behaviour; reused by the host).
* `tests/dev/product_sample_cpplib/repo`: `numlib`, a shared C++ library (headers + libnumlib.so.1) whose build runs its unit tests.
* `tests/dev/test_testhost_product.py` (41): registration, injection refusal (symbol, name, params, headers, link, std), host
  determinism, argument type checks and encoding, unit tests pass on the correct library and all 6 seeded variants, observation
  forms and fail-closed paths on the real build, a host that does not build fails START and every call, the correct library
  PASSES INCREMENT and RELEASE_CANDIDATE, and each seeded defect fails EXACTLY the obligations it breaks: wrong result (NUMERICAL),
  crash on empty input (RUNTIME_ERROR), broken exception contract (EXPECTED_OUTPUT on `exception`), behaviour change outside scope
  (DIFFERENTIAL), performance regression (time limit TIME_LIMIT + PERFORMANCE p95), package without its header at
  RELEASE_CANDIDATE (PACKAGING_DIFFERENCE, development build PASS).

## Result (2026-12-15, this container)
`ASMH_REQUIRE_GRADER=1 pytest -q tests/dev/test_testhost_product.py` -> 41 passed in 153 s; `tests/dev/test_cli_product.py` -> 18
passed after the `_measure` refactor. lint-imports kept; pyflakes clean; check_phase_plan PASS.

## Image need (for A's phase 2 composition branch, not phase 1 CI)
`tests/dev/test_cli_product.py` and `tests/dev/test_testhost_product.py` need the digest-pinned gcc image
(`bash asmh/verify/images/cxx/pull.sh`, ~2.1 GB) before the grader tests. Under ASMH_REQUIRE_GRADER=1 they fail without it (by
design, never skipped). Until that step exists on the composition branch, CI runs of this lane will show these failures.

## Limits
* Return types: bool, integers, floating point, strings, (nested) vectors of those; a struct return fails the host build (START
  FAIL), so such an API needs a declared accessor function. Parameter types: the closed set in `PARAM_TYPES`.
* A call that wrongly throws makes a NUMERICAL check on `result` UNVERIFIABLE (never PASS); pair it with an `outcome` check to get FAIL.
* Not yet wired: D's session code does not name TEST_HOST adapters for a LIBRARY profile by itself; callers pass
  `runner=testhost_runner()` (same injection point as the CLI runner).
