# Phase 2 workstream w4, batch 5: ABI_API analyzer for C/C++ libraries and exploration of CLI and library products

Builder evidence only; not reviewed, not accepted; ledger unchanged. Items 2 and 3 of A's order (2026-12-15 17:51 UTC).

## What
* `asmh/verify/abi_analyzer.py` (K06 ABI_API class, LLD C10.17; tool `libabigail-abidiff`, matching w1's registry in
  `asmh/arch/semantic.py` on `claude/project-thread-oovuu1`): `install_package` builds and installs a frozen revision exactly as
  product validation does; `compare` decides one change old -> new:
  - SOURCE API: the test host generated from the OLD `interfaces.library` must build against the NEW installed package, else BREAKING;
    no old declared API -> never COMPATIBLE.
  - BINARY ABI: libraries paired by SONAME (gone or renamed -> BREAKING), `abidiff` with each side's public headers in a hardened
    analyzer container; `classify_abidiff` is conservative (incompatible / removed symbols / size, offset, arity, vtable change ->
    BREAKING; additions only -> COMPATIBLE; other changes and tool errors -> UNKNOWN; "no change" is COMPATIBLE only with DWARF
    type information on both sides).
  - Record = the fields of `compat_analysis(interface_id, old_digest, new_digest, analyzer_class, tool, tool_version, verdict,
    report_ref, at)` plus the report; `report_ref` is the digest of the canonical report. `qualification_record` (C13.13) qualifies
    only if every seeded case matches, both kinds are covered, and it lists false negatives separately.
* `asmh/verify/images/abi/` (Dockerfile + build.sh): digest-pinned Ubuntu 24.04 base, `abigail-tools=2.4-3build1` + binutils;
  packages are downloaded first (through the session proxy when one is set) and the image builds with `--network none`; the image
  records the tool version and the full package list.
* `asmh/verify/native_explorer.py` (S2.8.1 for CLI_TOOL / LIBRARY): `NativeExploration` over the same hash-chained `Recorder`,
  inputs = declared CLI command names and library functions only (journeys, checks, expected values etc. refused by name);
  deterministic boundary inputs (CLI arguments and stdin; per-type library boundary values one parameter at a time), each action
  twice; generic oracles CRASH, HANG, EXITED, NONDETERMINISTIC (an exception or a non-zero exit is NOT a finding), confirmed on the
  recording; NaN/infinity and >2**53 integers are recorded as tagged values so every entry has a JCS digest.
* `asmh/verify/cli_runtime.py`: `export_prefix` (copy of the installed prefix for controller tools).
* Sample `numlib` now builds with `-g` and has a `Summary` struct API (used by the layout-change case).

## Tests (2026-12-15, this container, ASMH_REQUIRE_GRADER=1)
* `tests/dev/test_abi_analyzer.py` 6 passed (55 s): classification, qualification record, unchanged library COMPATIBLE with digests
  bound, stripped library UNKNOWN, no declared API UNKNOWN, and the seeded qualification: function removed, parameter type changed,
  return type narrowed, struct layout changed, header moved (source API), SONAME bumped -> BREAKING; function added, implementation
  changed, documentation changed -> COMPATIBLE; each verdict also checked for the reason it rests on.
* `tests/dev/test_native_explorer.py` 10 passed (87 s): input refusal, determinism, tagged recording, crash/hang/exit/nondeterminism
  found and rejections not, confirmation from the recording only (tampering confirms nothing), budget -> INCOMPLETE; real numstat
  CLI and numlib library: no finding on the correct products, the seeded crash on empty input found with no check or expectation.
* Re-run after the sample change: `test_testhost_product.py` 41 passed, `test_cli_product.py` 18 passed (batch 4 run).
* lint-imports kept; pyflakes clean; check_phase_plan PASS.

## Image needs (A's phase 2 composition branch)
`bash asmh/verify/images/cxx/pull.sh` (gcc, all native tests) and `bash asmh/verify/images/abi/build.sh` (test_abi_analyzer.py)
before the grader tests; under ASMH_REQUIRE_GRADER=1 these tests fail without them.

## Wiring asks (not done here; owners)
* w1 / C10: register `libabigail-abidiff` for ABI_API only with a qualification record from `qualification_record` (the seeded run
  above) and feed `compare(...)` records into `compat_analysis` for LIBRARY_API interfaces with a C/CPP binding.
* D: run `NativeExploration` in sessions of CLI_TOOL / LIBRARY profiles (the web `Explorer` finds nothing there today).

## Limits
* abidiff sees only exported ELF ABI and DWARF types: header-only/inline/template changes and default-argument changes are
  invisible to it; the source-API check covers only the DECLARED functions with the closed parameter-type set. Behavioural changes
  are for TEST_HOST checks.
* Static libraries (`.a`) are not compared (no shared library -> UNKNOWN).
* Native exploration has no model policy yet (deterministic only; the web ModelPolicy is web-specific).
