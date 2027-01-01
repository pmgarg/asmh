# Phase 2 workstream w2 (P2-2), batch 3: ADR rule compiler and ARCHITECTURE items, ISO/IEC 25010 targets, interface-and-test-first

Branch `phase2/ws-w2-arch` = batch 2 (`phase2/ws-w2-trace` 07bf911, which contains batch 1) + this batch. Builder
evidence, not acceptance. Stories S2.2.2 (FR-AC-01, FR-AC-02), S2.2.3 (FR-AC-03) and S2.2.4 (FR-AC-04); LLD
C10.8, C13.19, C10.10; gates.yaml ARC-1, ARC-3, QLT-1. The ledger is untouched.

## New files only (asmh/arch is C's extra path, S1.16.8; no existing file changed)
* `asmh/arch/adr_checks.py` (S2.2.2):
  * `compile_checks` turns the `checks[]` of each accepted ADR into verifier `Check`s, linked to the ADR id and
    version, with a level and a spec digest. A missing or malformed spec is a problem, never dropped. `adr_problems`
    is SR-04.
  * LAYERING runs here: a Python import graph (static, relative and literal dynamic imports) checked against
    ordered layers, forbidden pairs and independence groups. An unparsable file makes the check UNVERIFIABLE.
  * CONTRACT_TEST is both a static OpenAPI-versus-compilation check and a command through the verifier runner port.
    MIGRATION_TEST is a command through the runner port, and FITNESS_FUNCTION compares a measurement with its
    bound. With no runner or no measurement the result is UNVERIFIABLE, never PASS.
  * `architecture_items` gives ARC-1 (mandatory: every layering, contract and migration check PASS, and no suite
    gap) and ARC-3 (the fitness-function score).
  * `suite_problems` is the AT-FR-AC-01 inspection.
* `asmh/arch/quality.py` (S2.2.3):
  * `target_problems` requires an ISO/IEC 25010:2023 characteristic (2011 names accepted as aliases), a numeric
    value with unit and operator, and a linked check;
  * `set_before_coding` checks the targets predate the first implementation start;
  * `quality_gate` is QLT-1 with one row per target. Only controller measurements count, a missing measurement is
    UNVERIFIABLE, and that fails the item.
* `asmh/arch/design_first.py` (S2.2.4): `planning_refusals` and `plan_refusals` give the reasons an
  IMPLEMENTATION task may not be planned. The task needs an approved requirement at the compiled version, every
  criterion realised by an interface and covered by a test obligation, every such interface tested, the task's
  interfaces defined, and an independent COMPLETE design coverage report bound to this exact compilation. Other
  task kinds pass.

## Tests: `tests/dev/test_p2_architecture.py` (7 tests, all pass)
* AT-FR-AC-01:
  * every accepted ADR rule compiles to a check; a missing check is reported, and so is a missing spec;
  * proposed ADRs do not compile.
* AT-FR-AC-02:
  * a seeded upward import fails LAYERING and ARC-1, and so do a dynamic import and a cross-group import;
  * an unparsable file is UNVERIFIABLE;
  * a missing API operation fails CONTRACT_TEST and a failing migration command fails;
  * with no runner the result is UNVERIFIABLE, and a p95 fitness miss fails ARC-3.
* AT-FR-AC-03:
  * QLT-1 lists every target (PASS, FAIL and UNVERIFIABLE rows) and its characteristic coverage;
  * a builder-reported number never counts;
  * unmeasurable or unchecked targets are refused, and so are targets set after coding started.
* AT-FR-AC-04:
  * planning is refused with no coverage report, an INCOMPLETE report, a report by the compiler itself, a report
    for another compilation, a criterion without a test obligation, a stale requirement version, no compilation, or
    an undefined interface;
  * DESIGN tasks are unaffected.

Checks run:
* lint-imports KEPT; pyflakes clean; check_phase_plan PASS.
* Regression over arch, capability, trace, requirements, phase plan and p2 tests: 1,006 passed.
* 6 errors and 1 skip came from Pi and docker image tests, because the docker daemon is not running in this
  container. Those files are unchanged, and CI has docker.

## Open items for owners
1. D: register `compile_checks` output in the verifier suite. Execute LAYERING on the merge tree and the command
   checks in the sandbox runner. Feed `architecture_items` into ARCHITECTURE (ARC-1, ARC-3) and `quality_gate` into
   QUALITY (QLT-1). ARC-2 (compatible signatures) belongs to w1's S2.7.8.
2. A: call `planning_refusals` in planner admission (task_graph.update) and at P07, together with w1's coverage
   report (S2.4.3).
3. w1: NFR targets have no K5 schema of their own. This module takes them as records; if the compiler must persist
   them, they go into the design compilation or the requirement (raise a focused CR).
