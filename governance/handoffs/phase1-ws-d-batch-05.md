# Phase 1, workstream D, batch 5: verifier service, levels 1 and 2 (S1.9.1)

Status: S1.9.1 IN_PROGRESS (pipeline delivered and tested with real isolated execution; signed per-criterion
evidence through WS-B's EvidenceProducer is wired once B and A reach main). Builder handoff; no self-acceptance.
Branch `phase1/ws-d-batch-05`, stacked on `phase1/ws-d-batch-04` (PR 28).

## Story

| Story | Requirements | Acceptance | Implementation | Tests (evidence) |
|---|---|---|---|---|
| S1.9.1 Verifier service: frozen candidate, clean rebuild, levels 1 and 2, regression selection | FR-VR-01, FR-VR-05, FR-VR-07, FR-VR-14, FR-VR-15 | "Evidence shows level runs and clean rebuild; builder identity cannot verify its own run." AT-FR-VR-14: candidate mounted read-only, unsupported claims listed as gaps. | `asmh/verify/service.py`; `ProtectedTestStore.record_of` | `tests/dev/test_verify_service.py` (21, 9 of them executing candidates in the isolated executor): exact-commit snapshot (uncommitted work never enters), read-only, re-hash detects edits; identity separation; C13.4 level table; regression selection over K5 impact reports (SELECTED, EXPANDED, FULL_SUITE, stale index, other candidate, cost limit, release); correct candidate PASS at levels 1 and 2 feeding `verification_outcome`; seeded defect fails only its criterion; syntax error fails the clean rebuild; hang -> FAIL TIMEOUT; candidate that skips at import, tries to overwrite protected tests and to open a network connection -> FAIL (fewer cases than declared), no network; candidate conftest/pytest.ini do not reach protected runs; HIGH risk without levels 3/4 -> UNVERIFIABLE; claims without PASS -> gaps; every protected exposure logged |

## What the code does

C13.2 for levels 1 and 2. The controller freezes the commit with `git archive` (data only, never imported), runs a
clean rebuild of a fresh copy in the isolated executor (`DockerExecutor`: runner image, network none, read-only
root, user 10001, no capabilities, no credentials, memory/CPU/pid caps, kill on timeout), level 1 runs the
candidate's own tests chosen by regression selection, level 2 runs each criterion's protected IN_PROCESS tests in
its own container with only that criterion's files mounted read-only (`--noconftest`, grader config). Output is
parsed as JUnit; unparseable -> UNVERIFIABLE; timeout -> FAIL TIMEOUT; fewer executed than declared cases -> FAIL.
`VerificationRun.observations(evidence_ids)` yields controller-observed obligation observations.

## For other workstreams

* A (minimal flow): `VerifierService(DockerExecutor(), store).verify(repo=, commit=, plan=VerificationPlan(...),
  builder=, candidate_run=, verifying_run=)`, then `verification_outcome(expected, run.observations(ids), kind)`.
* A (CI): the new execution tests need the runner image, which the tests job already builds; please add
  `tests/dev/test_verify_service.py` (and the other new D test files) to `path_owners` for D.
* B: evidence ids come from the EvidenceProducer once wired (scope CRITERION, signed by the controller identity).

## Limits a reviewer should check

* Black-box mode (driving the running product over HTTP/CLI) is not in this batch: BLACK_BOX protected tests are
  not selected by `criterion_subset`; they arrive with product execution (S1.18.x). Criteria without a current
  IN_PROCESS test are UNVERIFIABLE (never PASS).
* Docker containers, not microVMs (C13.5 asks for a fresh microVM per mode). The KVM runner path exists from phase 0
  (S0.3.7); moving the executor onto it is part of S1.9.7.
* Builds are Python-only (`compileall` or a declared command); other ecosystems need their build command.

## Checks run (local, 2026-12-12)

21 new tests pass with Docker and the runner image (built locally with the CI script). Full suite, pyflakes,
lint-imports, plan check: see the PR.
