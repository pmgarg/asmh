# Phase 1 workstream D, batch 30: verifier qualification bound to version and suite (review D5, S1.9.9)

Branch `phase1/ws-d-batch-30` on batch 29 (`phase1/ws-d-cp15`). Frozen ref `phase1/ws-d-cp16`. S1.9.9 stays IN_PROGRESS.

## Finding D5 (complete verifier qualification and protected held-out evaluation)

- Normative: FR-VR-19, LLD C13.13 (validation on every verifier change, release suite from Z6 never visible to
  builders), SR-18, review D5.
- Root cause (RC1 pattern): `VerifierValidation.validate(verifier_version, ...)` took the version as a caller string,
  so a report could be relabelled to cover changed code; the only suite was an in-test public development suite;
  nothing distinguished a descriptive measurement from a release qualification.

## Fix

- `asmh/verify/qualification.py`:
  - `verifier_version(executor)`: SHA-256 over every source file of `asmh/verify` and the executor identity (image id,
    flags, isolation class). Computed, never supplied.
  - Suite directory format `asmh-verifier-suite/1` (`suite.json`: id, kind PUBLIC_DEV | HELD_OUT, plan, candidate
    trees, protected tests); `suite_digest` covers every file; `load_manifest` refuses malformed suites.
  - `run_suite` / CLI `python -m asmh.verify.qualification run --suite DIR --out FILE`: the real VerifierService on
    the isolated executor per candidate; result = K5 verifier-validation-report + verifier version + suite
    {id, kind, digest} + isolation + per-candidate detail; refuses a suite that changes during the run.
  - `qualification_problems(result, executor, approved_suites)`: VALID, measured on the CURRENT verifier version, on a
    HELD_OUT suite whose digest the owner approved. A PUBLIC_DEV suite never qualifies a release.
- `asmh/verify/registers.py`: the CLI exit code is registered as a non-decision.

## Tests (`tests/dev/test_verifier_qualification.py`, 4, real Docker verifier)

- The public dev suite (3 known-good, 5 seeded: one per seeding method) through the CLI: VALID, L1 detected 1,
  L2 detected 4, no misses, no false alarms; the result names suite digest, computed version, CONTAINER_NOT_MICROVM.
- PUBLIC_DEV never qualifies; HELD_OUT qualifies only with an approved digest.
- Changed verifier code (one line) invalidates the qualification; relabelling the old report with the new version is
  refused; an INVALID report never qualifies.
- Suite digest covers every file; malformed manifests refused.

## Execution evidence (local)

- `tests/dev/test_verifier_qualification.py` 4/4 (Docker up); `test_verifier_validation.py`, structural, registers
  pass; `lint-imports` 1 kept, 0 broken.

## Owner / independent verifier items

- Author a Z6 held-out verifier suite outside the repo (the builder must never see it), run the CLI on the owner's
  machine, approve the suite digest. Until then every verifier measurement is DESCRIPTIVE (public dev suite).

## Limitations

- Qualification results are files, not yet signed records (B's evidence signer could sign them; not wired).
- Isolation is CONTAINER_NOT_MICROVM until the Firecracker executor (S1.9.7).

## Batch 33 addendum (frozen ref phase1/ws-d-cp19): CI cleanup as a non-root user

- PR 48 CI (run 49142015108) failed at teardown of `tests/dev/test_verifier_qualification.py::dev_result`: the sandbox
  uid 10001 writes `__pycache__` into the bind-mounted build copy, and the non-root CI uid could not delete it.
- Fix: `DockerExecutor.release(root)` (asmh/verify/service.py): a maintenance container (no network, no candidate code;
  root holding only CAP_FOWNER and CAP_DAC_READ_SEARCH, read-only rootfs) makes files owned by uid 10001 writable for
  removal; it raises if it cannot run. `qualification.remove_tree` releases, makes the controller's read-only copies
  writable and removes the tree with no ignored errors. `run_suite` uses it instead of `TemporaryDirectory`.
- Evidence: reproduced the CI failure locally as a non-root uid on cp18 (PermissionError on `__pycache__`); with the fix
  `tests/dev/test_verifier_qualification.py` passes as that uid (5/5) and leaves no work tree; new test
  `test_sandbox_written_files_are_released_and_the_work_tree_removed`.
