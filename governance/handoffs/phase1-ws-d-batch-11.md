# Phase 1, workstream D, batch 11: verification controller isolation (S1.9.7)

Status: S1.9.7 IMPLEMENTED (builder handoff; no self-acceptance). Branch `phase1/ws-d-batch-11`, stacked on
`phase1/ws-d-batch-10`. No PR (2026-12-12 process change).

## Story

| Story | Requirements | Acceptance | Implementation | Tests (evidence) |
|---|---|---|---|---|
| S1.9.7 Verification controller in Z3; candidate execution in untrusted black-box and per-criterion in-process profiles | FR-VR-16 | "CHK-12 green; candidate filesystem and memory scans find no other protected test; signer unreachable." | `asmh/verify/isolation.py` (runtime CHK-12), `asmh/verify/inproc_runner.py` (trusted in-process runner), `asmh/verify/service.py` (`DockerExecutor.blackbox`, `IN_PROCESS_FLAGS`, `_trusted_report`, BLACK_BOX routing at level 2), `asmh/verify/protected_store.py` (`blackbox_subset`) | `tests/dev/test_verify_isolation.py` (42): CHK-12 contract check green; every container of a real run is checked against its profile before it starts, 24 drifted argv shapes are refused and the executor refuses before Docker runs; 8 result-forging candidates (atexit report overwrite, always-equal and int-subclass results, patched `sys.modules`/builtins, killing the runner, replacing the result directory, fake pytest skip, `SystemExit(0)`) never PASS a wrong `mul`, while correct candidates still PASS; a whole-filesystem and `/proc` (cmdline, environ, mem) scan finds the marker of its OWN criterion subset (positive control) and never the other criterion's; black-box: correct service PASS, wrong FAIL, never-listening not PASS, no declared test interface UNVERIFIABLE; a stand-in signer reachable from an ordinary container (positive control) is unreachable from in-process, build, own-test and black-box candidates, as are the host gateway and the internet |

## Security fix found while testing (please note in review)

Before this batch, protected (level 2/3) tests ran in the same Python process as candidate code, and the JUnit report was
written to a directory the candidate could write. A wrong candidate registered an `atexit` hook that overwrote the report
with passing test cases and PASSED level 2. Fix: `inproc_runner.py`. The test process (container uid 0 holding only
CAP_SETUID/CAP_SETGID) forks a candidate side that drops to uid 10001 before importing candidate code and serves calls over
a pipe. Values cross only as exact builtin plain data; anything else stays a remote reference whose comparisons,
truthiness, hashing and containment are refused, so an object cannot claim equality. The report is read only from a
root-owned, non-group/other-writable `res/` directory inside a sticky `/out` (`_trusted_report`); anything else is
UNVERIFIABLE, never PASS. Batches 5-10 (levels 2 and 3) had the hole; mutation and verifier validation results were
re-run on the new runner and are unchanged.

## What the code does

* `isolation.py`: profiles `candidate_build`, `candidate_own_tests` (level 1), `candidate_in_process`,
  `candidate_blackbox`, `blackbox_driver`. For each: allowed mount targets and modes, required mounts, network (none, or one
  per-run `--internal` network the executor created), user, capability additions (only SETUID/SETGID, only in-process),
  environment allow-list (target variables only for the driver), required `--cap-drop ALL`, `no-new-privileges`,
  `--read-only`, memory and pid limits, `--ipc none`, empty `--env-file`; forbidden: privileged, host namespaces, devices,
  `--mount`, published ports, docker socket or system paths as mount sources, unknown options. `enforce` is called
  before every `docker run` of the verifier; a violation raises PolicyDenied (no weaker run).
* `DockerExecutor.blackbox`: candidate service in its own container (frozen candidate read-only, no protected store) on a
  per-run internal network; the controller's driver container (protected subset read-only, result directory) waits for
  the test interface and runs the BLACK_BOX tests against `ASMH_TARGET`. The candidate holds no test file and cannot reach
  anything else. A BLACK_BOX test without a declared service command is UNVERIFIABLE (NOT_RUN).
* The product sandbox (S1.18.2) keeps its own `sandbox_isolation` check from batch 7.

## Notes and open items

* The verification controller itself (Z3) runs as the host-side Python process; it has no route to candidate containers
  other than the test interface and the result directory. Signing (Z2) is WS-B's signer; the controller-to-signer wiring
  comes with B's EvidenceProducer in the checkpoint-2 batch.
* `candidate_build` uses network none, stricter than the profile's `registry_proxy_only`; builds needing dependencies
  will need the registry proxy route (phase 1 sample products have no third-party dependencies).

## Checks run

* `tests/dev/test_verify_isolation.py` 42 passed (Docker); `test_verify_service.py` + `test_verify_mutation.py` 29 passed;
  `test_registers.py`, `test_verifier_validation.py`, `test_verify_protected_store.py`, `test_product_runtime.py`,
  `test_integration_controller.py` 163 passed.
* Full shared suite (`tools/run_tests.py`): 5,418 passed, 0 failures, 0 skipped. pyflakes clean (asmh), import contract
  kept, gate state writers PASS, plan check and protected-path check below.
