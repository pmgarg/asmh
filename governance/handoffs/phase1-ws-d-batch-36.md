# Phase 1 workstream D, batch 36: checkpoint 14 review D7, Firecracker microVM verification executor

Branch `phase1/ws-d-batch-36` on main e408590. Frozen ref `phase1/ws-d-cp22`. S1.9.7 stays IMPLEMENTED and the
integration_pending item stays open until the KVM runner has run the executor (see "Execution evidence").

## Finding D7 (checkpoint 12/13/14: "Complete actual microVM runtime and verification execution under the frozen
## isolation requirements")

- Normative: NFR-SE-01; LLD C13.5 ("fresh microVM per mode and per candidate; in-process VMs per criterion"); LLD C19.1
  and trust-zones.yaml profiles candidate_build, candidate_in_process, candidate_blackbox (test_interface_only); FR-VR-16
  one-way structured output; FR-VR-22 mount-plan check; K3 signer separation (agreed with B 2026-12-13: the guest never
  holds a key or reaches the signer, the host-side controller signs).
- Root cause: only `DockerExecutor` existed (identity isolation CONTAINER_NOT_MICROVM).

## Fix

- `asmh/verify/microvm.py` `FirecrackerExecutor(artefacts, trial_rootfs, work)` implements the verifier's Executor port
  (build, pytest own tests, pytest in-process with protected tests, blackbox, identity, release) with ONE FRESH
  Firecracker microVM per call:
  - artefacts: the pinned firecracker binary and guest kernel (same pins as tools/bench_env.py, test-checked); rootfs =
    the pinned trial rootfs copied and extended by debugfs with `GUEST_FILES` (init, guest agent, trusted in-process
    runner) and mount points; identity = digests of firecracker, kernel, trial rootfs and each guest file, boot args,
    machine size, isolation MICROVM (stable across rebuilds);
  - drives: rootfs ro; job drive rw (the one-way output channel, read by the host with debugfs after the VM exits);
    frozen candidate ro (copied into a guest tmpfs); protected tests ro (in_process and the driver only);
  - no network interface in any VM (pci=off, no virtio-net, no MMDS); `vm_config_problems` re-checks every config;
  - candidate VMs pass B's `plan_vm` with D's `candidate_mount_plan` (exact profile stores and modes, no identity);
  - in_process: the trusted runner runs as uid 0 holding ONLY CAP_SETUID/CAP_SETGID (setpriv bounding set), the
    candidate child drops to 10001; the host accepts the report only if res/ and junit.xml are uid 0, not group/world
    writable, regular (`trusted_report`);
  - blackbox: candidate VM serves its interface on vsock port 8080 (B's test-interface port); the driver VM (protected
    test, empty candidate drive) reaches it only through the host `VsockRelay` (listens only on
    `<driver uds>_8080`, joins each connection to a new CONNECT to the candidate's vsock). The candidate VM can open
    no connection (no host listener for its socket);
  - no KVM, missing/unpinned artefact, a VM that wrote no exit code: ExecutorUnavailable (never FAIL, never PASS).
- `asmh/verify/guest/verify_init.sh`, `asmh/verify/guest/verify_agent.py`: guest init and agent (modes build,
  own_tests, in_process, service, driver).
- `asmh/verify/microvm_selftest.py`: execution evidence CLI for the KVM runner (cells below).
- `asmh/verify/qualification.py`: `run`/`version` take `--microvm-artefacts --microvm-rootfs` to qualify under MICROVM.

## Tests

- `tests/dev/test_microvm_executor.py` (28, no KVM needed; real ext4 images, debugfs, Unix sockets; root and non-root):
  rootfs guest files root-owned and round-tripped, trial rootfs unchanged; pins equal bench_env; no KVM / wrong
  artefact = ExecutorUnavailable; identity MICROVM and stable; every mode's config passes the check; network
  interface, MMDS, writable candidate drive, writable root, vsock outside the test interface, other boot args, extra
  drive all refused; profile mount plans; trusted report accepted only from uid 0 (uid 10001 file or dir, 0666/0664,
  symlink, missing refused); relay joins only the test interface, socket mode 0600; not listening = not ready.

## Execution evidence (needs A: one workflow on the KVM runner)

Not run yet: this container has no /dev/kvm. Proposed `.github/workflows/kvm-verify-executor.yml` (A owns .github):
push to `phase1/ws-d-*` with paths `asmh/verify/**` + dispatch, `runs-on: [self-hosted, linux, kvm]`, concurrency
group `kvm-runner`, same setup steps as kvm-role-sandbox.yml (uv sync, /dev/kvm check, `tools/bench_env.py fetch
"$HOME/.cache/asmh-bench"`, `tools/build_trial_rootfs.sh "$RUNNER_TEMP/rootfs"`), then:

    uv run --frozen python -m asmh.verify.microvm_selftest --artefacts "$HOME/.cache/asmh-bench" \
      --rootfs "$RUNNER_TEMP/rootfs/rootfs.ext4" --out "$RUNNER_TEMP/microvm-selftest.json"
    uv run --frozen python -c "import sys; sys.path.insert(0, '.'); from pathlib import Path; \
      from tests.dev.test_verifier_qualification import write_suite; write_suite(Path('$RUNNER_TEMP/suite'))"
    uv run --frozen python -m asmh.verify.qualification run --suite "$RUNNER_TEMP/suite" \
      --out "$RUNNER_TEMP/qualification.json" --microvm-artefacts "$HOME/.cache/asmh-bench" \
      --microvm-rootfs "$RUNNER_TEMP/rootfs/rootfs.ext4"

Selftest cells: build; own_tests_isolation (candidate's own tests assert from inside the guest: uid 10001, no caps,
no_new_privs, only lo, no route out, no vsock, no signer/KMS socket, no /dev/kvm, read-only root, no protected
tests, job/results not writable); in_process_detects; in_process_forge (import-time report forgery changes nothing);
blackbox_pass; blackbox_not_ready; timeout. Verdict MICROVM_VERIFICATION_EXECUTOR_OK only if every cell matches.
The public dev suite qualification is DESCRIPTIVE (PUBLIC_DEV never qualifies a release).

## Composition (A)

ControlPlane must construct `FirecrackerExecutor(artefacts, trial_rootfs)` for VerifierService / ProductValidation
where KVM is configured, so verification evidence records isolation MICROVM (resolvable through isolation_of); the
Docker executor stays for developer CI and keeps CONTAINER_NOT_MICROVM.

## Limitations (explicit)

- No KVM execution evidence yet (above). Until the selftest passes on the runner, S1.9.7 is not done and every
  qualification and trial stays DESCRIPTIVE / CONTAINER_NOT_MICROVM.
- The candidate_build profile allows a registry proxy; the microVM build is offline (no network), stricter.
- The product validation journeys (S1.18.x, browser) still use the Docker product sandbox; not moved in this batch.
- Held-out (Z6) qualification is owner material: synthetic fixtures only here. Signer/KMS: B's items (a) predicate
  check and (b) KVM cell that the guest cannot reach the signer or KMS.

## Addendum (cp22b, cp22c)

- cp22b (28dc3cc): `asmh.verify.api` exports `FirecrackerExecutor` and `verification_executor(*, artefacts, rootfs,
  require_microvm)`; a configured microVM is checked at composition and never silently downgraded to Docker.
- cp22c: first KVM run (checkpoint 15, run 49204674249) passed every selftest cell except `timeout`: `timeout -s KILL`
  signals its own process group, so the step returned -9 and was read as exit -9, not timed out (it failed closed as
  a build error). Fix: the guest agent reports a signal-killed step as 128+N (`exit_status`), and the host normalises
  any negative code the same way, so 137 = timed out. Test:
  `test_microvm_executor.py::test_a_step_killed_by_its_timeout_is_reported_as_timed_out`.
- Execution evidence: kvm-verify-executor runs 49205593910 and 49205594014 (job 151373071872) on checkpoint 15 head
  a7c2d94 (cp22c byte-identical) are green: selftest verdict MICROVM_VERIFICATION_EXECUTOR_OK and the public dev suite
  qualification under MICROVM (DESCRIPTIVE). Exact-commit CI 49205600192 green. A composes
  ControlPlane.verification_executor(). S1.9.7 is CANDIDATE_READY (not accepted).
