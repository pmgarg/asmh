# WS-B handoff: checkpoint 15 re-review corrections (CP15-01 / CP15-08 agent isolation, CP15-07 dependency authority, signer/KMS deployment)

Review: owner's independent checkpoint 15 re-review of main 753c38b (2026-12-14), CHANGES REQUIRED, 8.5/10.
Corrections plan: /mnt/project-files/sdlc-harness/impl/phase1-review/checkpoint-15-corrections-plan.md (RC14, RC18).
B's items: RC14/CP15-01 (P0, with C), CP15-08 (P1, for agent runs; D owns asmh/verify/microvm.py), RC18/CP15-07 (P1),
and "demonstrate the actual signer/KMS deployment and authenticated signing path".
Base: main 753c38b merged into phase1/ws-b-policy. No redesign. The base bundle is unchanged (1.0.0-phase1.3). It is
not claimed fit to sign. No signing, qualification or acceptance is claimed.

Code commits: bf507ac (runtime), a658bbd (controller; backend on C's seam), 7cafeaf (signer deployment), 5975fc3
(exercise fix). Code tree at 5975fc3: 683c55266228f1958f29f811a5925ee5702b4112. The exact-commit CI and KVM runs are
recorded in the ledger and below once complete.

## RC14 / CP15-01 (P0): actual isolation of agent runs. NFR-SE-01, S1.5.1; HLD ISO-1; trust-zones Z4
- **Root cause.** Agent runs of an evaluation trial ran in C's `ContainerSandboxBackend` (Docker), and nothing durable
  said what isolation an agent run actually had. The microVM evidence covered only verification runs and the role
  probe.
- **Fix (B's part; C composes it in `PiTrial(runtime=MicrovmRuntime(...), sandbox_backend=MicrovmSandboxBackend,
  evaluation=True)`, phase1/ws-c-cp14r fa30f9c).**
  - `asmh/security/agent_vm.py` `MicrovmRuntime` (`:274`) has the same interface as C's container runtime module:
    `name_for`, `start_detached`, `exists`, `running`, `stop`, `remove`, `run_once`, KIND "microvm". It takes the same
    docker-style flags as `compat.sandbox_flags` (`parse_flags`, `:124`) and refuses anything else, including any
    `--network` other than `none` and a missing `--read-only`. Each run boots one Firecracker microVM:
    - the pinned firecracker and kernel, checked before every boot (`_pinned`);
    - no network device and no MMDS, `pci=off`;
    - the adapter's image as a read-only ext4 rootfs (`rootfs`, `:315`);
    - one drive per `-v` directory or file, with its mode;
    - ro spec and rw status drives;
    - every Unix socket of the adapter's socket directory (control.sock, model.sock) bridged over vsock to its own
      host socket only.
    - The config is re-checked independently before boot (`agent_vm_config_problems`, `:649`).
    - rw drives are copied back into their host directories before `running()` turns false (`_harvest`, `:545`).
  - The guest's PID 1, `asmh/security/guest/agent_init.py`, mounts the drives and bridges the sockets. It runs the
    adapter's argv as the flags' uid/gid, environment and working directory, and writes the exit code and output.
  - Image symlinks are never followed on the host while the rootfs is built (`in_tree`, `:177`).
  - **Authenticated per-run isolation record.** `IsolationRecorder` (`:206`) writes `record:run_isolation` (id = run
    id) as `asmh-sandbox-manager` through the hash-chained engine:
    - v1 BOOTING before the VM starts;
    - v2 EXITED after it ends, or TAMPERED or FAILED.
    - Fields: isolation_class MICROVM, executor firecracker, firecracker {version, sha256}, kernel {sha256}, rootfs
      {sha256 of the exact booted file, source image id}, guest_files {init sha256}, vm {vcpu, mem, network none, boot
      args, drives with sha256 of every read-only drive, vsock ports}, config_digest, identity_digest, host,
      booted_at, exited_at, exit_code.
    - `isolation_problems` (`:236`) is the resolver check: EXITED, MICROVM, pinned binaries, the identity digest
      recomputes, no network.
  - `MicrovmSandboxBackend(adapter, workspace_ref_of=)` (`:671`), on C's seam:
    - It backs only an adapter whose isolation and runtime are "microvm".
    - Its description is `{kind: microvm, isolation_class: MICROVM, executor, adapter_digest, paths,
      network_enforced: none}`.
  - `SandboxManager` (`asmh/security/run_effects.py:81`) writes `record:run_isolation` with status CONTAINER and
    class CONTAINER_NOT_MICROVM for any container description. So a container run can never read as a microVM.
- **Positive tests.**
  - `tests/dev/test_agent_vm.py`, 23 tests:
    - pins equal to bench_env and asmh.verify.microvm;
    - flag translation;
    - VM config check;
    - resolver;
    - recorder versions and writer;
    - backend description and paths;
    - rootfs built with init and mount points;
    - rw copy-back with deletions.
  - KVM: `tools/agent_vm_exercise.py`, from `tools/role_sandbox.py all`, boots asmh-pi-runtime:dev with the adapter's
    own flags.
- **Negative tests.**
  - Network and unknown flags refused.
  - A container sandbox is recorded as not microVM.
  - Without KVM or pinned artefacts, `start_detached` fails and never falls back to a container.
  - Agent runs without the recorder refused.
  - Container adapters refused by the microVM backend.
  - Symlinks in the image never followed.
- **Execution evidence.** KVM run 49214924488 on bf507ac (https://github.com/pmgarg/asmh/actions/runs/49214924488):
  - All 10 Z4 roles PASS.
  - Agent VM: all 15 guest cells pass:
    - rootfs read-only; /workspace rw; bundle and config read-only;
    - only `lo`, network unreachable to 1.1.1.1, 10.0.2.2 and the host tap;
    - control.sock and model.sock reach their own host sockets;
    - uid/gid 1000:1000, HOME and cwd.
  - The record reached v2 EXITED, exit 0, with the pins and the rootfs sha256 re-checked.
  - The one failure was the exercise's own expectation about a seeded file. Fixed in 5975fc3 (the guest now deletes
    it, and the deletion must come back).
- **Limitations.**
  - The model and control channels are the adapter's two sockets only. The VM has no egress proxy route: an agent
    profile whose network class needs the proxy gets none in the VM, which is stricter.
  - The exercise runs the Pi image with a probe program, not a model-driven Pi run. C's composed test covers the
    adapter wiring, and model runs stay on the runner under the budget.
  - Verification runs keep D's runtime (asmh/verify/microvm.py, CP15-08 there is D's).

## CP15-08 (P1), for agent runs: exact microVM artifact identity
- **Root cause.** A derived rootfs could be reused by file name, and the recorded identity was cached, so an altered
  cached image could boot under an old identity.
- **Fix.**
  - `MicrovmRuntime.rootfs` keys the cache by image id, init digest and mount points. It reuses a cached file only if
    its sha256 still equals the digest recorded when it was built. Otherwise it rebuilds.
  - `_boot` re-hashes the rootfs immediately before writing BOOTING and starting Firecracker.
  - `_harvest` re-hashes the rootfs and every read-only drive after exit. Any change gives TAMPERED, no copy-back and
    a failed run, never EXITED.
- **Tests.**
  - `test_an_altered_cached_rootfs_is_rebuilt_never_booted`.
  - KVM run 49214924488:
    - altered cached rootfs: recorded 9986ad22..., altered f1d18a19..., rebuilt 5029334c..., `ok`;
    - rootfs changed during a run: record TAMPERED, run failed.

## RC18 / CP15-07 (P1): scoped ASK-to-approved-installation path. FR-RL-01 (A-P17-1, A-R2-4, A-R4-2); LLD C19.5
- **Root cause.** ASK never authorised installation, and there was no production controller. Facts and the closure
  were supplied by the caller of the admission, not fetched by a controller from the approved registry, and nothing
  re-established authority at install time.
- **Fix.**
  - `asmh/security/dep_controller.py`, `PypiRegistry.fetch` (`:118`):
    - Facts come from the approved registry or proxy over the PyPI JSON API:
      - existence;
      - published files and sha256;
      - licence expression;
      - advisories: OSV MAL-* means malicious, withdrawn ones are ignored, and any advisory without a severity makes
        the vulnerability fact unknown, which gives ASK and never ALLOW;
      - first upload, for age.
    - The controller downloads the binary wheel into its own wheelhouse and hashes the bytes.
  - `DependencyController.request` (`:306`):
    - **Closure check.** `_check_closure` (`:234`) uses each wheel's own Requires-Dist, with markers evaluated for the
      target interpreter (`asmh/security/pep508.py`). It refuses missing, unsatisfied or unreachable members.
    - **Policy.** `dep.add` goes through the PEP:
      - ALLOW proceeds;
      - ASK proceeds only with the PEP's GRANTED grant under the active bundle (`PolicyEnforcementPoint.enforce(...,
        decided=)` cites it);
      - otherwise the result is APPROVAL_REQUIRED.
    - **Admission.** `admit_closure` decides the closure:
      - DENY refuses;
      - ASK requests a human review (kind ASK, role security_approver, scope dep.admit / dependency-closure / the
        sha256 of the exact dependency view: closure, facts, decisions, rules, admission policy digest, scope). It
        proceeds only once that review is GRANTED.
  - `EngineDependencyAdmissions` (`asmh/security/dep_install.py:183`):
    - It accepts ALLOW, or ASK with those approvals (`granted_problem`, `:152`: GRANTED, same project and exact scope,
      binds the bundle, human decider, ASK role, unexpired).
    - It checks again at every `load`, so a revoked, stale or expired approval stops the install.
    - The record stores the view, and its digest is re-checked.
  - `DependencyController.install` (`:333`) re-establishes current authority before `install_admitted`:
    - it re-fetches facts and re-decides: ALLOW must stay ALLOW, and an ASK view must be byte-identical;
    - it re-enforces `dep.add` under the active bundle;
    - it reloads the admission.
  - Then `install_admitted` runs: hash-pinned, `--no-index`, `--no-deps`, wheels only, and the installed set is
    checked. Its Requires-Dist pre-check now evaluates markers for the target interpreter.
- **Positive tests.** `tests/dev/test_dep_controller.py`, 25 tests on a real HTTP PyPI-API registry, the real engine,
  the signed base bundle, the approval service and guards, and uv:
  - ALLOW to installed files;
  - admission ASK reviewed by a human security approver, then installed;
  - policy ASK on a high-risk project.
- **Negative tests.**
  - The requesting agent cannot review its own request.
  - A review covers only the view it saw.
  - Expired and revoked reviews stop the install.
  - DENY facts: MAL-*, CRITICAL, licence.
  - An admitted ALLOW that became DENY is refused at install.
  - Nonexistent names and tampered downloads.
  - The closure is contradicted by the wheels' metadata.
  - An unapproved registry, and non-HTTPS registries.
  - The existing `tests/dev/test_dep_install_hashes.py` (56) still passes.
- **Real registry.** `tools/dep_registry_probe.py idna==3.10 requests==2.32.3 urllib3==2.5.0
  asmh-surely-not-a-package==1.0.0` against https://pypi.org (2026-12-14):
  - the first three give ASK: real advisories without a severity, and idna also has no SPDX licence expression;
  - the nonexistent name gives DENY NONEXISTENT.
- **Limitations.**
  - PEP 740 attestations are not verified. Publisher identity is NOT_APPLICABLE for PyPI, and the organisation's
    `no_attestation_ecosystems` decides whether that asks.
  - Severity comes only from the registry's advisories. A second advisory source is an organisation input still to
    configure.
  - Only the pypi ecosystem has an installer.

## Signer/KMS: the actual deployment and the authenticated signing path. S1.5.6, FR-RL-05, NFR-SE-08
- **Root cause.** The signer classes were exercised in-process by tests only. No deployed signer process existed, and
  nothing showed the KMS-held keys and mTLS working together across processes.
- **Fix.** `asmh/security/signer_deploy.py`: `python -m asmh.security.signer_deploy serve`, one process for the signer
  zone.
  - The KMS (0600 SQLite in 0700 directories) releases key passwords only to `signer`.
  - It holds KMS-encrypted cosign keys per accepted signing identity, made once and loaded after restarts.
  - A process-local CA issues the server certificate and per-identity client certificates (0600 in 0700).
  - It serves the TLS 1.3 mTLS endpoint and the peer-uid Unix socket.
  - It writes ready.json (address, public keys and digests, CA digest) and a signature log.
  - It holds no human key.
- **Tests and execution.** `tools/signer_exercise.py` starts it as its own OS process and signs from a separate
  client:
  - the controller signs verification evidence over mTLS and over the socket, and both envelopes verify against the
    published keys;
  - refused: the lifecycle manager signing verification evidence (trust policy), a requester field, a foreign CA, no
    client certificate, TLS 1.2;
  - restart keeps the same KMS-held keys, and old evidence still verifies;
  - copied key files without the KMS cannot sign;
  - file modes are correct;
  - every signing decision is logged.
  - `tests/dev/test_signer_deploy.py` runs it in CI, and `role_sandbox.py all` runs it on the KVM runner. Guest
    unreachability of the signer and KMS stays covered by the role cells (all 10 roles), and agent VMs have no network
    device at all.
- **Limitations.** The CA lives only in the signer process and is re-created on restart, so client certificates are
  re-issued on every start. The KMS is the phase 1 local KMS (privacy.Kms), not an external one.

## Candidate and execution evidence
- Candidate: 642a7167537c323b80cda87b5bc2a394e8255e49 (frozen ref phase1/ws-b-cp30). It is c2654c6 plus A's
  GRANTED_USES entry (asmh/core/claims.py, phase1/ws-a-cp15 657817b).
- CI on the exact commit: https://github.com/pmgarg/asmh/actions/runs/49225520882, all jobs green.
- KVM: run 49224290913 on c2654c6 (B code identical to 642a716) and run 49220467116 on e249e4d.
  - All 10 Z4 roles PASS.
  - agent_vm PASS, 15 cells. Copy-back includes the guest's deletion. The rootfs altered in the cache was rebuilt.
    A rootfs altered during a run ended TAMPERED.
  - signer_deployment PASS, 12 cells.
- Earlier failures and how they were fixed:
  - 49214924488: the exercise expectation was wrong; fixed in 5975fc3.
  - 49216554187: the runner had no pinned cosign; fixed in e249e4d.
  - CI 49220468393: three tests failed; fixed in c2654c6 and A's 657817b.
- Ledger: S1.5.1, S1.5.6, S1.13.5 and S1.4.3 are CANDIDATE_READY at 642a716. Independent review and acceptance are not
  claimed.

## For A
- **Composition.**
  - `DependencyController(engine, project_id=, pep=, approvals=, registry=PypiRegistry(<approved proxy>,
    registry=<name>), org=, admission_policy=verified v4, wheelhouse=, policy_input=<K6 input builder>)` is the
    production `dep.add` path. Agents never install; the floor stays as it is.
  - `MicrovmRuntime(artefacts, runs_root, recorder=IsolationRecorder(engine))` is composed by C.
  - The signer runs as `python -m asmh.security.signer_deploy serve` in the signer zone.
- **Workflow.** No workflow change is needed. The KVM workflow already runs `role_sandbox.py all`, which now also runs
  the agent VM and signer exercises. The Pi image is built on the runner if it is missing, and there are no model
  calls.
