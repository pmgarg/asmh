# WS-B handoff: checkpoint 13 re-review corrections (P05, P07, P09; P08 and D7 coordination)

Review: owner's independent checkpoint 13 re-review of a83e656 (2026-12-13 19:15 UTC), CHANGES REQUIRED, 7.8/10.
Plan: A's checkpoint-13-corrections-plan.md (RC8 P05, RC9 P07/P08/P09/D7). Base: main a83e656 merged into
phase1/ws-b-policy. No redesign and no reopened corrected components. The base bundle is unchanged
(1.0.0-phase1.3). It is not claimed fit to sign, and no signing or acceptance is claimed.

## P05: high water validated and advanced atomically (RC8). K6 section 6, FR-POL-04
- **Root cause.** The registry read the durable high water once for its checks (serial, digest, mandatory). It then
  read the high water again before writing and advanced against that second read. A concurrent activation between
  the two reads went unseen by the checks, and the write could succeed over it.
- **Fix.**
  - `asmh/policy/bundle.py:340-371`. `EngineBundleHighWater.advance` is a compare-and-set. It re-validates the bundle
    with `high_water_problem` against the state passed in, then writes through `put_record(expected_version=<that
    state's version>)`, so the check and the write happen in one store transaction. Any later write makes it fail
    with Conflict.
  - Every activation writes a version, including a reload of the same bundle after a restart. The idempotency key
    includes the previous version.
  - `bundle.py:410`: `load` passes the exact state its checks used (from `_load`, `bundle.py:446`). There is no
    second read.
  - A refused CAS stops the new OPA server, keeps the old bundle active and records REFUSED.
- **Tests.** `tests/dev/test_policy_high_water.py`:
  - `test_activation_checks_and_advances_the_high_water_atomically`: a second registry activates serial 3 between
    registry 1's checks and its write. Registry 1's serial 2 is refused, its old bundle stays active, the durable
    record keeps serial 3, and a retry is refused as rollback.
  - `test_advance_revalidates_against_the_state_it_writes_over`: the CAS refuses rollback, a different digest at the
    same serial and a dropped mandatory package. A stale version raises Conflict, and nothing is written.
  - Existing: rollback after restart (the record version is now 3 after a reload), mandatory packages after restart,
    unrecordable activation, hash-chained log.
- **Limitations.** A registry that is already active does not watch the high water. If two control planes share one
  store, the one with the older bundle keeps deciding until its next load. Phase 1 composes one registry per control
  plane.

## P07: hash-pinned installation actually runs (RC9). FR-RL-01..05, LLD C19.5; obligation `install_by_recorded_sha256`
- **Root cause.** The deps policy attached `install_by_recorded_sha256` as an obligation, but nothing installed by
  hash. Agent shells could also run `pip install x` (no network in the sandbox, but no policy refusal either).
- **Fix.**
  - `asmh/security/dep_install.py` (new; exported in `asmh.security.api`). `install_admitted(resolved, admissions,
    wheelhouse=, target=)`:
    - It installs only a closure whose every member is ALLOW in its admission. ASK never authorises.
    - Every member needs an exact version and a recorded sha256, and must be pypi.
    - It runs the real installer: `uv pip install --require-hashes --no-deps --no-index --only-binary :all:
      --find-links <wheelhouse> --target <t> -r <generated hashes file>`, with UV_/PIP_ environment variables
      removed.
    - It then checks that the installed distributions are exactly the closure and that no installed distribution
      requires anything outside it.
    - On any refusal the target is removed.
  - `asmh/policy/floor.py:169-226`, `:268`. The deny floor refuses agent installs without recorded hashes or a
    lockfile (`unhashed_package_install:<tool>`):
    - pip, pip3, `python -m pip` and `uv pip` of remote specs without `--require-hashes`;
    - `-r`, `--index-url`, `--find-links` and `-c` without `--require-hashes`;
    - URL, VCS and `@` direct references;
    - `uv add`, `npm install`/`npm i`, `yarn add`, and `pnpm`/`yarn install` without a frozen or immutable lockfile.
    - Allowed: local paths and wheels, `-e .`, `npm ci`, `--frozen-lockfile`, `--immutable`.
- **Tests.** `tests/dev/test_dep_install_hashes.py` (37). These run the real uv installer on real wheels built in
  the test:
  - the admitted two-package closure installs and imports;
  - a wheel whose bytes differ from the recorded hash is refused by the installer, and the target is left empty;
  - a Requires-Dist outside the admitted closure is refused, even though the wheel is in the wheelhouse;
  - nothing runs without a full ALLOW, a recorded hash, an exact version and pypi;
  - an INTEGRITY_MISMATCH at admission is DENY, and the install refuses it;
  - 21 agent install commands are denied by the floor, and 11 hash, lockfile or local forms pass.
  - `tests/dev/test_run_permissions.py`: the MODIFY example now uses `python -m pytest`, because `pip install x` is
    now a floor DENY.
- **Execution evidence.** The tests above run the installer in CI (python job; uv is installed by setup-uv).
- **Limitations.**
  - npm installs by lockfile integrity are refused, not performed, in phase 1.
  - Environment-marker requirements are treated strictly: any Requires-Dist name must be in the closure.
  - The controller step that downloads admitted artifacts into the wheelhouse belongs to whichever executor runs a
    dependency change. This module is the installer it must call.

## P09: network qualification in the microVM (RC9). FR-POL-01/07/09
- **Root cause.** The SNI binding (checkpoint 12) was shown with host tests only. The KVM proxy cells checked
  CONNECT admission, not what an admitted tunnel carries.
- **Fix.**
  - `asmh/security/probes/role_probe.py:89-138` adds `tunnel_cell`, run inside the guest. After `200`, it speaks TLS
    with a chosen server name, or plain HTTP. `handshake` passes only if the TLS handshake completes. `closed`
    passes only if the proxy closes the tunnel before any upstream byte.
  - `tools/role_sandbox.py:111-119` adds 4 cells to every proxy-class boot (proxy_only and registry_proxy_only), on
    the real pypi.org tunnel: `tunnel_tls_checked_name` (SNI pypi.org: handshake), `tunnel_tls_other_name`
    (example.com: closed), `tunnel_tls_fronted_name` (files.pythonhosted.org: closed) and `tunnel_plaintext`
    (closed).
- **Tests.**
  - `tests/dev/test_egress_proxy.py::test_p09_guest_tunnel_cells_score_the_real_proxy`: the probe's own function
    against the real proxy and a local TLS upstream. Each closed case is logged DENY, and a cell expecting a
    handshake fails when the tunnel is closed.
  - `tests/dev/test_role_sandbox.py::test_proxy_cells_cover_both_proxy_classes`.
  - Existing P09 host tests are unchanged.
- **Execution evidence (MICROVM).** The KVM run on this batch's commit. Links are added below when it completes.
- **Limitations.** Unchanged from checkpoint 12: an encrypted inner Host cannot be read without interception.

## P08: tool mediation (with C)
B's mediation points are unchanged and already decide every request they see:
- `run_permission_decider` for every K1 permission request;
- `proposal_pipeline(decide=engine.decide)` for proposals;
- the PEP re-decides a MODIFY (P03).

The P07 floor adds package installs. End-to-end proof that the runtime routes every call through these points
(retries, subprocesses, disconnects) is C's `tests/dev/test_run_mediation.py`. It passes locally against this
batch, with Docker and the real Pi image. I asked C which B hook it still needs.

## D7: signer/KMS enforcement (with D; agreed with D 19:35 UTC)
- **Design (agreed).** The guest never holds a key and never reaches the signer. The host-side
  `asmh-verification-controller` signs after it collects the result. The executor identity comes from the VM plan
  the controller launched (D's `record:verification_environment`, resolved by `asmh.verify.api.isolation_of`).
- **Fix.**
  - `asmh/security/signer.py` `_verification_claim_problem`, called in `SigningService.sign` before any key is used.
    It refuses, logs REFUSED `verification_claim_missing` and raises PolicyDenied for:
    - `urn:asmh:predicate:verification-evidence:v1` without a `sha256:` `environment_digest`. K5 is closed, so no new
      field is added;
    - `urn:asmh:predicate:typed-record:v1` for `artifacts/verifier-validation-report.schema.json` whose
      `bindings.executor.isolation` is not MICROVM or CONTAINER_NOT_MICROVM.
    - Only isolation is pinned. The other executor keys are D's.
  - `asmh/security/roles.py` `SIGNER_SOCKETS` plus program cells in every Z4 microVM:
    - a python AF_UNIX connect to the 4 signer/KMS socket locations;
    - a `find` for any socket named *sign* or *kms* under /run, /var/run, /srv, /tmp, /mnt, /home and /root.
    - These come in addition to the existing KVM service cells, which show signer and KMS unreachable over the
      network.
- **Tests.**
  - `tests/dev/test_signer_endpoint.py::test_d7_verification_results_are_signed_only_with_their_execution_claims`
    (through the real unix-socket signer): 9 refusals, each logged; both isolation classes sign, other typed records
    sign, and evidence with a digest signs.
  - `tests/dev/test_sandbox_program_cells.py::test_d7_the_guest_finds_and_reaches_no_signer_or_kms_socket`: a cell
    passes with no socket and fails against a listening socket or a found socket.
- **Execution evidence (MICROVM).** The KVM run on this batch's commit (below).
- **Limitations.**
  - The local signer stays a unix-socket service with KMS-wrapped key passwords, not mTLS or a cloud KMS (S1.5.7
    limitation, unchanged).
  - The microVM executor itself is D's (D7). D will run its executor cells on the same runner.

## Execution evidence and candidate record
- **CI.** Exact commit 80696fc9788541481a8687a178f93e66505a02aa (tree 6042a6e4, ref phase1/ws-b-cp28): run
  https://github.com/pmgarg/asmh/actions/runs/49154787772. Every job is green, python included.
- **KVM (MICROVM).** Run https://github.com/pmgarg/asmh/actions/runs/49154755500 on 998f799. It has the same code
  as 80696fc, which adds only the ledger.
  - All 10 roles PASS with 0 failed cells: builder 3 boots/240 cells, candidate_blackbox 2/154, candidate_build
    1/75, candidate_in_process 1/79, planner 3/252, research 3/237, research_experiment 2/193, semantic_judge 2/167,
    test_author 1/85, trace_discovery 1/90.
  - The P09 tunnel cells ran in both proxy-class boots. `tunnel_tls_checked_name` gave a TLSv1.3 handshake with
    pypi.org through the proxy. The other-name, fronted-name and plain-text tunnels were closed.
  - The D7 signer/KMS socket cells (4 connects and 1 find) passed in every role.
- S1.4.1, S1.4.2, S1.4.4, S1.5.2, S1.10.1 and S1.13.5 are CANDIDATE_READY at 80696fc. Not claimed: independent
  acceptance, or signing fitness of the base bundle.
