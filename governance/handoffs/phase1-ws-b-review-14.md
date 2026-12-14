# WS-B handoff: checkpoint 14 re-review corrections (M07 with P07; D7 signer/KMS)

Review: owner's independent checkpoint 14 re-review of e408590 (2026-12-14 02:24 UTC), CHANGES REQUIRED, 8.1/10.
Closed for B: P05 and P09. Open for B: M07/P07, which blocks bundle signing, and D7 (signer/KMS, with D).
Base: main e408590 merged into phase1/ws-b-policy. No redesign. The base bundle is unchanged (1.0.0-phase1.3). It is
not claimed fit to sign, and no signing or acceptance is claimed.

## M07 (P0) with P07: admission-to-install authority. FR-RL-01..05; LLD C19.5; deps.rego obligations
- **Root cause.** `install_admitted(resolved, admissions, ...)` took the artifact hashes from its caller and matched
  admission decisions by name and version only. An admission for one artifact could authorise installing another
  artifact with the same name and version. Nothing tied it to the `dep.add` policy decision or to committed state.
  Agent shells could also install by agent-written hashes (`--require-hashes -r`), lockfiles (`npm ci`) or local
  paths that resolve dependencies from an index.
- **Fix.**
  - `asmh/security/admission.py:179-183`. Each `Admission` carries the exact artifact it decided: ecosystem, sha256
    and source registry, taken from the resolved closure entry.
  - `asmh/security/dep_install.py`, rewritten:
    - `bind_closure` (`:101`). Every decision must be about its entry's exact artifact (ecosystem, normalised name,
      version, sha256, source), with one decision per member and one version per distribution. The closure takes the
      worst decision. The binding carries the admission-policy digest and the `dep.add` policy decision id.
      `ClosureAdmission.digest` covers all of it.
    - `EngineDependencyAdmissions.record` (`:149`). It refuses anything but a full-closure ALLOW (ASK never
      authorises). It also refuses a policy decision that is not an `ALLOW dep.add` in the same project whose logged
      parameters (digest-checked against `params_digest`) name exactly one closure artifact (name, version, hash,
      registry). It then commits `record:dependency_admission` through the hash-chained engine as
      `asmh-dependency-admission`.
    - `load` (`:165`) re-verifies, on every install:
      - the body digest;
      - that the record is version 1 (never rewritten);
      - that the writer is the admission service (the event actor);
      - the project, the decision and the policy decision.
    - `install_admitted(admission_id, *, admissions, wheelhouse, target)` (`:255`) takes no hash, name or closure
      from its caller.
      - It refuses before running when an admitted artifact is missing from the wheelhouse by hash, when a wheel's
        METADATA is not the admitted name and version, or when any Requires-Dist falls outside the closure
        (`_wheelhouse_artifacts`, `:229`).
      - It then runs `uv pip install --require-hashes --no-deps --no-index --only-binary :all:` with exactly the
        admitted hashes, and checks that the installed set is exactly the closure.
  - `asmh/policy/floor.py:175`, `_install_reason` (`unadmitted_package_install:*`). Agents may install only their
    own workspace code without dependencies (`pip install --no-deps <local path>`). Everything else is denied:
    - pip, uv pip and python -m pip installs from an index, requirement or constraint files, and agent
      `--require-hashes`;
    - URL, VCS and direct references, and local paths without `--no-deps`;
    - `pip download` and `pip sync`; `uv add`, `uv sync`, `uv lock`, `uv tool`, `uv run` without `--no-sync`, and
      `uvx`;
    - npm, pnpm, yarn and bun install, add or ci (lockfile installs included), and npx;
    - poetry and pipenv; conda and mamba; gem, cargo and go install or get.
- **Tests.** `tests/dev/test_dep_install_hashes.py` (54). These run real components: the policy engine on the signed
  base bundle, the admission under the approved v4 policy, the engine, uv and real wheels.
  - `test_controller_to_installer_end_to_end`: dep.add ALLOW, then the closure is admitted and bound, then
    committed, then installed by id, then imported.
  - `test_the_installer_takes_no_hashes_or_names_from_its_caller`.
  - `test_a_tampered_wheel_is_refused` (pre-check) and
    `test_the_installer_itself_refuses_bytes_that_differ_from_the_admitted_hash` (uv's own `--require-hashes`, with
    the pre-check bypassed).
  - `test_a_requirement_outside_the_admitted_closure_is_refused`.
  - `test_no_admission_record_without_a_full_allow_and_a_matching_policy_decision`: an INTEGRITY_MISMATCH DENY, an
    ALLOW for another artifact, a policy DENY (version range) and an unknown decision id are all refused.
  - `test_a_decision_cannot_be_bound_to_another_artifact`: same name and version with another hash is refused, and a
    member without a decision is refused.
  - `test_forged_or_rewritten_admissions_are_refused`: the right body from the wrong writer, another hash under the
    old digest, a second version of a committed admission, another project, and an unknown id.
  - `test_agent_dependency_installs_outside_admission_are_denied` (37 commands) and
    `test_workspace_code_without_dependencies_and_non_install_commands_pass` (10).
  - Existing tests are unchanged: `tests/dev/test_dependency_admission.py`.
- **Execution evidence.** These tests run uv in the CI python job. Locally, 2,075 related tests pass with Docker and
  the real Pi image (policy, floor, permissions, scripted agent, pi_*, integration flow, trial, mediation, approval,
  admission, signing, sandbox).
- **Limitations.**
  - npm has no admission-bound installer in phase 1. npm installs are refused, not performed.
  - A dep.add ASK followed by a granted approval is not yet an install authority. Only a policy ALLOW is, so
    HIGH/CRITICAL projects cannot install until that path is added.
  - The controller step that downloads the admitted artifacts into the wheelhouse is whichever executor runs a
    dependency change. It can only cause refusals: an artifact that is not admitted is never installed.

## D7: signer/KMS requirements. FR-RL-05, NFR-SE-08; HLD asmh-signer; K3
- **Requirement gap.** NFR-SE-08 requires the signer to accept requests only from the three signing identities
  "over mTLS". B's endpoint was a unix socket with SO_PEERCRED only (the S1.5.7 limitation). In review 13, B added
  the controller-side claim checks for verification results (agreed with D). Review 14 kept D7 open.
- **Fix.** `asmh/security/signer_server.py`:
  - `SignerCa` (`:200`): the signer zone's private CA. It issues client certificates only to accepted signing
    identities. A run identity, builder or integration controller is refused. The identity appears only in the SAN
    URI `spiffe://asmh/<identity>`.
  - `SignerTlsServer` (`:276`): TLS 1.3 minimum, CERT_REQUIRED against the signer CA. The requester is the single
    identity of the verified client certificate (`_peer_identity`, `:260`). The request may carry only
    `payload_type` and `payload_b64`. The same SigningService then applies the trust-policy predicate authorisation
    and the review-13 claim checks.
  - `sign_via_mtls` (`:339`) is the client. It verifies the signer's certificate against the signer CA.
  - The KMS is unchanged: cosign key passwords are KMS-held, and only the `signer` identity is a KMS client.
- **Tests.** `tests/dev/test_signer_endpoint.py`:
  - `test_d7_mtls_endpoint_takes_the_identity_from_the_client_certificate_only`:
    - the controller's certificate signs, and the envelope verifies as the controller;
    - the lifecycle manager's certificate is refused for verification evidence, which shows the identity comes from
      the certificate;
    - a `requester` field is refused;
    - a certificate from another CA, no client certificate and TLS 1.2 are refused before the signing service, with
      nothing logged as signed;
    - the CA refuses certificates for non-signing identities.
  - `test_d7_verification_results_are_signed_only_with_their_execution_claims` (review 13).
- **Limitations.**
  - The signer CA is in-process. Production keeps its key in the signer zone, and certificates live 7 days.
  - The KMS is the local `Kms` (asmh/security/privacy.py), not a cloud KMS or HSM.
  - Running the signer as a separate OS user is a deployment step.
  - The protected held-out verifier qualification is D's and the owner's (held-out material never reaches the
    builder).

## Execution evidence and candidate record
- **CI.** Exact commit 1ca9965ed69c1ae92d869e5833de85f508d8a17f (tree 7b208e4e, ref phase1/ws-b-cp29): run
  https://github.com/pmgarg/asmh/actions/runs/49199913132. Every job is green, python included (uv installs in
  test_dep_install_hashes).
- **KVM (MICROVM).** Run https://github.com/pmgarg/asmh/actions/runs/49199909950 on 1ca9965. All 10 roles PASS
  with 0 failed cells: builder 3 boots/240 cells, candidate_blackbox 2/154, candidate_build 1/75,
  candidate_in_process 1/79, planner 3/252, research 3/237, research_experiment 2/193, semantic_judge 2/167,
  test_author 1/85, trace_discovery 1/90.
- S1.4.1, S1.5.6 and S1.13.5 are CANDIDATE_READY at 1ca9965. Not claimed: independent closure of M07/D7, or signing
  fitness of the base bundle.
