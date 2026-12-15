# Workstream B handoff: checkpoint 16 re-review corrections (CP16-04, CP16-05, section 7 sweep)

Base: main af97e7a (checkpoint 16, re-review CHANGES REQUIRED 8.7/10). Branch phase1/ws-b-policy; frozen ref
`phase1/ws-b-cp32` once exact-commit CI and KVM are green. Candidate commit, tree and run links are in the ledger
entries of S1.13.5, S1.5.6, S1.10.1, S1.10.2 and S1.12.2 (IMPLEMENTED until those runs are recorded).

Nothing here signs, approves or accepts anything. The base policy bundle 1.0.0-phase1.3 stays NOT FIT TO SIGN and
protocol v3 NOT FIT FOR QUALIFIED EXECUTION; a focused signing review is A's request to the owner once CP16-04 and
CP16-05 are in a checkpoint. No story is marked ACCEPTED. CP15-08 stays closed (untouched).

"Fails on af97e7a" evidence: `candidates/review-16/probe_af97e7a.py` run in a checkout of af97e7a, output in
`candidates/review-16/probe_af97e7a.out`. The new test modules cannot even be collected there (the modules
asmh.security.dep_sources, pep740 and project_signer do not exist), so the probe drives the original code with each
attack input instead and prints what it did.

## Section 8 register

### CP16-04 (P0, RC21): dependency sources, transport, provenance, scope and merge boundary

| Field | Content |
|---|---|
| Root cause | The approved registry was a *name*: `PypiRegistry(base_url, registry=name)` checked only `name in org.approved_registries`, so any endpoint could serve under an approved name. Artefacts were fetched from whatever URL the registry JSON listed, through urllib (redirects followed, no resolved-address check). Publisher provenance was never established (`publisher_verified` was always NOT_APPLICABLE). Admission scope was a request argument, not part of the admitted record; there was no revocation and no merge-time check. |
| Normative reference | SRS FR-RL-01 (A-P17-1, A-R2-4, A-R4-2); LLD C19.5 (resolve "from the approved registry or proxy only", provenance where the ecosystem supports it, PEP blocks installs of anything not admitted); LLD C19.2 egress deny floor (metadata, private ranges); K6 dep.add; NFR-SE-09; admission policy v4 `no_attestation_ecosystems`, `publisher_verified` rules; re-review 16 section 4 negative list. |
| Implementation | `asmh/security/dep_sources.py` (RegistrySource l.52: ecosystem, registry, HTTPS API base, artefact hosts, provenance kind; GuardedFetcher l.101/`get` l.138: every hop checked for https, allow-list and `EgressPolicy.decide_resolved` on the resolved addresses before connecting, then TLS to the checked address with SNI = host; redirects re-checked hop by hop; API URLs only under the approved base path; size cap; trail). `asmh/security/pep740.py` (`verify_provenance` l.199: Fulcio chain to the pinned Sigstore trusted root `asmh/security/contracts/sigstore-trusted-root.json`, Rekor SET, DSSE, in-toto subject = file name + sha256, GitHub publisher identity; anything unsupported is None = unknown, never True). `asmh/security/admission.py` (OrgContext.registry_sources, trusted_publishers). `asmh/security/dep_controller.py` (PypiRegistry l.88 bound to a RegistrySource; DependencyController l.210 requires the registry source to equal the organisation's approved source for that name; `current` l.364; `install(purpose=)` l.391; `revoke` l.405; `merge_check` l.410 / `merge_dependency_problems` l.460). `asmh/security/dep_install.py` (ClosureAdmission.scope in body and digest l.77; `bind_closure(scope=)` l.122; `load` refuses a revoked admission l.273; `EngineDependencyAdmissions.revoke` l.302, immutable revocation record). `tools/agent_vm_exercise.py` deps:* guest cells. |
| Production call path | `ControlPlane.dependency_controller(pid, registry=PypiRegistry(PYPI_ORG or the org's proxy source), org=OrgContext(registry_sources=...), ...)` (A's composition) -> `request(lock, root=, subject=, scope=)` -> `install(admission_id, target, purpose="product")` for build environments -> D's integration controller calls `merge_check(tree, subject=)` on the exact merge tree. Product dependencies are declared only in `asmh.deps.json` (format asmh-deps/1). |
| Positive tests | test_dep_sources.py: test_proposal_admission_install_build_merge_path (request -> admit -> hash-pinned install -> import in the build env -> merge_check clean), test_pep740_provenance_of_a_real_pypi_file_verifies_and_tampering_fails (real sampleproject 4.0.0 attestation), test_a_registry_without_provenance_support_stays_not_applicable; test_dep_controller.py (25 tests, all through the guarded fetcher). Real registry: `tools/dep_registry_probe.py` from this container: urllib3 2.8.0 ALLOW with provenance verified (github:urllib3/urllib3:publish.yml), every hop ALLOWED at a public address. |
| Negative tests (section 4) | approved name, other endpoint: test_an_approved_registry_name_at_another_endpoint_is_refused; artefact URL outside: test_an_artefact_url_outside_the_approved_destinations_is_never_connected; redirect outside (and https->http downgrade): test_a_redirect_outside_the_approved_destinations_is_refused_before_connecting; unauthorised resolved address (loopback, private, link-local/metadata, CGNAT, IPv6 ULA): test_an_approved_name_resolving_to_a_refused_address_is_never_connected (5 cases); API outside base path: test_the_api_is_reached_only_at_the_approved_base_path; changed artefact or hash: test_the_merge_boundary_refuses_unadmitted_transitive_and_unmediated_dependencies (changed sha256) and test_dep_controller tampered download; revoked or expired admission: test_a_revoked_admission_never_installs_or_merges_again (+ expired approval in test_dep_controller); prohibited after admission: test_proposal_admission_install_build_merge_path (MAL advisory published after admission -> install and merge refused); unauthorised transitive: merge-boundary test; scratch reused for product: test_a_scratch_admission_never_installs_into_or_merges_with_a_product; publisher provenance unverified or wrong publisher: test_publisher_provenance_is_a_verified_fact_of_admission; alternate installation paths in the agent VM: KVM cells deps:no_dns, deps:no_route_to_registry_cdn, deps:pip, deps:pip_index, deps:npm, deps:uv, deps:no_controller_paths. |
| Fails on af97e7a | probe: registry_name_with_unapproved_endpoint ACCEPTED (https://169.254.169.254 under name "pypi"); artifact_url_outside_approved_destinations ACCEPTED (downloaded from attacker.example); redirect_outside ACCEPTED (urllib HTTPRedirectHandler); unauthorized_resolved_address UNCHECKED; publisher_provenance NOT_CHECKED; scratch_admission_reused_for_product ACCEPTED (no scope in the admission); revoked_admission NO_CONTROL; merge_boundary_recheck NO_CONTROL. The KVM deps:* cells are new coverage of the agent VM (no network on af97e7a either); they are not claimed as detecting an af97e7a defect. |
| Recovery tests | Admission and revocation are put_record with expected_version=0 (idempotent retry, no rewrite). `install` and `merge_check` re-decide from current registry facts and the revocation record each time (no cached authority); test_dep_controller covers facts changing between review and install. |
| Execution evidence | Local: test_dep_sources 16, test_dep_controller 25, test_dep_install_hashes, test_dependency_admission (131 together) pass; agent-VM deps cells pass under `unshare -n`. CI and KVM: ledger. |
| Limitations | PyPI only, wheels only. PEP 740 is verified for GitHub Trusted Publishers with Rekor v1 inclusion promises; other publishers or formats are "unknown" (ASK), never verified. Production does not compose an egress proxy for agent VMs (they have no network); registry access is the controller's, from the control-plane host. roles with `registry_proxy_only` in the role probe can reach registries by design (research_experiment scratch). The merge check reads only `asmh.deps.json`: foreign manifests are refused, so a product that needs another ecosystem cannot merge until a controller for it exists. |
| S1.17.9 ecosystems | The S1.17.9 web app sample (tests/dev/product_sample) is standard-library Python: no third-party dependency. Supported: PyPI (admission-bound wheels). Refused at merge (fail closed): npm, Maven/Gradle, Go, Cargo, NuGet, Composer, RubyGems and any requirements/constraints/pyproject dependency table. A browser frontend needs either plain static assets (no package manager) or an npm controller (owner decision; not built). |
| Builder disposition | Correction submitted. A: compose OrgContext.registry_sources and the one-line test fix below. D: call merge_check at the merge boundary. |

### CP16-05 (P1): signer keys per project, identity authorisation per project, rotation and revocation

| Field | Content |
|---|---|
| Root cause | The signer kept one key per service identity for all projects (`state/keys/<identity>`). Any authorised identity could sign any project's record, a verifier could not tell which project a key served, and there was no rotation, key revocation or project retirement. No production entry point composed the deployed signer with the verification path. |
| Normative reference | LLD C19.3 ("KMS-backed key per project"; accepts only the three identities over mTLS; logs identity and payload digest), K3 §12 (identity per predicate type; verification rejects a signer not listed for the predicate), K3 revocation reason KEY_COMPROMISE, LLD C19.4 (crypto-shred the project key at retirement), NFR-SE-08, FR-RL-05. |
| Reading of C19.3 vs K3 | One key per (project, signing identity). A single key per project would make the signer identity unrecoverable from the signature, which K3 §12 needs; one key per identity across projects violates C19.3. The pair satisfies both. Because "per project" can be read as "exactly one key per project", a narrow CR draft is below for A to file; the owner decides. |
| Implementation | `asmh/security/project_signer.py`: ProjectKms l.64 (passwords wrapped under the project's own KEK, only the `signer` KMS identity), ProjectKeyring l.93 (`ensure` l.139, `active` l.156, `rotate` l.176, `revoke` l.200, retired-projects register), ProjectSigningService.sign_for l.232 (trust-policy predicate check, project in the principal's authorised projects, record's project_id equals the request's, project's ACTIVE key; unscoped `sign` refused l.228), `retire_project_keys` l.273, RemoteSigner l.296. `asmh/security/signer_server.py` (request carries exactly payload_type, payload_b64, project_id; principal from SO_PEERCRED uid map or from the client certificate SAN URIs spiffe://asmh/<identity> + urn:asmh:project:<pid>). `asmh/security/signer_deploy.py` (`serve --client IDENTITY@P1,P2 --peer UID=IDENTITY@P`, `rotate`, `revoke-key`, `retire-project`; ready.json publishes the key register path). `asmh/security/signer.py` (SignerKeyRegister project map and statuses ACTIVE/RETIRED/REVOKED l.168; LiveKeyRegister l.210). `asmh/thread/evidence.py` (key project bound to the record's project; `require_project_keys`). `asmh/thread/stores.py` (revocation by another project's key refused). `asmh/thread/signed_path.py` `project_evidence_path` (the production composition). |
| Production call path | Signer zone: `python -m asmh.security.signer_deploy serve ...` on the signer host. Control plane: `producer, store = asmh.thread.api.project_evidence_path(pid, address=, server_name=, client_dir=<controller's client dir>, identity="asmh-verification-controller", key_register=<zone's keyring.json>, store_path=, trust_policy=)`; producer goes to D's signed-evidence publisher passed to `ControlPlane.verification(...)`, store to `evidence_store_of`. A composes it (today only tests and the exercise build a producer). |
| Positive tests | test_signer_deploy.py::test_signer_zone_deployment_and_authenticated_signing (deployed process, 20 cells, also on KVM via role_sandbox `all`), test_one_key_per_project_and_identity_with_project_kek, test_rotation_revocation_retirement_with_history (historical verification after rotation and retirement). |
| Negative tests | cross-project request (certificate not authorised for the project) and cross-project record (record names another project): exercise cells cross_project_request_refused, cross_project_record_refused and test_service_refuses_cross_project_and_unscoped_signing; another project's store: other_projects_store_refuses; forged project field signed with another project's key: test_verifier_binds_key_to_its_project; revoked key: key_revocation_rejects_its_signatures; retired project: retired_project_cannot_sign, and `ensure`/`rotate` refuse a retired project (no new key at restart); unscoped (legacy per-identity) key in the production composition: test_production_composition_refuses_unscoped_keys; kept from review 15: lifecycle manager signing verification evidence, requester field, foreign CA, no client certificate, TLS 1.2, copied keys without the KMS. |
| Fails on af97e7a | probe: one_key_across_projects ACCEPTED (same keyid signs projects A and B); key_not_bound_to_project ACCEPTED (B's store accepts evidence by the key that also signs A's); rotation_and_key_revocation NO_CONTROL. |
| Recovery tests | test_rotation_crash_before_destroy_never_leaves_an_active_entry_without_its_key (the register is durable before old key material is destroyed; a crash leaves RETIRED + usable ACTIVE; leftovers removed by the next rotation; an unregistered key directory left by a crash is replaced). Exercise: restart_keeps_kms_held_keys, signs_after_restart; rotation while the server runs (the same composed producer signs with the new key; a store composed before the rotation verifies it via the live register). Keyring changes are serialised by flock on the register. |
| Execution evidence | Local: exercise PASS (20/20 cells); test_signer_deploy 9, test_signer_endpoint, test_evidence, test_signed_evidence (with Docker runner image), test_verify_isolation, test_integration_worker, test_gate_service, test_privacy, test_harness_release pass. CI and KVM: ledger. |
| Limitations | Phase 1 KMS is the local SQLite KMS (asmh.security.privacy.Kms), not an external KMS/HSM. Key revocation is an operator CLI on the signer host (no K4 API route, no human-approval workflow); its `reason` is free text. The key register is published as a file the verifier reads (copy or read-only mount); its integrity rests on that channel. D's typed-record verification (asmh/verify/typed_records.py) does not yet check the key's project (D's lane; told D). |
| Builder disposition | Correction submitted. Reading confirmed by the owner as CR-0015 (2026-12-14 16:09 UTC). A composes project_evidence_path at checkpoint 17. |

## CR-0015 (APPROVED: owner decision card 2026-12-14 16:09 UTC, "Key per project and identity", option 1; filed by A under governance/change-requests)

Title: LLD C19.3 signing-key granularity: one KMS-held key per (project, signing identity).
Problem: C19.3 says "KMS-backed key per project"; K3 §12 requires the verifier to know the signing identity of every
signature to check it against the predicate's listed identities. One key per project cannot carry the identity; one
key per identity across projects is not per project.
Proposed clarification: "KMS-backed signing key per project and signing identity, wrapped under the project's key;
each service identity is authorised per project; rotation retires a version (private material destroyed, public key
kept for historical verification); compromise revokes a version (it verifies nothing); retirement crypto-shreds all
of a project's signing keys." No change to K3, K5 or the trust policy. Alternatives: (a) one key per project with the
identity asserted inside the signed payload only (weaker: the identity is then the requester's claim, against
NFR-SE-08); (b) keep per-identity keys across projects (rejected by CP16-05).

## Section 7 sweep over B's lane (asmh/policy, asmh/security, asmh/thread)

| Class | Result |
|---|---|
| 1 Caller data as authority | Fixed here: registry endpoint (CP16-04), signer project (CP16-05). Remaining, documented: in-process service methods take a caller-built actor mapping and check `kind == "human"` and a role: RiskRegister.accept/update, SupplierRegister.qualify/revoke (asmh/policy/risk.py `_human` l.48), ProtectedStore.place_hold/release_hold (asmh/security/privacy.py l.190), TraceGraph.validate (asmh/thread/trace.py l.113), dependency-admission revoke (asmh/security/dep_install.py l.302, restrictive only). None is reachable from the K4 API today (see disconnected components); when A exposes them, the actor must come from ApiAuthorizer's Authorized principal and the role from the Directory record, as ApprovalService already does. |
| 2 Projections where history is required | No new instance found: approvals, admissions and revocations are read from immutable put_record entries; the evidence store is append-only. |
| 3 Mutable authenticated records | Fixed: admission revocation is a separate record (the admission is never rewritten); signer key statuses change only in the zone's register, and verifiers read it live. The register file's integrity in transit is a limitation (above). |
| 4 Signatures without semantics | Fixed for evidence: key project vs record project. D's typed records lack the project check (told D). |
| 5 Missing context -> ALLOW | Fixed: `getattr(keys, "project", None)` fallback removed (asmh/thread/evidence.py); publisher provenance unknown -> ASK, never ALLOW. Checked: admission `modelled` default and risk `mandatory` default only add refusals. |
| 6 Alternate execution paths | Fixed: the unscoped `SigningService.sign` is refused by ProjectSigningService, and the production composition refuses unscoped keys. Remaining: the legacy per-identity SignerServer/provision_keys stay for tests; agent-VM install paths covered by the new KVM cells. |
| 7 Crash windows | Fixed: key rotation/revocation/retirement order (register first, destroy after). Checked: admission and revocation records are idempotent put_record; signing returns only after the log entry. |
| 8 Declared vs observed execution | No B instance found beyond review 15 (isolation from the VMM's record). |
| 9 Test fixtures in production | None found in B's lane: the old `http://127.0.0.1` "local test registry" allowance in PypiRegistry is removed (tests now use the guarded fetcher with a resolver/connector); OPA listens on 127.0.0.1 by design. |
| 10 Traceability | Ledger entries of S1.13.5, S1.5.6, S1.10.1, S1.10.2, S1.12.2 list the new acceptance tests and code refs. |

Disconnected components (built and tested, not composed in a production entry point): the signer zone with the
verification path (until A composes project_evidence_path); ProtectedStore, Kms data path, backup_all (only
restore_drill is in A's maintenance jobs); SupplierRegister, ModelInventory (S1.17.3/5 governance registers); ProjectMemory;
EgressProxy and SecretBroker for agent runs (agent VMs have no network; the proxy is exercised by the role probe);
deploy_harness (release disabled in phase 1 by design). Placeholders: none found (no TODO/stub/NotImplemented in the
lane). Drift: C19.3 key granularity, settled by CR-0015.

## Asks

- A: (1) compose `OrgContext(registry_sources={"pypi": {name: RegistrySource}})` (PYPI_ORG or the org proxy) for
  `dependency_controller`; (2) in tests/dev/test_dependency_composed.py replace
  `PypiRegistry(reg.url, registry="pypi-proxy", clock=p.clock.dt)` with `reg.pypi(clock=p.clock.dt)` (its Registry
  fixture comes from test_dep_controller.py); (3) compose `project_evidence_path` for the verification controller;
  (4) file the CR draft.
- D: call `ControlPlane.dependency_controller(pid).merge_check(tree, subject=...)` in the merge checks; product
  dependencies go in `asmh.deps.json`; build environments use `install(..., purpose="product")`; add the key-project
  check to typed-record verification (`SignerKeyRegister.project(keyid)` vs the record's project).

## Follow-up after cp32 (phase1/ws-b-cp32 = 092244e)

* CI 49330097329 on 092244e: 8,921 passed, 2 failed, both in A's tests/dev/test_dependency_composed.py (old
  `PypiRegistry(registry=)` call; A fixed it in b470c76 on the integration branch). kvm-role-sandbox 49330097476
  green (agent-VM deps:* cells and the 20-cell signer exercise).
* f54504c (found while answering D's composition question): `current`/`install`/`merge_check` re-enforce dep.add
  for the K6 subject recorded with the admission (`EngineDependencyAdmissions.record(requester=)`), never for the
  caller (D's verifier and integration controller pass service subjects); an admission without a recorded requester
  cannot be re-checked. Test: test_dep_sources.py::test_install_and_merge_re_enforce_dep_add_for_the_recorded_requester.
  Section 7 class 1 instance in B's own new code; on 092244e the caller's subject was used (fails closed for
  service subjects, but it was the wrong principal).
* ws-b-policy merges checkpoint 17 (ws-exit-integration 55e273f) so the exact-commit CI includes A's fix.
* Teardown race (A's checkpoint 17 KVM trial 49341128544: 2 of 7 completed runs recorded FAILED, exit code null):
  `MicrovmRuntime.remove()` killed a running VM at once, so a destroy that arrived right after the run's result and
  before the guest's init wrote /exit_code lost the exit code. remove() now waits a bounded grace
  (`remove_grace_s`, default 20 s) for the guest's own exit, then kills; a VM that never exits is still recorded
  FAILED, and nothing is recorded EXITED without the guest's exit code. Regression test (deterministic window):
  test_agent_vm.py::test_a_destroy_right_after_the_result_waits_for_the_guests_own_exit (fails on 265f818: FAILED).

## Candidate (recorded 2026-12-14 18:15 UTC)

* phase1/ws-b-cp33 = 944355a (B files byte-identical in checkpoint 17 integration head 5f4efe4).
* 944355a: kvm-role-sandbox 49346991908 green (attempt 2); CI 49346991924 9,069 passed, 1 failed:
  tests/dev/test_model_budget.py::test_real_ledger_is_valid_and_owner_capped_at_75 (A's test; the owner raised the
  cap to USD 97 on 2026-12-14 16:19 UTC, not a B change).
* Ledger candidate = checkpoint 17 head 5f4efe4: CI 49349016211 green, kvm-eval-trial 49349016214 green (composed
  agent microVMs incl. the teardown fix). Stories S1.13.5, S1.5.6, S1.10.1, S1.10.2, S1.12.2, S1.5.1 CANDIDATE_READY;
  none ACCEPTED.

## Follow-up: redactor took digits inside digests for card numbers (A's CI flake, 4292901)

* Root cause: the telemetry redactor (asmh/security/telemetry.py, used by the policy engine's decision log) searched
  card numbers in every digit run, including runs inside hex digests; about 1 in 500 sha256 values carries a
  Luhn-valid 13-19 digit run starting 2-6. The logged dep.add parameters were then redacted, no longer matched the
  decision's params digest, and recording the admission was refused (fail closed, but a production defect, not a test
  defect). The test was nondeterministic because its wheels carried the current time.
* Fix: no card search inside standalone hex digests (32+ hex characters with a letter a-f); test wheels are built
  with a fixed timestamp. Tests: test_telemetry_redaction.py::test_hex_digests_are_never_redacted_as_card_numbers,
  test_dep_install_hashes.py::test_a_digest_with_a_luhn_valid_digit_run_is_admitted (both fail on the previous
  redactor). S1.13.3 back to IMPLEMENTED until CI.
