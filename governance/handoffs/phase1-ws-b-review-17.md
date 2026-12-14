# Workstream B handoff: checkpoint 17 re-review (CP17-04, bundle signing evidence, signer deployment entry point)

Base: main (contains f1704c8 and 06ae286). Branch phase1/ws-b-policy; frozen ref `phase1/ws-b-cp34` = 6dd1778 (CI 49378487355 and
kvm-role-sandbox 49378487343 green); CP17-03 support below follows on phase1/ws-b-policy (cp35 once green). CP16-04 and CP16-05 are CLOSED: their mechanisms and tests are kept as they are.
Bundle 1.0.0-phase1.3 stays NOT FIT TO SIGN until the reviewer's focused signing review; nothing here signs or
accepts anything.

## CP17-04 (P1): signing-key lifecycle after revocation

| Field | Content |
|---|---|
| Root cause | `ProjectKeyring.ensure()` refused to provision only when every version of the (project, identity) was REVOKED. With v1 RETIRED (rotated) and v2 ACTIVE then REVOKED, a restart's `ensure()` saw a non-REVOKED history entry and minted v3: signing authority came back without anyone deciding it. |
| Normative reference | LLD C19.3 as clarified by CR-0015 (compromise revokes a version; a new key only by explicit rotation); K3 revocation KEY_COMPROMISE; NFR-SE-08. |
| Implementation | asmh/security/project_signer.py `ProjectKeyring.ensure` (automatic provisioning only for a pair with no key history; otherwise Unavailable "only an explicit rotation ... issues a new one"; retired projects never). asmh/security/signer_deploy.py (start never provisions a pair with history: it starts, refuses those requests with no_active_key and lists them in ready.json `without_active_key`). Recovery = the operator's `signer_deploy rotate` on the signer host (unchanged). |
| Production call path | `python -m asmh.security.signer_deploy serve` (start, restart) -> `ProjectKeyring.ensure`; signing -> `ProjectSigningService.sign_for` -> `active()` (no ACTIVE key: refused and logged no_active_key); verification -> `asmh.thread.api.evidence_path_from_client` -> `project_evidence_path` -> `LiveKeyRegister` (REVOKED keys verify nothing). |
| Positive tests | test_signer_deploy.py::test_ensure_never_reprovisions_after_revocation_or_retirement (explicit rotate recovers, first use still provisions); exercise cell explicit_rotation_restores_signing. |
| Negative tests | rotate -> revoke latest -> restart: test_ensure_never_reprovisions_after_revocation_or_retirement (no v3, `active` refused, single-version pair revoked stays without key); deployed exercise cells revoked_latest_key_cannot_sign, restart_never_restores_signing_after_revocation (register unchanged across restart, pair listed without_active_key), restarted_signer_refuses_without_explicit_rotation, revoked_latest_key_evidence_rejected_by_deployed_path (through the deployment entry point). |
| Fails on 944355a | test_ensure_never_reprovisions_after_revocation_or_retirement: "DID NOT RAISE Unavailable" (v3 was created). |
| Recovery tests | Restart (exercise, with the real deployed process and KMS); historical verification of RETIRED keys kept (CP16-05 cells unchanged). |
| Limitations | Recovery is the operator CLI on the signer host; no K4 API route or human-approval workflow for key recovery. |
| Builder disposition | Correction submitted. |

## Production signer deployment composition (item 9)

Deployment entry point: `asmh.thread.api.evidence_path_from_client(project_id, client_dir, *, store_path,
trust_policy, key_register=None)`. The signer zone writes `clients/<identity>/client.json` (format
asmh-signer-client/1: identity, projects, address, server_name, key_register) next to the client certificate; the
operator installs that directory on the verification controller's host (and mounts or copies the zone's key register;
`key_register=` overrides the path). It returns `(EvidenceProducer, EvidenceStore)` for the project: A passes the
producer to D's signed-evidence publisher for `ControlPlane.verification(...)` and the store to `evidence_store_of`.
It refuses a project the certificate was not issued for. The deployed exercise (tools/signer_exercise.py, KVM via
role_sandbox `all`) now signs and verifies only through this entry point. Test:
test_signer_deploy.py::test_deployment_entry_point_reads_the_issued_client_config.

## Bundle signing evidence (section 8 of the re-review)

* Independently reproducible canonical digest: `sh tools/bundle_digest.sh asmh/policy/bundles/base` (POSIX sh,
  find, sort, sha256sum or shasum; no ASMH code, no Python) prints
  `sha256:e0d2f4645ce794b8880c3dd4069ad5ee39208b7b09f786479ce1253892c0f115` for 1.0.0-phase1.3, equal to
  asmh.policy.bundle_digest. Guide: tools/policy_sign.md "Before signing". Tests:
  tests/dev/test_bundle_digest_reproduction.py (equality, signature file ignored, any change tracked, links and
  escaped paths refused).
* Real sandbox enforcement against unmediated installs (agent microVM, KVM run 49346991908 on 944355a,
  agent_vm PASS 23 cells): deps:no_dns ("Temporary failure in name resolution"), deps:no_route_to_registry_cdn
  ("Network is unreachable" to 151.101.0.223:443), deps:pip and deps:pip_index ("No matching distribution found for
  requests"), deps:npm (registry.npmjs.org unreachable), deps:uv (tool absent, nothing installed),
  deps:no_controller_paths (controller wheelhouse and build environment not mounted). The same cells run on every
  KVM run of this branch.
* The remaining mediation evidence (a real agent dependency proposal through the production controller, scoped
  admission, hash-bound install into the build environment, dependency-bearing build and verification, merge-tree
  recheck) is composed by A in the real-model trial (D's verifier `dependencies=ctl.install` and merge port are in
  checkpoint 17). B supplies: `ControlPlane.dependency_controller(...)` with `OrgContext(registry_sources=...)`,
  `request(lock, root=, subject=<agent's K6 subject>, scope="product")`, then D's paths. The admission records the
  requester; install and merge re-check dep.add for it.

## Earlier follow-up on this branch (since cp33)

* 5045dd9: the telemetry redactor no longer treats digit runs inside hex digests as card numbers (A's CI flake on
  4292901; production defect in the policy decision log). See phase1-ws-b-review-16.md.

## CP17-03 support for A (hidden-variant store isolation from the builder boundary)

A's producer (tools/qualify_slice.py, hidden-variants-frozen) uses these B functions (asmh.security.api):

* `exposed_host_paths(spec)`: every host path an agent VM booted from a RunSpec can reach (mounted directories and
  files, forwarded sockets and their directory). `_boot` computes it from the same parsed flags it boots with and
  records it in the run's isolation record as `vm.exposed_host_paths` (inside the identity digest).
* `run_exposure(rec)`: that list from an actual agent run's record:run_isolation (refused if absent: fail closed).
* `exposure_problems(paths, store_dir)`: paths equal to, inside or above the store (links resolved).
* `probe_store_unreachable(runtime, image, flags, *, canary, timeout=900)` (KVM): boots one agent VM with exactly
  the adapter's run flags and searches the guest filesystem for the canary by name and content digest; returns
  {completed, reachable, hits, scanned, exit, exposure_problems}; an incomplete probe counts as reachable.
* KVM exercise (tools/agent_vm_exercise.py step 5): builder-flagged VM cannot reach a protected store; the same probe
  with the store mounted finds it (sensitivity); run1's recorded exposure has no path inside or above the store.
* Tests: test_agent_vm.py::test_exposure_of_the_real_run_flags_and_the_protected_store_check,
  test_the_isolation_record_lists_the_runs_exposure.
* Limitation: the rootfs comes from the runtime image; content baked into the image is not a host path, so only the
  guest-side probe (by name and digest) covers it.
