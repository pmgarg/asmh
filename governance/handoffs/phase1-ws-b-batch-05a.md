# Phase 1, workstream B, batch 5a: workload identity, tool registry, signer identities (S1.5.3, S1.5.5, S1.5.7)

Status: CANDIDATE_READY (builder handoff; no self-acceptance). Branch `phase1/ws-b-policy`, on top of batch 4.
The candidate commit is the commit that adds this file (see `git log -- governance/handoffs/phase1-ws-b-batch-05a.md`).

## Traceability

| Story | Requirements | Acceptance (backlog) | Implementation | Tests (AT) |
|---|---|---|---|---|
| S1.5.3 Workload identity issuer (15-minute, lease-bound tokens) and project isolation | NFR-SE-02, NFR-SE-03 | Cross-project access fails for every store and identity. | `asmh/security/identity.py` | `tests/dev/test_identity_tools.py`: `test_token_is_short_lived_lease_bound_and_audience_scoped`, `test_no_lease_no_identity_and_revocation_by_fencing`, `test_forged_or_altered_tokens_refused` (9 forgeries + 4 malformed), `test_key_rotation_...`, `test_run_token_flows_into_the_api_authorizer_...`, `test_cross_project_access_fails_for_every_store_call` (AT-NFR-SE-02, AT-NFR-SE-03) |
| S1.5.5 Tool and MCP registry pinned by digest | NFR-SE-04 | Unregistered tools denied. | `asmh/security/tools.py`, `asmh/security/contracts/builtin-tools.yaml`, generated `tool-registry.json` (`tools/gen_tool_registry.py`); policy `config.tools.registered` now derived from the registry | `test_packaged_registry_matches_its_generator_and_the_policy_bundle`, `test_at_nfr_se_04_unregistered_or_changed_tools_denied`, `test_third_party_quarantined_until_scanned_and_reviewed_by_another_human` (incl. MCP rug pull and changed description), `test_registry_entries_are_validated` (5), `test_mcp_entry_must_pin_its_tool_list` (AT-NFR-SE-04) |
| S1.5.7 Signer accepts only controller, build-service and lifecycle identities | NFR-SE-08 | Run-identity signature request refused and logged. | `asmh/security/signer.py` (batch 2) | `test_at_nfr_se_08_signer_identities_and_isolation_check` (baseline validator CHK-12 green on the packaged trust zones and catching a Z4 route to the signer), batch 2 `test_signer_refuses_and_logs_other_identities` (AT-NFR-SE-08) |

## What the code does

* **Run tokens.** Compact JWS, HS256 only (no `none`, no algorithm switch, known key ids, rotation by key set),
  claims bound to run, task, project and fencing token; audience must be a service that accepts `run-workload` in
  trust-zones.yaml (control-plane run API, egress proxy, broker; never the signer). Issued only while the run holds a
  lease with that fencing token; lifetime at most 15 minutes and never past the lease; every verify re-checks the
  lease, so a re-leased or revoked run's token is dead (409). `verify` returns the `RunToken` the API authorizer uses.
* **Project isolation.** `require_project` / `ProjectScoped` refuse any store call whose project id is not the
  token's. Applying the wrapper to each store is integration work at the composition root (A, C, D stores).
* **Tool registry.** Entries pinned by digest with owner, version, permissions, trust tier and status; a loader
  admits only an ACTIVE entry whose digest equals what it is about to load. MCP servers also pin the canonical digest
  of their advertised tool list. Third-party entries start QUARANTINED and leave only with a scan record and a human
  reviewer who is not the owner. The policy bundle's registered tool names are generated from the registry.

## Limits a reviewer should check

* Human tokens (OIDC) are verified by the identity provider; only run identities are issued here.
* The run-token key lives in the issuer process (Z2); KMS-backed keys and mTLS between services come with S1.5.6.
* The S1.5.7 network half (sandboxes cannot reach the signer) is tested with the sandbox in batch 5b (S1.5.6).

## Checks run (local, 2026-12-12)

* `tests/dev/test_identity_tools.py` 25 passed. Full suite, pyflakes, lint-imports, check_phase_plan,
  check_inventory: see the batch commit message.
