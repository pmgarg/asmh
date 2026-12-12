# Handoff: phase 1 workstream B, batch 7 (AI governance; risk, supplier and configuration management)

Stories S1.17.3 (FR-POL-12), S1.17.5 (FR-POL-13) and S1.5.6 (FR-RL-05), IMPLEMENTED (candidate commit and CI recorded in the ledger once
green). Branch phase1/ws-b-policy. No self-acceptance.

## S1.17.3 `asmh/security/ai_governance.py` (+ `model_routes.RoutedGateway(inventory=...)`)

* `validate_profile`: the seven AI governance elements (acceptable use per risk class LOW/MEDIUM/HIGH, model
  inventory, AI risk register, oversight, model-change requalification, AI incident handling, AI impact assessment),
  each with a named human owner; anything missing is refused.
* `ModelInventory`: one versioned `put_record("ai_model", ...)` per (provider, model id) with limitations, owner,
  permitted risk classes and qualification (exact model version + evidence + human). Inventory and qualification are
  human only.
* `require` (called by `RoutedGateway.handle` before any upstream call): refuses an uninventoried or unqualified model,
  a risk class the entry does not permit, and an unobservable version. An observed version different from the
  qualified one records REQUALIFICATION_REQUIRED (an event) and refuses until a human requalifies.
* AT-FR-POL-12: tests/dev/test_ai_governance.py.

## S1.17.5 `asmh/policy/risk.py` (LLD C04.7, SR-25)

* `RiskRegister`: per-project risk records (source, human owner, likelihood/impact, treatment, controls, evidence,
  residual, review date). MITIGATE/TRANSFER must name controls. RISK_ACCEPTANCE only by the risk's human owner, with
  an approval reference and rationale; it binds the digest of the assessed content, so any later change (treatment,
  controls, residual, owner, ...) or the review date passing makes it not current. `gate_item()` FAILS while a HIGH
  residual risk has no current acceptance (AT-FR-POL-13 part 1). D's gate evaluator can consume the item dict.
* `SupplierRegister`: MODEL/TOOL/PACKAGE/INFRASTRUCTURE qualification records (identity, licence, security posture,
  SLA, data terms, conformance results), qualified and revoked by a human only; `require` refuses unqualified or
  revoked suppliers (AT-FR-POL-13 part 2). Wired into dependency admission (`OrgContext(suppliers=...)`: PACKAGE
  supplier "<ecosystem>:<registry>", DENY rule UNQUALIFIED_SUPPLIER, an FR-POL-13 control in addition to the v4
  policy rules, not a policy change) and the AI model inventory (`ModelInventory(suppliers=...)`: MODEL supplier =
  provider, checked at qualification and on every use).
* `ConfigurationBaselines`: code commit, requirement versions, compilation, dependency lock, policy bundle version,
  environment definitions and tool versions recorded together (all required); any change records a new baseline that
  supersedes the previous one (`changed` lists the items); `is_current(digest)` is false for evidence bound to an
  older baseline. Recorded by the controller (service) or a human, never an agent.
* `select_architecture` (SR-25, semantic test only per AT-FR-POL-13): mandatory feasibility constraints FAIL,
  UNKNOWN or PASS without evidence make an alternative ineligible before weighted scoring; full criterion coverage
  (recomputed satisfaction, claimed value must match), all eight dimensions with evidence and finite values; tie ->
  HUMAN_TIEBREAK; none -> NO_ELIGIBLE_ALTERNATIVE. The C10 design controller (compare_architectures) should call it.

## S1.5.6 `asmh/security/signer_server.py`

* Keys: each accepted identity's cosign private key is encrypted with a password that only the KMS releases, and the
  KMS (`SignerKms`) serves only the `signer` identity (trust-zones services.kms). A copied key file cannot sign; a
  different KMS cannot unlock it. The password is fetched per signature, never stored.
* Endpoint: Unix socket in a directory closed to others; identity = SO_PEERCRED uid mapped to a service identity.
  Requests carry exactly payload_type + payload_b64: no requester field, no bearer token. Unmapped callers are refused
  and logged by SigningService.
* Identity from sandboxes: run identities cannot be issued for the signer or KMS audience (WorkloadIdentityIssuer).
  Network from sandboxes: every Z4 role has signer and KMS blocked (matrix test) and the KVM role-sandbox runs
  (48968116586 on 359a414: all 10 roles PASS, signer/KMS cells blocked guest-side and zero host-side accepts).
* Production: an external KMS and mTLS service identities replace the local SQLite KMS and the uid map (same API).

## Integration notes (composition, workstream A)

* The suppliers registers are optional constructor arguments so existing callers keep working; the composition root
  must pass the project's SupplierRegister to OrgContext and ModelInventory (and the inventory to RoutedGateway) for
  enforcement at runtime.

## Checks

* tests/dev/test_ai_governance.py (5), tests/dev/test_risk_supplier_baseline.py (14), tests/dev/test_signer_endpoint.py (7); full regression before push.

## S1.5.1 role sandbox: identity cells (S1.4.4 stays IN_PROGRESS)

* tools/role_sandbox.py egress-proxy boots now also carry five alternative run tokens on the job drive
  (run-token.<name>): wrong audience, tampered signature, foreign issuer key, lease ended after issue, stale fencing
  token after re-lease. From inside each proxy-class role microVM every one must get 407 from the real EgressProxy
  (host-side check of the same cells: test_probe_proxy_cells_against_the_real_proxy_without_a_vm; each refusal is for
  its own reason: audience mismatch, signature invalid, lease mismatch).
* With the bypass suite (raw sockets, DNS, no_new_privs, non-root, read-only writes), per-role mounts and limits, and
  the KVM runs, S1.5.1 (escape and bypass suite blocked) is IMPLEMENTED; the next KVM run on this push records the
  identity cells.
* S1.4.4 (every matrix cell) stays IN_PROGRESS: the test_interface_only product route (candidate_blackbox,
  semantic_judge) needs D's product test interface in a VM, and run-API authorization runs host-side only.
