# Handoff: phase 1 workstream B, batch 9 (owner mid-phase review 2026-12-12: A06, A11, B01 S1.5.7, S1.10.2)

Branch phase1/ws-b-policy. Fixes in B's lane only; no redesign. Stories touched go back to IMPLEMENTED until CI on the
new commit is recorded. No self-acceptance.

## A06 — waivers are enabled by evidence, never by a flag (`asmh/policy/waiver_authority.py`, approvals.py)

* `ApprovalGuards(waivers_enabled=True)` is refused. W01 needs a `WaiverAuthority`: a DSSE owner-authorization
  record (predicateType urn:asmh:predicate:owner-authorization:v1, capability WAIVERS, projects, decided_by,
  decision_ref, granted_at, expires_at) signed by a HUMAN key with role `owner` in the owner-provisioned signer
  register (governance/policies/policy-signers.json), plus available trusted C14 records (`trusted_records()` not
  None). Both are re-checked at every W01 (expiry, project scope, C14 availability).
* The production register is empty (owner key ceremony pending), so production cannot enable waivers today
  (test_production_register_has_no_owner_key_so_waivers_stay_off). Contract tests use a test owner key they create.

## A11 / S1.10.2 / S1.12.2 — evidence and revocation

* (a) Revocation: `EvidenceStore.on_revocation(listener)` announces each NEW signed revocation once, after it is
  stored (A/D wire gate re-evaluation and approval invalidation to it). Independently, at use: an approval binding
  evidence ids stops counting as soon as a revocation names one (`ApprovalGuards(revoked_evidence=...)`; none wired
  -> such approvals never count), and evidence status is re-derived on every read (REVOKED never satisfies).
* (b) Project scope: `EvidenceStore(path, verifier, *, project_id)` is bound to one project: other projects'
  evidence is refused on append, invisible on get/by_subject (even in a shared file), cannot be revoked through it;
  the subject index key starts with the project and keeps the exact requirement version + criterion or gate item.
* (c) Gate use: `gate_use_problems(record, current, revoked, *, project_id, required_artifacts)` /
  `satisfies_gate(...)` require this project's CURRENT PASS evidence whose artifact digests cover EVERY artifact
  the gate requires (K3 section 5: ev.artifact_digests superset of the gate's digests), not just a subset of the
  current artifacts. A gate naming no artifacts fails closed.
* (d) Signer authorizes by record type: `SigningService(keys, *, trust_policy)` takes the ACTIVE trust policy
  (verified against the approved-policy register) and signs only in-toto statements whose predicateType lists the
  requester in record_signers: only asmh-verification-controller gets verification evidence signed, only
  asmh-build-service provenance, etc. Refusals are logged (predicate_not_authorised). The verifier still rejects
  forged signatures made with a rogue key outside the service (tests sign directly with the key for that).

## S1.5.7 disclosure (A11 e; kept in the ledger entry as `limitations`)

The signing service in phase 1 is a LOCAL development implementation: cosign keys on disk, encrypted with passwords the
local KMS releases only to the `signer` identity, caller identity from Unix peer credentials (S1.5.6). It is NOT the
normative boundary (mTLS service identities, signing keys held in an external KMS/HSM that never leave it, K3 section
2 step 3, A-VER-10). Full conformity is not claimed until that boundary is implemented.

## A03 — task approvals (answer to A)

`approval_current` matches GRANTED, unexpired approvals whose subject is the transitioning entity and whose binds
digest equals the CURRENT binds digest from the subject's binds provider (plus the new revoked-evidence check). If
task_binds includes the escalation id/generation, immutable task basis, failure evidence ids and authorized attempt
budget, an earlier grant cannot match a later escalation. Nothing else is needed in B; putting the failure evidence
under `evidence_ids` also makes the approval stop counting if that evidence is revoked.

## Coordination

* D: EvidenceStore now needs `project_id=`; SigningService needs `trust_policy=` (tests/dev/test_gate_service.py and
  test_signed_evidence.py fail with TypeError until updated). Gate use should call gate_use_problems with the
  gate's required artifacts, and subscribe to on_revocation.
* A: ControlPlane must stop passing waivers_enabled (True is refused), pass revoked_evidence=store.revoked_ids per
  project, and wire on_revocation.

## S1.5.4 — model gateway reserves against the per-run / per-project ledger (A's S1.3.4)

* `RoutedGateway(run_budget=BudgetControl, run_id=run_...)`: before forwarding, reserve the call's maximum
  (tokens = body bytes + provider overhead + max_tokens, cost_usd = worst case, wall_seconds = max_wall_seconds)
  via `reserve_or_suspend` (refusal: task suspended by A's T07, 429 budget_exhausted, nothing forwarded); after the
  call settle with the provider-reported tokens and charged cost (unknown usage books the whole maximum); a call the
  gateway refuses before forwarding releases the reservation. The global USD 75 model-spend ledger check stays.
* Tests: tests/dev/test_gateway_run_budget.py.
