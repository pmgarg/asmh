# Handoff: phase 1 workstream B, batch 8 (checkpoint 4 seams: evidence guard, SPEC binds composition)

Base: integration checkpoint 4 (phase1/ws-exit-integration d460295) merged into phase1/ws-b-policy. Stories touched:
S1.12.2 (evidence store, FR-VR-11) and S1.4.3 (approvals, FR-POL-04); both go back to IMPLEMENTED until CI on the
new commit is recorded. No self-acceptance.

## `evidence_current_signed` (K2 T12 pre) — `asmh/thread/guards.py`

* `evidence_guards(store_of, current_of)` -> {"evidence_current_signed": guard} for the composition root;
  store_of(project_id) -> EvidenceStore | None, current_of(project_id, task data) -> CurrentVersions.
* Holds only if: the task's obligation set was recorded by asmh-verification-controller; an IMPLEMENTATION/REPAIR task
  has observations; every CONTROLLER_OBSERVED observation that claims to be current resolves through the store (which
  re-verifies the DSSE signature and signer on every read: rows forged behind the store do not count), is CURRENT
  (not revoked, not stale), is about the candidate under verification, and has the claimed outcome. No store -> fail
  closed. Replaces the checkpoint stand-in (A wires it; D's VerifierService must append through EvidenceProducer).
* Tests: tests/dev/test_evidence_guard.py (8).

## SPEC binds composition — `asmh.policy.api.compose_binds` / `merge_binds`

* `compose_binds(requirement_binds, tm_provider)` gives one binds provider for subject type requirement: the union
  of the requirement's binds and D's `threat_model.spec_binds(...)` (artifact digest of the current reviewed threat
  model). Any part None -> binding unknown (approvals refuse); a provider that raises (no current threat model for a
  Web/SaaS profile) refuses the request; two versions of one requirement or two policy digests are refused.
* A composes it in ControlPlane.subject_binds["requirement"]; D supplies tm_provider(view, requirement_id) (it must
  compute the requirements digest for ThreatModelRegistry.current).
* Test: tests/dev/test_approvals.py::test_compose_binds_merges_requirement_and_threat_model_binds.
