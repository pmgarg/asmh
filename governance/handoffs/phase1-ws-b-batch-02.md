# Phase 1, workstream B, batch 2: signed evidence, revocation and staleness, artifact and evidence stores (S1.10.1, S1.10.2, S1.12.2)

Status: CANDIDATE_READY (builder handoff; no self-acceptance). Branch `phase1/ws-b-policy`, on top of batch 1
(`governance/handoffs/phase1-ws-b-batch-01.md`) and workstream A's `phase1/ws-a-core` (`e7baf79`, merged in).

## Stories

| Story | Acceptance (backlog) | Delivered | Evidence |
|---|---|---|---|
| S1.10.1 Evidence producer: JCS canonicalisation, in-toto statement, DSSE signing (FR-VR-10, FR-VR-11) | Signatures verify; cross-implementation canonicalisation test passes. | `asmh/thread/evidence.py` (`EvidenceProducer`, `EvidenceVerifier`), `asmh/security/signer.py` (`SigningService`, `SignerKeyRegister`) | `tests/dev/test_evidence.py`, `tests/dev/jcs_reference.py` |
| S1.10.2 Evidence revocation and staleness derivation (FR-VR-11) | Revoked evidence satisfies no gate. | `sign_revocation`, `verify_revocation`, `stale_reasons`, `evidence_status`, `satisfies_gate` | `tests/dev/test_evidence.py` |
| S1.12.2 Content-addressed artifact store and append-only evidence store (FR-DT-03) | Overwrites refused. | `asmh/thread/stores.py` (`ArtifactStore`, `EvidenceStore`) | `tests/dev/test_evidence.py` |

| AT | Test |
|---|---|
| AT-FR-VR-10 records validate against the schema; signatures verify against the verifier's trust policy | `test_produce_and_verify_round_trip`, `test_producer_refuses_invalid_record`, `test_verifier_rejects[*]` (11 cases), `test_trust_policy_without_signers_fails_closed` |
| AT-FR-VR-11 round trip and cross-implementation canonicalisation; revoked evidence satisfies no gate | `test_rfc8785_appendix_b_numbers_both_implementations[*]` (24 RFC 8785 Appendix B vectors), `test_rfc8785_section_3_2_2_example_both_implementations`, `test_cross_implementation_canonicalisation` (300 Hypothesis cases, derandomized), `test_evidence_payload_is_canonical_and_round_trips`, `test_status_current_stale_revoked_and_gate`, `test_revocation_signers` |
| AT-FR-DT-03 overwriting an artifact or evidence record is refused | `test_artifact_store_write_once`, `test_evidence_store_append_only` |
| AT-NFR-SE-08 (S1.5.7, partly) a signature request from a run identity is refused and logged | `test_signer_refuses_and_logs_other_identities` (the CHK-12 half and the network unreachability belong to S1.5.6/S1.5.7) |

## What the code does

* **Signing service core (C19.3, K3 sections 2 and 12).** One key per accepted identity; identities come from
  `trust-zones.yaml` `services.signer.accepts_identities`. A request is signed only with the requester's own key; any
  other identity (a run identity, an unknown one) is refused with `PolicyDenied` and logged (requester, result, reason,
  payload type, payload digest, key id). A key for a non-accepted identity can be neither configured nor registered.
* **Producer (K3 section 2).** K5 schema validation first; service evidence must name verifier identity
  `asmh-verification-controller`; statement = in-toto v1, subject = every artifact digest plus `commit:<sha>`
  (`gitCommit`), predicate type `urn:asmh:predicate:verification-evidence:v1`; payload = RFC 8785 canonical bytes;
  DSSE-signed through the signing service.
* **Verifier (trust policy v3 `verification_rules` 1 to 7, conjunctive).** DSSE signature by a registered key; the
  identity of that key must be listed in the ACTIVE trust policy's `record_signers` for the predicate type (so a build
  service or lifecycle signature on evidence is rejected); the signed payload must equal the canonical form recomputed
  from the parsed statement byte for byte; schema valid; subject must bind exactly the record's artifacts and commit;
  verifier identity must equal the signer. Each failure raises `EvidenceRejected` naming the failed check.
* **Revocation (K3 section 4).** `{revocation_id, evidence_id, reason, revoked_by, created_at}`, predicate type
  `urn:asmh:predicate:evidence-revocation:v1`; accepted from the verification controller, or from the lifecycle manager
  only when `revoked_by` is a registered human security approver (trust policy v3 `record_conditions`). Never deletes.
* **Status (K3 section 3).** Derived: REVOKED, else STALE when any bound version (requirement version, commit,
  artifacts, suite digest, environment, policy bundle digest) differs from `CurrentVersions` (an item missing there
  counts as not current), else CURRENT. `satisfies_gate` = CURRENT and PASS; FAIL, ERROR, UNVERIFIABLE never satisfy.
* **Artifact store.** Write-once by SHA-256 (exclusive create, file mode 0400, fsync); a repeat put is a no-op; there
  is no overwrite; every read re-hashes, so an object edited on disk is refused, not served; path traversal refused.
* **Evidence store.** Append-only SQLite (WAL, synchronous=FULL, UPDATE/DELETE triggers). Only verified envelopes are
  appended; an existing id with different bytes is refused (identical repeat is a no-op); revocations are new rows and
  must name stored evidence; every read re-verifies the envelope, so a row edited by someone who dropped the triggers
  is rejected. Index: subject key (scope + requirement criterion or gate item), outcome.
* **Cross-implementation test.** `tests/dev/jcs_reference.py` is a second JCS serialiser written from the RFC text
  (ES number formatting from shortest round-trip digits, RFC escaping, UTF-16 key order); it shares no code with the
  `rfc8785` package. Both agree on all Appendix B vectors, the section 3.2.2 example and 300 generated documents.

## Checks run (local, 2026-12-12)

* `tests/dev/test_evidence.py`: 47 passed (real cosign, synthetic per-identity keys).
* Full suite and lint: see the commit message of this batch and the branch CI.

## Research fidelity

K3 / DD-07 / DD-08 mechanisms (in-toto Statement v1, DSSE, RFC 8785) are standards adopted by the baseline, not paper
mechanisms; no research card is changed. SR-19 (N-version selection reads the evidence store) can now read real stored
evidence by id: `EvidenceStore.get` returns only verified records.

## Not in this batch / limits a reviewer should check

* **Keys.** Signing keys are cosign key files held by the signing service process, not a KMS; the network
  unreachability of the signer from Z4 profiles, mTLS caller authentication and CHK-12 are S1.5.6 / S1.5.7. The
  requester identity is the authenticated identity the caller passes in. The signature log is in memory with a hook
  (`on_log`); persisting it in the audit trail belongs with S1.5.6.
* **Signer key register for production** does not exist yet (the service publishes `public_keys()`; tests build the
  register from it). Provisioning real keys is an owner/infrastructure action, as for the policy signers.
* The security-approver list for lifecycle revocations is passed in by the caller; it should come from the approval
  service's role records (S1.4.3).
* `CurrentVersions` is supplied by the caller (gate evaluation, WS-D); wiring the current versions from the entity
  store (S1.12.1) and the `evidence.recorded` / `evidence.revoked` events through A's transitions is integration work
  with workstreams A and D. Re-evaluation of gates on revocation (K3 section 4 "every gate using the evidence is
  re-evaluated") is WS-D's gate evaluator reading `revoked_ids()`.
* Integers beyond 2^53 - 1 cannot be canonicalised (I-JSON); the signing path refuses them (tested).
* Every evidence read re-verifies through cosign (about 30 ms); fine for phase 1 volumes, a verified-digest cache is a
  later optimisation.
