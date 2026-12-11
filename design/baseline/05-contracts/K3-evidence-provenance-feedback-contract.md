---
title: "K3 Verification evidence, provenance, approval binding and test-tier feedback contract"
doc_id: ASMH-K3
version: 1.0.0-draft.6
date: 2026-12-10
owner: Platform owner (Prateek)
status: Draft for review (draft.6; release gates not yet passed)
traces: [A-VER-01, A-VER-02, A-VER-03, A-VER-04, A-VER-08, A-VER-09, A-VER-10, A-VER-13, A-VER-14, A-VER-15, A-LLD-07, A-DEC-12]
---

# K3 Evidence, provenance and feedback contract

## 1. VerificationEvidence record

One record per (scope subject, candidate). Schema: `schemas/entities/verification-evidence.schema.json` (normative, with conditional rules per scope). Required fields (A-VER-08):

| Field | Meaning |
|---|---|
| `id` | `evd_<ULID>` |
| `scope` | `CRITERION`, `GATE_ITEM`, `RUBRIC`, `SCIENTIFIC_REPLAY`, `TRACE_VALIDATION`, `STAGING_LEVEL5` or `CONSTRAINTS` |
| `subject.requirement` | `{id, version, criterion_id}`; required with `criterion_id` when scope is CRITERION |
| `subject.gate_item` | `{gate, item}`; required when scope is GATE_ITEM |
| `subject.source_commit` | Git commit SHA tested |
| `subject.artifact_digests[]` | `sha256:` digests of the exact artifacts tested |
| `test_suite` | `{tier (1|2), suite_id, digest}` |
| `environment_digest` | Digest of microVM image, dependency lockfile and configuration |
| `policy_bundle` | `{version, digest}` in force |
| `verifier` | `{kind (service|human), identity, version}`; for `service` the identity is `asmh-verification-controller` |
| `execution_profile` | `static` (controller analysed data only), `candidate_blackbox`, `candidate_in_process`, `semantic_judge` or `staging` (LLD C13.1) |
| `level` | 1 to 5; STAGING_LEVEL5 requires level 5 and profile `staging` |
| `rubric_score`, `replay_record`, `trace_report` | Typed-record references, required for scopes RUBRIC, SCIENTIFIC_REPLAY and TRACE_VALIDATION |
| `result` | `{outcome (PASS|FAIL|ERROR|UNVERIFIABLE), details, logs_ref, logs_digest, gaps[]}` |
| `supersedes?` | Previous evidence ID for the same subject |

UNVERIFIABLE and ERROR never satisfy a mandatory item (LLD C13.7, C14.1).

## 2. Canonical serialisation and signing

1. Serialise the record with RFC 8785 (JSON Canonicalization Scheme).
2. Wrap as an in-toto Statement v1: `subject` = artifact digests plus `{"name": "commit:<sha>", "digest": {"gitCommit": "<sha>"}}`; `predicateType` = `urn:asmh:predicate:verification-evidence:v1`; `predicate` = the record.
3. Sign as a DSSE envelope through the signing service. Only the verification controller (`asmh-verification-controller`, Z3) requests evidence signatures; the controller never executes candidate code, and no Z4 execution profile (builders, candidate runners, semantic judges) holds a signing identity or a route to the signer or KMS (LLD C13.1, C19.3; trust-zones.yaml ISO-1 to ISO-4). Signing keys never leave the KMS (A-VER-10).
4. Store the envelope in the evidence store (append-only) and index `(evidence_id, subject, outcome, status)`.

Verification of a record: DSSE signature valid; signer identity in the trust policy for the record type (section 10); canonical form re-computed equals the signed payload; not revoked.

## 3. Status and staleness

Evidence status is derived, never stored in the signed record: `CURRENT` when every bound version (requirement, commit, artifact, suite, environment, policy) is the current one; `STALE` when any differs; `REVOKED` when a revocation exists. Only CURRENT evidence satisfies a gate.

## 4. Revocation

A revocation is a signed record `{revocation_id, evidence_id, reason (KEY_COMPROMISE|VERIFIER_DEFECT|SUITE_DEFECT|TAMPERING|OTHER), revoked_by, created_at}` with `predicateType urn:asmh:predicate:evidence-revocation:v1`. Revocation never deletes evidence. On revocation, every gate using the evidence is re-evaluated and becomes STALE or FAIL (A-LLD-07).

## 5. Deployment verification algorithm (A-VER-09, clarification C2)

Trust policy (`trust-policy.yaml`, versioned and signed): authorised artifact signer identities; authorised builder ID (for example `https://asmh.local/builders/ci@v1`); expected source repository URI per project; approved build workflow path and ref; evidence signer identities; minimum SLSA build level.

```
verify_for_deploy(release, target, stage):          # stage = STAGING (intent DEPLOY_STAGING) or PRODUCTION (DEPLOY_CANARY, DEPLOY_FULL)
  for a in release.artifacts:
    sig  = verify_signature(a.digest)                    -> signer must be an authorised artifact signer
    prov = verify_slsa_provenance(a.digest)               -> DSSE valid, signer authorised
    require prov.subject[].digest == a.digest             # exact artifact digest
    require prov.runDetails.builder.id == trust.builder_id          # authorised builder identity
    require prov.buildDefinition.externalParameters.workflow.repository == trust.repo(project)   # expected source repository
    require resolved source commit in prov.buildDefinition.resolvedDependencies == release.source_commit   # expected commit
    require workflow path and ref == trust.approved_workflow           # approved build workflow
    require SLSA level >= trust.min_level
  gates = applicable PRE_STAGING gates if stage == STAGING else applicable gates of both stages
  for g in gates:
    ev = current_evidence(g, release)
    require every ev verifies (section 2), is CURRENT, not REVOKED
    require ev.artifact_digests ⊇ release digests used by g
    require ev.policy_bundle.digest == current policy digest
    require ev.test_suite.digest == current suite digest; ev.environment_digest == release environment
    require gate state PASS or WAIVED (waiver valid)
  if stage == STAGING: require STAGING_DEPLOY approval GRANTED (or autonomy-matrix ALLOW) bound to these digests
  else: require level 5 STAGING_LEVEL5 evidence CURRENT for these digests
        require RELEASE approval GRANTED, not STALE, bound to these digests and evidence IDs
  any failure -> REFUSE (logged with the first failing check); verifier errors -> REFUSE (fail closed)
```

A mismatch on any single check blocks deployment. Deployment manifests reference artifacts only by digest. The check runs inside the side-effect executor immediately before each DEPLOY_* intent is performed (LLD C02.6, C15), so it is evaluated at staging and again at production; staging never requires production-stage evidence (K2 release machine, no circular dependency).

## 6. Non-waivable items (A-VER-13)

Waiver requests are refused for: security release-blocking findings; supply-chain and provenance checks (including every check in section 5); protected acceptance tests of MANDATORY requirements; required approvals; audit evidence (event log integrity, decision logs, access logs). All other gate items are waivable with a waiver that records approver, authority, reason, accepted risk, compensating controls and expiry (A-VER-14).

## 7. Approval binding (A-VER-15)

An approval record binds `requirement_versions[] (id@version)`, `artifact_digests[]`, `evidence_ids[]`, and for policy changes `policy_bundle_digest`. Any change to a bound item moves the approval to STALE in the same transaction (K2 A04).

## 8. Test tiers and feedback (A-VER-01 to A-VER-04, clarification C3)

| Tier | Store | Readers | Writers | Feedback that may leave it |
|---|---|---|---|---|
| 1 Development | Project Git | Builder, verifier, humans | Builder, humans | Full results to builder |
| 2 Protected acceptance | Z3 protected store | Verification controller; the in-process runner receives one criterion's test files only (LLD C13.1); approved humans. Semantic judges never read it | Test-authoring proposals committed by the controller after review | Sanitized DefectReports to builder (section 9); evidence summaries |
| 3 Sealed held-out | Z6 sealed store | Evaluation runner only | Evaluation owner | Aggregate scores per configuration to the evaluation report only; no task-level feedback to builders, candidate selection or optimisers |

Validation sets (not sealed) are used for iterative optimisation. Each final comparison uses a fresh sealed set that was never used during optimisation and is retired after use. Every tier 2 and tier 3 access is logged with principal, purpose, suite digest and time.

## 9. DefectReport

Schema `schemas/entities/defect-report.schema.json`. Allowed fields only: `report_id, task_id, attempt, report_no, requirement_ref, criterion_ref, failure_class, error_class, observed_behaviour (<= 600 chars), interface`. The schema sets `additionalProperties: false`. The sanitizer algorithm is in LLD C13.8: product-side observations only, literal and 8-gram stripping against protected content, opaque test handles, fall back to IDs and class only when uncertain, cap of 5 per task (TBC). Reports never contain test code, test inputs, fixtures or expected outputs.

## 10. Provenance records produced by ASMH

| Record | predicateType | Signed by |
|---|---|---|
| Build provenance | `https://slsa.dev/provenance/v1` | Build service |
| SBOM | `https://cyclonedx.org/bom` | Build service |
| Vulnerability report | `https://cosign.sigstore.dev/attestation/vuln/v1` | Build service |
| Verification evidence | `urn:asmh:predicate:verification-evidence:v1` | Verification controller |
| Typed verification records (rubric score, judge calibration, verifier validation, trace validation, design coverage, replay record) | `urn:asmh:predicate:typed-record:v1` with `artifact_schema` | Verification controller |
| Evidence revocation | `urn:asmh:predicate:evidence-revocation:v1` | Verification controller or security approver (human, through the lifecycle manager) |
| Proof of deletion | `urn:asmh:predicate:deletion-proof:v1` | Lifecycle manager (`asmh-lifecycle-manager`) |

## 11. Rubric-based evidence (LLD C13.7, C13.9)

Evidence with scope RUBRIC references a `rubric-score` record. It is valid only when: every item with a score above 0 cites at least one evidence artifact of a type the rubric item requires, produced in the same verification; mandatory items are evaluated one by one (`mandatory_all_pass`) and never averaged; UNVERIFIABLE items score 0; and the judge's `judge-calibration-report` was CALIBRATED and unexpired at scoring time. An uncalibrated judge can only yield HUMAN_REVIEW, which is not PASS until a human decision is recorded.

## 12. Signer identities

| Identity | Zone | May sign |
|---|---|---|
| `asmh-verification-controller` | Z3 | verification evidence, typed verification records, revocations |
| `asmh-build-service` | Z5 | build provenance, SBOM, vulnerability reports |
| `asmh-lifecycle-manager` | Z1 (control plane service account) | proof of deletion, human-initiated revocations, approval and waiver decision records |

The signer rejects any other identity (NFR-SE-08). Evidence verification rejects a record signed by an identity not listed for its predicate type.
