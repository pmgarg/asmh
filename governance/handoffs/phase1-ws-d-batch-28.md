# Phase 1 workstream D, batch 28: checkpoint 12 review corrections (D1-D4, D6, D7 part)

Branch `phase1/ws-d-batch-28`, based on main b6a5590 (checkpoint 12 merged). Candidate commit and tree: the head of the
branch named in the report to A (frozen ref `phase1/ws-d-cp14`). Stories stay IMPLEMENTED until CI of that exact commit
is recorded. No self-acceptance; no owner, QA or reviewer key was created or used (tests use synthetic ssh-keygen keys
made in a temp directory).

## E05 / D1-D3: QA pre-attestation authenticated as a human QA decision

- Normative: CR-0012 amendment 3 (owner decisions 2026-12-13 11:57 and 12:00 UTC), K07 (human QA authority),
  FR-VR-36, review findings D1 (authenticate the complete record), D2 (reject modified or fabricated attestations even
  with recomputed digests), D3 (exact project, requirements, criterion, obligation and protocol binding).
- Root cause (RC1): the pre-attestation was a self-digested record (`qa_preattestation` + `_preattestation_digest`):
  anyone holding the data could rebuild it, and the QA identity came from the record itself.
- Fix:
  - `asmh/verify/qa_signers.py:85` `QaSignerRegister`: owner-maintained register of public SSH-Ed25519 keys
    (identity, role QA, key id = fingerprint, ACTIVE/REVOKED); service and builder identities are refused.
  - `asmh/verify/qa_signers.py:145` `attestation_body`: the complete body the QA signs: template digest, every
    obligation digest, the reference criterion CONTENT, protocol digest, slice scope (`projects: EVALUATION`),
    attester {identity, key_id, kind human, role QA}, time.
  - `asmh/verify/qa_signers.py:166,189` `sign_attestation` / `verify_attestation`: `ssh-keygen -Y sign|verify`,
    namespace `asmh-qa-attestation`, over `record_digest(body)`; the signer must be ACTIVE in the register; no register
    composed = refused (fail closed). CLI `python -m asmh.verify.qa_signers prepare|sign|verify` for the QA's machine.
  - `asmh/verify/manifest.py:489` `preattestation_problems`: registrar must be the evaluation operator in an allowed
    project; signature verifies; body protocol digest and slice scope equal the project's; template digest and every
    obligation digest equal the given template's AND are in the owner-approved protocol set. The self-digested
    `qa_preattestation` path is removed.
  - `asmh/verify/manifest.py:386` `register_preattested`: bidirectional exact coverage against the SIGNED reference
    criteria; the stored wrapper keeps only ids, digests, key id and signature (no criterion content).
  - `asmh/verify/product_loop.py:92,133` `ProductValidation(qa_signers=...)`, `register_preattested`: the slice and the
    protocol digest are read from the project's evaluation data (fixed at creation by the trial runner, CR-0012 C1),
    the requirements from committed state; the caller's protocol digest must match and cannot rename it.
- Tests (positive and negative): `tests/dev/test_qa_preattestation_signed.py` (10) and `tests/dev/test_qa_signers.py` (3):
  modified body (criterion text, time, protocol, scope, obligation digest) with recomputed digests; template swapped
  under an old signature; unregistered, revoked and impersonated keys; unsigned record; no register; operator, builder
  or service as attester; wrong protocol, slice, non-evaluation project, other project, wrong registrar; template or
  obligation not attested or not in the protocol; stale requirements; inexact coverage (case of a unit, negation,
  partial, unmatched reference).

## D4: the operator never attests

- `QaSignerRegister` refuses `asmh-eval-operator` and builder identities; `verify_attestation` refuses a non-human or
  non-QA attester; `RuntimeManifestRegistry.attest_obligations` still refuses the operator. Tests:
  `test_only_a_human_qa_attests_never_the_operator`; the positive test asserts no `record:obligation_attestation` is
  created by registration.

## D6: exact merge-tree validation and post-merge reconciliation on current authenticated evidence

- Normative: S1.17.1, S1.17.12, FR-VR-21, J03, K3 section 5 (evidence currency), review finding D6.
- Root cause: reconciliation compared only the merged tree with the tested tree and recorded the verified baseline
  from the evidence ids bound at authorisation, without re-reading them.
- Fix:
  - `asmh/verify/integration.py:90` `reconcile(..., parents=)`: the merge commit must also have exactly
    (authorised target revision, verified candidate) as parents; problems are recorded.
  - `asmh/sched/integration/controller.py:316,339` `reconcile` / `evidence_problems`: after a tree MATCH the bound
    evidence is re-read from B's store (DSSE re-verified on read), must be CURRENT, PASS, of the candidate and have the
    same evidence digest; otherwise status `EVIDENCE_NOT_CURRENT`, incident `MERGED_EVIDENCE_NOT_CURRENT` (the plane
    holds the project and escalates) and no verified baseline.
- Integrated tests `tests/dev/test_merge_path_integrated.py` (5) on the composed control plane: verification controller
  with B's signed evidence, real bare Git host, the plane's integration controller and merge adapter (B source track
  and branch guard), A's side-effect executor with B's policy engine on the signed base bundle (I01): positive merge
  (tested tree = Git merge tree, parents, baseline); evidence revoked between authorise and I01 (ABORTED, branch
  unmoved); target moved (ABORTED); evidence revoked after the merge (no baseline, incident, project held); same tree
  with other parents (MISMATCH).

## D7 (part): isolation strength recorded

- `asmh/verify/flow.py:232` the verification job records the executor's isolation class; it flows into the merge
  binding (`controller.py:268`) and the verified baseline (`controller.py:449`). Today it is `CONTAINER_NOT_MICROVM`:
  NFR-SE-01 / LLD C13.5 (microVM) is NOT met. The Firecracker executor (S1.9.7, with A and B on the KVM runner) and
  signer/KMS enforcement (with B) remain open.

## Execution evidence (local, this container)

- `lint-imports`: 1 kept, 0 broken. `tests/dev/test_structural_conformance.py`: 115 passed.
- D, product, gate and integration suites: all pass except 22 tests in A-owned tests/dev/test_integration_flow.py and the 10 tests of A-owned test_manifest_preattested.py, which import the removed `qa_preattestation` (ImportError; A replaces them, see below). test_merge_path_integrated.py 5/5, test_qa_preattestation_signed.py 10/10, test_qa_signers.py 3/3.

## For A / EXIT (shared files D cannot edit)

- `tests/dev/test_integration_flow.py` (`slice_preattestation`, and the test at ~line 2857),
  `tests/dev/test_manifest_preattested.py` (now A-owned; superseded by D's new `test_qa_preattestation_signed.py`, so it
  can be deleted) and `asmh/evals/operator.py:register_manifests` use the removed `qa_preattestation`; see the report
  to A for the exact replacement.
- The isolation class reaches the controller through a new OPTIONAL `MergeChecks.isolation(task)` (set by
  `merge_checks`); `MergeChecks.task()` is unchanged.

## Limitations

- No real QA key exists yet: the owner's QA key ceremony and a protected register file are needed before trials.
- D5 (verifier qualification on protected held-out material) is not in this batch.
- Merge-tree integration verification runs in Docker (CONTAINER_NOT_MICROVM).
