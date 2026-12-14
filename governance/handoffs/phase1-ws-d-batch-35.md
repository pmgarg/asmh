# Phase 1 workstream D, batch 35: checkpoint 13 review N07 (signed qualification) and N03/N04 support

Branch `phase1/ws-d-batch-35` on main a83e656. Frozen ref `phase1/ws-d-cp21`. S1.9.9 stays IN_PROGRESS (held-out
suite and microVM executor are open, see limitations).

## Finding N07 (review: qualification.py:182-196 checks version, status and suite digest but does not authenticate
## the result or enforce the required isolation class)

- Normative: K3 section 10 (typed records `urn:asmh:predicate:typed-record:v1` with `artifact_schema`, signer
  asmh-verification-controller; the list includes the verifier validation report), FR-VR-19, NFR-SE-01, trust policy
  v3 `record_signers` (already lists the controller for this predicate: no policy change, no CR).
- Root cause: the promotion check took a caller-supplied dict. Anyone could relabel a PUBLIC_DEV result as HELD_OUT,
  copy the current verifier version into an old report, or claim any isolation, and the check passed.
- Fix:
  - New `asmh/verify/typed_records.py`: `typed_statement`, `sign_typed_record(signing, artifact_schema, record,
    bindings)` (through B's SigningService as asmh-verification-controller), `verify_typed_record(envelope, verifier,
    artifact_schema)` (B's verify_envelope + record_signers; DSSE, canonical payload byte for byte, predicate type,
    authorised signer, requested schema, K5 validation, subject digests; any failure raises EvidenceRejected).
  - `asmh/verify/qualification.py`: `run_suite` result names the executor identity; `sign_result(result, signing)`
    signs the K5 verifier-validation-report bound to {suite, verifier_version, executor}.
    `qualification_problems(envelope, executor, approved_suites, verifier, *, required_isolation="MICROVM")` reads
    everything from the verified envelope and refuses: unauthenticated/tampered/unsigned input, not VALID, another
    verifier version, an isolation class below the required one (CONTAINER_NOT_MICROVM never meets MICROVM),
    an executor identity other than the current one, a non-HELD_OUT suite, a suite digest the owner did not approve.
- Tests (`tests/dev/test_verifier_qualification_signed.py`, 3, real Docker verifier on a SYNTHETIC held-out suite
  built in the test; B's signer and verifier fixtures): authenticated positive path (only with
  required_isolation=CONTAINER_NOT_MICROVM, MICROVM is refused today); bare result, tampered payload/signature,
  relabelled suite kind, wrong signer, wrong schema all "not authenticated"; PUBLIC_DEV, other executor, changed
  code all refused.

## N03/N04 support for A's result resolver: per-run executor identity and isolation

- Signed verification evidence (K5 entities/verification-evidence, B's EvidenceProducer) has no isolation field but
  carries `environment_digest` = `record_digest(executor identity)` (flow.py and system.py, unchanged).
- New `asmh/verify/environments.py`: the controller records the identity per (project, digest) as
  `record:verification_environment` {digest, identity} (idempotent); called in `VerificationController` (flow.py,
  build verification) and `SystemVerification` (system.py). `environment_of(engine, project_id, digest)` returns the
  identity only if `record_digest(identity) == digest`; `isolation_of(...)` returns identity["isolation"] or
  UNDECLARED.
- Field path for A: verified evidence predicate `environment_digest` -> `asmh.verify.api.isolation_of(engine, pid,
  environment_digest)`. The digest comes from the signed evidence, so the identity is authenticated by hash.
- Tests (`tests/dev/test_verification_environments.py`, 8, memory and SQLite): resolution, idempotence, unknown digest
  and other project = UNDECLARED, a record whose identity does not hash to its digest (forged MICROVM) is refused.

## Shared test file A must change

`tests/dev/test_verifier_qualification.py` (A-owned) tests
`test_a_public_dev_suite_never_qualifies_a_release_and_a_held_out_one_must_be_approved` and
`test_a_changed_verifier_needs_a_new_qualification` call the retired unsigned API and assert that a relabelled
unsigned dict qualifies (the N07 hole). They fail on this branch. Delete them; their cases are covered on signed
envelopes in test_verifier_qualification_signed.py.

## Limitations (explicit)

- No microVM executor yet (D7, S1.9.7): every real qualification today is CONTAINER_NOT_MICROVM and fails the default
  MICROVM requirement. That is intended.
- The held-out (Z6) suite is owner material; it was not created or seen here. Only the verification controller's key
  signs a qualification, so the held-out run must execute under the controller's signer (on the runner, suite handed
  over as a protected input the builder cannot read). The CLI `run` writes an unsigned result; signing needs A's
  composed SigningService. The owner approves the suite digest.
- Signer keys in tests are synthetic (B's fixtures). Production key custody (KMS) is open with B.
