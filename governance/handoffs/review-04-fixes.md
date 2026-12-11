# Handoff: review 04 corrections (CANDIDATE_READY, not accepted)

Branch `phase0/review-04-fixes`, stacked on PR 8 (`phase0/policy-approval`) and PR 7. Owner message:
`governance/reviews/review-04/owner-message.md` (advisory copy, not a signed record).

| Item | Change | Tests |
|---|---|---|
| Reviewer provisioning and signing CLI | `asmh/evals/reviewers.py`, `tools/reviewer_cli.py` (provision, prepare, sign, verify, revoke); credential files 0600, O_EXCL, refused if link, other owner or group/other access; no key on a command line or in an environment value; owner types a confirmation phrase bound to the exact record digest before signing; record binds task digest, admitted test inventory, verdict, technical review author (`review_author`) and authenticated signer (identity, role, key id); public register `governance/reviewers/register.json` (empty); roles RELEVANCE_REVIEWER and HELDOUT_TASK_AUTHOR are separate credentials and identities; `ReviewerCredential` / `ReviewAttestation` keep their interfaces (new fields have defaults); `AdmissionVerifier` accepts a `ReviewerTrust` (register + keys) and refuses unregistered, revoked, wrong-role, author-less or record-less attestations, and rechecks revocation when verifying admissions; Z6 refuses a held-out author attesting its own package | `test_reviewer_credentials.py` (17), `test_z6_ingestion.py::test_holdout_author_cannot_attest_its_own_package` |
| Ed25519 | plan only: `governance/reviewers/ed25519-migration.md` (needs a crypto dependency admitted first) | n/a |
| Task corrections | itsdangerous B3 lists the audit-hook restrictions (processes, network, file writes/renames/deletes, evaluation of source text); rate-limiter: booleans rejected everywhere, a call raising `ValueError` changes nothing, `allow_all` eviction order defined, reference solution validates `cost` before touching buckets, +9 tests; tenacity: infinite-max test checks the exact mathematical value (exact integers, float values, `inf` on float overflow), monotonicity and `min` | Docker validity: all 11 VALID; registry rebuilt (159 admitted tests) |
| Digests for confirmation | `governance/reviews/review-04/task-inventory.{md,json}` | generated from the registry |
| Sealed single use in the run path | `run_comparison(..., sets=, set_credential=)`: any comparison with a SEALED admission must use all and only the tasks of one AVAILABLE sealed set; the set is reserved before the first trial, completed with the report digest, or retired as ABORTED if the run raises; SEALED admissions carry `set_id`; `SetRegistry.abort_final` | `test_eval_runner.py` (6 new) |
| Policy amendments | drafts `governance/policies/asmh-trust-policy-v2.json` and `asmh-dependency-admission-v2.json` (not registered; owner approval needed; production needs a signed C14 owner record) | `test_policy_drafts.py` (derivation from K3 sections 10 and 12 and trust zones) |

Not done (outside the builder's authority): no credential provisioned, no review record created or signed, v2 policies
not registered. KVM (S0.3.7) and model baselines (S0.3.5, S0.4.3) remain blocked on infrastructure.
