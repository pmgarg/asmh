# Reviewer register and signing (review 04)

`register.json` is the PUBLIC list of authenticated signers: identity, role, key id (fingerprint), algorithm and
status. It holds no secrets. It is empty: no credential has been provisioned yet, so every task stays
DESCRIPTIVE_ONLY.

Roles (separate credentials, never the same identity):

| Role | Signs | Used by |
|---|---|---|
| RELEVANCE_REVIEWER | owner-confirmed relevance review records (`ReviewAttestation`) | `AdmissionAuthority.issue` (ACCEPTANCE_ELIGIBLE) |
| HELDOUT_TASK_AUTHOR | held-out task package manifests | `Z6Ingestor` (`ReviewerTrust.author_keys()`) |

The technical review author (ChatGPT) is named in each record as `review_author`; the signer is the owner-controlled
credential. A held-out task author cannot attest relevance of its own package.

Owner procedure, on the separate evaluation account (the builder never runs these):

1. `python3 tools/reviewer_cli.py provision --role RELEVANCE_REVIEWER --identity <id> --credential-file <private path>`
   (and again with `--role HELDOUT_TASK_AUTHOR` and a different identity). Paste only the printed public entry into
   `register.json` through a PR.
2. `prepare` a record per task from `evals/registry/registry.json`, with the reviewer's verdict and a reference to
   the review text.
3. `sign` it: the CLI shows the exact task digest, admitted tests, verdict, author and signer, and signs only after
   you type the confirmation phrase on the terminal.
4. `verify` before use; `revoke` a key that is lost or retired.

Keys are never passed on a command line or in an environment variable value, and are never committed. HMAC-SHA256 is
accepted for the isolated Phase 0 environment; see `ed25519-migration.md`.

## Integration (review 04 follow-up)

* Public corpus: put a signed record at `evals/corpus/<task>/relevance-record.json` (excluded from the task
  digest). The public registry build has no keys, so it reports `SIGNED_UNVERIFIED` (descriptive only).
  `relevance_review(task, trust=ReviewerTrust(...), admitted=...)` on the owner's evaluation account verifies it:
  CONFIRMED for RELEVANT_ALL, REJECTED for other verdicts, INVALID if the task, admitted tests, signer or record
  changed. An unsigned `relevance-review.json` can never confirm (status UNSIGNED); its NOT_RELEVANT verdicts still
  reject.
* Sealed tasks (Z6): `Z6Ingestor(author_keys=trust.author_keys(), ...)` trusts only ACTIVE HELDOUT_TASK_AUTHOR keys;
  `Z6Ingestor.admissions(..., records={task_id: signed_record}, trust=trust)` verifies each record against the task
  as loaded from the Z6 store and the admitted tests of the Z6 validity run, then issues ACCEPTANCE_ELIGIBLE
  admissions; `AdmissionVerifier(issuers, trust)` re-checks revocation when the runner verifies admissions.
* PUBLIC_DEV and TRAINING tasks never become acceptance-eligible, whatever the record says.
