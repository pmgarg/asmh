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
