# Plan: migrate reviewer and author signatures from HMAC-SHA256 to Ed25519

Why: with HMAC the verifier needs the signing secret, so verification can only run where the secret is (the owner's
evaluation account). With Ed25519 the register carries the public key and any verifier, including CI and the
evaluation runner, can verify without access to any secret.

Steps (each a reviewed PR; no change to the frozen draft.6 architecture):

1. Dependency: Ed25519 needs a library (for example `cryptography` or `PyNaCl`); it is not installed today. Admit it
   under `asmh-dependency-admission-v1` (pinned version with hashes, approved registry, licence and vulnerability
   checks) before use.
2. Format: add `"Ed25519"` to `ALGORITHMS`; register entries for Ed25519 carry `public_key_b64`, and the key id
   becomes the SHA-256 fingerprint of the public key. Credential files keep the private key, mode 0600, same loader
   checks.
3. Signing: `ReviewerCredential`, `HoldoutAuthor` and `AdmissionAuthority` sign the same canonical body digest
   (`record_digest`, RFC 8785) with the private key; signatures are base64.
4. Verification: `ReviewerTrust.key_for` returns a verifier object per algorithm; for Ed25519 it is built from the
   register alone, so `ReviewerTrust` needs no credentials.
5. Transition: provision Ed25519 keys, add them as ACTIVE, re-sign open records, then revoke the HMAC keys. Records
   signed with a revoked key stop verifying, so re-review is needed for any record still in use.
6. Tests: the existing negative cases (changed task, unregistered or revoked signer, wrong role, altered record,
   missing owner confirmation) run against both algorithms, plus a test that verification works with the register
   only.
