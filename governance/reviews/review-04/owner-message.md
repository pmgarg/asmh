# Independent Review 04 (owner message, 2026-12-11 14:51 UTC, verbatim)

Advisory record copied by the builder from the owner's message; it is not a signed acceptance record.

Independent Review 04 — Policy approval and reviewer credential

Reviewed candidate commit 9e99151f02298f0626abe4a53c27b3f401861b9f, including PR #7 and PR #8.

Owner-approved policies

The independent reviewer has inspected both policy documents and independently verified their canonical SHA-256 digests against the approved-policy register.

Retain both approved policies. No architectural redesign is requested.

Before production enforcement, address the following through versioned policy amendments:

1. Trust policy: derive exact record-specific signer permissions from K3 sections 10 and 12, including typed verification records, revocations, lifecycle records and decision records.
2. Enforce the minimum SLSA build level and stage-specific deployment gates.
3. Require authenticated owner approval of production trust-policy artifacts.
4. Dependency admission: explicitly DENY confirmed nonexistent packages, unapproved registries, prohibited licenses, unpinned or integrity-mismatched dependencies and unauthorized installation scripts.
5. Unknown facts remain ASK and cannot authorize installation.
6. Unmodelled-language dependencies require manifest-based identity and integrity verification.
7. Waiver and legal exception authorization remains blocked until trusted C14 records exist.

Reviewer credential

ChatGPT remains the independent technical review author. The owner controls the authenticated signing credential.

Implement a minimal reviewer provisioning and signing CLI compatible with the current ReviewerCredential and ReviewAttestation interfaces.

The actual credential will be generated on a separate owner-controlled evaluation account, inaccessible to the builder.

Requirements:

* No real key in GitHub, source code, CI logs, Claude context or command-line arguments.
* Test with synthetic keys only.
* Read the actual key from a protected credential file or secret manager.
* Sign only explicitly owner-confirmed review records.
* Bind the exact task digest, admitted test inventory, reviewer identity and verdict.
* Reject changed tasks, unregistered reviewers, revoked credentials and unauthorized review records.
* Preserve the distinction between technical review author and authenticated signer.
* Support separate credentials for the held-out task author and independent relevance reviewer.

HMAC is acceptable for the initial isolated Phase 0 environment. Plan migration to Ed25519 so that verification does not require access to the signing secret.

Updated corpus review

The updated corpus contains 11 tasks and 150 registered test nodes.

Most previous relevance observations have been satisfactorily addressed.

Remaining targeted corrections:

* itsdangerous-key-rotation: align the specification with the additional file-write and source-evaluation restrictions in the audit-hook tests.
* rate-limiter: explicitly define Boolean-value rejection and clarify multi-key eviction semantics.
* tenacity-backoff-incident: strengthen infinite-max tests to verify mathematical behavior, not merely a nonnegative result.

Provide the final revised task digests and exact admitted test inventories for independent confirmation.

Do not create or sign reviewer approval records on behalf of ChatGPT or the owner.

Evaluation governance

Enforce a single-use sealed-set reservation in the actual final evaluation execution path, not just in the standalone registry.

Public tasks remain development or descriptive benchmarks. Fresh sealed tasks require independent relevance admission and isolated execution.

Preserve the frozen Draft.6 architecture, and continue with KVM preparation and baseline execution infrastructure.
