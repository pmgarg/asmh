# CR draft Fpolicy-05: data-class tagging and at-rest encryption of the control plane's own stores, and the deployment root that composes data protection

Status: DRAFT (fix worker, checkpoint 22 full review, area policy). Needs an owner decision. The frozen design (SRS
NFR-PR-01/02/04/07, HLD C19, LLD C19.4) does not say which component owns this.

## Problem

Fpolicy-05 (P2) found that `ProtectedStore`, `Kms`, `LifecycleJob` and `BackupSchedule` were composed nowhere. The
cp22-f-policy branch fixes the composition part:

- `ControlPlane.compose_data_protection(data_root=, signer=, operations_project=, backups_root=, ...)` builds the
  KMS, the protected store, the lifecycle job and the backup schedule.
- `maintenance(operations_project)` then registers `data_lifecycle`, `kms_backup`, `backup` and `restore_drill`.
- A composed test covers this (tests/dev/test_cp22_full_policy.py).

Two parts are still open, and neither can be closed without a design decision.

1. **The plane's own stores are not data-classed or encrypted at rest.** These are the state store (SqliteStateStore:
   events and projections, including requirement text, prompts recorded in run records and approvals), the
   `EvidenceStore` (asmh/thread/stores.py) and the `ArtifactStore` (plaintext bytes). NFR-PR-01 asks for a data-class
   tag on every write. NFR-PR-04 asks for per-project encryption at rest. Only `ProtectedStore` does both. The design
   names no owner for encrypting the state store and the evidence store, and gives no mechanism for it. The choices
   are SQLCipher, per-record AEAD inside the store, or volume encryption with per-project keys. The hash-chained log
   also cannot be crypto-shredded per record without breaking the chain unless payloads are encrypted per record.
2. **No deployment root calls `compose_data_protection`.** Phase 1 has no production deployment root beyond
   `ControlPlane` and the trial conductor. The lifecycle signer (`asmh-lifecycle-manager` key) and the data and backup
   paths are deployment inputs. Today a plane composed without them runs no lifecycle or backup job, and nothing
   reports that.

## Options

- A. Record that phase 1 keeps the plane stores on an encrypted volume (one key per deployment). Leave per-project
  encryption for `ProtectedStore` content only. Add a `data_protection_problems()` check, like
  `model_inventory_problems()`, so that a qualified trial refuses to run on a plane without composed data protection.
- B. Encrypt event payloads and projection data per project with KMS data keys inside the state store (AEAD, keys per
  project, chain over ciphertext). This is a large change to asmh/core and would get its own CR and LLD section.
- C. Move every project-content write (requirement text, prompts, artifacts) into `ProtectedStore`. The state store
  would then keep only ids, digests and metadata. This is a large change across workstreams.

## Recommendation

Choose A for phase 1, with a gate that fails closed:

1. Add `ControlPlane.data_protection_problems()`. It reports when data protection is not composed.
2. The qualification producer (asmh.evals.production) refuses a qualified trial while that list is not empty.
3. The owner records the encrypted-volume assumption, with key custody, as a phase 1 constraint for NFR-PR-04.

Schedule B or C as a phase 2 CR.

Until this is decided, the behaviour stays as follows. Nothing is weakened: `ProtectedStore` content is encrypted and
lifecycle-managed when composed, and the other stores keep their current integrity controls.

## Related residuals (Fpolicy-08)

- The KMS's own backups (`Kms.backup`) are snapshots inside the same kms.sqlite file. Losing that file loses the keys
  and their backups together.
- The data backups deliberately exclude the KMS, so that crypto-shredding reaches every backup.
- The drill now proves that restored data decrypts with the live KMS. It cannot prove recovery from a lost KMS.
- A separate KMS backup target, held by a different custodian, needs the same owner decision as option A.
