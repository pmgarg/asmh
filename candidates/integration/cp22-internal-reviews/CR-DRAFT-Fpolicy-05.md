# CR draft Fpolicy-05: data-class tagging and at-rest encryption of the control plane's own stores, and the deployment root that composes data protection

Status: APPROVED-MODIFIED (owner decision 2026-12-18: "Modified Option A", a temporary development measure only; see
"Decision record (owner 2026-12-18)" below). S1.13.1 and AT-NFR-PR-01/02/04/07 stay OPEN. The frozen design (SRS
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

## Decision record (owner 2026-12-18)

Owner decision, verbatim:

> Modified Option A, as a temporary development measure only. NFR-PR-01, NFR-PR-02, NFR-PR-04 and NFR-PR-07 are
> mandatory Phase 1 requirements. I accept encrypted-volume storage temporarily for controlled development using
> synthetic or public test data. However:
> * Implement data-class tagging and rejection of unclassified writes.
> * Verify that storage encryption is actually enabled, rather than relying only on a configuration flag or deployment
>   assumption.
> * Include state stores, evidence, artifacts, temporary files, logs and backups within the data protection boundary.
> * Implement fail-closed checks at the qualified-trial entry point.
> * Resolve separate KMS backup custody and recovery, while preserving crypto-shredding guarantees.
> * Explore per-project encrypted storage volumes managed through KMS as a potentially simpler alternative to
>   redesigning the complete state store.
> Do not defer mandatory per-project encryption to Phase 2 without a separately reviewed CR. Keep S1.13.1 and the
> affected acceptance tests open until compliance is demonstrated.

### Status of the stories and acceptance tests

- **S1.13.1 stays OPEN.** AT-NFR-PR-01, AT-NFR-PR-02 and AT-NFR-PR-04 stay OPEN. Per-project encryption at rest of the
  plane's own stores (state store, evidence, artifacts) is NOT yet shown: phase 1 development relies on ONE verified
  encrypted volume per deployment, and only `ProtectedStore` content is encrypted with per-project KMS keys.
- **S1.13.4 / AT-NFR-PR-07 stay OPEN** until the monthly drill runs on a deployment whose boundary passes the check.
- Per-project encryption is NOT deferred to phase 2. Deferring it needs a separately reviewed CR.
- The temporary measure allows only synthetic or public test data. A qualified trial is refused on a plane whose
  data-protection check is not empty (see below), so no qualified result is produced on unverified storage.

### What was implemented (branch cp22d-dp)

1. **Data-class tagging, unclassified writes refused (NFR-PR-01).**
   - `asmh/security/data_protection.py`: `classify_write(entity_type, data)`. An explicit `data_class` must be a K5
     class. SECRET is refused (it lives in the vault only). Otherwise the registered class of the K2 machine or the
     `record:<type>` applies (`MACHINE_CLASSES`, `RECORD_CLASSES`). A write with no tag and an unregistered type is
     refused (fail closed).
   - `asmh/core/store.py`: `StateStore.write_classifier` port. When it is set, every event carries `data_class` in
     its payload (inside the hash chain), and every projection write is classified. A refused write rolls back the
     whole transaction. `ControlPlane.compose_data_protection` installs it on the plane's state store.
   - `asmh/thread/stores.py`: `ArtifactStore.put(data, data_class=...)` refuses an untagged or SECRET write. The tag
     is kept as a read-only `<digest>.class` beside the object, and the same bytes under another class are refused.
     `EvidenceStore.append_evidence` refuses evidence without a valid K5 `data_class`.
   - Equivalent defect fixed: `asmh/api/server.py` created projects with `data_class: "INTERNAL"`, which is not a K5
     class. It now uses `SPEC`.
2. **Verified at-rest encryption (NFR-PR-04, temporary volume measure).** `encryption_status(path)` resolves the real
   path and finds its mount in `/proc/self/mountinfo` (longest mount-point prefix). The mount's block device, or a
   device below it (`/sys/dev/block/<maj:min>/slaves`, for example LVM on LUKS), must be a device-mapper crypt target:
   `/sys/dev/block/<maj:min>/dm/uuid` starts with `CRYPT-`. A flag, an environment variable or a deployment note never
   counts. An unreadable mount table, or a mount that cannot be resolved, counts as NOT encrypted.
3. **The boundary and the fail-closed gate.** `compose_data_protection(..., evidence_root=, artifacts_root=,
   temp_dir=, logs_dir=, kms_custody_root=, kms_custodian_key=)` records the boundary: state store, event-log anchor,
   data root (KMS and protected store), evidence, artifacts, temporary files (default: the process's real temp
   directory), logs, backups, restore drills, KMS custody and the other backed-up stores.
   `ControlPlane.data_protection_problems()` reports any of these: data protection not composed, no write classifier,
   a store that is not durable, no backup schedule, no separate KMS custodian, an undeclared path, or a path not on a
   verified encrypted volume.
   - `QualifiedTrialRunner.run` (asmh/evals/production.py, the qualified-trial entry) refuses before the register
     start line while the list is non-empty. A plane without the check is refused too.
   - A development `Conductor.run` reports the problems in `TrialRecord.labels["data_protection"]` ("development
     only: synthetic or public test data"), logs a warning and continues.
4. **KMS backup custody and recovery (Fpolicy-08), with crypto-shredding preserved.**
   - `KmsCustody(root, custodian_key)` exports every project key and wrapped data key, encrypted with AES-256-GCM
     under the custodian's own 32-byte key. It writes to a target that must be separate from the data root, the
     backups and the drills (0700 directory, 0600 files).
   - `BackupSchedule(kms_custody=)` takes the custody backup right after each data backup and records its name with
     the backup.
   - The drill restores a KMS from that custody backup into the clean directory and decrypts a sample of the restored
     data with it, never with the live KMS. A drill PASSes after the live KMS is lost.
   - `Kms.rotate_backups` (run by the daily lifecycle job) also rotates custody backups older than the KMS backup
     window. After the window, no custodian copy and no KMS snapshot holds a shredded data key, so its ciphertext in
     any data backup stays unreadable. This is tested in
     `test_a_shredded_record_is_unrecoverable_from_every_backup_after_the_window`.
   - The custodian key is a deployment input, held by the custodian and never stored in the boundary paths. Phase 1
     has no deployment root that loads it.

Tests: `tests/dev/test_cp22d_data_protection.py`. All 13 fail on 36d7e25 and pass on cp22d-dp.

**K-contract / schema delta (minimal; for the owner's record).** Each event payload of a plane with composed data
protection now carries a top-level `data_class` (a K5 `dataClass` value). The K5 event schema types the payload as a
free `object`, so no schema file changes. A future K5 revision should name `payload.data_class` explicitly. The record
type to class table (`RECORD_CLASSES`) is new code-level policy data, not a baseline amendment.

### Exploration: per-project encrypted storage volumes managed through the KMS

The question is whether per-project volumes are a simpler way to meet NFR-PR-04's "keys per project managed by the
KMS" than redesigning the state store (options B and C). Nothing here is built. This is what it would take:

- **Layout.** One LUKS2 volume per project (a file-backed loop device or an LVM thin volume) mounted at
  `<data_root>/projects/<prj_id>/`. That project's state, evidence, artifacts, temporary files, logs and protected
  store would live there. The volume key would be wrapped by the project's KMS key (`Kms._kek(project)`), with LUKS
  keyslot passphrase = a KMS-derived per-volume secret. Crypto-shredding a project would mean destroying its KEK and
  the LUKS header (`cryptsetup erase`), which makes every copy of the volume unreadable, backups included, provided
  backups copy the encrypted volume image and not its plaintext files.
- **What it needs from the state store.** This is the hard part. Today ONE SQLite state store holds every project's
  events and projections, with a per-project hash chain inside it. Per-project volumes would need one state store
  file per project. That means a `StateStore` per project behind a router in `ControlPlane`. Cross-project reads
  (directory, policy bundle fan-out `announce_policy_bundle`, budgets) would need a small control store that holds
  no project content. That is a change to asmh/core composition and to LLD C02's "one store" assumption: smaller than
  per-record AEAD (option B), but still an LLD change and its own CR.
- **Operations.** It needs root or `CAP_SYS_ADMIN` for loop and dm-crypt setup (a privileged volume service in Z2,
  not the control plane), a volume lifecycle tied to project creation and retirement, sizing and resize, key
  rotation (LUKS2 re-encrypt), and a check like `encryption_status` per project mount: the mount must be dm-crypt and
  its dm UUID must be the one registered for that project's key.
- **Backups.** Either image-level (encrypted volume snapshots, so crypto-shredding holds by key destruction) or
  file-level (decrypted copies, which re-encrypt per project in the backup target and would need their own keys).
  Image-level is simpler and keeps the shred guarantee. Item-level restores (one record) then need the volume opened
  by the KMS.
- **Granularity.** Per-project volumes give "keys per project" for everything at rest. They do not give per-record
  shredding inside a project (needed for NFR-PR-02/03 deletions within a live project). `ProtectedStore`'s
  per-record data keys still cover that for content routed through it, so project content would still have to
  reach `ProtectedStore` (part of option C) for per-record erasure.
- **Assessment.** Per-project volumes are a credible and probably simpler path to NFR-PR-04 than option B. They need
  (a) a per-project state store split, (b) a privileged volume service and (c) image-level backups. Each of these
  needs an LLD section and a separately reviewed CR before phase 1 exit. Until then, S1.13.1 stays OPEN.

### Residual (not done here)

- No production deployment root calls `compose_data_protection` with the custodian key, and nothing in this
  repository provisions a dm-crypt volume. A qualified trial is refused until one does: fail closed, by design.
- `RECORD_CLASSES` covers every record type found by a static scan of `asmh/` and by the composed test suites. A type
  added later without a class is refused at write time on a protected plane (fail closed). Its class must then be
  registered.
- Writes outside the four plane stores (for example SealedStore, BundleStore, ProductEvidenceStore and run
  workspaces) are inside the verified encrypted volume only when their roots are under a boundary path. They have no
  per-write tag.
- Per-project encryption of the plane's stores (NFR-PR-04) is not implemented. See the exploration above.
