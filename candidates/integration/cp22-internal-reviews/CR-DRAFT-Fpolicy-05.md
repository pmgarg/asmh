# CR draft Fpolicy-05: data-class tagging and at-rest encryption of the control plane's own stores, and the deployment root that composes data protection

Status: APPROVED-MODIFIED (owner decision 2026-12-18: "Modified Option A", a temporary development measure only; see
"Decision record (owner 2026-12-18)" below). Superseded in part by the owner decision of 2026-12-18 on Fpolicy-05 for
checkpoint 23 (per-project encryption is a mandatory PHASE 1 requirement; the encrypted disk is a temporary
development mitigation only): see "Checkpoint 23 (B1): per-project envelope encryption" at the end. S1.13.1 and AT-NFR-PR-01/02/04/07 stay OPEN. The frozen design (SRS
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

## Checkpoint 23 (B1): per-project envelope encryption (owner decision 2026-12-18, branch cp23-dp2)

Owner decision (2026-12-18): the encrypted disk is a temporary development mitigation only; per-project encryption
(NFR-PR-01/02/04/07, LLD C19, S1.13.1/S1.13.4) is a mandatory PHASE 1 requirement. Reviewer item B1 (checkpoint 23
prompt): compose per-project protection, project-bound keys and class enforcement, encrypted artifacts and backups,
retention, deletion, key revocation and restore verification in phase 1; refuse qualified work and sensitive project
data when protection cannot be proved.

### Feasibility of option B within the frozen design: FEASIBLE, implemented

Per-record AEAD at the state store's serialization boundary fits the frozen design without changing the event
envelope schema, the hash function or the repository protocols:

- The K5 event envelope types `payload` as a free object. A sealed payload is `{"data_class": <K5 class>, "sealed":
  {"asmh_sealed": "v1", "project": <prj id>, "blob": <base64>}}`. `payload_digest` and the event hash are computed
  over this stored form exactly as before (LLD C02.1 unchanged: the chain covers the ciphertext). Ids, seq, type,
  subject, actor, timestamps, digests, data classes and project ids stay in clear.
- Projection rows keep their columns; the `data` column holds `{"sealed": ..., "data_class": ...}`.
- Readers use `Event.payload` (opened lazily by the store's opener) and `Projection.data` (opened on read). Chain
  verification needs only the sealed form, so a shredded project's events still verify.
- Migration-free for new stores: rows written before the cipher was installed stay readable as legacy plaintext and
  are REPORTED by `data_protection_problems()` (the log is append-only, so they cannot be re-sealed: a new store is
  required for a deployment that must pass). A plaintext projection row behind a sealed event is refused (downgrade).

No K-contract or schema file changes. Contract delta for the owner's record (code-level, minimal): (1) on a plane with
composed data protection, `payload` of every new event is the sealed form above and `payload.data_class` stays in
clear; (2) a new record type `record:project_key_status` (EVIDENCE_AUDIT) in the operations project records every key
revocation, reinstatement and project shred. A future K5 revision should name the sealed payload form explicitly.

### What is implemented

1. **Keys (asmh/security/privacy.py `Kms`).** One content key per project (`pck:<prj>`, AES-256, wrapped by the
   project KEK), key id `pck-<sha256 commitment>` registered in a new `project_key` table with the project's status
   (ACTIVE / REVOKED / SHREDDED). `revoke_project`, `reinstate_project`, `shred_project` (deletes the KEK and every
   data key it wraps with secure_delete, rewrites every KMS snapshot and every custodian backup without them via
   `KmsCustody.purge_project`, marks SHREDDED: never keyed again). A key the KMS registered and later lost is
   recovered from the newest custodian backup that holds it (project and content keys only; never a destroyed
   record key, never a SHREDDED project), recorded in `key_recovery`; without a custodian copy, reads are refused
   and a write re-mints a key only with a recorded `key_loss` that `data_protection_problems()` reports.
2. **Envelope encryption (asmh/security/project_crypto.py, new).** `ProjectCipher`: AES-256-GCM, fresh nonce; the
   associated data binds the clear header (version, alg, project, key id), the project the reader EXPECTS and the
   record identity. Refusals (`SealRefused`/`KeyUnavailable`, both PolicyDenied): other project, key id mismatch
   (key file swapped or rolled back), AAD mismatch (moved, replayed, altered metadata), not sealed, revoked,
   shredded, missing. `block()` pins REVOKED/SHREDDED from the hash-chained `record:project_key_status`, so a KMS
   file rolled back to before a revocation or shred cannot reopen content through the plane. `SealedLog`: the
   plane's per-project log file (one sealed line each, bound to project, log name and line number).
3. **State store (asmh/core/store.py, eventlog.py, transitions.py).** `StateStore.content_cipher` port; event AAD =
   (project, event id, seq, type, subject); projection AAD = (project, entity, state, version, last_seq); a
   projection is sealed under the project of the event that wrote it (its last_seq), else its project_id, else
   refused. Revoked/shredded content is withheld: `get` refuses, `list` omits, `rebuild` and
   `projection_divergence` skip it. Readers that used `envelope["payload"]` now use `ev.payload` (evals/results.py,
   evals/operator.py, context/protected_inputs.py, verify/attempts.py, verify/recovery_qualification.py).
4. **Evidence and artifacts (asmh/thread/stores.py, signed_path.py).** `EvidenceStore(cipher=)` seals each envelope
   (index columns in clear, bound as AAD); `ArtifactStore(project_id=, cipher=)` seals each object (digest and class
   bound as AAD; the path stays the plaintext digest). The composition offers `dp.evidence_store(pid, verifier)` and
   `dp.artifact_store(pid)` under the boundary roots; `project_evidence_path(..., cipher=)` passes the cipher.
5. **Backups and restore verification (asmh/security/restore.py).** Data backups copy sealed rows only (each
   project's content in every backup is under its own project key). `restore_drill(restored_cipher=)` opens the
   restored state store with a cipher over a KMS RESTORED from the custodian backup (never the live KMS) and rebuilds
   the projections from the restored log: any content that does not open makes the drill FAIL.
6. **Composition (asmh/sched/composition.py).** `compose_data_protection` installs the cipher on the durable state
   store, the sealed lifecycle log (`logs_dir`), the store factories, and pins recorded key statuses;
   `revoke_project_key`, `reinstate_project_key`, `shred_project` (KMS shred, protected records SHREDDED, projection
   rows dropped, status recorded). `data_protection_problems()` now also reads what is stored: no cipher on the state
   store, unsealed events/projections, unsealed evidence rows, artifact or log files without the sealed envelope,
   plaintext plane working copies (`asmh-*`) in the temporary directory, KMS key losses, and a KMS status that
   disagrees with the log. The qualified-trial entry already refuses while the list is non-empty.

Tests: `tests/dev/test_cp23_project_encryption.py` (12 tests; all 12 fail on bd90148). Changed existing test:
`tests/dev/test_cp22d_data_protection.py::test_data_protection_problems_name_every_unencrypted_or_undeclared_boundary_
path` — the expected list now also contains the new unsealed-history problem (its fixture creates the project before
data protection is composed); the check is stricter, nothing was removed.

### What stays OPEN

- **S1.13.1 stays OPEN; AT-NFR-PR-01/02/04 stay OPEN; S1.13.4 / AT-NFR-PR-07 stay OPEN** until the owner and the
  independent reviewer accept the evidence. Nothing here is marked ACCEPTED or CANDIDATE_READY.
- **Temporary files**: tool working trees (merge trees, verifier outputs, product validation dirs, agent VM dirs) must
  be plaintext for git, test runners and the VM; they cannot be sealed per project. They rely on the verified
  encrypted volume and deletion; a lingering `asmh-*` entry is reported. Per-project protection of working copies
  needs the per-project volume option explored above (own CR).
- **Logs other than the plane's lifecycle log**: deployment logging handlers, VM console logs
  (`agent_vm.py console.log`) and `/tmp/product.log` in the product runtime are outside the sealed log; a plaintext
  file under `logs_dir` is reported, but logs written elsewhere are covered only by the volume check.
- **Other plane files**: outbox args and idempotency responses are not sealed (core writes only ids, states and
  versions there, but an outbox effect may carry arguments); SealedStore, BundleStore, ProductEvidenceStore, run
  workspaces and the policy bundle cache have no per-project sealing.
- **Projection whole-row rollback** to an older version together with its own older version, seq and ciphertext
  authenticates (AEAD cannot know it is old); the event log catches it (`projection_divergence`/`recover`).
- **Offline copies**: an attacker holding an old copy of kms.sqlite from before a shred can still open that
  project's ciphertext; the KMS file is never copied into data backups, and custodian copies are purged on shred.
- **Key minting window**: a content key minted after the newest custodian backup is lost with the live KMS (same
  window as the data RPO); the operations project's key is minted before each custodian copy.
- **EVIDENCE_AUDIT retention after a shred**: a project shred makes ALL its state-store content unreadable, including
  audit records; the digests, ids and the hash chain remain. Whether NFR-PR-03 needs selected audit fields kept
  readable after a whole-project shred is an owner decision.
- No production deployment root composes this yet (as before); a qualified trial stays refused until one does.

## Checkpoint 23 fix wave (full-review-policy Fpolicy-01..09, full-review-cold Fcold-01/05; branch cp23-fc)

Scope: implementation fixes of the checkpoint 23 B1 work and the owner-decision trust paths. No story is marked
ACCEPTED or CANDIDATE_READY; S1.13.1, S1.13.4 and AT-NFR-PR-01/02/03/04/07 stay OPEN as stated above.
Tests: tests/dev/test_cp23_fix_data.py (trust-anchor section in its docstring).

| Finding | Fix |
|---|---|
| Fpolicy-01 (P1) shred ignores legal holds, agent actor accepted | `ControlPlane.shred_project` refuses while ANY hold (record or class scope) exists on the project (`ProtectedStore.holds`); a caller-supplied actor is never authority |
| Fpolicy-02 no authority, no signed proof | revoke / reinstate / shred need the owner's signed `PROJECT_KEY_CONTROL` authorization (`asmh.policy.api.project_key_authorizer`: human `owner` key of the signer register, the same verifier as WAIVERS and LOG_ANCHOR_RECOVERY), bound to plane, project, operation, `prior` key-status record (`ControlPlane.project_key_binding`) and a nonce, at most 24 h; single use (nonce and envelope digest recorded in the hash-chained key-status records). The decider recorded is the key's principal. A shred ends with a signed C19.4 deletion proof (`ProtectedStore.project_shred_proof`, asmh-lifecycle-manager) whose digest the SHREDDED record carries. Composition: `compose_data_protection(owner_authorizer=...)`; none composed = refused |
| Fpolicy-03 reinstate rebuild over a cut log | reinstate runs `recover()` (chain against the signed log anchor, projection divergence) before any rebuild; ahead of the log = read-only, key stays revoked |
| Fpolicy-04 shred not atomic | a hash-chained `SHRED_PENDING` intent precedes any destruction; every step idempotent; `complete_project_shreds()` (also run by the data_lifecycle job) finishes it; a custodian file that does not open no longer stops the purge and is reported (`KmsCustody.unreadable`); a pending shred is reported |
| Fpolicy-05 rolled-back KMS silently re-keys | the gate reads the key ids named by the sealed headers in the state store and reports each the KMS cannot produce (`Kms.has_content_key`, read-only); `ProjectCipher` remembers the key id each project's content was sealed under and records a key loss when the KMS hands out another |
| Fpolicy-06 deployment evidence plaintext default | `cipher` is a required argument of `project_evidence_path` / `evidence_path_from_client` (explicit `None` only for development tools/tests); with a composed cipher the store must lie under the plane's evidence root; the gate counts unsealed evidence rows structurally (parsed, not substring) |
| Fpolicy-07 LOG_ANCHOR_RECOVERY replay | a restore authorization binds the sha256 of the exact damaged anchor and witness files (`LogAnchor.recovery_binding`) and a nonce, at most 24 h; the witness records consumed authorizations and the highest anchored seq; a restore of a head below that seq is refused |
| Fpolicy-08 CUSTOMER_DATA while unproved | the plane's write classifier and the protected store refuse `SENSITIVE_CLASSES` (CUSTOMER_DATA) unless the last `data_protection_problems()` was empty (never checked = refused); `data_protection_check` job hourly |
| Fpolicy-09 downgrade bypass | an unsealed projection row under a cipher is served only when its last_seq event exists, is unsealed and recorded exactly this row |
| Fcold-01 unclassified types | classes added: stakeholder_map, requirement_review (SPEC); persistent_wait, verification_environment_pin, defect_report, defect_report_delivery (EVIDENCE_AUDIT; the last two were also missing); `policy_decision` events (`EVENT_SUBJECT_CLASSES`, EVIDENCE_AUDIT: every agent proposal failed closed on a protected plane). Static scans of every put_record type and EventDraft subject; the composed scripted trial reaches DONE on a protected plane; a failed parked-effect escalation is logged at ERROR |
| Fcold-05 | still no production deployment root composes data protection (fail closed: the qualified trial refuses). `run_archive.write_archive` refuses a store under per-project encryption; `compose_data_protection(archive_root=...)` adds a run archive to the checked boundary |

Contract delta (minimal, no frozen-baseline change): owner-authorization predicate fields for capability
`PROJECT_KEY_CONTROL` {operation: revoke|reinstate|shred, projects: [project], plane, prior, nonce} and, for
LOG_ANCHOR_RECOVERY `restore`, {replaces: {anchor, witness}, nonce}; key-status record status `SHRED_PENDING`. The
owner's signing tool (tools/reviewer_cli.py) has no command for these yet: production use waits on the owner key
ceremony as before.

Residuals of the same class (OPEN): a rollback of the state store AND the KMS together (or, for anchors, the store,
anchor and witness together) to an older consistent copy is indistinguishable from that state (no external monotonic
counter in phase 1); an `adopt` authorization (neither anchor file nor witness present) has nothing to bind but the
head and can be replayed within its expiry if both files are deleted again; an explicit development `cipher=None`
evidence store outside the boundary is not scanned.

## Checkpoint 23 fix wave 2 (pass-2 review pass2-policy-core.md; branch cp23-ga)

No story is marked ACCEPTED or CANDIDATE_READY; S1.13.1, S1.13.4 and AT-NFR-PR-01/02/03/04/07 stay OPEN.
Tests: tests/dev/test_cp23_fix2_data.py (trust-anchor section in its docstring).

| Finding | Fix |
|---|---|
| P2-POLICY-CORE-01 (P1) forged SHRED_PENDING completed by the data_lifecycle job | the SHRED_PENDING intent keeps the owner's signed envelope, the `prior` it was bound to and the verification time; `complete_project_shreds` re-verifies it (owner key, plane, project, operation, the status preceding the intent in the log, in force at the recorded verification time, digest and nonce equal to the intent's and used by no other status) and re-checks every legal hold; the proof's `authorized_by` comes from the verified envelope. Under a cipher a key-status record is accepted only from a sealed row (a plaintext one is refused and reported) |
| Fpolicy-09 PARTIAL (consistent plaintext forgery) | the protected state store fixes where protection began (the first sealed event, or the sequence at which the cipher was installed); a plaintext event at or after it fails chain verification (read-only at start / anchor / reinstate), its payload is refused, and a plaintext projection row naming it is refused |
| Fpolicy-07 PARTIAL | see CR-DRAFT-CP22-03 "fix wave 2": a MACed anchor mark in the store (consumed authorizations, highest anchored seq, generation); adopt has the 24 h cap and a nonce |
| Fpolicy-08 PARTIAL / P2-POLICY-CORE-03 | the gate is carried by the plane's cipher, so the artifact store, evidence store (also one built directly with the cipher) and sealed log apply it; the gate reads only results of the COMPOSED encryption check (`compose_data_protection(encryption_status=...)`, `dp.encryption_status`), never a per-call stand-in |
| P2-POLICY-CORE-02 | the EventDraft subject scan resolves f-strings made of string constants and module names (ambiguous names stay unresolved) |
| P2-POLICY-CORE-04 | the KMS remembers record data keys it destroyed (`dek_destroyed`: record id only); a protected ACTIVE record whose key is missing and was not destroyed (and whose project was not shredded) is a recorded KEY LOSS (`KeyUnavailable` status LOST on read, `Kms.record_key_loss`) and a data_protection_problems() entry (`ProtectedStore.missing_data_keys`), never "crypto-shredded" |
| P2-POLICY-CORE-05 | decision: the identity-only genesis is the one allowed plaintext record (CR-DRAFT-CP22-03, fix wave 2, item 3) |

Contract delta (minimal, implementation-level): LOG_ANCHOR_RECOVERY `adopt` now also requires `nonce` and at most
24 h; the SHRED_PENDING key-status record carries `envelope`, `prior`, `verified_at`; store meta key
`log_anchor_mark`; KMS table `dek_destroyed`.

Residuals (OPEN): the whole-state rollback (state store file with its mark + KMS + anchor + witness together) needs an
external owner/governance-held anchor (CR-DRAFT-CP22-03, fix wave 2 residual); a writer of the data root
(protected.sqlite / kms.sqlite) can already destroy keys directly, so a forged retention `pending` intent there adds
no capability beyond that (signed deletion proofs then name the retention job); a protected store composed on a
non-empty store that crashes before its first sealed write has no sealed event to fix the protection start point
across the restart (plaintext events then still count as unsealed content, so the data-protection gate stays closed
and a new store is required, as before).
