# Phase 1 workstream D, batch 29: persistent tier-2 protected test store (review RC3 / A4)

Branch `phase1/ws-d-batch-29` on top of batch 28 (`phase1/ws-d-cp14`, d89646b). Frozen ref `phase1/ws-d-cp15` = the
commit named in the report to A. S1.9.2 stays IMPLEMENTED until CI of that exact commit is recorded.

## Finding

- Review A4 / RC3 (relayed by A, 2026-12-13 16:30 UTC): `ProtectedTestStore` kept tests, review bindings, stale flags,
  references and the access log in process memory only, and `asmh/` had no store factory. A restart of the composed
  application lost every admitted protected test and its TEST_REVIEW, so P07, build jobs and system verification could
  not be recovered from committed state. Normative: FR-VR-04/05/06, LLD C13.3, S1.9.2, NFR (crash recovery, M1).

## Fix

- `asmh/verify/protected_persist.py`: `persistent_protected_store(root, project_id, clock, *, human_roles,
  operator_allowed, reviewer_roles, sandbox_roots, seal_key)` -> `PersistentProtectedTestStore` (a
  `ProtectedTestStore`; exported in `asmh.verify.api`).
  - One SQLite file per project under a controller-only root (created 0700; an existing root is checked, never
    repaired). Opening is refused when the root or file is group/world readable or writable, a symlink, owned by
    another uid, or inside or containing a sandbox/workspace root (`asmh.core` storage_guard + tier-2 read check).
  - Every public call is one `BEGIN IMMEDIATE` transaction (WAL, `synchronous=FULL`) holding the state change and the
    access-log entries it produced, allowed or denied. Nested public calls flush once. A failed write reloads memory
    from disk.
  - A seal over the full state (tests incl. bodies, critical, reviewed_by, stale, authoring; requirement versions;
    references; log length and head hash) is written in the same transaction: HMAC-SHA256 with `seal_key`, else
    SHA-256. Load verifies the log chain and the seal; on any mismatch, malformed row or unreadable/truncated file it
    raises `PolicyDenied` and leaves the file as it is.
  - A second writer is detected (persisted log length differs) -> `Conflict`.

## Tests (`tests/dev/test_protected_store_persistent.py`, 56)

- Restart restores identical state (state + log), `verify_log` passes, the chain continues, manifest/suite digest equal.
- Kill (`os._exit`) between `admit` and `record_review`: admitted state; work resumes after restart.
- Kill inside the write transaction: previous state; failed write restores memory.
- Tampering refused, not reset: forged review, cleared STALE, swapped body, truncated log, rewritten denial, dropped
  reference, rolled-back requirement version; truncated file; another project's file; consistently re-sealed file
  without the key (keyed seal); wrong key.
- Location: group-readable root, world-readable file, root inside a sandbox root -> refused.
- Second writer -> `Conflict`.
- Parity: 22 behaviour tests of `tests/dev/test_verify_protected_store.py` run unchanged on the persistent store.

## For A

- Compose `ControlPlane.protected_store_of` from `persistent_protected_store(...)` (pass every sandbox/workspace root;
  a controller secret as `seal_key` if the plane has one) and run the restart drill.

## Limitations

- Without `seal_key`, someone able to write the controller-only file can rewrite it consistently; the keyed seal
  needs a controller secret (B's KMS later). Single writer process per project by design.
