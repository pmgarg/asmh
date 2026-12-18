# CR-DRAFT-CP22-03: authenticated event-log anchor inventory, witness and owner-authorized recovery

Status: DRAFT, needs an owner decision. It records the internal contract changes made for CP22-03 (checkpoint 23).
No story changes status. Fcore-01 stays open until the independent reviewer closes it.

## Normative anchor
LLD C02.1 / C02.3 / C02.7, NFR-AU-01, FR-CP-02, FR-CP-05. The frozen baseline does not change. The event envelope,
the K2 machines and the K5 schemas do not change.

## Contract delta (implementation-level, not in a K contract)
1. The anchor file format moves from `asmh.eventlog.anchors/v1` to `asmh.eventlog.anchors/v2`:
   `{format, key_id, store_id, generation (>=1, monotonic), prev (sha256 of the previous generation's document or
   null), init {op: bootstrap|adopt|restore, by, at, ...}, first_event {seq, hash} | null, checkpoints [...canonical
   (project_id, seq) order], mac (HMAC-SHA256 with the checkpoint key over everything else)}`.
   The control plane refuses a v1 file (its list is not authenticated as a whole). An owner-authorized `restore`
   moves it to v2.
2. A new witness file `asmh.eventlog.anchor-witness/v1`: `{format, key_id, store_id, generation, digest (sha256 of the
   anchor document), at, mac}`. It must live outside the anchor file's directory, with owner-only mode.
   `LogAnchor(path, key, *, witness, store_id=..., authorize=None)`: the witness is now a required argument.
3. Owner authorization predicate (`urn:asmh:predicate:owner-authorization:v1`) gets a new capability
   `LOG_ANCHOR_RECOVERY`. `projects` lists the anchor's store id. There are two extra predicate fields:
   `operation` ("adopt" | "restore") and `head` ({events, seq, hash}: the exact store head the owner validated).
   The verifier is `asmh.policy.api.log_anchor_recovery_authorizer(trust)`.
4. `ControlPlane.start` refuses (read-only) when it finds any of these: an invalid inventory, a missing or corrupt
   witness, a rollback, or a wrong identity. It bootstraps automatically only an EMPTY store that has neither file,
   and it records that bootstrap. `recovery_problems()` reports any anchor without a witness, and any inventory that
   is not VALID when it is checked.

## Owner decision needed
- Approve the `LOG_ANCHOR_RECOVERY` capability and its predicate fields (3). Until the owner's key ceremony, no
  production adopt or restore is possible. This is the intended fail-closed state.
- Decide where the deployment's witness location goes (another volume or backup set than the anchor file).
- Accept the residual: an actor who can roll back the store, the anchor file AND the witness together to one older
  consistent set cannot be detected without an external monotonic counter. That same set is also the legitimate
  disaster-recovery path (restore all three from one backup).

## Decision record
None yet.
