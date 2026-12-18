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

## Checkpoint 23 fix wave (full review F-core-01, F-core-02): implementation-level delta, no K contract change
Not an owner decision; recorded here because it changes what the v2 inventory binds. The story stays open (no
ACCEPTED / CANDIDATE_READY mark).
1. The first bootstrap of an EMPTY store now commits a genesis event into the store first
   (`record:store_genesis` {format `asmh.store-genesis/v1`, store_id, random nonce, at}, in a deterministic
   per-store-id pseudo-project stream) and generation 1 binds it: `first_event` = its {seq, hash}, one signed checkpoint
   of its head, `init.genesis` = the same {seq, hash} (`init.events` stays 0: the store was empty). A crash between the
   genesis commit and the anchor write is finished by the next start (the store holds only this store id's genesis).
2. `anchor()` never binds a store identity. An inventory with `first_event: null` over a store with events is refused
   (read-only); only the owner's `restore` (same LOG_ANCHOR_RECOVERY authorization) binds one. Such an inventory over
   a still-empty store is upgraded by binding its genesis.
3. Anchor cadence: at every `ControlPlane.start`, every maintenance heartbeat (`log_anchor` job, was 86400 s), every
   conductor round and at the trial's orderly end (`ControlPlane.anchor_due`).
4. `ControlPlane.recovery()` is refused on a plane that composes a log anchor unless called from `start`.
5. The development trial driver composes `asmh.evals.trial_resume.log_anchor_of(state, reservation)`: key derived
   from the runner's trial-state key, anchor file in the state directory, witness beside the runner key (outside the
   state directory), store id `asmh-trial:<reservation>`; no adopt/restore verifier (a cut trial store is not resumed).
6. Two new record types, classified EVIDENCE_AUDIT for data protection: `store_genesis`,
   `parked_effect_disposition` (the latter is Fcold-02's owner-decided REQUEUE/DISCARD of a parked outbox row, with a
   new outbox row state `DISCARDED`).
Residual (open): commits since the last anchor (at most one conductor round or heartbeat, or a lost process's last
round) can still be cut by a store-only writer; the store+anchor+witness rollback residual above is unchanged. With
per-project content encryption composed BEFORE the first start, the genesis event is sealed under its pseudo-project
(not exercised by any test).

## Checkpoint 23 fix wave 2 (pass-2 review Fpolicy-07 PARTIAL, P2-POLICY-CORE-05): implementation-level delta
Not an owner decision; no K contract change. The story stays open (no ACCEPTED / CANDIDATE_READY mark).
1. Store mark. Every inventory write (bootstrap, anchor, adopt, restore, the roll-forward of an interrupted write) ends
   by writing a mark into the store file's `meta` table (key `log_anchor_mark`, format `asmh.eventlog.anchor-mark/v1`,
   MAC under the checkpoint key): store id, the newest generation written, the highest sequence ever anchored and the
   owner LOG_ANCHOR_RECOVERY authorizations consumed (digest and nonce), carried forward. It lives outside the event
   rows a cut removes and outside the anchor and witness files, so writing inspected anchor/witness bytes back (or
   deleting the witness again) after a cut no longer restores single use. `open_for_start` and `anchor()` refuse an
   inventory OLDER than the mark (anchor and witness rolled back together), a store head below the marked sequence, a
   mark that does not verify, and a mark of another store id; `bootstrap` refuses an EMPTY store that carries a mark
   (anchored before, events removed); `restore` and `adopt` refuse a consumed authorization, a head below the marked
   sequence and an unverifiable mark, and write a generation above the mark's. Write order: anchor, witness, mark (a
   mark one write behind is never a problem; only a mark ahead of the inventory is).
2. Adopt authorization: same rules as restore: at most 24 h long and a non-empty nonce (asmh.policy
   `log_anchor_recovery_authorizer` uses `_bound_operation` for both operations); single use through the store mark.
3. Genesis under per-project encryption (P2-POLICY-CORE-05, decision: exemption, not a reseal). The genesis carries
   only the store's identity (format, store id, random nonce, time, pseudo-project id). When data protection is
   composed after the first start, that plaintext first event and its row are the one allowed plaintext record
   (`asmh.core.log_anchor.genesis_identity_only`: exact type, subject, payload keys and data keys; anything more is
   counted as unsealed content). Composing data protection before the first start still seals it.

### Residual (stated, NOT fixed): whole-state rollback needs an external, owner/governance-held anchor
An actor who can replace the WHOLE state-store file (with its meta mark), the KMS file, the anchor file and the
witness together with older consistent copies is indistinguishable from that older state: every in-system record of
"what happened later" (later events, later generations, consumed authorizations, KMS tombstones and key status) is
rolled back with it. Within the 24 h validity of an owner LOG_ANCHOR_RECOVERY authorization consumed after the
copied state, that envelope can then be replayed. Phase 1 has no external monotonic counter, and the same set is the
legitimate disaster-recovery path (restore all four from one backup). Closing it needs a monotonic anchor OUTSIDE
everything the plane's service user can write, held by governance or the owner. Proposed (for an owner decision, not
implemented):
- an owner-held or governance-held register of consumed recovery/key-control authorizations and of the latest
  anchored (generation, seq, head hash), appended at each recovery and periodically (e.g. the nightly anchor), on a
  medium the control plane can append to but not rewrite (WORM bucket with object lock, a transparency log, or a
  signed entry in the governance repository);
- start and every owner recovery check the local state against it, and a qualified trial refuses a plane whose
  register entry is missing or older than its last report.
Until that exists the code fails closed on every partial rollback (any one or two of store events, store mark,
anchor, witness) and reports the whole-state rollback only as this residual.
