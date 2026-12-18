# CR draft (cp23 fix wave, area EVALS): archive replay evidence, owner-record binding, workflow patch, runner isolation

Status: fix-wave implementation on branch cp23-fa (findings F-EVALS-03, -01, -04, -05 of
`impl/phase1-ws-a/cp23/full-review-evals.md`). No new owner decision is recorded here. CP22-04 and FEVALS-05 stay
OPEN until the owner steps below are done. No story is marked ACCEPTED or CANDIDATE_READY.
Author: builder (cp23 fix worker, evals). Date: 2026-12-18.

## F-EVALS-03: archive/replay regression tests red at 59e8ba2 (fixed)

There were two production causes.

1. cp23 B1 made `asmh.verify.attempts.attempts_of` read the opened payload (`Event.payload`). On a store with per-project
   encryption, the envelope payload is the sealed form, so production readers must use `Event.payload`. Accepting both
   forms would read ciphertext. The builder's test double (`tests/dev/test_cp20_replay_authority.py::_Engine`)
   yielded objects without `payload`. It now yields the production `Event`.
   The real defect was fail-open: `run_archive._test_bindings` turned the reader's exception into a binding problem.
   Every case then became UNCONFIRMED, and the replay passed VACUOUS. Now:
   - A binding whose read failed is marked `BINDING_UNREADABLE`.
   - The archive is ARCHIVE_INCOMPLETE and blocks.
   - Archives written at 59e8ba2 with the old message are recognised too.
2. CP22-05 made D's route check refuse a criterion text without its requirement `{id, version}` binding when the
   design pins requirement versions. `run_archive._criteria` was a private copy of D's `criteria_texts` without the
   binding. On a real run (the composed `[sqlite]` test), every case was therefore a `route` REGRESSION.
   The replay now calls `asmh.verify.api.criteria_texts` over the archived rows. That function gives the same set,
   with stale requirements left out and the binding included.

## F-EVALS-01: owner record checked by signature only at replay time (fixed for the probed classes; residual open)

`run_archive.entry_authorization_problems` now re-verifies every owner-signed record in the inventory at every
replay, against the entry it sits in:

- **Signature:** checked against the governance register.
- **Operation:** must match the entry. The mapping is `genesis` to `first_bootstrap`, `adopt` to `adopt_inventory`,
  `baseline_root` to `record_inventory`, `retire` to `retire_archive`, `retire_key` and `rekey` to `retire_key`, and
  `migrate_root` to `migrate_root`.
- **Runner:** `runner_binding()` is recomputed. It is never read from the chain.
- **Root:** the entry's archive root.
- **Chain state before the entry:**
  - For most entries: the inventory bytes recomputed for `entries[:i]` with the runner key.
  - A first bootstrap: only at the genesis, with no inventory and no witness.
  - A key replacement: the replaced inventory's digest.
- **Items:**
  - run and digest
  - archives
  - destination root
  - adopted head
  - the baseline or migrate entries that follow
- **Validity window:** checked at the entry's own time.
- **Single use:** one record authorizes one entry.

`replay_gate.record_gate_pass` also refuses an empty history (`NO_HISTORY`) unless the root of trust's signed window
contains now. A wipe followed by reuse of an old genuine bootstrap therefore never opens the gate.

**Open residual.** Runner-local state alone cannot tell two cases apart from the honest chain:

- A genuine first bootstrap of THIS runner and root, reused within its own window of 24 h at most.
- A chain rebuilt after a wipe with self-made archives, so that the history is not empty.

Every input of that chain is writable by the runner's OS account. Closing it needs an anchor the runner account cannot
write. The proposal, which is not implemented and needs owner approval as a governance-ref change, is an
owner-signed runner registration in `governance/phase1-controls`. It would name the runner binding and a periodically
re-signed inventory head, and the gate would compare against it. Until then, the separation in F-EVALS-05 is the
control.

**Open residual of the same class (equivalent-defect audit).** The retired-keys record (`run_archive.retired_keys`,
file `retired-keys.json`) is MACed with the runner key only. Its entries are not re-checked against the owner-signed
`retire_key` / `rekey` inventory entries at replay time. So a runner-user process holding the key can turn a
FOREIGN_KEY archive, which is ARCHIVE_INCOMPLETE and blocks, into a retired one, which is UNCONFIRMED. This is not
fixed in this wave and is recorded as open.

## F-EVALS-04: one consolidated workflow patch (protected; owner applies)

`impl/phase1-ws-a/cp23/cp23-all-workflows.patch` replaces FEVALS-04, FEVALS-05, CP22-02 and CP22-04. It applies
cleanly with `git apply` on 59e8ba2, and every workflow parses. The patch:

- merges FEVALS-05's register env into CP22-04's replay step in real-model-trial, so there is no duplicate key;
- runs kvm-bench-env's key check, paid trial and paid baseline through `tools/trusted_run.py` under `-I -S`, as in
  the other paid workflows;
- adds `tests/dev/test_cp22_full_evals_workflows.py` (FEVALS-04) and `tests/dev/test_cp23_workflows_consolidated.py`.
  The second test uses a strict YAML loader that rejects duplicate keys. It requires every key-reading or paid step
  to start through trusted_run under `-I -S`, after a replay step.

The four earlier patch files are superseded. Apply only the consolidated one.

## F-EVALS-05: runner-state isolation the owner must set up (owner step; code check added)

Runner labels are not isolation. GitHub schedules a job on any runner that carries its labels, and every job of a
runner runs as that runner's OS user with that user's `$HOME`. The paid runner's authority state is all
runner-user-writable:

- seal key, inventory and gate pass: `~/.config/asmh`
- witness: `~/.local/state/asmh`
- uv cache and wheels: `~/.cache`
- a uv-managed interpreter: `~/.local/share/uv`
- trial-state, reservation registry and provider key

Owner steps:

1. Run the `asmh-paid` runner under its own OS user, or better its own host or VM, with its own `$HOME`. Never use the
   account (or host user) of the free/branch-code runner (`asmh-free`), and never use the owner's interactive account.
2. The free runner's account must not be able to write into the paid user's home. The paid user's home must be mode
   0700, owned by the paid user. Do not add the users to a shared group with write access.
3. Use a root-owned system Python for the paid runner where possible (see F-EVALS-02), not a uv-managed interpreter
   under the runner's home.
4. In the free runner's setup, create the marker file `~/.asmh-free-runner` in the free account's `$HOME`. The paid
   tools refuse if they see this marker in their own `$HOME` or state directories.
5. Apply the consolidated workflow patch: push-triggered KVM jobs then need `asmh-free`.

Code check, added in `asmh.evals.replay_gate.runner_state_problems`. Both `record_gate_pass` and `require_gate_pass`,
and so every paid entry point, refuse:

- a file or directory in the seal-key and witness directories that is owned by another uid, or that is writable by
  group or others;
- a free-runner marker in `$HOME` or in those directories.

It cannot see a free job that runs under the same uid without the marker. That remains the owner's set-up step above.

## Contract delta

None to K-contracts or schemas. New public names:

- `run_archive.entry_authorization_problems`, `AUTHORIZED_OP_OF_ENTRY`, `BINDING_UNREADABLE`
- `owner_authority(..., key=None, now=None)`, which returns `root_of_trust_current`
- the replay result field `inventory.root_of_trust_current`
- `replay_gate.runner_state_problems`, `FREE_RUNNER_MARKER`

---

# Fix wave 2 (pass-2 review `impl/phase1-ws-a/cp23/pass2-evals.md`): external anchor of the archive chain

Status: code side implemented on branch cp23-gb; the governance/workflow side is in the protected patch
`impl/phase1-ws-a/cp23/cp23-all-workflows-v2.patch` (owner applies). F-EVALS-01 stays **OPEN (P1, P0 before paid)**
until the owner (a) applies the patch, (b) puts `governance/archive-chain-checkpoints.json` on
`governance/phase1-controls`, and (c) signs the first checkpoint of each paid runner. Until then the paid gate FAILS
CLOSED (`NO_CHECKPOINT`). No story is marked ACCEPTED or CANDIDATE_READY.

## Correction of the fix-wave-1 text above

Pass 2 showed three chains the runner-local checks cannot tell from the honest one, all reachable by any process of
the runner's OS account (it can read the seal key):

- **R1** roll the chain back to its genuine genesis (within the bootstrap's 24 h window);
- **R2** cut the regressing run's `prepare`/`commit` entries out of the honest chain, re-chain and re-MAC it, rewrite
  the head and the witness (any time, no owner record needed);
- **R3** wipe, write a back-dated genesis carrying an expired genuine bootstrap, then one self-made archive (the
  NO_HISTORY currency rule is bypassed by the history this creates).

The sentences above "A wipe followed by reuse of an old genuine bootstrap therefore never opens the gate" and the
fix-wave-1 test docstring "OLDER COPY refused at the gate" were wrong for R3; the residual was wider than declared
(R2). A MAC key held by the same OS user cannot close this class: the anchor must be something that user cannot write.

## Change (code, branch cp23-gb)

**Owner-signed archive chain-head checkpoint** (`asmh.evals.replay_gate`, format `asmh-archive-chain-checkpoint/1`):

- The runner prints the request with `python tools/replay_checks.py --checkpoint-request [ARCHIVE_ROOT]`
  (`run_archive.checkpoint_request`). The request carries:
  - `runner`: `runner_binding()`, recomputed;
  - `root`: the archive root's digest, and `root_name`;
  - `key_id`: the seal key id;
  - `genesis`: the hash of the chain's genesis entry;
  - `head`: `{seq, hash}` of the current VALID inventory;
  - `extends`: whether the chain extends the latest verified earlier checkpoint, shown to the owner.
- The owner signs it with `tools/reviewer_cli.py archive-checkpoint --request FILE --generation N [--max-tail K]
  --reason --ref --credential-file --out`. It is OWNER_APPROVER only and needs the typed confirmation phrase. The
  record adds:
  - `generation` (an integer of at least 1);
  - `max_tail` (0..64, default 0);
  - a validity window of at most 7 days;
  - a random `nonce`;
  - the reviewer.
- The owner adds the record to the `checkpoints` list of `governance/archive-chain-checkpoints.json`
  (`asmh-archive-chain-checkpoints/1`) on the protected ref `governance/phase1-controls`.
- The paid workflows fetch that file to `$RUNNER_TEMP` as `$ASMH_ARCHIVE_CHECKPOINTS`, the same trust path as the
  reviewer register. `replay_gate.governance_checkpoints` refuses a path inside the dispatched checkout.

**Gate.** `replay()` reports `inventory.checkpoint` (`replay_gate.archive_checkpoint_status`), and `record_gate_pass`
refuses unless it is ok. The status is ok only when all of these hold:

1. At least one checkpoint names THIS runner and root. Both are recomputed: a checkpoint of another runner or root
   never applies.
2. Every checkpoint of this runner and root verifies against the governance register: the role, the phrase and the
   signature. A forged or altered one in the list fails closed.
3. The anchor is the latest generation. Every generation of this runner and root is unique. An older checkpoint is
   never used as the anchor while a newer exists.
4. The anchor is inside its signed window now.
5. The current VALID chain has the signed key id and genesis hash, and holds the signed head hash at the signed
   position. The hash chain makes that the whole signed prefix: nothing before the head was cut, rolled back or
   rebuilt.
6. The chain grew at most `max_tail` entries past the head.
7. (cp23 pass 3, P3-ER-01) The current chain extends EVERY checkpoint of this runner and root since the owner's latest
   signed re-root, or all of them when there is none. For each one: the same key id and genesis, and its signed head
   hash at its signed position. Before this, only the latest checkpoint was compared. So a rebuilt chain that the
   owner was induced to sign as a new generation replaced the whole history. A re-root is an explicit
   `"reroot": true` inside the owner-signed body (`reviewer_cli.py archive-checkpoint --reroot`).

The gate pass record carries the checkpoint `{id, generation, head, tail}`, and `require_gate_pass` refuses a record
without one.

**Owner workflow.**

- After a passing replay of a dispatched job, the owner signs the printed head before the next paid dispatch.
- With `max_tail = 0`, which is recommended before paid, the owner signs after every run that archives.
- A larger `max_tail` lets the chain grow K entries before the owner signs again. That is a stated residual (below).
- A new runner, a first bootstrap, a rekey or a root migration produces a new chain or head, so the owner signs a new
  checkpoint. Until then the gate fails closed.

## Residuals (open, stated)

1. **Entries after the signed head** (at most `max_tail`) are protected only by the runner key. A runner-user process
   can cut them, which is R2 restricted to the tail. With `max_tail = 0` there is no tail at gate time.
2. **Gate-pass file and in-job TOCTOU.** The gate-pass file is MAC-only. A runner-user process can write one directly,
   skipping the replay. It now has to name a checkpoint id, but `require_gate_pass` does not re-run the replay. A
   same-user process can also alter the `$RUNNER_TEMP` copies of the register and checkpoint list between steps.
   Both are the F-EVALS-05 account-separation class: the owner's runner set-up (its own OS user or host) remains the
   control and is not verifiable in code.
3. **The owner signs what the runner prints.** The owner must sign only a head that a passing replay of a dispatched
   job printed. CLOSED for the extension (cp23 pass 3, P3-ER-01):
   - The request now carries the chain, from genesis to head.
   - `reviewer_cli.py archive-checkpoint` requires the owner's own `--checkpoints` list and `--register`. It
     recomputes the hash chain, which must be the binding's own genesis and head, and checks the extension itself
     (`replay_gate.checkpoint_extension`).
   - It refuses any head that does not extend, and any generation other than the next one. It never reads or shows
     the request's runner-written `extends`.
   - The gate repeats the check (rule 7) as defence in depth.

   Still open: whether the head is a head that a PASSING replay printed is the owner's reading of the job log.
4. **`retired-keys.json`** (MAC-only FOREIGN_KEY to UNCONFIRMED) is unchanged. Its archives are, however, now inside
   the anchored chain prefix: retire and rekey entries before the head cannot be removed or re-written.

## Contract delta (minimal)

There is no K-contract or schema change. The new public names are:

- `replay_gate`:
  - `CHECKPOINT_FORMAT`, `CHECKPOINTS_FORMAT`, `CHECKPOINTS_ENV`, `CHECKPOINTS_GOVERNANCE_PATH`,
    `CHECKPOINT_MAX_TAIL`, `CHECKPOINT_MAX_VALID_S`, `CHECKPOINT_SIGNER_ROLES`
  - `archive_checkpoint_status`, `checkpoint_body`, `checkpoint_id`, `checkpoint_phrase`,
    `checkpoint_signature_problems`, `checkpoint_summary`, `governance_checkpoints`, `sign_checkpoint`
- `run_archive`:
  - `checkpoint_request`
  - `replay(..., checkpoints="env")`
  - the replay field `inventory.checkpoint`
  - `LEGACY_UNROUTABLE` (P2-EVALS-03)
- The gate-pass record field `checkpoint`.
- CLI: `replay_checks.py --checkpoint-request` and `reviewer_cli.py archive-checkpoint`.
- cp23 pass 3 (P3-ER-01) adds:
  - the optional signed body field `reroot` (only `true`; absent otherwise, so the format stays
    `asmh-archive-chain-checkpoint/1`);
  - the request field `chain`;
  - `replay_gate.checkpoint_extension`, `checkpoint_epoch` and `request_chain_problems`;
  - `reviewer_cli.py archive-checkpoint --checkpoints --register [--reroot]` (the first two are required);
  - `replay_checks.py --checkpoint-request --out FILE`.
- Governance file (new, on `governance/phase1-controls`): `governance/archive-chain-checkpoints.json`.

## Governance / workflow side (protected; in `cp23-all-workflows-v2.patch`)

The patch makes these changes:

- `governance/archive-chain-checkpoints.json`, with an empty list, so the paid gate fails closed.
- In each of the four paid workflows:
  - a step that fetches the checkpoint list from `governance/phase1-controls` to
    `$RUNNER_TEMP/archive-chain-checkpoints.json`;
  - `ASMH_ARCHIVE_CHECKPOINTS` on every replay step;
  - the replay itself runs with `-B` and a fresh `PYTHONPYCACHEPREFIX`.

Owner steps:

1. Apply the patch.
2. Commit `governance/archive-chain-checkpoints.json` to `governance/phase1-controls`.
3. Dispatch a replay, run `--checkpoint-request` on the runner, sign the request, and add the record to the list.

cp23 pass 3 (Info 2, Info 4): `cp23/cp23-workflows-B-flag.patch` applies to `f9c4059`, and it is NOT committed on the
branch. It makes these changes:

- It adds `-B` to every `python -I` / `python3 -I` start in the workflows. `-I` implies `-E`, so the job-wide
  `PYTHONDONTWRITEBYTECODE` was ignored, and a missing stdlib `.pyc` could be written into the pinned interpreter.
- After each paid replay gate step, it adds a step that runs only when that gate failed. The step writes and prints
  `replay_checks.py --checkpoint-request --out` and uploads it for the owner when the gate's own diagnosis names
  `NO_CHECKPOINT`, `CHECKPOINT_STALE` or `CHECKPOINT_EXPIRED`.
- It adds the static test `tests/dev/test_cp23_workflows_fix3.py`.

The owner steps are listed in `candidates/integration/cp23-functional-sdlc-trial-plan.md` section 4, item 3.
