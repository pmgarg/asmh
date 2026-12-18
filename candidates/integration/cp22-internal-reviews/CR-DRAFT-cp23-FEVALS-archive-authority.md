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
