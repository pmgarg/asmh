# CR draft FEVALS-05: the replay gate does not block a bound positive refused only by a new check

Status: APPROVED with safeguards (owner decision 2026-12-18 10:24 UTC: Option A with additional safeguards); implemented
on branch cp22d-rg (see "Implementation"). Owner step outstanding: register an OWNER_APPROVER key on the governance ref
and apply the workflow patch. Story not marked ACCEPTED or CANDIDATE_READY.
Author: builder (cp22 fix worker, evals). Date: 2026-12-18.

## Problem

The owner's instruction of 2026-12-17 behind `tools/replay_checks.py` says the current checks must be tested on real
agent output before credit is spent. RM-49 is the reason: run 44 lost USD 3.29 because analysis checks refused valid
tests. The finding register (CP19-04) says the gate "stops on a REGRESSION (... run 44's class)".

`asmh/evals/run_archive.py` (replay classification, around line 1781) puts a refused test in a class:

- **STRENGTHENED**: every check that refuses it now was absent from the archived analysis. Non-blocking.
- **REGRESSION**: a check the archived analysis had, and that accepted the test then, refuses it now. Blocking.

Neither class looks at `evidence_authority`. So a **bound positive** (PASS authority: signed, current evidence bound
to D's record that this exact test passed on the verified candidate) is STRENGTHENED, not blocking, whenever the check
refusing it is new. `tests/dev/test_cp20_replay_authority.py::test_strengthening_and_correct_rejection_stay_distinct_from_regression`
and `tests/dev/test_run_archive_replay.py` (step 3) assert exactly this behaviour.

Run 44's refusals came from new CR-0024 analysis checks. The gate as built would have listed them as STRENGTHENED and
let the paid run go ahead. The gate does stop a regression in an existing check. It does not stop the RM-49 class
when the refusing check is new, and every new check is exactly where that risk is.

This is a designed classification (CP19-04 correction: "only REGRESSION and incomplete archives fail the gate"), with
tests that pin it. Changing it is an owner decision, not a fix.

## Options

**A. Block on a new check that refuses a bound positive.**
- Add a class NEW_CHECK_REFUSES_BOUND_POSITIVE, in BLOCKING. It applies when `bound_positive` is true and every
  refusing check is absent from the archive.
- STRENGTHENED stays for cases without PASS authority (UNCONFIRMED or unbound). Those stay listed and non-blocking.
- A real strengthening, where the new check is right and the test is defective although it passed, is released only by
  an owner entry in `evals/replay/invalidated.json` with `defective_test: true`. That entry turns the case into
  CORRECT_REJECTION, as today.
- Two existing test assertions change from STRENGTHENED to the new class.
- Cost: every new check that refuses any archived bound positive needs an owner entry before the next paid run.

**B. Acknowledge, do not block.**
- Keep STRENGTHENED.
- The paid workflows (real-model-trial, qualify-slice, pi-smoke) refuse to start while the replay report has a
  STRENGTHENED bound positive, unless the dispatch passes an input listing the acknowledged test digests.
- Needs a protected workflow change and a replay_checks flag.
- Weaker than A: the acknowledgement lives in the dispatch inputs, not in a reviewed record.

**C. Keep as is, and document.**
- Restate the register and the tool's text: the gate blocks regressions of existing checks only, and new checks are
  validated by other means (CR-0024 qualification on archived runs).
- Leaves RM-49's class open for new checks.

## Recommendation

Option A.
- It matches the owner's 2026-12-17 instruction: no credit spent while a current check refuses a test that is bound
  PASS evidence.
- The release path already exists, is reviewed and leaves an audit trail: the invalidation list with `defective_test`.
- The change is local: one class in `run_archive.py`, `BLOCKING`, the summary text in `tools/replay_checks.py`, and
  the two pinned assertions.

Until the owner decides, behaviour is unchanged.
- STRENGTHENED bound positives are listed in the replay report (`refusals`, the private report) but do not fail the
  gate.
- Residual risk: a new check that wrongly refuses valid tests can still cost one paid run before anyone notices.

## Owner decision needed

Choose A, B or C. If A: confirm that `invalidated.json` entries with `defective_test: true` are the only release, and
that the owner, not a builder, adds them. The same N2-06 caveat applies: the list is read from the dispatched checkout,
so the release itself should come from the protected ref.

## Decision record (owner 2026-12-18)

Owner decision, verbatim (2026-12-18 10:24 UTC):

> "Approve Option A with additional safeguards. A new check rejecting previously verified, cryptographically bound PASS
> evidence must block paid execution. Implement NEW_CHECK_REFUSES_BOUND_POSITIVE as a blocking classification.
> Additionally: Apply the gate to every paid workflow and continuation path. Only allow invalidation through an
> authenticated owner decision under trusted governance. Bind invalidation to the exact test digest, evidence, reason
> and relevant check. Do not allow the builder to invalidate tests to bypass failures. If the test is valid and the new
> check is incorrect, fix the check instead. Preserve the distinction between verified historical evidence and
> unconfirmed legacy evidence. Prove the gate with zero-cost positive and negative regression tests. No additional
> model credit shall be spent to discover a failure that could have been detected through replay."

Consequences recorded:

- The open question of Option A ("`invalidated.json` entries with `defective_test: true` are the only release") is
  answered more strictly: a plain JSON entry releases NOTHING. The only release is an owner-signed record (below).
- Contract delta (minimal, no K-contract or frozen-baseline change):
  - `asmh.evals.run_archive.BLOCKING = ("REGRESSION", "NEW_CHECK_REFUSES_BOUND_POSITIVE")`.
  - Replay case fields added: `verified_positive` (PASS authority before any invalidation), `gate_bound_positive`
    (verified and not released by an authenticated owner decision: the blocking classes need it), `invalidations`
    {`released`, `refused` (with the reason)}. `public_summary` also prints `gate_bound_positive`.
  - `replay(root, *, invalidations, recover_interrupted, trust=None)` and `replay_archive(a, invalidations, trust)`.
  - New record `asmh-replay-invalidation/2`: `{"body": {format, run, handle, obligation, criterion, test_digest,
    candidate, attempt, evidence_ids, checks, defective_test, reason, ref, reviewer{identity, role, key_id},
    decided_at}, "confirmation": {"phrase", "method"}, "signature"}`, an entry of `evals/replay/invalidated.json`
    (`asmh-replay-invalidations/1` list, unchanged).
  - New record `asmh-replay-gate-pass/1` (`replay-gate-pass.json` beside the runner's archive seal key):
    `{format, commit, github_run, at, archives, tests, bound_positives, vacuous, blocking: 0, key_id, mac}`.

## Implementation

- Classification (`asmh/evals/run_archive.py`, `replay_archive`): a refusal by checks that are ALL absent from the
  archived analysis is `NEW_CHECK_REFUSES_BOUND_POSITIVE` (blocking) when the case is verified PASS evidence
  (`gate_bound_positive`), and `STRENGTHENED` (listed, non-blocking) for UNCONFIRMED / unbound legacy evidence.
  REGRESSION is unchanged except that it also uses `gate_bound_positive`.
- Invalidation (`asmh/evals/replay_gate.py`): a case's block is released only by a record signed with an ACTIVE
  OWNER_APPROVER key of the reviewer register READ FROM THE PROTECTED GOVERNANCE REF (`$ASMH_REVIEWER_REGISTER`, via
  `trial_resume.governance_register`, which refuses a path inside the dispatched checkout: the trust path the trial
  reconciliation and source review already use), after the owner typed the confirmation phrase, bound to the run,
  handle, obligation, criterion, test digest, candidate, attempt and evidence ids of the case, the reason, a reference
  and the check names; it releases only when every check refusing now is named. `defective_test: true` gives
  CORRECT_REJECTION; otherwise the evidence is invalidated (listed, not blocking). Refused (the block holds, the
  reason is listed): an unsigned entry, another role (a builder or development key), a key not on the governance
  register (e.g. only in the checkout's register), a revoked key, an HMAC owner key the runner cannot verify, an
  edited record, a record for another test digest, evidence or check, and any record while no governance register is
  given. A record for another run or test does not name the case at all. Unsigned entries still keep evidence out of
  the bound-positive count (CR-0022: never count a vacuous result), so they can only make the gate stricter.
- The owner signs with `tools/reviewer_cli.py replay-invalidation` (from the private replay report on the runner) and
  adds the written entry to `evals/replay/invalidated.json`. If the test is valid and the check is wrong, the check is
  fixed instead; the CLI says so.
- `tools/replay_checks.py`: fails on the new class (prints each case with run, handle, obligation and check names
  only), lists STRENGTHENED and the applied/refused invalidations, reads the governance register from
  `$ASMH_REVIEWER_REGISTER` (says "fail closed" when absent or without an ACTIVE OWNER_APPROVER key), and on PASS
  records the gate pass (MACed with the runner's seal key, bound to the checkout commit, `GITHUB_RUN_ID` and the time);
  every run first removes any earlier pass.
- Paid entry points (each refuses without a fresh passing record of the same commit and Actions run, at most 6 h old,
  before anything paid is composed or the key is read): `tests/dev/kvm_real_model_trial.py::_drive` (the first
  generation and every `<base>-resume-<N>` continuation enter here, before `trial_resume.begin/resume`),
  `tools/pi_smoke.py`, `tools/qualify_slice.py` (no model calls, gated as a paid-runner workflow),
  `tools/bench_env.py trial` and `tools/pipeline_baseline.py calibrate|run` (`bench_env.require_replay_gate`).
- Workflows (protected, not edited): patch `/mnt/project-files/sdlc-harness/impl/phase1-ws-a/cp22d/FEVALS-05-workflows.patch`
  passes `ASMH_REVIEWER_REGISTER` to the replay step of real-model-trial.yml and adds the governance register fetch and
  the replay step to pi-smoke.yml, qualify-slice.yml and the paid steps of kvm-bench-env.yml. Until it is applied,
  those workflows' paid steps refuse (fail closed) and real-model-trial cannot release a block with a signed record.
- Tests: `tests/dev/test_cp22d_replay_gate.py` (zero cost, synthetic keys in a test register only). Changed existing
  assertions: `tests/dev/test_cp20_replay_authority.py::test_strengthening_and_correct_rejection_stay_distinct_from_regression`,
  `::test_invalidated_evidence_is_excluded` and `tests/dev/test_run_archive_replay.py::test_replay_classifies_each_refusal_against_its_bound_case`
  (steps 2 and 3): STRENGTHENED of a bound positive becomes NEW_CHECK_REFUSES_BOUND_POSITIVE; plain entries no longer
  release; the release is shown with an owner-signed record. `tests/dev/test_cp22_cold_review_identity.py` (C1-02
  clean controls of `bench_env.py trial` and `pipeline_baseline.py calibrate|run`): the clean run now records a gate
  pass first (`_gate_pass`), since the replay gate is a new refusal after the identity check; the assertions are
  unchanged.

## Owner steps

1. Register an OWNER_APPROVER key (SSH-ED25519, so the runner verifies it from the register alone) in
   `governance/reviewers/register.json` on `governance/phase1-controls`. Today that register has NO OWNER_APPROVER
   key: no invalidation can be verified, so every NEW_CHECK_REFUSES_BOUND_POSITIVE and REGRESSION simply blocks (fail
   closed) until the check is fixed.
2. Apply the workflow patch (protected files).
3. The existing plain entries of `evals/replay/invalidated.json` (RM-43, runs 40/41/43) keep excluding their evidence
   from the bound-positive count but release nothing; re-sign them only if a block of those runs ever needs releasing.

## Checkpoint 23: CP22-04 (archive-root selection) and its FEVALS-05 paragraph

Independent review CP22-04 (P0 before paid): with root A holding a bound positive that regressed, a replay started from
another root B (selected, initialized, missing, renamed, moved) was VALID, ok and VACUOUS: `replay` only enumerated
`run-*` of the root it was given and only checked the presence of other roots' archives. Reproduced on the unfixed
code (replay(B) => ok True, vacuous True, 0 bound positives; replay_checks on a missing root => rc 0, gate pass).

Implemented under the owner's FEVALS-05 decision of 2026-12-18 ("Only allow invalidation through an authenticated owner
decision under trusted governance ... Apply the gate to every paid workflow and continuation path"), extended to the
archive-authority operations named by CP22-04 (migration, retire/revoke, first bootstrap). No K-contract or frozen
baseline change. Contract delta (minimal, evals-internal):

- `run_archive.replay(root, ...)` replays EVERY archive root the runner's inventory names (each root's archives, its
  own head and lost-archive checks), whatever root is given; new result fields `roots` (per root: root name, id digest,
  requested, inventory status, committed, archives, tests, bound_positives, blocking, missing, incomplete),
  `root_problems` (`ROOT_UNKNOWN`: a root the inventory never named blocks), `history` (`NO_HISTORY` | `HISTORY`), and
  `inventory.owner_authorized` / `authorization_problems` / `root_of_trust`; replay cases carry `root`.
- New record `asmh-run-archive-owner-op/1` (`asmh.evals.replay_gate`): `{"body": {format, op, binding{runner, root,
  root_name, inventory, witness, ...items}, reason, ref, reviewer{identity, role, key_id}, decided_at, expires_at},
  "confirmation": {"phrase", "method"}, "signature"}`; ops `first_bootstrap`, `adopt_inventory`, `record_inventory`,
  `retire_archive`, `retire_key`, `migrate_root`; signed with an ACTIVE OWNER_APPROVER key of the governance ref's
  register (same trust path as the invalidations); bound to the runner (digest of seal-key and witness locations and
  host), the root, the digests of the runner's inventory and witness bytes at the dry run (so it applies once) and the
  operation's items; valid at most 24 h. `tools/reviewer_cli.py archive-op` signs a dry run's REQUEST.
- `first_bootstrap`, `record_inventory`, `retire_archive`, `retire_key` take `authorization=`, `trust=` and refuse to
  write without a verified record; new `adopt_inventory`, `migrate_root`; inventory ops `adopt`, `retire_key`,
  `migrate_root`, `migrate`; each owner entry stores its signed record.
- `replay_gate.record_gate_pass` refuses unless the replayed inventory is owner-authorized (an owner-signed first
  bootstrap / adoption / baseline / key retirement in the chain and every later owner entry signed); the gate pass
  records `history` and per-root counts. Every paid entry point already requires a fresh gate pass (FEVALS-05).
- `tools/replay_checks.py`: `--authorization FILE` (required with `--yes` and `--first-bootstrap`), `--adopt-inventory`,
  `--migrate-root DEST`, REPLAY ROOT lines, ROOT_UNKNOWN, NO_HISTORY and authority-chain lines.

Owner steps added: (1) as before, register an OWNER_APPROVER key on governance/phase1-controls; (2) apply
`/mnt/project-files/sdlc-harness/impl/phase1-ws-a/cp23/CP22-04-workflows.patch` (real-model-trial.yml:
`first_bootstrap_authorization` input, `--authorization` on the first bootstrap, `ASMH_REVIEWER_REGISTER` on the replay
step; drop that env line if the FEVALS-05 patch already added it); (3) on the KVM runner, sign `--adopt-inventory`
(an inventory written before CP23) or `--first-bootstrap` (a new runner): until then the gate records no pass (fail
closed). CP19-04 and CP20-04 stay OPEN (independent re-review); no story is marked ACCEPTED or CANDIDATE_READY.

Changed existing tests (setup only unless stated): owner-signed `--authorization` added to every `--yes` /
`--first-bootstrap` step and an owner-signed adoption before every expected gate pass in test_cp21_replay_seal.py,
test_cp22_archive_inventory.py, test_cp22_cold_review_archive_approvals.py, test_cp22d_replay_gate.py,
test_run_archive_replay.py; test_cp22_cold_review_identity.py `_gate_pass` fixture records an owner-authorized pass.
Two assertions changed with the intended behaviour: replay_checks on a root the inventory never named (with
history, test_cp21_replay_seal.py `..._says_the_gate_is_vacuous`; after a first bootstrap of another root,
test_run_archive_replay.py `..._passes_with_no_archive_...`) was rc 0 (VACUOUS / NO_ARCHIVE), is now rc 1
ROOT_UNKNOWN: exactly the CP22-04 bypass. Two refusals now assert their specific reason ("not a new runner",
"already records", "not a committed archive") with a signed record, so they still test the intended refusal.
New tests: tests/dev/test_cp23_archive_roots.py.
