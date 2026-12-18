# CR draft FEVALS-05: the replay gate does not block a bound positive refused only by a new check

Status: DRAFT for owner decision (checkpoint 22 full review, area evals, finding FEVALS-05, P3). Behaviour unchanged.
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
