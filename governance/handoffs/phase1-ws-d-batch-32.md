# Phase 1 workstream D, batch 32: review E06, exact criterion coverage boundaries

Branch `phase1/ws-d-batch-32` on cp17. Frozen ref `phase1/ws-d-cp18`. S1.18.1 stays IMPLEMENTED until CI of the commit.

## Finding E06 (review lines 609-630)

- Normative: CR-0012 amendment 3 item 3 and the owner decision of 2026-12-13 12:00 UTC (exact bidirectional match after
  NFC + whitespace collapse + trim, no case folding, else human QA).
- Root cause: `criteria_coverage` (asmh/verify/manifest.py) checked that each trial criterion matched exactly one
  reference text, and that each reference id was used, through a set. Two trial criteria with one text could map to
  one reference. Whitespace collapse also ran inside code, quoted, JSON and table spans.

## Fix (asmh/verify/manifest.py)

- `criteria_coverage` is one-to-one. A pair matches only when the normalised text occurs exactly once among the trial's
  mandatory criteria AND exactly once among the reference criteria. A repeated text on either side leaves every
  criterion with that text unmatched, so the registration goes to a human QA.
- Written rule for whitespace (`STRUCTURED_MARKS`, `structured_criterion`): a criterion part containing a backtick, a
  double quote (straight or typographic), `{`, `}`, `[`, `]`, `|`, a tab or a line break is whitespace-meaningful.
  Such criteria are never matched automatically, on either side, even when the texts are identical. They go to a
  human QA. Apostrophes are ordinary text.
- Item 3 (reference only from the signed body): `RuntimeManifestRegistry.register_preattested` passes
  `preattested["body"]["criteria"]` to `criteria_coverage` only after `preattestation_problems` has verified the
  signature over that exact body (the `body = preattested["body"]` / `criteria_coverage(...)` lines in
  register_preattested). The caller supplies no reference text.

## Tests (`tests/dev/test_criteria_coverage.py`, 11)

- One-to-one positive match with whitespace and NFC normalisation; duplicate trial texts; duplicate reference texts;
  six whitespace-meaningful criteria (code span, quoted string, table, JSON, line breaks, typographic quotes), each
  refused even when identical; apostrophes are not structured; end to end, signed registration with duplicate trial
  texts is refused to a human QA.
