# Implementation progress (durable record for the next session)

Trust the repository, not this summary: re-run `tools/verify_baseline.py`, `implementation/check_inventory.py` and
the test suite before relying on anything below (implementation/prompts/05-resume.md).

* Baseline: 1.0.0-draft.6, tag `baseline/1.0.0-draft.6` (commit 74a12fa). Verified 2026-12-11.
* Inventory reconciliation: `governance/inventory-reconciliation.json` (exact match on all counts; no mismatches).
* Environment: `governance/environment.md`. Plan: `governance/plans/phase0-plan.md`. CRs: `governance/change-requests/`.
* Phase: 0. No story is ACCEPTED. No phase gate has run. Phase 1 is not authorised.

| Batch | Stories | State | Handoff |
|---|---|---|---|
| 1 | S0.1.1, S0.1.2, S0.1.3, S0.1.5 | CANDIDATE_READY (awaiting independent review; review at phase0/batch-02 head, see addendum) | governance/handoffs/batch-01.md |
| 2a | S0.4.1, S0.4.2 | CANDIDATE_READY (CI run 48714671533 green, 157/157 NTs) | governance/handoffs/batch-02a.md |
| 2b | S0.2.1, S0.2.2 | CANDIDATE_READY (CR-0002, CR-0003 approved; CI run 48719126296 green) | governance/handoffs/batch-02b.md |
| 3 | S0.3.4, S0.3.6, S0.3.9 | CANDIDATE_READY (CI run 48722798433 green) | governance/handoffs/batch-03.md |
| review-01 | corrections IR01-IR08 to batches 1-3 | merged to `main` (PR 2, `eaa211e`); stories stay CANDIDATE_READY | governance/handoffs/review-01-fixes.md |
| 4 | S0.3.1, S0.3.2, S0.3.3, S0.3.8 | CANDIDATE_READY (merged, PR 4; CI run 48765516781) | governance/handoffs/batch-04.md |
| 7a | S0.5.1, S0.5.4 | CANDIDATE_READY (PR from phase0/batch-07) | governance/handoffs/batch-07a.md |
| 7b | S0.5.3 | CANDIDATE_READY (same PR); TLC 13/13 faults found, R31 reproduced | governance/handoffs/batch-07b.md |
| 7c | S0.1.4, S0.5.2 | CANDIDATE_READY (same PR); both need owner review before acceptance / before any run | governance/handoffs/batch-07c.md |
| 5-7 | see plan | NOT_STARTED; 5 and 6 BLOCKED (KVM host; model key and budget) | - |

Independent re-review of batches 1-3 at `main` `eaa211e` (relayed by the owner 2026-12-11 10:34 UTC; the reviewer's
record is theirs, not reproduced here): 8.8/10. IR02-IR06 and IR08 corrected within current scope; IR01 partial
(CR-0004 non-boolean floors must be resolved before real benchmark execution); IR07 partial (reviewer identity and
credential separation open). Carried obligations: hard pre-execution budget enforcement (C02.5, phase 1) and trusted
production evidence resolution. No story accepted; phase 0 is not accepted until all applicable acceptance
obligations are independently satisfied.

Open owner decisions: KVM host, model spend limit, independent reviewer identity, CR-0004 (must be resolved before real
benchmark execution). CR-0001 APPROVED and CR-0003 Erratum 1 CONFIRMED (owner, 2026-12-11 10:35 UTC). Repository: pmgarg/asmh, branch protection on.
