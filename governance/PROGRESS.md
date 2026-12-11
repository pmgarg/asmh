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
| 4-7 | see plan | NOT_STARTED; 5 and 6 BLOCKED (KVM host; model key and budget) | - |

Open owner decisions: repository location, KVM host, model key + spend limit, independent reviewer identity, CR-0001.
