# Phase 1, workstream D, batch 25: P07 protected-suite readiness read (S1.9.2, for A's S1.16.1)

Status: builder handoff. Branch `phase1/ws-d-batch-25` on main 07a903a (checkpoint 9). No PR.

`ProtectedTestStore.obligation_readiness(principal, *, purpose, obligation_ids=None) -> {obligation_id: bool}`:
True when at least one admitted test of the obligation is `usable_for_pass` (current, ACCEPTED, critical ones
reviewed with a bound TEST_REVIEW). With `obligation_ids` every named obligation appears, False when it has no test.
No bodies, handles or criteria in the answer. Controller only; every call (allowed or refused) is in the hash-chained
access log; an empty purpose is refused.

The store is an in-memory per-project object (no persisted factory yet): A composes it through a
`protected_store_of(project_id)` port. D registers no architecture fitness checks (C10.8) with C13; A keeps
`arch_checks_registered` as its own record bound to the design record digest.

Tests: `tests/dev/test_protected_readiness.py` (readiness transitions through review and STALE; controller-only;
purpose required; log verifies).
