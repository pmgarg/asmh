# Phase 1 workstream D, batch 41: protected-input inventory read for C (checkpoint 15 obligation)

Branch `phase1/ws-d-batch-41` on cp23 (2973bda). Frozen ref `phase1/ws-d-cp23b`. S1.9.2 goes back to IMPLEMENTED until
the exact-commit CI is recorded.

- Normative: checkpoint 15 "bind the protected-input inventory to the actual evaluation project's protected
  materials"; FR-VR-04 (every protected access has a purpose and is logged); K3 section 8 tier 2 visibility.
- Ask (C, 2026-12-14): the context leak scan reads the current suite through `manifest` and cannot see tests made
  STALE by a newer requirement version.
- Change: `ProtectedTestStore.inventory(principal, *, purpose)` (asmh/verify/protected_store.py) lists EVERY protected
  test, current and stale: handle, criterion, mode, interface, requirement {id, version}, obligation_id, file_digest,
  status (STALE when stale), stale, critical_reviewed. Controller and reviewers only, purpose required, every call
  logged. `manifest` is unchanged (the current suite only, K5 ProtectedSuiteManifest). The persistent store wraps the
  new read in its transaction and durable access log like every public call.
- Tests (`tests/dev/test_protected_inventory.py`, 9): stale and current tests listed with body digests that match
  `read_body`; manifest stays current-only; agents, other services and a non-reviewer human refused and logged; empty
  purpose refused; persistent store returns the same inventory after reload.
