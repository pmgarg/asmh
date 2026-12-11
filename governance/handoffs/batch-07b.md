# Candidate handoff - Phase 0 batch 7b (S0.5.3 CANDIDATE_READY; nothing accepted)

* Baseline 1.0.0-draft.6 unchanged. Branch `phase0/batch-07`. CI job `formal` (TLC + kernel replay); local results in
  `candidates/batch-07b/`. Story S0.5.3 (FR-VR-30). Risk R05: partly addressed (below), stays OPEN.

## What was built
* Five TLA+ models in `asmh/verify/formal/`, written from the SRS, not from kernel code (test checks they do not
  reference it). Each separates decision from effect and includes concurrency or interruption:
  | Model | Covers | Concurrency / interruption | Invariant (ghost state, not the guard) | Injected faults |
  |---|---|---|---|---|
  | Lease | lease and fencing | in-flight requests applied later; revoke, re-grant, expiry races | no effect under a token whose authority already ended (`lapsed` kept by environment actions); tokens never go back | check_at_send, no_expiry, renew_after_expiry |
  | Approval | approval binding, separation of duties | author edits while approvals are granted; decide then execute | shipped content was approved, as shipped, by a non-author | id_binding, self_approval, no_recheck |
  | Merge | merge authorisation | target moves; controller crashes between authorise and execute | every merged (head, candidate) tree was verified | branch_only, no_recheck |
  | Intent | side-effect intents | crash before/after the external call | at most once; no effect without a persisted intent | blind_retry, no_persist |
  | Release | release promotion and rollback | incidents flag releases at any time; decide then execute; rollback | a release starts serving only if verified and not flagged at that moment | no_recheck, unverified, rollback_unchecked |
* `tools/run_formal.py` runs TLC v1.8.0 (jar pinned by SHA-256): all five correct models hold; **all 13 injected faults
  are found** (invariant violation with trace). The baseline's own Fencing and Intent models (never run with TLC in
  the design phase, R05) also hold under TLC.
* `tools/formal_conformance.py` re-runs, from the frozen reference kernel, the regression cases mapped to each fault
  (`asmh/verify/formal/conformance.json`) and requires each to REJECT the fault.

## Result
| Fault | Kernel cases | Result |
|---|---|---|
| 12 of 13 faults | 2-4 cases each (AU7, RV7, RV8, RV10, RV14, RV15, RV28, FA-J03, CX, RX3, RX5) | all REJECT |
| Release/rollback_unchecked | RV28-RB-a REJECTS; **RV30-RB-a ACCEPTS** | known open bypass R31 (round 30): rollback restores a release whose production-health incident was just resolved. Reported as OPEN; the script fails if it silently changes |

## Builder interpretations and limits
1. The fault-to-case map is hand-written (the kernel has no API to replay a TLC trace); each mapped case was read and
   is re-executed on every CI run, not read from a stored report.
2. The models are bounded (2 workers, 3 tokens, 3 versions, 2 candidates, 2 releases); this is bounded model
   checking, not a proof.
3. R05 remaining items: runtime fault injection (phase 1); cross-project isolation has no executable counterpart
   yet. Two former model-only gaps now have production-level tests: non-waivable exceptions
   (`test_standards_controls.py::test_every_non_waivable_row_refuses_a_perfect_waiver`) and the mandatory floor
   under configuration change (`test_config_and_capabilities.py::test_complete_config_rejects_missing_control`,
   `test_mandatory_loosening_refused`).
4. The Release model's rollback fault reproduces R31; fixing it is phase 1+ work, not in scope here.
