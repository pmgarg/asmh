# Phase 1 workstream C, batch 16: all_runtimes_rejected (T21) on the runtime catalogue

Branch `phase1/ws-c-batch-16` (on `phase1/ws-c-flow` 9e46716 + the ledger records below). Story S1.6.1, for A's
S1.16.1 (every K2 guard predicate implemented). IMPLEMENTED until this batch's CI run is recorded.

* `RuntimeGuards.guards()` now also registers `all_runtimes_rejected` (T21, READY -> FAILED_TERMINAL). True only
  when every runtime name registered in the catalogue is in the task's `rejected_runtimes` (runtime names, as A's
  negotiation-failure effect in asmh/sched/task_effects.py writes them). False when a runtime remains, when the
  catalogue is empty (fail closed), when `rejected_runtimes` is not a list of names, or on another machine.
* C keeps `runtime_negotiable`, `run_result_valid`, `proposals_settled` and now `all_runtimes_rejected`.
  `new_version_approved` (Q04) is A's in asmh/sched; C does not register it in REQUIREMENT_GUARDS.
* Tests (`tests/dev/test_runflow.py`): predicate truth table incl. empty catalogue; composed on A's ControlPlane (C's
  registration, no stand-in): a READY task whose runtime fails local negotiation is still refused T21 because no
  runtime was rejected for it by negotiation.

Also recorded here: S1.14.2 CANDIDATE_READY at 70f24c0 (CI 49081602179); real-model Pi smoke run 3
(49085437127, USD 0.001006) as S1.6.2 execution evidence (see batch 15).
