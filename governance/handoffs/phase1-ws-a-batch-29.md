# Workstream A batch 29: external-operation intents by their contracts (S1.16.2)

Branch phase1/ws-a-core, on batch 28b (f21757f). Requirement FR-CP-14. Contracts: K2 I01–I09 and
05-contracts/external-operations.yaml (G20). The yaml is now packaged as a byte copy at
asmh/core/contracts/external-operations.yaml, and test_k2_tables compares it with the baseline.

## What changed (asmh/core/intents.py)

* `operations()` / `operation(kind)`: the idempotency class, settle window and attempt limit for each intent kind.
* The executor records `executed_at` for every external call. The settle window starts there.
* Reconciler (`clock=`), by observation:
  * PRESENT: I04.
  * DIFFERENT: I06.
  * INDETERMINATE: I09.
  * ABSENT on a NATIVE or KEY_LOOKUP target: I05 only once absence is confirmed, meaning the settle window has
    elapsed and the last two observations after it are both ABSENT. Until then the intent stays UNKNOWN and
    `reconcile_pending()` observes it again.
  * ABSENT on a target with idempotency NONE (MESSAGE), or still unconfirmed after max_attempts + 1 settled
    observations: the receipt is recorded as INDETERMINATE (keeping the raw ABSENT) and the intent goes to I09
    (MISMATCH, escalation). It is never retried automatically.
* `intent_guards(clock=, approval_ok=, directory=, release_digest=)` gives every intent guard except B's policy and
  authorisation ones:
  * no_conflicting_intent: no other intent on the same target is EXECUTING or UNKNOWN (K2 text).
  * confirmed_absent: as above.
  * fencing_current: an intent from `release:<id>` requires the release to be in the state its kind needs, with an
    unchanged digest. Other intents pass.
  * mismatch_resolution_recorded (I07): the resolution records PRESENT or ABSENT with an observation reference. It
    must be made by a registered owner who is the authenticated actor, with a current ESCALATION approval.
  * `INTENT_GUARDS` stays as `intent_guards()` with the wall clock. With no approvals composed, I07 refuses.
* `intent_binds(view, intent_id)`: binds provider for approvals on an intent (fingerprint, state, receipts digest).
  A new observation makes an earlier grant stale.
* `resolve_mismatch(engine, intent_id, observed=, observation_ref=, by=)`: K4 human.resolve.

## Who must adapt

* D's integration controller tests are unchanged. They never relied on ABSENT -> ABORTED.
* Anyone driving a Reconciler in tests must advance its clock past the settle window and call
  `reconcile_pending()`, as test_crash_recovery and test_side_effects now do.

## Results

test_side_effects, test_k2_tables, test_crash_recovery, test_integration_controller, test_composed_crash_drill and
test_kernel_conformance all pass. The only failure in the first run was the crash rig before its clock was added;
it now passes.

## Next (checkpoint 10)

* ControlPlane composes `intent_guards` with B's approval_current, the Directory and the clock.
* `subject_binds["side_effect_intent"] = intent_binds`.
* Reconciler.reconcile_pending runs in the maintenance slot.
