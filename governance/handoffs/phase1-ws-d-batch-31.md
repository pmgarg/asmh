# Phase 1 workstream D, batch 31 (frozen ref phase1/ws-d-cp17): merge binding carries `unreconciled_intents`

Branch `phase1/ws-d-batch-31`, one commit (c9cf318) on cp16. Composed into checkpoint 13 (PR 48).

## Finding

- Review P01 (B: `merge.rego` read a missing `unreconciled_intents` as 0 and allowed). B's fix (phase1/ws-b-cp25) makes
  `git.merge` ALLOW only when `action.params.unreconciled_intents` is an explicit non-negative integer. B's I01
  `policy_allow_current` builds the action from the MERGE intent's params, which are D's merge binding.
- Root cause: the integration controller's merge binding never carried the count, so after B's fix every MERGE intent
  failed I01 (I08 abort) and the composed loop stalled in IMPLEMENTATION. D also did not refuse to authorise while
  another intent on the target was unsettled.

## Fix (asmh/sched/integration/controller.py)

- `:99` `OPEN_INTENT_STATES` = INTENDED, EXECUTING, UNKNOWN, MISMATCH (not CONFIRMED, RECONCILED, ABORTED).
- `:279` `IntegrationController.unreconciled_intents(target, mr_id)`: from committed state, this project's
  `side_effect_intent` rows on `target` in an open state. The intent of this merge request itself
  (origin `merge-request:<mr_id>`) is excluded, because it is INTENDED between authorisation and its I01 claim. Without
  an engine the count is -1 (unknown).
- `:267-276` `merge_decision` binds `unreconciled_intents` and refuses while it is not 0 ("not reconciled"). The I01
  `recheck` compares it like every other binding key, so a change between authorisation and I01 refuses.

## Tests

- `tests/dev/test_merge_path_integrated.py::test_the_exact_merge_tree_is_verified_merged_under_i01_and_reconciled_on_current_signed_evidence`
  asserts the bound value is 0 and the merge succeeds under B's policy engine (I01).
- `tests/dev/test_merge_path_integrated.py::test_the_binding_carries_unreconciled_intents_and_an_open_intent_on_the_target_refuses`
  (line 200): another open MERGE intent on `main` -> REFUSED "not reconciled", branch unmoved.
- Composed locally with phase1/ws-b-cp25 (007a35c): merge path + controller + worker 41 passed. Checkpoint 13 CI on
  26e49cf (run 49147306234) green.
