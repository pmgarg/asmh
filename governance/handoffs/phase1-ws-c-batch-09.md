# Phase 1 workstream C, batch 9: owner mid-phase review fixes (review of main 8586a21)

Branch `phase1/ws-c-flow`, which has main 8586a21 merged in. Stories S1.8.3, S1.17.8, S1.7.2 and S1.7.5 are
IMPLEMENTED until this branch's CI run is recorded. Nothing is self-accepted.

## B05: S1.8.3 loop detection is persisted

* `asmh.context.RunLoopMonitor(engine)` is the control plane's own detector on the B2 permission path. Every tool call
  of a run passes through it, so the runtime cannot hide a loop.
  * The 3rd identical call writes a durable `record:loop_warning`: one hash-chained event and a projection naming
    the run, task, fingerprint and count.
  * The 4th call fires K2 T07 (suspend.requested, reason LOOP_DETECTED) under the task's current lease token. That
    couples R05, and T07's own effects release the lease and open the escalation.
* `asmh.adapters.LoopCheckedDecider(inner, monitor)` wraps the policy decider. It denies a suspended run's calls
  with LOOP_DETECTED.
* The Pi runtime's local detector still warns its model. On its 4th call it now still sends the permission
  request, so the control plane persists the suspension, and then stops the run.
* Evidence: `tests/dev/test_runflow.py::test_loop_warns_durably_on_the_third_call_and_suspends_the_task_through_t07_on_the_fourth`
  runs on the composed ControlPlane (integration head 5d4e85a), through the real B2 endpoint, with a real process
  runtime. T07's `checkpoint_current` is A's real guard: the monitor's `checkpoint(run_id)` port writes the run
  checkpoint (A's CheckpointStore) first. No stand-in is used on this path, so S1.8.3 is INTEGRATED.

## B12: S1.17.8 warm start from real signed evidence

* `start_increment(baseline, evidence_store=, current=, repo=, workspace=)` replaces the callback form. Each
  baseline evidence id is read from B's append-only EvidenceStore, which re-verifies the DSSE signature against the
  trust policy on every read. The record must:
  * belong to the project;
  * bind exactly the baseline commit;
  * be CURRENT against `CurrentVersions` (not STALE and not REVOKED);
  * be a PASS.
* The baseline commit is then checked out into a fresh detached git worktree. HEAD must equal the commit and the tree
  must be clean. The conversation is always empty.
* Evidence: three tests in `tests/dev/test_context_manager.py`, using synthetic signer keys (the same fixture as B's
  evidence tests) and a real git repository. They cover the positive case, and refusal on revoked, stale,
  foreign-project, wrong-commit or unknown evidence, on an evidence-free baseline, and on a reused workspace. In
  each refused case nothing is checked out.
* Gap: the scheduler does not call `start_increment` for a new increment yet (A's lane).

## A08: exports for the composition root

`asmh.adapters.api` now exports RuntimeGuards, RuntimeCatalogue, RunLauncher, EngineRunDirectory, EngineRunSink,
RequestBuilder, LoopCheckedDecider, ProposalPipeline, RejectAllProposals, Selection and ACK_RECORD.
`asmh.context.api` exports RunLoopMonitor, checkout_baseline and verify_baseline_evidence.

## B13: evidence scope for every C story (plan rule 8)

Each C story now carries the following fields:

* `evidence_scope`:
  * INTEGRATED only when a test on the composed ControlPlane exercises the criterion and nothing is pending. This
    applies to S1.6.1, S1.7.2, S1.7.5 and S1.8.3.
  * COMPONENT otherwise.
* `integrated_tests`: the composed tests.
* `integration_pending`: what is still not shown, for S1.6.2, S1.6.3, S1.7.3, S1.14.2 and S1.17.8.
* `evidence_levels`: the acceptance tests sorted by level:
  * component;
  * engine (persisted K2 on the real engine and store);
  * runtime (a real process or container);
  * evidence (signed, through B's store);
  * composed.

S1.7.2 and S1.7.5 now name A's composed flow tests. Those tests show the builds blocked until SPEC approval and
REQUIREMENTS reached only after the DISCOVERY approval, on the real approval chain:

* `test_request_to_leased_build_task`
* `test_expired_spec_approval_blocks_approval_and_the_build`
* `test_approval_bound_to_old_content_does_not_approve_the_new_content`

Both stories therefore move from IN_PROGRESS to IMPLEMENTED.
