# Checkpoint 26: owner ledger request (the builder did not edit the protected ledger)

Replaces the unapplied checkpoint 24 and 25 requests (`cp24-owner-ledger-request.md`, `cp25-owner-ledger-request.md`).
`governance/implementation-ledger.json` on `main` is protected: the builder proposes, the owner decides, row by row (do
not bulk-accept). Nothing here is ACCEPTED and `independent_review` is untouched.

What it does, story by story: every `integration_pending` item that a named test now exercises gets that test; items
that still wait on the owner, a CR, a later phase or KVM are added with what they wait on; stories move to
CANDIDATE_READY only where every item is exercised, and move DOWN to IN_PROGRESS where an owner or CR item is open
(S1.13.1, S1.13.4, S1.17.7). New in checkpoint 26 (owner CR decisions 2026-12-20 17:43 UTC): S1.5.4's NFR-PR-06 item is
exercised under CR-0025 with its phase 1 limitation stated; S1.4.3 gains the FR-POL-08 suspension item, exercised under
CR-0027; S1.3.1's FR-VR-09 item is exercised under CR-0026 and its start-baseline addendum (owner decision 2026-12-21). Candidate
commit `8eb05768f047675888dde5a56afcb447553126de`, CI https://github.com/pmgarg/asmh/actions/runs/50708274523. Checkpoint 24's per-item reasons: `cp24-ledger-reconciliation.md`.

CANDIDATE_READY is the builder's evidence class, not acceptance; the requirement checklist's DONE still needs a
reviewer-signed verdict.

| Story | Now (main) | Proposed | Items newly exercised | Items still open |
|---|---|---|---|---|
| S1.2.5 | CANDIDATE_READY | CANDIDATE_READY | +1 | 0 |
| S1.2.7 | CANDIDATE_READY | CANDIDATE_READY | +0 | 0 |
| S1.3.1 | CANDIDATE_READY | CANDIDATE_READY | +1 | 0 |
| S1.4.1 | CANDIDATE_READY | CANDIDATE_READY | +1 | 0 |
| S1.4.2 | CANDIDATE_READY | CANDIDATE_READY | +1 | 0 |
| S1.4.3 | CANDIDATE_READY | CANDIDATE_READY | +1 | 0 |
| S1.4.4 | CANDIDATE_READY | CANDIDATE_READY | +0 | 1 |
| S1.5.2 | CANDIDATE_READY | CANDIDATE_READY | +0 | 1 |
| S1.5.4 | CANDIDATE_READY | CANDIDATE_READY | +1 | 0 |
| S1.5.5 | CANDIDATE_READY | CANDIDATE_READY | +1 | 0 |
| S1.7.1 | IMPLEMENTED | CANDIDATE_READY | +0 | 0 |
| S1.7.3 | IMPLEMENTED | CANDIDATE_READY | +0 | 0 |
| S1.7.5 | IMPLEMENTED | CANDIDATE_READY | +0 | 0 |
| S1.9.1 | IMPLEMENTED | IMPLEMENTED | +1 | 0 |
| S1.9.2 | IMPLEMENTED | CANDIDATE_READY | +0 | 0 |
| S1.9.3 | CANDIDATE_READY | CANDIDATE_READY | +1 | 0 |
| S1.9.5 | IN_PROGRESS | IN_PROGRESS | +0 | 0 |
| S1.9.6 | IN_PROGRESS | IN_PROGRESS | +0 | 0 |
| S1.9.7 | IMPLEMENTED | CANDIDATE_READY | +0 | 0 |
| S1.9.8 | CANDIDATE_READY | CANDIDATE_READY | +2 | 1 |
| S1.9.9 | IN_PROGRESS | IN_PROGRESS | +0 | 1 |
| S1.10.2 | CANDIDATE_READY | CANDIDATE_READY | +0 | 1 |
| S1.11.3 | CANDIDATE_READY | CANDIDATE_READY | +1 | 0 |
| S1.12.3 | CANDIDATE_READY | CANDIDATE_READY | +1 | 0 |
| S1.13.1 | CANDIDATE_READY | IN_PROGRESS | +2 | 1 |
| S1.13.2 | CANDIDATE_READY | CANDIDATE_READY | +1 | 1 |
| S1.13.4 | CANDIDATE_READY | IN_PROGRESS | +2 | 1 |
| S1.14.3 | CANDIDATE_READY | CANDIDATE_READY | +0 | 1 |
| S1.16.3 | IMPLEMENTED | CANDIDATE_READY | +0 | 0 |
| S1.16.9 | IMPLEMENTED | CANDIDATE_READY | +0 | 0 |
| S1.17.1 | IMPLEMENTED | CANDIDATE_READY | +2 | 0 |
| S1.17.3 | CANDIDATE_READY | CANDIDATE_READY | +1 | 0 |
| S1.17.4 | CANDIDATE_READY | CANDIDATE_READY | +1 | 1 |
| S1.17.5 | CANDIDATE_READY | CANDIDATE_READY | +1 | 1 |
| S1.17.6 | CANDIDATE_READY | CANDIDATE_READY | +2 | 1 |
| S1.17.7 | CANDIDATE_READY | IN_PROGRESS | +0 | 1 |
| S1.17.13 | CANDIDATE_READY | CANDIDATE_READY | +0 | 0 |
| S1.17.14 | IMPLEMENTED | IMPLEMENTED | +0 | 0 |
| S1.18.1 | IMPLEMENTED | IMPLEMENTED | +1 | 1 |
| S1.18.2 | IMPLEMENTED | CANDIDATE_READY | +0 | 0 |
| S1.18.3 | IMPLEMENTED | CANDIDATE_READY | +1 | 0 |
| S1.18.4 | IMPLEMENTED | IMPLEMENTED | +2 | 1 |

42 stories change. When the owner applies it, the holds in `traceability-holds.json` are emptied in the same
change set (a test requires ledger and holds to move together) and the register is regenerated. The builder opens that
as a pull request to `main` for the owner to review and merge (no auto-merge); the patch below is the ledger part.

Apply on `main` with `git apply` from the repository root:

```diff
--- a/governance/implementation-ledger.json	2026-12-21 02:33:01.883873306 +0000
+++ b/governance/implementation-ledger.json	2026-12-21 02:33:01.884125908 +0000
@@ -2912,13 +2912,19 @@
     "tests/dev/test_invalidation_fanout.py::test_approvals_and_waivers_go_stale_only_when_their_owner_guard_says_so",
     "tests/dev/test_invalidation_fanout.py::test_any_failure_rolls_back_the_version_change_and_every_mark",
     "tests/dev/test_invalidation_fanout.py::test_project_change_needed_fans_out_the_changed_requirements_and_fails_closed_without_one",
-    "tests/dev/test_transitions.py::test_effect_fired_transition_that_fails_its_guard_aborts_everything_unless_optional"
+    "tests/dev/test_transitions.py::test_effect_fired_transition_that_fails_its_guard_aborts_everything_unless_optional",
+    "tests/dev/test_at_recovery_cancel.py::test_at_fr_sm_07_a_requirement_version_change_stales_exactly_the_approvals_bound_to_it_with_real_binds"
    ],
    "candidate": {
-    "branch": "phase1/ws-a-core",
-    "handoff": "governance/handoffs/phase1-ws-a-batch-11.md",
-    "commit": "aa33369786e032bcf1331f29ed10eef7570c35dd",
-    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/49027716130"
+    "branch": "phase1/ws-exit-cp24-wip",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-a-core",
+     "handoff": "governance/handoffs/phase1-ws-a-batch-11.md",
+     "commit": "aa33369786e032bcf1331f29ed10eef7570c35dd",
+     "ci_run": "https://github.com/pmgarg/asmh/actions/runs/49027716130"
+    }
    },
    "integration_pending": [
     {
@@ -2929,15 +2935,26 @@
      "item": "B: TraceGraph.impact as the replanner's impact provider at the composition root",
      "exercised": "tests/dev/test_integration_flow.py::test_requirement_supersession_invalidates_the_build_in_one_transaction"
     },
-    "B: approval/waiver dependency_new_version branch exercised with real binds through the fan-out (checkpoint flow)",
+    {
+     "item": "B: approval/waiver dependency_new_version branch exercised with real binds through the fan-out (checkpoint flow)",
+     "exercised": "tests/dev/test_at_recovery_cancel.py::test_at_fr_sm_07_a_requirement_version_change_stales_exactly_the_approvals_bound_to_it_with_real_binds[memory], tests/dev/test_at_recovery_cancel.py::test_at_fr_sm_07_a_requirement_version_change_stales_exactly_the_approvals_bound_to_it_with_real_binds[sqlite] (cp24: B's ApprovalService records real binds; Q04 on the composed plane moves exactly the approvals bound to the old requirement version to STALE by A04 in the same transaction, the others stay GRANTED). Waiver branch: no phase 1 production path (waivers are off on the production ControlPlane, tests/dev/test_integration_flow.py::test_production_composition_takes_no_stand_ins_and_never_enables_waivers); W05 offered by the same fan-out, component-tested in tests/dev/test_invalidation_fanout.py"
+    },
     {
      "item": "D: gate STALE mark as a replanner mark (gates are record:gate_status)",
      "exercised": "tests/dev/test_gates_stale_composed.py::test_a_superseded_requirement_turns_its_gates_stale_in_the_same_transaction"
     }
    ],
    "note": "Engine gained EffectContext.transition (nested K2 transition in the same transaction) and put_record(then=) for the four non-machine dependency types.",
-   "integrated_tests": [],
+   "integrated_tests": [
+    "tests/dev/test_at_recovery_cancel.py::test_at_fr_sm_07_a_requirement_version_change_stales_exactly_the_approvals_bound_to_it_with_real_binds",
+    "tests/dev/test_integration_flow.py::test_requirement_supersession_invalidates_the_build_in_one_transaction",
+    "tests/dev/test_gates_stale_composed.py::test_a_superseded_requirement_turns_its_gates_stale_in_the_same_transaction"
+   ],
    "limitations": [
+    "cp24: every integration item exercised on the composed plane (approval branch with real binds: test_at_recovery_cancel.py::test_at_fr_sm_07_*; gate STALE mark: test_gates_stale_composed.py). Waivers stay disabled in phase 1, so the W05 branch has no production path (component test only)."
+   ],
+   "evidence_scope": "INTEGRATED",
+   "limitations_before_cp24": [
     "CP18-08 review: the approval/waiver dependency_new_version branch with real binds and D's gate STALE mark are composed (ControlPlane replanner marks) but have no composed test yet.",
     "CP19-07 reconciliation (A): on the composed plane the fan-out offers A04/W05 to every live approval and waiver of the project (asmh/sched/replanner.py _fan_out), but no composed test yet shows an approval whose binds include the changed requirement turning STALE: the approvals a trial holds (DISCOVERY, SPEC of the old version, artifact REVIEWs, project ESCALATION) keep binds the supersession does not change, so they stay GRANTED/REQUESTED (checked 2026-12-17). Open item for B: name the approval kind whose binds carry a requirement version, and the composed test."
    ]
@@ -2995,14 +3012,19 @@
    ],
    "independent_review": null,
    "candidate": {
-    "branch": "phase1/ws-a-core",
-    "handoff": "governance/handoffs/phase1-ws-a-batch-37.md",
-    "commit": "26e49cf8b6af9ccc33a50fec2b1ecf85f8249ed0",
-    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/49147306234",
-    "note": "exact commit = PR 48 head (checkpoint 13, merged as main a83e656, same tree 7a0c0d4); ws-a-core CI cannot run STR-08 without D's files, so A records on the checkpoint commit",
-    "extra_runs": [
-     "https://github.com/pmgarg/asmh/actions/runs/49405294161"
-    ]
+    "branch": "phase1/ws-exit-integration",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-a-core",
+     "handoff": "governance/handoffs/phase1-ws-a-batch-37.md",
+     "commit": "26e49cf8b6af9ccc33a50fec2b1ecf85f8249ed0",
+     "ci_run": "https://github.com/pmgarg/asmh/actions/runs/49147306234",
+     "note": "exact commit = PR 48 head (checkpoint 13, merged as main a83e656, same tree 7a0c0d4); ws-a-core CI cannot run STR-08 without D's files, so A records on the checkpoint commit",
+     "extra_runs": [
+      "https://github.com/pmgarg/asmh/actions/runs/49405294161"
+     ]
+    }
    },
    "requirements": [
     "FR-TG-07"
@@ -3191,10 +3213,15 @@
     "asmh/evals/conductor.py"
    ],
    "candidate": {
-    "branch": "phase1/ws-a-core",
-    "handoff": "governance/handoffs/phase1-ws-a-batch-20.md",
-    "commit": "7fdf186a08203485fbfef2e5a0f12f486a330210",
-    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/49079708970"
+    "branch": "phase1/ws-exit-integration",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-a-core",
+     "handoff": "governance/handoffs/phase1-ws-a-batch-20.md",
+     "commit": "7fdf186a08203485fbfef2e5a0f12f486a330210",
+     "ci_run": "https://github.com/pmgarg/asmh/actions/runs/49079708970"
+    }
    },
    "evidence_scope": "COMPONENT",
    "integration_pending": [
@@ -3214,11 +3241,17 @@
      "item": "D: the verification controller writes VERIFICATION checkpoints (completed levels, evidence ids) during a level run, so a T07-suspended VERIFYING task resumes without re-running finished levels (LLD C02.4); no producer on the production path yet",
      "exercised": "tests/dev/test_cp19_verification_checkpoints.py::test_a_verifying_task_gets_a_current_checkpoint_and_t07_is_no_longer_refused_for_it",
      "how": "D cp72 8a57eb0: asmh.verify.api.checkpoint_verifying via VerificationController.checkpoint after every worker turn; verification_plane composes cp.checkpoints.write (test_verification_plane asserts the wiring)"
+    },
+    {
+     "item": "cp26: AT-FR-VR-09: CR-0026 Option A approved by the owner 2026-12-20 and implemented (2aed172, cd8dc02): controller observation PASS_TO_PASS_FAILED -> PASS_TO_PASS_BROKEN, a confirmed regression not masked by concurrent failures, restart from the restored verified tree and the dependant unleased until T12 (tests/dev/test_cp26_at_fr_vr_09_regression.py), with the CR-0026 addendum (the start baseline: on the frozen K2 lifecycle a VERIFIED task is never re-verified)",
+     "exercised": "cp26: CR-0026 addendum (start baseline) approved by the owner 2026-12-21 01:25 UTC (decision card); tests/dev/test_cp26_at_fr_vr_09_regression.py"
     }
    ],
    "integrated_tests": [
     "tests/dev/test_cp19_live_run_checkpoints.py::test_a_refused_checkpoint_is_reported_and_nothing_is_written",
-    "tests/dev/test_cp19_live_run_checkpoints.py::test_a_running_run_is_checkpointed_on_entry_on_change_and_at_the_interval"
+    "tests/dev/test_cp19_live_run_checkpoints.py::test_a_running_run_is_checkpointed_on_entry_on_change_and_at_the_interval",
+    "tests/dev/test_cp25_at_fr_vr_09.py",
+    "tests/dev/test_cp26_at_fr_vr_09_regression.py"
    ],
    "limitations": [
     "CP18-08 review: RUN checkpoints every N tool calls and D's VERIFICATION checkpoints are not implemented on the runtime and verification paths; FR-VR-09 last-good restore is not wired.",
@@ -3450,13 +3483,18 @@
    ],
    "independent_review": null,
    "candidate": {
-    "branch": "phase1/ws-b-policy",
-    "handoff": "governance/handoffs/phase1-ws-b-review-18.md",
-    "commit": "f09a7f530bcc0665a43a83825d7c2b5cec6cd834",
-    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/49444243332",
-    "extra_runs": [
-     "https://github.com/pmgarg/asmh/actions/runs/49444243324"
-    ]
+    "branch": "phase1/ws-exit-cp24-wip",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-b-policy",
+     "handoff": "governance/handoffs/phase1-ws-b-review-18.md",
+     "commit": "f09a7f530bcc0665a43a83825d7c2b5cec6cd834",
+     "ci_run": "https://github.com/pmgarg/asmh/actions/runs/49444243332",
+     "extra_runs": [
+      "https://github.com/pmgarg/asmh/actions/runs/49444243324"
+     ]
+    }
    },
    "requirements": [
     "FR-POL-01",
@@ -3525,7 +3563,9 @@
     "tests/dev/test_observed_controls.py::test_exposure_of_a_protected_root_or_a_secret_location_loses_that_control",
     "tests/dev/test_observed_controls.py::test_missing_inventories_mean_not_observed",
     "tests/dev/test_observed_controls.py::test_isolation_record_not_written_by_the_sandbox_manager_or_not_microvm_loses_isolation_controls",
-    "tests/dev/test_observed_controls.py::test_a_run_with_no_isolation_record_has_no_isolation_controls"
+    "tests/dev/test_observed_controls.py::test_a_run_with_no_isolation_record_has_no_isolation_controls",
+    "tests/dev/test_at_observed_controls_composed.py::test_at_fr_pol_01_signed_controls_are_observed_from_the_trials_own_real_run_records",
+    "tests/dev/test_at_observed_controls_composed.py::test_a_control_not_observed_in_the_runs_records_is_not_signed"
    ],
    "code_refs": [
     "asmh/policy/engine.py",
@@ -3535,17 +3575,21 @@
     "asmh/policy/run_permissions.py",
     "asmh/security/observed_controls.py"
    ],
-   "evidence_scope": "COMPONENT",
+   "evidence_scope": "INTEGRATED",
    "integrated_tests": [
     "tests/dev/test_scripted_agent.py::test_write_and_edit_run_through_b_s_real_decider_on_the_signed_base_bundle",
-    "tests/dev/test_pi_composed_qualification.py::test_the_pi_runtime_is_qualified_through_the_composed_control_plane"
+    "tests/dev/test_pi_composed_qualification.py::test_the_pi_runtime_is_qualified_through_the_composed_control_plane",
+    "tests/dev/test_at_observed_controls_composed.py::test_at_fr_pol_01_signed_controls_are_observed_from_the_trials_own_real_run_records",
+    "tests/dev/test_at_observed_controls_composed.py::test_a_control_not_observed_in_the_runs_records_is_not_signed"
    ],
    "integration_pending": [
     {
-     "item": "CP18-03: an arm's policy_floor (and the other mandatory controls) derived from the committed policy.decided enforcement records by asmh.security.api.observed_controls. Composed in A's production runner (asmh/evals/production.py _observed_controls, ws-exit-realmodel ada86aa); the composed runner tests stub the reader, so no composed test or trial yet shows it over real run records"
+     "item": "CP18-03: an arm's policy_floor (and the other mandatory controls) derived from the committed policy.decided enforcement records by asmh.security.api.observed_controls. Composed in A's production runner (asmh/evals/production.py _observed_controls, ws-exit-realmodel ada86aa); the composed runner tests stub the reader, so no composed test or trial yet shows it over real run records",
+     "exercised": "tests/dev/test_at_observed_controls_composed.py::test_at_fr_pol_01_signed_controls_are_observed_from_the_trials_own_real_run_records, tests/dev/test_at_observed_controls_composed.py::test_a_control_not_observed_in_the_runs_records_is_not_signed (cp24: QualifiedTrialRunner.run -> _observed_controls -> the real asmh.security.api.observed_controls over B's PolicyEngine decisions and the sandbox manager's isolation records on a durable SQLite store, no stub of the reader; ABSENT and forged-decision probes lose policy_floor. The conductor round and trial_state reader are the test_production_runner stand-ins)"
     }
    ],
-   "limitations": "Integration (CP18-08): observed_controls is exercised over real records only in tests/dev/test_observed_controls.py (real OPA, signed bundle over the durable high water, sandbox-manager records). Missing: a composed trial or KVM/real-model report whose execution record lists the four controls as observed from its own runs."
+   "limitations": "cp24: the production runner derives the signed controls from the trial's own committed run records (test_at_observed_controls_composed.py). A paid real-model or KVM trial whose execution record lists the four controls is still to be recorded by the integrator/owner (execution evidence, not an integration item).",
+   "limitations_before_cp24": "Integration (CP18-08): observed_controls is exercised over real records only in tests/dev/test_observed_controls.py (real OPA, signed bundle over the durable high water, sandbox-manager records). Missing: a composed trial or KVM/real-model report whose execution record lists the four controls as observed from its own runs."
   },
   "S1.4.2": {
    "status": "CANDIDATE_READY",
@@ -3564,13 +3608,18 @@
    ],
    "independent_review": null,
    "candidate": {
-    "branch": "phase1/ws-b-policy",
-    "handoff": "governance/handoffs/phase1-ws-b-review-18.md",
-    "commit": "f09a7f530bcc0665a43a83825d7c2b5cec6cd834",
-    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/49444243332",
-    "extra_runs": [
-     "https://github.com/pmgarg/asmh/actions/runs/49444243324"
-    ]
+    "branch": "phase1/ws-exit-cp24-wip",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-b-policy",
+     "handoff": "governance/handoffs/phase1-ws-b-review-18.md",
+     "commit": "f09a7f530bcc0665a43a83825d7c2b5cec6cd834",
+     "ci_run": "https://github.com/pmgarg/asmh/actions/runs/49444243332",
+     "extra_runs": [
+      "https://github.com/pmgarg/asmh/actions/runs/49444243324"
+     ]
+    }
    },
    "requirements": [
     "FR-POL-04",
@@ -3622,7 +3671,10 @@
     "tests/dev/test_bundle_digest_reproduction.py::test_script_tracks_any_change_and_ignores_only_the_signature",
     "tests/dev/test_bundle_digest_reproduction.py::test_script_refuses_links_and_unusual_paths",
     "tests/dev/test_bundle_digest_reproduction.py::test_recorded_digest_is_what_the_tree_holds_by_both_computations",
-    "tests/dev/test_bundle_digest_reproduction.py::test_check_fails_on_any_drift_from_the_recorded_digest"
+    "tests/dev/test_bundle_digest_reproduction.py::test_check_fails_on_any_drift_from_the_recorded_digest",
+    "tests/dev/test_at_bundle_digest_ci.py::test_at_fr_pol_04_the_ci_bundle_digest_step_runs_and_passes_on_this_branch",
+    "tests/dev/test_at_bundle_digest_ci.py::test_at_fr_pol_09_an_altered_bundle_fails_the_ci_step",
+    "tests/dev/test_at_bundle_digest_ci.py::test_a_bundle_altered_with_its_recorded_digest_passes_the_step_but_is_refused_at_load"
    ],
    "code_refs": [
     "asmh/policy/bundle.py",
@@ -3637,17 +3689,19 @@
     "asmh/policy/bundles/base.digest",
     "tools/check_bundle_digest.sh"
    ],
-   "evidence_scope": "COMPONENT",
+   "evidence_scope": "INTEGRATED",
    "integrated_tests": [
     "tests/dev/test_scripted_agent.py::test_write_and_edit_run_through_b_s_real_decider_on_the_signed_base_bundle",
     "tests/dev/test_pi_composed_qualification.py::test_the_pi_runtime_is_qualified_through_the_composed_control_plane"
    ],
    "integration_pending": [
     {
-     "item": "CP18 section 10: CI step `PATH=/usr/bin:/bin sh tools/check_bundle_digest.sh asmh/policy/bundles/base` is on governance/phase1-controls 68b15c0 (baseline-integrity); it only runs where the branch also has the script (from ws-b f09a7f5), so no CI run has executed it yet"
+     "item": "CP18 section 10: CI step `PATH=/usr/bin:/bin sh tools/check_bundle_digest.sh asmh/policy/bundles/base` is on governance/phase1-controls 68b15c0 (baseline-integrity); it only runs where the branch also has the script (from ws-b f09a7f5), so no CI run has executed it yet",
+     "exercised": "tests/dev/test_at_bundle_digest_ci.py::test_at_fr_pol_04_the_ci_bundle_digest_step_runs_and_passes_on_this_branch, tests/dev/test_at_bundle_digest_ci.py::test_at_fr_pol_09_an_altered_bundle_fails_the_ci_step (cp24: the ci.yml step's exact command line run from the repository root; the script is on the branch, so the presence guard does not skip it). The step itself executes in the cp24 exact-head CI run https://github.com/pmgarg/asmh/actions/runs/50708274523 (integrator: confirm the 'Base policy bundle digest' step log prints OK)"
     }
    ],
-   "limitations": "Integration (CP18-08): The recorded digest is reproduced in the python test job (test_bundle_digest_reproduction.py). Missing: one CI run executing the POSIX-only step on a commit holding both the step and the script. Signing itself is the owner's (not an integration item)."
+   "limitations": "cp24: the CI bundle-digest step runs on the branch holding the script (test_at_bundle_digest_ci.py and the cp24 CI run). Signing itself is the owner's (not an integration item). Proposed (protected, not applied): drop the step's presence guard, cp24/ci-bundle-digest-no-skip.patch.",
+   "limitations_before_cp24": "Integration (CP18-08): The recorded digest is reproduced in the python test job (test_bundle_digest_reproduction.py). Missing: one CI run executing the POSIX-only step on a commit holding both the step and the script. Signing itself is the owner's (not an integration item)."
   },
   "S1.4.3": {
    "status": "CANDIDATE_READY",
@@ -3666,10 +3720,15 @@
    ],
    "independent_review": null,
    "candidate": {
-    "branch": "phase1/ws-b-cp42",
-    "handoff": "governance/handoffs/phase1-ws-b-review-18.md",
-    "commit": "4d14cbdd602284a5763b4404c165b5edcc2235bb",
-    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/49985718535"
+    "branch": "phase1/ws-exit-integration",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-b-cp42",
+     "handoff": "governance/handoffs/phase1-ws-b-review-18.md",
+     "commit": "4d14cbdd602284a5763b4404c165b5edcc2235bb",
+     "ci_run": "https://github.com/pmgarg/asmh/actions/runs/49985718535"
+    }
    },
    "requirements": [
     "FR-POL-05",
@@ -3748,11 +3807,19 @@
    ],
    "evidence_scope": "INTEGRATED",
    "integrated_tests": [
+    "tests/dev/test_cp26_pol08_cr0027.py",
+    "tests/dev/test_cp26_pol08_suspension.py",
+    "tests/dev/test_gates_composed.py::test_s1_11_gates_on_the_composed_control_plane_revocation_stale_and_expiry_job",
+    "tests/dev/test_integration_flow.py::test_approval_bound_to_old_content_does_not_approve_the_new_content",
     "tests/dev/test_integration_flow.py::test_expired_spec_approval_blocks_approval_and_the_build",
     "tests/dev/test_integration_flow.py::test_grant_after_expiry_is_refused_before_the_expiry_job_runs",
-    "tests/dev/test_integration_flow.py::test_approval_bound_to_old_content_does_not_approve_the_new_content",
-    "tests/dev/test_integration_flow.py::test_maintenance_job_expires_unanswered_approvals",
-    "tests/dev/test_gates_composed.py::test_s1_11_gates_on_the_composed_control_plane_revocation_stale_and_expiry_job"
+    "tests/dev/test_integration_flow.py::test_maintenance_job_expires_unanswered_approvals"
+   ],
+   "integration_pending": [
+    {
+     "item": "cp26: FR-POL-08 (CP25-04): the per-run rejection limit suspends the run through K2 T07/R05 on the composed run API (3a2b502, 202e54d); CR-0027 Option A with the T10 fail-safe approved by the owner 2026-12-20 and implemented (099fa1e): tests/dev/test_cp26_pol08_suspension.py, tests/dev/test_cp26_pol08_cr0027.py",
+     "exercised": "cp26: tests/dev/test_cp26_pol08_suspension.py, tests/dev/test_cp26_pol08_cr0027.py"
+    }
    ]
   },
   "S1.4.4": {
@@ -3813,7 +3880,14 @@
    ],
    "integration_pending": [
     {
-     "item": "the role-sandbox KVM probe serves run_api cells from build_api without composed run handlers (503 at the handler stage)"
+     "item": "the role-sandbox KVM probe serves run_api cells from build_api without composed run handlers (503 at the handler stage)",
+     "cp24": {
+      "verdict": "OPEN",
+      "waits_on": [
+       "KVM"
+      ],
+      "why": "cp24 round 4: RunApiProbe serves the real run endpoints (tests/dev/test_role_sandbox.py::test_at_fr_pol_07_the_probe_api_answers_an_admitted_run_with_the_real_run_endpoints); closes when kvm-role-sandbox passes on the candidate"
+     }
     }
    ]
   },
@@ -4044,7 +4118,15 @@
    ],
    "integration_pending": [
     {
-     "item": "the egress proxy is not composed in the control plane: agent microVMs have no network device; the proxy's default-deny rules and credential injection are exercised only by the role-sandbox KVM probe (tools/role_sandbox.py)"
+     "item": "the egress proxy is not composed in the control plane: agent microVMs have no network device; the proxy's default-deny rules and credential injection are exercised only by the role-sandbox KVM probe (tools/role_sandbox.py)",
+     "cp24": {
+      "verdict": "OPEN",
+      "waits_on": [
+       "KVM",
+       "CR"
+      ],
+      "why": "no ControlPlane composes asmh.security.egress_proxy.EgressProxy (only asmh.security.api re-exports it); phase 1 agent microVMs have no network device, so the proxy's default deny and credential injection are shown only by the kvm-role-sandbox proxy-class cells (needs that KVM run on the candidate; NFR-SE-01/FR-RT-10 held KVM). Composing a proxy in front of VMs that have no network would be a workaround; whether phase 1 must compose it is a scope decision (owner CR)."
+     }
     }
    ],
    "limitations": "Integration (CP18-08): Broker revocation is composed (outbox); proxy enforcement is shown on KVM (proxy-class role boots) but no plane composes the proxy. Phase 1 agent VMs need none (no network)."
@@ -4096,11 +4178,16 @@
    ],
    "independent_review": null,
    "candidate": {
-    "branch": "phase1/ws-b-cp43",
-    "handoff": "governance/handoffs/phase1-ws-b-review-19.md",
-    "commit": "5e876dd8931f01926d01a552f9e03e7b13e4081a",
-    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50092546168",
-    "extra_runs": []
+    "branch": "phase1/ws-exit-integration",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-b-cp43",
+     "handoff": "governance/handoffs/phase1-ws-b-review-19.md",
+     "commit": "5e876dd8931f01926d01a552f9e03e7b13e4081a",
+     "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50092546168",
+     "extra_runs": []
+    }
    },
    "requirements": [
     "NFR-SE-05",
@@ -4129,8 +4216,22 @@
    ],
    "evidence_scope": "INTEGRATED",
    "integrated_tests": [
+    "tests/dev/test_cp25_at_nfr_pr_06.py",
+    "tests/dev/test_cp26_nfr_pr_06_cr0025.py",
     "tests/dev/test_integration_flow.py::test_model_calls_reserve_on_the_composed_budget_through_the_pi_model_port",
     "tests/dev/test_pi_composed.py::test_a_real_pi_run_drives_the_build_task_to_verifying_on_the_composed_control_plane"
+   ],
+   "integration_pending": [
+    {
+     "item": "cp25: AT-NFR-PR-06 (CP24-04): seeded production data refused on the composed gateway for a classified run, missing/malformed classes fail closed (tests/dev/test_cp25_at_nfr_pr_06.py); unclassified non-personal production data is not content-detected: CR draft cp25-CR-DRAFT-NFR-PR-06-content-classification",
+     "cp24": {
+      "verdict": "OPEN",
+      "waits_on": [
+       "CR"
+      ]
+     },
+     "exercised": "cp26: CR-0025 Option A approved by the owner 2026-12-20 and implemented (099fa1e): classification-based reading, sensitive prompt gate on the composed gateway: tests/dev/test_cp26_nfr_pr_06_cr0025.py. Stated limitation: synthetic/public data only in phase 1; no claim of protection for arbitrary unclassified production data (Option B tracked for phase 2, Option C to evaluate)"
+    }
    ]
   },
   "S1.5.5": {
@@ -4141,10 +4242,15 @@
    ],
    "independent_review": null,
    "candidate": {
-    "branch": "phase1/ws-b-policy",
-    "handoff": "governance/handoffs/phase1-ws-b-batch-05a.md",
-    "commit": "26da4a554964f806903c313646e68bbb739bb377",
-    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/48959463446"
+    "branch": "phase1/ws-exit-cp24-wip",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-b-policy",
+     "handoff": "governance/handoffs/phase1-ws-b-batch-05a.md",
+     "commit": "26da4a554964f806903c313646e68bbb739bb377",
+     "ci_run": "https://github.com/pmgarg/asmh/actions/runs/48959463446"
+    }
    },
    "requirements": [
     "NFR-SE-04"
@@ -4154,7 +4260,9 @@
     "tests/dev/test_identity_tools.py::test_at_nfr_se_04_unregistered_or_changed_tools_denied",
     "tests/dev/test_identity_tools.py::test_third_party_quarantined_until_scanned_and_reviewed_by_another_human",
     "tests/dev/test_identity_tools.py::test_registry_entries_are_validated",
-    "tests/dev/test_identity_tools.py::test_mcp_entry_must_pin_its_tool_list"
+    "tests/dev/test_identity_tools.py::test_mcp_entry_must_pin_its_tool_list",
+    "tests/dev/test_at_tool_admission_composed.py::test_at_nfr_se_04_a_run_offered_an_unadmitted_tool_never_starts",
+    "tests/dev/test_at_tool_admission_composed.py::test_at_nfr_se_04_the_packaged_registry_admits_exactly_the_offered_definitions_at_load"
    ],
    "code_refs": [
     "asmh/security/tools.py",
@@ -4162,20 +4270,24 @@
     "asmh/security/contracts/tool-registry.json",
     "tools/gen_tool_registry.py"
    ],
-   "evidence_scope": "COMPONENT",
+   "evidence_scope": "INTEGRATED",
    "integration_pending": [
     {
      "item": "registered names: the plane's run_permissions DENIES unregistered tools on a run's B2 permission endpoint",
      "exercised": "tests/dev/test_tool_registry_composed.py::test_the_plane_allows_only_registered_tools_and_logs_every_decision"
     },
     {
-     "item": "no runtime admits its tool definitions by digest at load (ToolRegistry.admit); C's adapter is the loader"
+     "item": "no runtime admits its tool definitions by digest at load (ToolRegistry.admit); C's adapter is the loader",
+     "exercised": "tests/dev/test_at_tool_admission_composed.py::test_at_nfr_se_04_a_run_offered_an_unadmitted_tool_never_starts, tests/dev/test_at_tool_admission_composed.py::test_at_nfr_se_04_the_packaged_registry_admits_exactly_the_offered_definitions_at_load (cp24: stale item; C's PiAdapter admits every offered tool by its registered definition digest before launch (101e5a3); PiTrial on the ControlPlane, real Pi container: absent, empty, older-copy, revoked and altered-definition probes never start the run)"
     }
    ],
-   "limitations": "Integration (CP18-08): Tool enforcement in composed runs comes from the bundle data generated from the registry (tools.rego); the registry object itself is used only by the generator and its tests.",
+   "limitations": "cp24: tool definitions are admitted by digest at load on the composed runtime path (test_at_tool_admission_composed.py); names are enforced by the plane's run_permissions.",
    "integrated_tests": [
-    "tests/dev/test_tool_registry_composed.py::test_the_plane_allows_only_registered_tools_and_logs_every_decision"
-   ]
+    "tests/dev/test_tool_registry_composed.py::test_the_plane_allows_only_registered_tools_and_logs_every_decision",
+    "tests/dev/test_at_tool_admission_composed.py::test_at_nfr_se_04_a_run_offered_an_unadmitted_tool_never_starts",
+    "tests/dev/test_at_tool_admission_composed.py::test_at_nfr_se_04_the_packaged_registry_admits_exactly_the_offered_definitions_at_load"
+   ],
+   "limitations_before_cp24": "Integration (CP18-08): Tool enforcement in composed runs comes from the bundle data generated from the registry (tools.rego); the registry object itself is used only by the generator and its tests."
   },
   "S1.5.6": {
    "status": "CANDIDATE_READY",
@@ -4838,15 +4950,20 @@
    "limitations": "Profile-aware negotiation is on the composed path (A's runtime_path(profiles=), C's PiTrial.bind(profiles=)). Phase 1 tasks declare no model features, so real runs exercised only the LONG_CONTEXT/limits path (run 20 profile limits). The no-provider-branching check is a CI grep/AST test (test_router), as AT-FR-MR-04 states."
   },
   "S1.7.1": {
-   "status": "IMPLEMENTED",
+   "status": "CANDIDATE_READY",
    "evidence": [
     "tests/dev/test_requirements.py",
     "governance/handoffs/phase1-ws-c-batch-05.md"
    ],
    "independent_review": null,
    "candidate": {
-    "branch": "phase1/ws-c-batch-18",
-    "handoff": "governance/handoffs/phase1-ws-c-batch-18.md"
+    "branch": "phase1/ws-exit-cp24-wip",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-c-batch-18",
+     "handoff": "governance/handoffs/phase1-ws-c-batch-18.md"
+    }
    },
    "requirements": [
     "FR-RQ-01",
@@ -4869,9 +4986,12 @@
     "tests/dev/test_req_proposals.py::test_every_committer_returns_what_it_committed_and_kinds_match_proposal_kinds",
     "tests/dev/test_req_proposals.py::test_elicitation_report_then_a_draft_sourced_from_its_assumption",
     "tests/dev/test_req_proposals.py::test_constraint_add_is_a_valid_k5_constraint_bound_to_the_task",
-    "tests/dev/test_req_proposals.py::test_committers_refuse_a_task_outside_their_proposer_pairs"
+    "tests/dev/test_req_proposals.py::test_committers_refuse_a_task_outside_their_proposer_pairs",
+    "tests/dev/test_at_req_verify.py::test_at_fr_rq_01_every_generated_criterion_has_an_id_and_is_classified_testable",
+    "tests/dev/test_at_req_verify.py::test_at_fr_rq_02_requirements_without_priority_or_criteria_cannot_be_submitted",
+    "tests/dev/test_at_req_verify.py::test_at_fr_rq_07_each_spec_submitted_for_approval_has_its_review_report_with_the_three_criteria"
    ],
-   "evidence_scope": "COMPONENT",
+   "evidence_scope": "INTEGRATED",
    "evidence_levels": {
     "levels": {
      "engine": [
@@ -4884,7 +5004,13 @@
      ]
     },
     "legend": "component < engine (persisted K2) < runtime (real process/container) / evidence (signed, stored) < composed (ControlPlane A+B+C+D)"
-   }
+   },
+   "integrated_tests": [
+    "tests/dev/test_at_req_verify.py::test_at_fr_rq_01_every_generated_criterion_has_an_id_and_is_classified_testable",
+    "tests/dev/test_at_req_verify.py::test_at_fr_rq_02_requirements_without_priority_or_criteria_cannot_be_submitted",
+    "tests/dev/test_at_req_verify.py::test_at_fr_rq_07_each_spec_submitted_for_approval_has_its_review_report_with_the_three_criteria"
+   ],
+   "cp24_status_change": "IMPLEMENTED -> CANDIDATE_READY (builder, cp24): no integration item; AT-FR-RQ-01/02/07 proven on the composed plane (test_at_req_verify.py)"
   },
   "S1.7.2": {
    "status": "CANDIDATE_READY",
@@ -4943,15 +5069,20 @@
    ]
   },
   "S1.7.3": {
-   "status": "IMPLEMENTED",
+   "status": "CANDIDATE_READY",
    "evidence": [
     "tests/dev/test_requirements.py",
     "governance/handoffs/phase1-ws-c-batch-05.md"
    ],
    "independent_review": null,
    "candidate": {
-    "branch": "phase1/ws-c-batch-18",
-    "handoff": "governance/handoffs/phase1-ws-c-batch-18.md"
+    "branch": "phase1/ws-exit-cp24-wip",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-c-batch-18",
+     "handoff": "governance/handoffs/phase1-ws-c-batch-18.md"
+    }
    },
    "requirements": [
     "FR-RQ-06"
@@ -4968,7 +5099,8 @@
     "tests/dev/test_requirements.py::test_sr14_matches_the_reference_kernel",
     "tests/dev/test_requirements_composed.py::test_behaviour_adding_child_is_approved_only_through_bs_spec_approval",
     "tests/dev/test_requirements_composed.py::test_child_within_scope_waits_for_the_independent_scope_review",
-    "tests/dev/test_req_proposals.py::test_consultation_suspends_the_task_once_and_the_answer_clarifies_the_requirement"
+    "tests/dev/test_req_proposals.py::test_consultation_suspends_the_task_once_and_the_answer_clarifies_the_requirement",
+    "tests/dev/test_at_req_verify.py::test_at_fr_rq_06_consultation_carries_the_requirement_id_and_the_answer_is_a_linked_clarification"
    ],
    "evidence_scope": "INTEGRATED",
    "evidence_levels": {
@@ -4995,8 +5127,10 @@
    ],
    "integrated_tests": [
     "tests/dev/test_requirements_composed.py::test_behaviour_adding_child_is_approved_only_through_bs_spec_approval",
-    "tests/dev/test_requirements_composed.py::test_child_within_scope_waits_for_the_independent_scope_review"
-   ]
+    "tests/dev/test_requirements_composed.py::test_child_within_scope_waits_for_the_independent_scope_review",
+    "tests/dev/test_at_req_verify.py::test_at_fr_rq_06_consultation_carries_the_requirement_id_and_the_answer_is_a_linked_clarification"
+   ],
+   "cp24_status_change": "IMPLEMENTED -> CANDIDATE_READY (builder, cp24): its one integration item exercised; AT-FR-RQ-06 proven on the composed plane"
   },
   "S1.7.4": {
    "status": "CANDIDATE_READY",
@@ -5033,7 +5167,7 @@
    }
   },
   "S1.7.5": {
-   "status": "IMPLEMENTED",
+   "status": "CANDIDATE_READY",
    "evidence": [
     "tests/dev/test_requirements.py",
     "governance/handoffs/phase1-ws-c-batch-05.md",
@@ -5041,8 +5175,13 @@
    ],
    "independent_review": null,
    "candidate": {
-    "branch": "phase1/ws-c-batch-18",
-    "handoff": "governance/handoffs/phase1-ws-c-batch-18.md"
+    "branch": "phase1/ws-exit-cp24-wip",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-c-batch-18",
+     "handoff": "governance/handoffs/phase1-ws-c-batch-18.md"
+    }
    },
    "requirements": [
     "FR-RQ-10"
@@ -5057,7 +5196,8 @@
     "tests/dev/test_requirements.py::test_stakeholder_map",
     "tests/dev/test_requirements.py::test_simulated_answers_are_not_stakeholder_statements",
     "tests/dev/test_integration_flow.py::test_request_to_leased_build_task",
-    "tests/dev/test_req_proposals.py::test_discovery_is_judged_brownfield_from_committed_project_data"
+    "tests/dev/test_req_proposals.py::test_discovery_is_judged_brownfield_from_committed_project_data",
+    "tests/dev/test_at_req_verify.py::test_at_fr_rq_10_requirements_only_after_a_discovery_approval_bound_to_a_schema_valid_report"
    ],
    "evidence_scope": "INTEGRATED",
    "evidence_levels": {
@@ -5075,8 +5215,10 @@
     "legend": "component < engine (persisted K2) < runtime (real process/container) / evidence (signed, stored) < composed (ControlPlane A+B+C+D)"
    },
    "integrated_tests": [
-    "tests/dev/test_integration_flow.py::test_request_to_leased_build_task"
-   ]
+    "tests/dev/test_integration_flow.py::test_request_to_leased_build_task",
+    "tests/dev/test_at_req_verify.py::test_at_fr_rq_10_requirements_only_after_a_discovery_approval_bound_to_a_schema_valid_report"
+   ],
+   "cp24_status_change": "IMPLEMENTED -> CANDIDATE_READY (builder, cp24): no integration item; AT-FR-RQ-10 proven on the composed plane"
   },
   "S1.8.1": {
    "status": "CANDIDATE_READY",
@@ -5321,11 +5463,19 @@
     "tests/dev/test_evidence_attempt_binding.py::test_two_identical_attempts_publish_distinct_evidence_bound_to_each",
     "tests/dev/test_evidence_attempt_binding.py::test_an_attempt_claiming_another_attempts_evidence_has_problems",
     "tests/dev/test_dependency_build_merge_composed.py::test_an_admitted_dependency_is_built_verified_and_merged_on_the_exact_tree",
-    "tests/dev/test_dependency_build_merge_composed.py::test_a_revoked_admission_fails_verification"
+    "tests/dev/test_dependency_build_merge_composed.py::test_a_revoked_admission_fails_verification",
+    "tests/dev/test_at_verify_compose.py::test_at_fr_vr_07_each_task_shows_its_affected_set_run_and_the_release_scope_its_full_suite_run[sqlite]",
+    "tests/dev/test_at_req_verify.py::test_at_fr_vr_01_evidence_of_the_builder_or_not_signed_by_the_controller_is_rejected",
+    "tests/dev/test_at_req_verify.py::test_at_fr_vr_15_clean_rebuild_no_network_and_no_builder_caches"
    ],
    "candidate": {
-    "branch": "phase1/ws-d-batch-47",
-    "handoff": "governance/handoffs/phase1-ws-d-batch-47.md"
+    "branch": "phase1/ws-exit-cp24-wip",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-d-batch-47",
+     "handoff": "governance/handoffs/phase1-ws-d-batch-47.md"
+    }
    },
    "note": "batch 44 (review CP16-04): the candidate's asmh.deps.json is installed only by B's dependency controller outside the candidate; no installer/refused/malformed/shipped .asmh-deps -> build FAIL INSTALL_FAILED; IMPLEMENTED until exact-commit CI",
    "integration_pending": [
@@ -5453,7 +5603,8 @@
        "tests/dev/test_verification_plane.py::test_the_plane_composes_every_component_on_the_real_control_plane"
       ],
       "note": "CP19-07: SystemVerification, system_jobs and system_evidence composed by production code (before: only in tests/dev/test_integration_flow.py); A calls verification_plane from the production runner"
-     }
+     },
+     "exercised": "tests/dev/test_at_verify_compose.py::test_at_fr_vr_07_each_task_shows_its_affected_set_run_and_the_release_scope_its_full_suite_run[sqlite] (cp24: the plane's system worker, composed by asmh.sched.integration.plane.verification_plane, takes the project P10 -> P12 to DONE on a durable store, release-scope full suite recorded), tests/dev/test_cp21_system_failure_route.py::test_a_repairable_system_failure_is_routed_to_p11_once_by_the_control_plane (P11 from the plane's system verification), tests/dev/test_verification_plane.py::test_the_plane_composes_every_component_on_the_real_control_plane"
     },
     {
      "with": "A+B",
@@ -5474,16 +5625,20 @@
      ]
     }
    ],
-   "evidence_scope": "COMPONENT",
+   "evidence_scope": "INTEGRATED",
    "integrated_tests": [
     "tests/dev/test_verify_composed.py::test_s1_9_1_composed_failing_candidate_is_refused_t12_and_goes_t13_with_a_defect_report",
     "tests/dev/test_verify_composed.py::test_s1_9_1_composed_revoked_evidence_never_satisfies_t12",
     "tests/dev/test_verify_composed.py::test_s1_9_1_composed_stop_lets_t19_cancel_and_refuses_later_results",
-    "tests/dev/test_verify_composed.py::test_s1_9_1_composed_verification_produces_t12_from_signed_current_evidence"
-   ]
+    "tests/dev/test_verify_composed.py::test_s1_9_1_composed_verification_produces_t12_from_signed_current_evidence",
+    "tests/dev/test_at_verify_compose.py::test_at_fr_vr_07_each_task_shows_its_affected_set_run_and_the_release_scope_its_full_suite_run[sqlite]",
+    "tests/dev/test_cp21_system_failure_route.py::test_a_repairable_system_failure_is_routed_to_p11_once_by_the_control_plane",
+    "tests/dev/test_verification_plane.py::test_the_plane_composes_every_component_on_the_real_control_plane"
+   ],
+   "cp24_note": "every integration item exercised; stays IMPLEMENTED: FR-VR-05 (level 3/4, owner-held) and FR-VR-14 (writable candidate mounts, owner decision) are held in phase1-requirement-open.json"
   },
   "S1.9.2": {
-   "status": "IMPLEMENTED",
+   "status": "CANDIDATE_READY",
    "evidence": [
     "governance/handoffs/phase1-ws-d-batch-04.md",
     "tests/dev/test_verify_protected_store.py",
@@ -5542,13 +5697,22 @@
     "tests/dev/test_protected_inventory.py::test_only_the_controller_and_reviewers_read_the_inventory_and_every_read_is_logged",
     "tests/dev/test_protected_inventory.py::test_the_persistent_store_serves_the_same_inventory_after_reload",
     "tests/dev/test_blackbox_target_submit.py::test_a_black_box_test_that_never_reads_the_target_is_refused_with_an_actionable_message",
-    "tests/dev/test_blackbox_target_submit.py::test_a_black_box_test_reading_the_target_is_admitted"
+    "tests/dev/test_blackbox_target_submit.py::test_a_black_box_test_reading_the_target_is_admitted",
+    "tests/dev/test_at_req_verify.py::test_at_fr_vr_02_each_role_sees_exactly_its_tiers",
+    "tests/dev/test_at_req_verify.py::test_at_fr_vr_04_tier_2_and_tier_3_accesses_are_listed_with_principal_and_time_after_a_restart",
+    "tests/dev/test_at_req_verify.py::test_at_fr_vr_06_a_critical_test_without_a_test_review_cannot_produce_pass_evidence",
+    "tests/dev/test_verify_service.py::test_candidate_cannot_skip_tamper_or_reach_network"
    ],
    "candidate": {
-    "branch": "phase1/ws-d-batch-41",
-    "handoff": "governance/handoffs/phase1-ws-d-batch-41.md"
+    "branch": "phase1/ws-exit-cp24-wip",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-d-batch-41",
+     "handoff": "governance/handoffs/phase1-ws-d-batch-41.md"
+    }
    },
-   "evidence_scope": "COMPONENT",
+   "evidence_scope": "INTEGRATED",
    "note": "batch 29: persistent tier-2 store (SQLite, one transaction per call, sealed, refused on tamper/truncation); candidate = checkpoint 13 composition 26e49cf (contains cp19), CI run 49147306234 green | run 25: protected_test.submit refuses a BLACK_BOX test that never reads ASMH_TARGET/_HOST/_PORT",
    "integration_pending": [
     {
@@ -5583,7 +5747,12 @@
       "tests/dev/test_production_runner.py::test_the_runner_cannot_be_composed_without_the_deployments_protected_root_inventory"
      ]
     }
-   ]
+   ],
+   "integrated_tests": [
+    "tests/dev/test_design_stage.py::test_protected_suite_needs_a_usable_test_for_every_tier_2_obligation",
+    "tests/dev/test_run39_launched_test_review.py::test_a_launched_test_is_requested_granted_and_bound_end_to_end"
+   ],
+   "cp24_status_change": "IMPLEMENTED -> CANDIDATE_READY (builder, cp24): all four integration items exercised on the composed plane; AT-FR-VR-02/04/06/12 proven"
   },
   "S1.9.3": {
    "status": "CANDIDATE_READY",
@@ -5596,10 +5765,15 @@
    ],
    "independent_review": null,
    "candidate": {
-    "branch": "phase1/ws-d-batch-19",
-    "handoff": "governance/handoffs/phase1-ws-d-batch-19.md",
-    "commit": "25d830110e76b59e35de39ed0dfe5c8c0d8e409a",
-    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/49065115349"
+    "branch": "phase1/ws-exit-cp24-wip",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-d-batch-19",
+     "handoff": "governance/handoffs/phase1-ws-d-batch-19.md",
+     "commit": "25d830110e76b59e35de39ed0dfe5c8c0d8e409a",
+     "ci_run": "https://github.com/pmgarg/asmh/actions/runs/49065115349"
+    }
    },
    "requirements": [
     "FR-VR-03",
@@ -5623,11 +5797,14 @@
     "tests/dev/test_verification_failure_route.py::test_a_task_left_verifying_after_its_obligation_set_was_recorded_is_routed_on_the_next_turn",
     "tests/dev/test_verification_failure_route.py::test_defect_report_deliver_is_owned_by_the_controller",
     "tests/dev/test_verification_failure_route.py::test_each_task_expects_only_the_obligations_of_its_own_criteria",
-    "tests/dev/test_verification_failure_route.py::test_a_service_bound_to_loopback_fails_service_not_ready_and_the_report_says_how_it_was_probed"
+    "tests/dev/test_verification_failure_route.py::test_a_service_bound_to_loopback_fails_service_not_ready_and_the_report_says_how_it_was_probed",
+    "tests/dev/test_at_verify_compose.py::test_s1_9_3_a_failing_builder_candidate_is_reported_retried_and_its_next_run_context_shows_the_report",
+    "tests/dev/test_at_req_verify.py::test_at_fr_vr_03_no_defect_report_leaks_protected_content_and_the_schema_has_no_excerpt_field"
    ],
    "note": "review 2026-12-12: durable per-task count, T10 terminal transition and escalation (asmh/verify/enforcement.py); candidate = main 25d8301 (checkpoint 6, contains batches 17-18), CI run 49065115349 green | batch 53 (run 19): refused T12 of a build task routes to T13 with one sanitized defect report (diagnosed by rule labels) or T10; defect_report.deliver outbox owner; per-task expected obligations leave out obligations a later task realises | run 24: black-box SERVICE_NOT_READY class (driver never connected) with builder-observable facts + candidate log tail in the defect report",
    "integrated_tests": [
-    "tests/dev/test_verify_lifecycle.py::test_s1_9_3_defect_report_cap_is_durable_and_ends_in_t10_with_escalation"
+    "tests/dev/test_verify_lifecycle.py::test_s1_9_3_defect_report_cap_is_durable_and_ends_in_t10_with_escalation",
+    "tests/dev/test_at_verify_compose.py::test_s1_9_3_a_failing_builder_candidate_is_reported_retried_and_its_next_run_context_shows_the_report"
    ],
    "integration_pending": [
     {
@@ -5642,10 +5819,11 @@
     {
      "with": "A",
      "item": "real-model run: a builder candidate failing a protected obligation goes VERIFYING -> FAILED_RETRYABLE (T13, one delivered defect report) -> READY (T14) and the next run's context shows the delivered report (C reads asmh.verify.api.delivered_reports)",
-     "exercise": "real-model run 21 or later"
+     "exercise": "real-model run 21 or later",
+     "exercised": "tests/dev/test_at_verify_compose.py::test_s1_9_3_a_failing_builder_candidate_is_reported_retried_and_its_next_run_context_shows_the_report (cp24: composed plane driven only by the conductor, $0 scripted model: VERIFYING -T13-> FAILED_RETRYABLE with one delivered sanitized report, -T14-> READY, leased again; the next run's TaskContext with D's real delivered_reports reader (as PiTrial composes it) shows the report; second candidate verified and merged, DONE. Fix found by it: ea53945 merge checks ignored the retried run. A paid real-model replay of the same path is an owner run, not needed to show the composition)"
     }
    ],
-   "evidence_scope": "COMPONENT"
+   "evidence_scope": "INTEGRATED"
   },
   "S1.9.4": {
    "status": "CANDIDATE_READY",
@@ -5727,7 +5905,10 @@
     "tests/dev/test_s195_recovery_qualification.py::test_the_report_is_descriptive_without_an_owner_threshold_and_never_qualifies_synthetic_cases",
     "tests/dev/test_s195_recovery_qualification.py::test_a_tampered_or_empty_corpus_is_refused",
     "tests/dev/test_cp19_run_failure_diagnosis.py::test_a_failed_run_without_a_diagnosis_was_stuck_and_is_retried_once_diagnosed",
-    "tests/dev/test_cp19_run_failure_diagnosis.py::test_an_unlabelled_failure_retries_once_and_the_second_escalates_never_loops"
+    "tests/dev/test_cp19_run_failure_diagnosis.py::test_an_unlabelled_failure_retries_once_and_the_second_escalates_never_loops",
+    "tests/dev/test_at_recovery_cancel.py::test_at_fr_sm_04_each_run_reported_failure_class_is_routed_per_the_lld_recovery_table",
+    "tests/dev/test_at_recovery_cancel.py::test_at_fr_sm_04_each_verifier_observed_failure_is_routed_per_the_lld_recovery_table",
+    "tests/dev/test_at_recovery_cancel.py::test_at_fr_sm_04_attempt_limit_is_enforced"
    ],
    "candidate": {
     "branch": "phase1/ws-d-batch-04",
@@ -5746,7 +5927,9 @@
       "tests/dev/test_integration_flow.py::test_failure_recovery_and_independent_verification"
      ]
     }
-   ]
+   ],
+   "blocked_on": "OWNER",
+   "cp24_note": "integration item exercised; FR-SM-04 recovery routing proven on the composed plane at cp24 (tests/dev/test_at_recovery_cancel.py::test_at_fr_sm_04_*). Remaining work is owner-held only: a human labels real recorded failures and the owner sets the FR-VR-08 accuracy threshold."
   },
   "S1.9.6": {
    "status": "IN_PROGRESS",
@@ -5809,10 +5992,11 @@
      ],
      "how": "CP19-07 (A/EXIT, Dec 17): QualifiedTrialRunner(verification_plane_of=) composes verification_plane for the trial project it creates; the plane's verification/system/integration workers are the only verification path (caller stand-ins refused); batch-91 cumulative A patch applied"
     }
-   ]
+   ],
+   "cp24_note": "unchanged: level 4 semantic judge is phase 4 (calibrated_judge); FR-VR-05 held OWNER."
   },
   "S1.9.7": {
-   "status": "IMPLEMENTED",
+   "status": "CANDIDATE_READY",
    "evidence": [
     "governance/handoffs/phase1-ws-d-batch-11.md",
     "tests/dev/test_verify_isolation.py",
@@ -5871,11 +6055,17 @@
     "tests/dev/test_verification_attempts.py::test_an_attempt_that_ran_without_a_result_is_aborted_not_missing",
     "tests/dev/test_verification_attempts.py::test_a_crash_between_start_and_result_is_aborted_on_recovery_and_retries_are_new_attempts",
     "tests/dev/test_verification_attempts.py::test_attempts_are_immutable_and_duplicate_or_forged_entries_are_flagged",
-    "tests/dev/test_evidence_attempt_binding.py::test_an_attempt_without_a_full_source_commit_is_refused"
+    "tests/dev/test_evidence_attempt_binding.py::test_an_attempt_without_a_full_source_commit_is_refused",
+    "tests/dev/test_evidence.py::test_verifier_rejects"
    ],
    "candidate": {
-    "branch": "phase1/ws-d-batch-47",
-    "handoff": "governance/handoffs/phase1-ws-d-batch-47.md"
+    "branch": "phase1/ws-exit-cp24-wip",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-d-batch-47",
+     "handoff": "governance/handoffs/phase1-ws-d-batch-47.md"
+    }
    },
    "integration_pending": [
     {
@@ -5886,7 +6076,11 @@
     }
    ],
    "note": "batch 42 (review CP16-01): every verification execution is an immutable record:verification_attempt (STARTED -> EXECUTED/ABORTED/NOT_EXECUTED) read from the event log by attempts_of; IMPLEMENTED until exact-commit CI",
-   "evidence_scope": "COMPONENT"
+   "evidence_scope": "INTEGRATED",
+   "integrated_tests": [
+    "tests/dev/test_integration_flow.py::test_the_plane_composes_the_verification_executor_and_never_downgrades_a_microvm"
+   ],
+   "cp24_status_change": "IMPLEMENTED -> CANDIDATE_READY (builder, cp24): its integration item exercised (KVM runs + plane composition); AT-FR-VR-16 proven"
   },
   "S1.9.8": {
    "status": "CANDIDATE_READY",
@@ -5922,10 +6116,15 @@
     "tests/dev/test_rubrics.py::test_threshold_is_compared_with_the_unrounded_weighted_score"
    ],
    "candidate": {
-    "branch": "phase1/ws-d-batch-19",
-    "handoff": "governance/handoffs/phase1-ws-d-batch-19.md",
-    "commit": "25d830110e76b59e35de39ed0dfe5c8c0d8e409a",
-    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/49065115349"
+    "branch": "phase1/ws-exit-integration",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-d-batch-19",
+     "handoff": "governance/handoffs/phase1-ws-d-batch-19.md",
+     "commit": "25d830110e76b59e35de39ed0dfe5c8c0d8e409a",
+     "ci_run": "https://github.com/pmgarg/asmh/actions/runs/49065115349"
+    }
    },
    "integration_pending": [
     {
@@ -5941,16 +6140,47 @@
        "tests/dev/test_signed_evidence.py",
        "tests/dev/test_registers.py::test_str11_store_provenance"
       ]
-     }
+     },
+     "cp24": {
+      "verdict": "OPEN",
+      "waits_on": [
+       "CODE"
+      ],
+      "why": "no composition builds a per-project RubricScorer over asmh.verify.signed_evidence.StoreHeldEvidence (only the registers name it); A+D: compose it per project on the plane. FR-VR-17 held CODE."
+     },
+     "exercised": "cp24 round 3 (y3): tests/dev/test_at_rubric_composed.py (ControlPlane.rubric_scorer over StoreHeldEvidence on B's signed evidence store)"
     },
     {
      "with": "A",
      "item": "rubric_score.submit proposal routed to RubricScorer.submit; human_review_decide through the API with B's role records",
-     "exercise": "exercise in the A-B-C-D integration checkpoint (tools/integration_checkpoint.py, tests/dev/test_integration_flow.py) before phase 1 exit"
+     "exercise": "exercise in the A-B-C-D integration checkpoint (tools/integration_checkpoint.py, tests/dev/test_integration_flow.py) before phase 1 exit",
+     "cp24": {
+      "verdict": "OPEN",
+      "waits_on": [
+       "CODE",
+       "OWNER",
+       "CR"
+      ],
+      "why": "ControlPlane.proposal_pipeline passes no scorer_of/judge_job_of to asmh.verify.proposals (rubric_score.submit is not routed) and no API human_review_decide route exists (A/C). derivation_scope rubric items need an owner decision; the gate clause is release-bound (CR draft). Every phase 1 score routes to HUMAN_REVIEW (calibrated_judge is phase 4)."
+     },
+     "exercised": "cp24 round 3 (y3): tests/dev/test_at_rubric_composed.py (proposal_pipeline scorer_of/judge_job_of; API verification_decision -> human_decide -> record_scope_review)"
+    },
+    {
+     "item": "derivation_scope rubric items are an owner decision (ControlPlane.rubric_of refuses every rubric_score.submit until set); the 'fails the gate' clause is release-bound (cp23-CR-DRAFT-D-release-bound-gate-items)",
+     "cp24": {
+      "verdict": "OPEN",
+      "waits_on": [
+       "OWNER",
+       "CR"
+      ]
+     }
     }
    ],
    "evidence_scope": "COMPONENT",
-   "limitations": "Component evidence only. Not on a production path in phase 1: StoreHeldEvidence is not composed into a rubric scorer and rubric_score.submit is not routed to RubricScorer.submit by A's proposal pipeline; every phase 1 score routes to HUMAN_REVIEW because calibrated_judge is a phase 4 capability (S1.17.13). Both integration items stay open."
+   "limitations": "Component evidence only. Not on a production path in phase 1: StoreHeldEvidence is not composed into a rubric scorer and rubric_score.submit is not routed to RubricScorer.submit by A's proposal pipeline; every phase 1 score routes to HUMAN_REVIEW because calibrated_judge is a phase 4 capability (S1.17.13). Both integration items stay open.",
+   "integrated_tests": [
+    "tests/dev/test_at_rubric_composed.py"
+   ]
   },
   "S1.9.9": {
    "status": "IN_PROGRESS",
@@ -6003,7 +6233,14 @@
     {
      "with": "owner+independent verifier",
      "item": "Z6 held-out verifier suite (format asmh-verifier-suite/1, kind HELD_OUT) authored outside the repo and never given to the builder; run under the verification controller's signer (sign_result), owner approves the suite digest; release promotion checks qualification_problems(envelope, executor, approved_suites, verifier) == [] (MICROVM required, needs S1.9.7 executor)",
-     "exercise": "before any release-grade verifier claim (phase 1 exit report states DESCRIPTIVE until then)"
+     "exercise": "before any release-grade verifier claim (phase 1 exit report states DESCRIPTIVE until then)",
+     "cp24": {
+      "verdict": "OPEN",
+      "waits_on": [
+       "OWNER"
+      ],
+      "why": "owner-held: author the held-out suite outside the repo, approve its digest, run it under MICROVM on the KVM runner. Code is ready (check/suite_problems/approval_packet)."
+     }
     }
    ]
   },
@@ -6126,6 +6363,22 @@
     "tests/dev/test_integration_flow.py::test_failure_recovery_and_independent_verification",
     "tests/dev/test_gates_composed.py::test_s1_11_gates_on_the_composed_control_plane_revocation_stale_and_expiry_job",
     "tests/dev/test_verify_composed.py::test_s1_9_1_composed_revoked_evidence_never_satisfies_t12"
+   ],
+   "integration_pending": [
+    {
+     "item": "Evidence currency from the live, independently measured verification environment (verifier image digest, executor identity, dependency lockfile, verification config; pinned per project) is checked at task, merge and system gates (3b63004, 2d0fa49; tests test_cp22d_env_currency, test_cp23_fix_verify), awaiting independent review. The release-gate check has no phase 1 production trigger (release entities are enabled only in phase 4; release-bound CR draft undecided); automatic task re-verification is left for a later CR (bounded manual path now); the product-validation image is run by tag after its content id is read (small TOCTOU window, P3).",
+     "source": "owner decision 2026-12-18 10:24 UTC on CR-DRAFT-Fverify-07 (option B rejected: staleness at task, merge, system and release gates in phase 1)",
+     "since": "2026-12-18",
+     "from_builder_hold": true,
+     "cp24": {
+      "verdict": "OPEN",
+      "waits_on": [
+       "CR",
+       "PHASE"
+      ],
+      "why": "task, merge and system gates check evidence currency (test_cp22d_env_currency.py, test_cp23_fix_verify.py); the release-gate check has no phase 1 trigger (releases are phase 4; release-bound CR draft undecided); automatic re-verification is left to a later CR. FR-VR-11 held OWNER."
+     }
+    }
    ]
   },
   "S1.11.1": {
@@ -6250,10 +6503,15 @@
    ],
    "independent_review": null,
    "candidate": {
-    "branch": "phase1/ws-d-batch-19",
-    "handoff": "governance/handoffs/phase1-ws-d-batch-19.md",
-    "commit": "25d830110e76b59e35de39ed0dfe5c8c0d8e409a",
-    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/49065115349"
+    "branch": "phase1/ws-exit-cp24-wip",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-d-batch-19",
+     "handoff": "governance/handoffs/phase1-ws-d-batch-19.md",
+     "commit": "25d830110e76b59e35de39ed0dfe5c8c0d8e409a",
+     "ci_run": "https://github.com/pmgarg/asmh/actions/runs/49065115349"
+    }
    },
    "requirements": [
     "FR-GT-05",
@@ -6271,7 +6529,9 @@
     "tests/dev/test_gate_service.py::test_a_signed_evidence_revocation_turns_the_gate_stale_and_is_logged",
     "tests/dev/test_gate_service.py::test_the_persisted_state_is_never_taken_on_trust",
     "tests/dev/test_gate_service.py::test_one_evaluation_reads_inputs_and_evidence_once",
-    "tests/dev/test_gate_service.py::test_gate_use_needs_the_required_artifacts"
+    "tests/dev/test_gate_service.py::test_gate_use_needs_the_required_artifacts",
+    "tests/dev/test_at_gate_binds_composed.py::test_the_gates_check_the_planes_approvals_with_bs_one_canonical_binds_digest",
+    "tests/dev/test_at_gate_binds_composed.py::test_at_fr_gt_05_a_new_version_of_a_bound_artifact_marks_its_approval_stale_in_the_same_transaction"
    ],
    "integration_pending": [
     {
@@ -6287,7 +6547,8 @@
        "tests/dev/test_gate_readiness.py",
        "tests/dev/test_approvals.py"
       ]
-     }
+     },
+     "exercised": "tests/dev/test_at_gate_binds_composed.py::test_the_gates_check_the_planes_approvals_with_bs_one_canonical_binds_digest (cp24: stale item; asmh.gates.approvals imports B's asmh.policy.api.binds_digest, the digest B stored for a plane-granted approval is the one the gates' binding check recomputes, non-canonical binds refused). The release readiness guards (L03/L08) that also use it are reachable only when releases are enabled (phase 4)"
     },
     {
      "with": "A",
@@ -6323,12 +6584,17 @@
     }
    ],
    "note": "review 2026-12-12 A04: dependency and evidence-revocation invalidation turn gates STALE (stale_mark, evidence_revoked), current() recomputes; candidate = main 25d8301 (checkpoint 6, contains batches 17-18), CI run 49065115349 green",
-   "evidence_scope": "COMPONENT",
+   "evidence_scope": "INTEGRATED",
    "integrated_tests": [
+    "tests/dev/test_at_gate_binds_composed.py",
+    "tests/dev/test_at_gate_binds_composed.py::test_at_fr_gt_05_a_new_version_of_a_bound_artifact_marks_its_approval_stale_in_the_same_transaction",
+    "tests/dev/test_at_gate_binds_composed.py::test_the_gates_check_the_planes_approvals_with_bs_one_canonical_binds_digest",
+    "tests/dev/test_at_gt05_qualification_evidence_stale.py",
     "tests/dev/test_gates_composed.py::test_s1_11_gates_on_the_composed_control_plane_revocation_stale_and_expiry_job",
     "tests/dev/test_gates_stale_composed.py::test_a_superseded_requirement_turns_its_gates_stale_in_the_same_transaction"
    ],
-   "limitations": "The B binds-digest item stays open: D's release readiness guards (staging_readiness / production_readiness, L03/L08) use B's binds_digest but are only reachable when releases are enabled (phase 4, R31); component tests only (tests/dev/test_gate_readiness.py, tests/dev/test_approvals.py)."
+   "limitations": "cp24: B's binds digest proven on a composed approval; artifact-version restale in the same transaction (test_at_gate_binds_composed.py). FR-GT-05 stays held (CODE): evidence-id bindings kept in D's protected store go STALE only at use and by the restale sweep, not in the transaction. Release readiness guards are phase 4.",
+   "limitations_before_cp24": "The B binds-digest item stays open: D's release readiness guards (staging_readiness / production_readiness, L03/L08) use B's binds_digest but are only reachable when releases are enabled (phase 4, R31); component tests only (tests/dev/test_gate_readiness.py, tests/dev/test_approvals.py)."
   },
   "S1.12.1": {
    "status": "CANDIDATE_READY",
@@ -6462,10 +6728,15 @@
    ],
    "independent_review": null,
    "candidate": {
-    "branch": "phase1/ws-b-policy",
-    "handoff": "governance/handoffs/phase1-ws-b-batch-10.md",
-    "commit": "506f94e0d1029151cfe4e9802a394d191cdf0a52",
-    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/49095255453"
+    "branch": "phase1/ws-exit-cp24-wip",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-b-policy",
+     "handoff": "governance/handoffs/phase1-ws-b-batch-10.md",
+     "commit": "506f94e0d1029151cfe4e9802a394d191cdf0a52",
+     "ci_run": "https://github.com/pmgarg/asmh/actions/runs/49095255453"
+    }
    },
    "requirements": [
     "FR-KN-01"
@@ -6478,37 +6749,48 @@
     "tests/dev/test_project_memory.py::test_benign_entries_pass_the_screen",
     "tests/dev/test_thread_proposals.py::test_derived_ids_are_well_formed_and_deterministic",
     "tests/dev/test_thread_proposals.py::test_memory_commit_and_retry_return_the_same_record",
-    "tests/dev/test_thread_proposals.py::test_memory_refusals_are_recorded_and_stay_refused_on_retry"
+    "tests/dev/test_thread_proposals.py::test_memory_refusals_are_recorded_and_stay_refused_on_retry",
+    "tests/dev/test_at_project_memory_context.py::test_at_fr_kn_01_project_memory_reaches_runs_only_through_the_context_builder_of_its_own_project",
+    "tests/dev/test_at_project_memory_context.py::test_retrieval_trusts_no_record_on_its_word"
    ],
    "code_refs": [
     "asmh/thread/memory.py",
     "asmh/thread/proposals.py"
    ],
-   "evidence_scope": "COMPONENT",
+   "evidence_scope": "INTEGRATED",
    "integrated_tests": [
     "tests/dev/test_integration_flow.py::test_discovery_and_elicitation_runs_submit_their_work_as_proposals_on_the_composed_plane",
     "tests/dev/test_project_memory_composed.py::test_a_builder_run_writes_memory_only_through_the_pipeline_and_poisoned_entries_are_rejected",
-    "tests/dev/test_project_memory_composed.py::test_reads_serve_only_the_run_identitys_own_project"
+    "tests/dev/test_project_memory_composed.py::test_reads_serve_only_the_run_identitys_own_project",
+    "tests/dev/test_at_project_memory_context.py::test_at_fr_kn_01_project_memory_reaches_runs_only_through_the_context_builder_of_its_own_project",
+    "tests/dev/test_at_project_memory_context.py::test_retrieval_trusts_no_record_on_its_word"
    ],
    "integration_pending": [
     {
-     "item": "project memory retrieval into context bundles is not composed (only memory.propose commits on the plane)"
+     "item": "project memory retrieval into context bundles is not composed (only memory.propose commits on the plane)",
+     "exercised": "tests/dev/test_at_project_memory_context.py::test_at_fr_kn_01_project_memory_reaches_runs_only_through_the_context_builder_of_its_own_project, tests/dev/test_at_project_memory_context.py::test_retrieval_trusts_no_record_on_its_word (cp24, 4ab51d9: TaskContext.build, the bundle port PiTrial composes, carries the project's ACCEPTED memory entries re-checked at read; two projects on durable SQLite, real PolicyEngine and pipeline)"
     }
    ],
-   "limitations": "Integration (CP18-08): memory.propose commits on the composed plane; ProjectMemory reads (retrieval, screening at read) are component-tested only."
+   "limitations": "cp24: retrieval and read-time screening composed into every worker's context bundle (test_at_project_memory_context.py); writes only through memory.propose.",
+   "limitations_before_cp24": "Integration (CP18-08): memory.propose commits on the composed plane; ProjectMemory reads (retrieval, screening at read) are component-tested only."
   },
   "S1.13.1": {
-   "status": "CANDIDATE_READY",
+   "status": "IN_PROGRESS",
    "evidence": [
     "tests/dev/test_privacy.py",
     "governance/handoffs/phase1-ws-b-batch-06.md"
    ],
    "independent_review": null,
    "candidate": {
-    "branch": "phase1/ws-b-policy",
-    "handoff": "governance/handoffs/phase1-ws-b-batch-06.md",
-    "commit": "43e2cf951469396bec71d7fe8f6d634f730574c1",
-    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/48971128746"
+    "branch": "phase1/ws-exit-integration",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-b-policy",
+     "handoff": "governance/handoffs/phase1-ws-b-batch-06.md",
+     "commit": "43e2cf951469396bec71d7fe8f6d634f730574c1",
+     "ci_run": "https://github.com/pmgarg/asmh/actions/runs/48971128746"
+    }
    },
    "requirements": [
     "NFR-PR-01",
@@ -6528,13 +6810,55 @@
    "evidence_scope": "COMPONENT",
    "integration_pending": [
     {
-     "item": "LifecycleJob runs retention on the plane's MaintenanceJobs in the composed test; the production runner composes no ProtectedStore/Kms and writes no phase 1 data class there yet (A decides which data, e.g. prompt-trace bodies from C's collector)"
+     "item": "LifecycleJob runs retention on the plane's MaintenanceJobs in the composed test; the production runner composes no ProtectedStore/Kms and writes no phase 1 data class there yet (A decides which data, e.g. prompt-trace bodies from C's collector)",
+     "cp24": {
+      "verdict": "OPEN",
+      "waits_on": [
+       "CODE",
+       "OWNER",
+       "CR"
+      ],
+      "why": "ControlPlane.compose_data_protection composes it and the AT tests run on the composed plane (test_at_data_protection_composed.py, test_data_lifecycle_composed.py), but no production composition root calls compose_data_protection (asmh/evals/production.py refuses any plane whose data_protection_problems is non-empty, fail closed; nothing in asmh/ or tools/ builds such a plane). Needs A: a production root that composes it; OWNER: the encrypted volume and a separate KMS custodian target (Fpolicy-08); CR: external anchor for whole-state rollback."
+     },
+     "exercised": "cp24 round 4 (z1): asmh/evals/deployment.py production root composes data protection, backups and the restore drill; qualified entry refuses on any gap: tests/dev/test_at_production_root.py"
+    },
+    {
+     "item": "Per-project envelope encryption, project-bound keys, data-class tagging and enforcement, owner-signed key revocation/reinstatement/crypto-shred, legal holds and signed deletion proofs are composed by ControlPlane.compose_data_protection (34e4d8d, 1f87220, 6417f93, facd1ba) and tested on the composed plane, but no production composition root composes data protection (the qualified runner and sensitive data classes fail closed: Fcold-05 residual), whole-state rollback of store+KMS+anchor+witness needs an external anchor (CR) (the TLS 1.3 probe now runs against the composed plane's API: tests/dev/test_at_data_protection_composed.py::test_at_nfr_pr_04_the_composed_planes_api_speaks_only_tls_1_3_and_its_store_is_sealed_per_project, cp24). AT-NFR-PR-01/02/04 stay open.",
+     "source": "checkpoint 22 re-review and correction prompt B1; owner decision 2026-12-18 on CR-DRAFT-Fpolicy-05 (modified A: encrypted disk is a temporary development mitigation only; per-project encryption stays phase 1)",
+     "since": "2026-12-18",
+     "from_builder_hold": true,
+     "cp24": {
+      "verdict": "OPEN",
+      "waits_on": [
+       "CODE",
+       "OWNER",
+       "CR"
+      ],
+      "why": "see the item above"
+     },
+     "exercised": "cp24 round 4 (z1): asmh/evals/deployment.py production root composes data protection, backups and the restore drill; qualified entry refuses on any gap: tests/dev/test_at_production_root.py"
+    },
+    {
+     "item": "owner provisions $ASMH_DATA_PROTECTION_CONFIG (asmh-data-protection-deployment/1: dm-crypt data/backups/drills/evidence/artifacts/logs/temp roots, separate kms_custody_root, 32-byte custodian key file 0600 outside the checkout); whole-state rollback needs the external-anchor CR (known item K1)",
+     "cp24": {
+      "verdict": "OPEN",
+      "waits_on": [
+       "OWNER",
+       "CR"
+      ]
+     }
     }
    ],
-   "limitations": "Integration (CP18-08): Component tests only (tests/dev/test_privacy.py); no composed store uses envelope encryption.",
+   "limitations": "cp24: per-project envelope encryption, data classes, retention with signed deletion proofs and the TLS 1.3 API are composed by ControlPlane.compose_data_protection and proven on the composed plane; no production composition root composes data protection yet (qualified trials fail closed), see the open items.",
    "integrated_tests": [
+    "tests/dev/test_at_data_protection_composed.py",
+    "tests/dev/test_at_data_protection_composed.py::test_at_nfr_pr_02_03_retention_hold_and_backups_on_the_composed_plane",
+    "tests/dev/test_at_data_protection_composed.py::test_at_nfr_pr_04_the_composed_planes_api_speaks_only_tls_1_3_and_its_store_is_sealed_per_project",
+    "tests/dev/test_at_production_root.py",
     "tests/dev/test_data_lifecycle_composed.py::test_expired_records_are_shredded_by_the_planes_job_with_a_signed_proof_and_holds_win"
-   ]
+   ],
+   "status_before_hold": "CANDIDATE_READY",
+   "limitations_before_cp24": "Integration (CP18-08): Component tests only (tests/dev/test_privacy.py); no composed store uses envelope encryption."
   },
   "S1.13.2": {
    "status": "CANDIDATE_READY",
@@ -6544,10 +6868,15 @@
    ],
    "independent_review": null,
    "candidate": {
-    "branch": "phase1/ws-b-policy",
-    "handoff": "governance/handoffs/phase1-ws-b-batch-06.md",
-    "commit": "43e2cf951469396bec71d7fe8f6d634f730574c1",
-    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/48971128746"
+    "branch": "phase1/ws-exit-integration",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-b-policy",
+     "handoff": "governance/handoffs/phase1-ws-b-batch-06.md",
+     "commit": "43e2cf951469396bec71d7fe8f6d634f730574c1",
+     "ci_run": "https://github.com/pmgarg/asmh/actions/runs/48971128746"
+    }
    },
    "requirements": [
     "NFR-PR-03"
@@ -6562,11 +6891,33 @@
    "evidence_scope": "COMPONENT",
    "integration_pending": [
     {
-     "item": "legal holds and signed deletion proofs run through LifecycleJob on the plane's MaintenanceJobs in the composed test; same production composition as S1.13.1 (A); TLS 1.3 probe not run against the composed API server"
+     "item": "legal holds and signed deletion proofs run through LifecycleJob on the plane's MaintenanceJobs in the composed test; same production composition as S1.13.1 (A); TLS 1.3 probe not run against the composed API server",
+     "cp24": {
+      "verdict": "OPEN",
+      "waits_on": [
+       "CODE",
+       "OWNER"
+      ],
+      "why": "holds and proofs run through LifecycleJob on the composed plane (test_at_data_protection_composed.py::test_at_nfr_pr_02_03_*) and the TLS 1.3 probe now runs against the composed API (::test_at_nfr_pr_04_*, cp24). Still open: no production composition root composes data protection (same as S1.13.1, A) and its encrypted volume/custodian (OWNER)."
+     },
+     "exercised": "cp24 round 4 (z1): asmh/evals/deployment.py production root composes data protection, backups and the restore drill; qualified entry refuses on any gap: tests/dev/test_at_production_root.py"
+    },
+    {
+     "item": "owner provisions $ASMH_DATA_PROTECTION_CONFIG (asmh-data-protection-deployment/1: dm-crypt data/backups/drills/evidence/artifacts/logs/temp roots, separate kms_custody_root, 32-byte custodian key file 0600 outside the checkout); whole-state rollback needs the external-anchor CR (known item K1)",
+     "cp24": {
+      "verdict": "OPEN",
+      "waits_on": [
+       "OWNER",
+       "CR"
+      ]
+     }
     }
    ],
    "limitations": "Integration (CP18-08): Component tests only.",
    "integrated_tests": [
+    "tests/dev/test_at_data_protection_composed.py",
+    "tests/dev/test_at_data_protection_composed.py::test_at_nfr_pr_02_03_retention_hold_and_backups_on_the_composed_plane",
+    "tests/dev/test_at_production_root.py",
     "tests/dev/test_data_lifecycle_composed.py::test_expired_records_are_shredded_by_the_planes_job_with_a_signed_proof_and_holds_win"
    ]
   },
@@ -6611,17 +6962,22 @@
    ]
   },
   "S1.13.4": {
-   "status": "CANDIDATE_READY",
+   "status": "IN_PROGRESS",
    "evidence": [
     "tests/dev/test_restore_drill.py",
     "governance/handoffs/phase1-ws-b-batch-06.md"
    ],
    "independent_review": null,
    "candidate": {
-    "branch": "phase1/ws-b-policy",
-    "handoff": "governance/handoffs/phase1-ws-b-batch-06.md",
-    "commit": "43e2cf951469396bec71d7fe8f6d634f730574c1",
-    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/48971128746"
+    "branch": "phase1/ws-exit-integration",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-b-policy",
+     "handoff": "governance/handoffs/phase1-ws-b-batch-06.md",
+     "commit": "43e2cf951469396bec71d7fe8f6d634f730574c1",
+     "ci_run": "https://github.com/pmgarg/asmh/actions/runs/48971128746"
+    }
    },
    "requirements": [
     "NFR-PR-07"
@@ -6638,14 +6994,51 @@
    "evidence_scope": "COMPONENT",
    "integration_pending": [
     {
-     "item": "BackupSchedule (backup daily, drill monthly) runs on the plane's MaintenanceJobs in the composed test; the production runner does not yet pass ControlPlane.maintenance(restore=BackupSchedule(...).drill) nor register its backup job (A)"
+     "item": "BackupSchedule (backup daily, drill monthly) runs on the plane's MaintenanceJobs in the composed test; the production runner does not yet pass ControlPlane.maintenance(restore=BackupSchedule(...).drill) nor register its backup job (A)",
+     "cp24": {
+      "verdict": "OPEN",
+      "waits_on": [
+       "CODE",
+       "OWNER"
+      ],
+      "why": "the plane's maintenance jobs back up and drill (test_restore_drill_composed.py, test_at_data_protection_composed.py::test_at_nfr_pr_02_03_*), but no production root registers the backup job or the monthly drill (A, same gap as S1.13.1); recovery from a lost KMS needs the owner's separate custodian target."
+     },
+     "exercised": "cp24 round 4 (z1): asmh/evals/deployment.py production root composes data protection, backups and the restore drill; qualified entry refuses on any gap: tests/dev/test_at_production_root.py"
+    },
+    {
+     "item": "Encrypted backups, KMS custody backups and the restore drill (restored data decrypts with the live KMS; shredded projects unrecoverable from every backup) run on the composed plane's maintenance jobs, but no production root registers the backup job or the monthly drill (same composition gap as S1.13.1), and recovery from a lost KMS is not proved (separate custodian target is an owner decision). AT-NFR-PR-07 stays open.",
+     "source": "checkpoint 22 re-review and correction prompt B1; owner decision 2026-12-18 on CR-DRAFT-Fpolicy-05",
+     "since": "2026-12-18",
+     "from_builder_hold": true,
+     "cp24": {
+      "verdict": "OPEN",
+      "waits_on": [
+       "CODE",
+       "OWNER"
+      ],
+      "why": "see the item above"
+     },
+     "exercised": "cp24 round 4 (z1): asmh/evals/deployment.py production root composes data protection, backups and the restore drill; qualified entry refuses on any gap: tests/dev/test_at_production_root.py"
+    },
+    {
+     "item": "owner provisions $ASMH_DATA_PROTECTION_CONFIG (asmh-data-protection-deployment/1: dm-crypt data/backups/drills/evidence/artifacts/logs/temp roots, separate kms_custody_root, 32-byte custodian key file 0600 outside the checkout); whole-state rollback needs the external-anchor CR (known item K1)",
+     "cp24": {
+      "verdict": "OPEN",
+      "waits_on": [
+       "OWNER",
+       "CR"
+      ]
+     }
     }
    ],
    "limitations": "Integration (CP18-08): backup_all/restore_drill are component-tested on real SQLite stores; no composed schedule runs them.",
    "integrated_tests": [
-    "tests/dev/test_restore_drill_composed.py::test_the_planes_jobs_back_up_and_the_monthly_drill_restores_into_a_clean_directory",
-    "tests/dev/test_restore_drill_composed.py::test_a_drill_with_no_backup_a_corrupt_one_or_a_stale_one_fails_and_is_recorded"
-   ]
+    "tests/dev/test_at_data_protection_composed.py",
+    "tests/dev/test_at_production_root.py",
+    "tests/dev/test_restore_drill_composed.py::test_a_drill_with_no_backup_a_corrupt_one_or_a_stale_one_fails_and_is_recorded",
+    "tests/dev/test_restore_drill_composed.py::test_the_planes_jobs_back_up_and_the_monthly_drill_restores_into_a_clean_directory"
+   ],
+   "status_before_hold": "CANDIDATE_READY"
   },
   "S1.13.5": {
    "status": "CANDIDATE_READY",
@@ -6910,7 +7303,14 @@
    "evidence_scope": "COMPONENT",
    "integration_pending": [
     {
-     "item": "harness release records (asmh/security/harness_release.py) are not composed: release stays disabled until phase 4"
+     "item": "harness release records (asmh/security/harness_release.py) are not composed: release stays disabled until phase 4",
+     "cp24": {
+      "verdict": "OPEN",
+      "waits_on": [
+       "PHASE"
+      ],
+      "why": "release is runtime-disabled until phase 4 by the frozen plan; AT-NFR-SE-06 (unsigned harness build refused) is proven by tests/dev/test_harness_release.py at component level. Closing it in phase 1 needs the phase 1 scope CR to move the composition (owner)."
+     }
     }
    ],
    "limitations": "Integration (CP18-08): Release is disabled at runtime in phase 1 (enablement); component tests only."
@@ -7237,7 +7637,7 @@
    ]
   },
   "S1.16.3": {
-   "status": "IMPLEMENTED",
+   "status": "CANDIDATE_READY",
    "evidence": [
     "governance/handoffs/phase1-ws-d-batch-02.md",
     "tests/dev/test_verify_obligations_jobs.py",
@@ -7246,8 +7646,13 @@
    ],
    "independent_review": null,
    "candidate": {
-    "branch": "phase1/ws-d-batch-27",
-    "handoff": "governance/handoffs/phase1-ws-d-batch-27.md"
+    "branch": "phase1/ws-exit-integration",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-d-batch-27",
+     "handoff": "governance/handoffs/phase1-ws-d-batch-27.md"
+    }
    },
    "requirements": [
     "FR-VR-22"
@@ -7266,8 +7671,12 @@
     "tests/dev/test_verify_test_jobs.py::test_ended_job_without_a_usable_test_is_reported_not_reordered",
     "tests/dev/test_verify_test_jobs.py::test_fail_closed_without_store_design_or_known_requirements"
    ],
-   "evidence_scope": "COMPONENT",
-   "note": "batch 27: ProtectedTestJobs.order_missing orders TEST_AUTHORING jobs for tier-2 obligations of the current design without a usable protected test (P07); IMPLEMENTED until CI of the exact commit"
+   "evidence_scope": "INTEGRATED",
+   "note": "batch 27: ProtectedTestJobs.order_missing orders TEST_AUTHORING jobs for tier-2 obligations of the current design without a usable protected test (P07); IMPLEMENTED until CI of the exact commit",
+   "cp24_note": "unchanged: no composed test proves AT-FR-VR-22 on the plane (job proposals from a builder or planner refused through the plane's proposal pipeline/scheduler, the TEST_AUTHORING mount profile of a plane-launched run); component tests only. Builder work (test).",
+   "integrated_tests": [
+    "tests/dev/test_at_vr22_composed.py::test_at_fr_vr_22_every_clause_on_the_composed_plane"
+   ]
   },
   "S1.16.4": {
    "status": "CANDIDATE_READY",
@@ -7491,15 +7900,20 @@
    }
   },
   "S1.16.9": {
-   "status": "IMPLEMENTED",
+   "status": "CANDIDATE_READY",
    "evidence": [
     "tests/dev/test_requirements.py",
     "governance/handoffs/phase1-ws-c-batch-05.md"
    ],
    "independent_review": null,
    "candidate": {
-    "branch": "phase1/ws-c-batch-18",
-    "handoff": "governance/handoffs/phase1-ws-c-batch-18.md"
+    "branch": "phase1/ws-exit-cp24-wip",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-c-batch-18",
+     "handoff": "governance/handoffs/phase1-ws-c-batch-18.md"
+    }
    },
    "requirements": [
     "FR-RQ-11"
@@ -7511,9 +7925,12 @@
    "acceptance_tests": [
     "tests/dev/test_requirements.py::test_proposal_kind_rules_fr_rq_11",
     "tests/dev/test_requirements.py::test_design_task_cannot_submit_requirement_draft",
-    "tests/dev/test_req_proposals.py::test_draft_and_derive_keep_fr_rq_11_and_sr_14"
+    "tests/dev/test_req_proposals.py::test_draft_and_derive_keep_fr_rq_11_and_sr_14",
+    "tests/dev/test_at_gates_api.py::test_at_fr_rq_11_cx_1_a_child_citing_a_parent_criterion_but_adding_behaviour_is_not_approved",
+    "tests/dev/test_requirements_composed.py::test_behaviour_adding_child_is_approved_only_through_bs_spec_approval",
+    "tests/dev/test_requirements_composed.py::test_child_within_scope_waits_for_the_independent_scope_review"
    ],
-   "evidence_scope": "COMPONENT",
+   "evidence_scope": "INTEGRATED",
    "evidence_levels": {
     "levels": {
      "engine": [
@@ -7522,10 +7939,17 @@
      ]
     },
     "legend": "component < engine (persisted K2) < runtime (real process/container) / evidence (signed, stored) < composed (ControlPlane A+B+C+D)"
-   }
+   },
+   "integrated_tests": [
+    "tests/dev/test_at_gates_api.py::test_at_fr_rq_11_cx_1_a_child_citing_a_parent_criterion_but_adding_behaviour_is_not_approved",
+    "tests/dev/test_cp25_at_fr_rq_11.py::test_at_fr_rq_11_a_design_runs_requirement_draft_is_rejected_on_the_composed_run_api",
+    "tests/dev/test_requirements_composed.py::test_behaviour_adding_child_is_approved_only_through_bs_spec_approval",
+    "tests/dev/test_requirements_composed.py::test_child_within_scope_waits_for_the_independent_scope_review"
+   ],
+   "cp24_status_change": "IMPLEMENTED -> CANDIDATE_READY (builder, cp24): no integration item; AT-FR-RQ-11 proven (composed SPEC approval of a behaviour-adding child)"
   },
   "S1.17.1": {
-   "status": "IMPLEMENTED",
+   "status": "CANDIDATE_READY",
    "evidence": [
     "governance/handoffs/phase1-ws-d-batch-06.md",
     "tests/dev/test_integration_controller.py",
@@ -7596,11 +8020,18 @@
     "tests/dev/test_merge_dependency_admission.py::test_export_tree_writes_exactly_the_tree_into_an_empty_directory",
     "tests/dev/test_merge_dependency_admission.py::test_a_dependency_check_that_raises_refuses_the_merge",
     "tests/dev/test_dependency_build_merge_composed.py::test_an_admission_revoked_after_authorisation_stops_the_merge_at_i01",
-    "tests/dev/test_dependency_build_merge_composed.py::test_an_unmediated_manifest_in_the_merge_tree_is_refused"
+    "tests/dev/test_dependency_build_merge_composed.py::test_an_unmediated_manifest_in_the_merge_tree_is_refused",
+    "tests/dev/test_at_merge_composed.py::test_at_fr_tg_12_h08n_cases_then_merge_positive_on_the_composed_plane",
+    "tests/dev/test_at_merge_composed.py::test_a_dependency_check_that_could_not_run_is_a_wait_never_a_refusal_for_good"
    ],
    "candidate": {
-    "branch": "phase1/ws-d-batch-47",
-    "handoff": "governance/handoffs/phase1-ws-d-batch-47.md"
+    "branch": "phase1/ws-exit-cp24-wip",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-d-batch-47",
+     "handoff": "governance/handoffs/phase1-ws-d-batch-47.md"
+    }
    },
    "integration_pending": [
     {
@@ -7617,7 +8048,8 @@
       "tests": [
        "tests/dev/test_integration_controller.py"
       ]
-     }
+     },
+     "exercised": "tests/dev/test_at_merge_composed.py::test_at_fr_tg_12_h08n_cases_then_merge_positive_on_the_composed_plane (cp24, 3b575a7: ControlPlane.merge_adapter records B's source provenance naming the gate evidence before guarded_update(ProtectedBranchGuard) moves main; real repository host)"
     },
     {
      "with": "A",
@@ -7647,7 +8079,8 @@
     {
      "with": "A",
      "item": "C02.9: compose asmh.verify.api.proposal_committers(...) into ControlPlane.proposal_pipeline() (ports: protected_store_of, obligation_of from the current design compilation, approved_criteria_of, critical_of, test_body_of from the run's output, request_test_review via B approvals, integration_of; scorer_of + judge_job_of for rubric_score.submit)",
-     "exercise": "phase 1 exit runs (QA run submits protected tests, builder requests a merge)"
+     "exercise": "phase 1 exit runs (QA run submits protected tests, builder requests a merge)",
+     "exercised": "tests/dev/test_at_merge_composed.py::test_at_fr_tg_12_h08n_cases_then_merge_positive_on_the_composed_plane (cp24: a RUNNING builder's merge.request through ControlPlane.proposal_pipeline is committed by D's committer, 0 intents), tests/dev/test_run39_launched_test_review.py::test_a_launched_test_is_requested_granted_and_bound_end_to_end (protected_test.submit / request_test_review). The rubric_score.submit ports (scorer_of, judge_job_of) are not composed: that is S1.9.8's open item"
     },
     {
      "with": "A+B",
@@ -7677,8 +8110,13 @@
      ]
     }
    ],
-   "evidence_scope": "COMPONENT",
-   "note": "batch 43 (review CP16-04 merge boundary): the exact merge tree's dependencies are checked by B's dependency controller before authorisation and at I01; not composed -> any dependency declaration refused; IMPLEMENTED until exact-commit CI"
+   "evidence_scope": "INTEGRATED",
+   "note": "batch 43 (review CP16-04 merge boundary): the exact merge tree's dependencies are checked by B's dependency controller before authorisation and at I01; not composed -> any dependency declaration refused; IMPLEMENTED until exact-commit CI",
+   "integrated_tests": [
+    "tests/dev/test_at_merge_composed.py::test_at_fr_tg_12_h08n_cases_then_merge_positive_on_the_composed_plane",
+    "tests/dev/test_merge_path_integrated.py::test_the_exact_merge_tree_is_verified_merged_under_i01_and_reconciled_on_current_signed_evidence"
+   ],
+   "cp24_status_change": "IMPLEMENTED -> CANDIDATE_READY (builder, cp24): every integration item exercised on the composed plane; AT-FR-TG-12 (AU7-H08n/n2/n3, merge_positive) proven by test_at_merge_composed.py"
   },
   "S1.17.2": {
    "status": "CANDIDATE_READY",
@@ -7738,10 +8176,15 @@
    ],
    "independent_review": null,
    "candidate": {
-    "branch": "phase1/ws-b-policy",
-    "handoff": "governance/handoffs/phase1-ws-b-batch-07.md",
-    "commit": "941575acdbd55588f03d92548ce6457175cb8376",
-    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/48976802699"
+    "branch": "phase1/ws-exit-cp24-wip",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-b-policy",
+     "handoff": "governance/handoffs/phase1-ws-b-batch-07.md",
+     "commit": "941575acdbd55588f03d92548ce6457175cb8376",
+     "ci_run": "https://github.com/pmgarg/asmh/actions/runs/48976802699"
+    }
    },
    "requirements": [
     "FR-POL-12"
@@ -7751,22 +8194,29 @@
     "tests/dev/test_ai_governance.py::test_at_fr_pol_12_uninventoried_or_unqualified_model_is_refused",
     "tests/dev/test_ai_governance.py::test_at_fr_pol_12_model_change_requires_requalification",
     "tests/dev/test_ai_governance.py::test_risk_class_and_unobservable_version",
-    "tests/dev/test_ai_governance.py::test_inventory_writes_are_human_and_complete"
+    "tests/dev/test_ai_governance.py::test_inventory_writes_are_human_and_complete",
+    "tests/dev/test_at_model_inventory_composed.py::test_at_fr_pol_12_the_plane_composes_the_inventory_gate_into_every_model_gateway",
+    "tests/dev/test_at_model_inventory_composed.py::test_the_inventory_gate_trusts_only_the_planes_own_records",
+    "tests/dev/test_at_audit_product.py::test_at_fr_pol_12_the_planes_model_gateway_refuses_uninventoried_models_and_requalifies_on_model_change"
    ],
    "code_refs": [
     "asmh/security/ai_governance.py",
     "asmh/security/model_routes.py"
    ],
-   "evidence_scope": "COMPONENT",
+   "evidence_scope": "INTEGRATED",
    "integrated_tests": [
-    "tests/dev/test_integration_flow.py::test_model_calls_reserve_on_the_composed_budget_through_the_pi_model_port"
+    "tests/dev/test_integration_flow.py::test_model_calls_reserve_on_the_composed_budget_through_the_pi_model_port",
+    "tests/dev/test_at_model_inventory_composed.py::test_at_fr_pol_12_the_plane_composes_the_inventory_gate_into_every_model_gateway",
+    "tests/dev/test_at_audit_product.py::test_at_fr_pol_12_the_planes_model_gateway_refuses_uninventoried_models_and_requalifies_on_model_change"
    ],
    "integration_pending": [
     {
-     "item": "ModelInventory (RoutedGateway(inventory=)) is not composed: the plane's gateway routes without the model inventory gate"
+     "item": "ModelInventory (RoutedGateway(inventory=)) is not composed: the plane's gateway routes without the model inventory gate",
+     "exercised": "tests/dev/test_at_model_inventory_composed.py::test_at_fr_pol_12_the_plane_composes_the_inventory_gate_into_every_model_gateway, tests/dev/test_at_model_inventory_composed.py::test_the_inventory_gate_trusts_only_the_planes_own_records, tests/dev/test_at_audit_product.py::test_at_fr_pol_12_the_planes_model_gateway_refuses_uninventoried_models_and_requalifies_on_model_change (cp24, 971d045: ControlPlane(ai_governance=...) gates every model gateway it builds through B's ModelInventory over the plane's own engine with the project's SupplierRegister)"
     }
    ],
-   "limitations": "Integration (CP18-08): Routing, redaction and budget are composed; the inventory gate (approved model versions) is component-tested only."
+   "limitations": "cp24: routing, redaction, budget and the model inventory gate are composed in the plane's gateways.",
+   "limitations_before_cp24": "Integration (CP18-08): Routing, redaction and budget are composed; the inventory gate (approved model versions) is component-tested only."
   },
   "S1.17.4": {
    "status": "CANDIDATE_READY",
@@ -7796,13 +8246,19 @@
     "tests/dev/test_threat_model.py::test_records_persist",
     "tests/dev/test_threat_model.py::test_packaged_schema_is_the_approved_cr_0008_text",
     "tests/dev/test_threat_model.py::test_the_k5_envelope_is_enforced",
-    "tests/dev/test_threat_model.py::test_submitter_must_be_the_author_and_cannot_self_review"
+    "tests/dev/test_threat_model.py::test_submitter_must_be_the_author_and_cannot_self_review",
+    "tests/dev/test_at_audit_product.py::test_at_fr_vr_28_derived_security_obligations_are_items_of_the_composed_security_gate"
    ],
    "candidate": {
-    "branch": "phase1/ws-d-batch-19",
-    "handoff": "governance/handoffs/phase1-ws-d-batch-19.md",
-    "commit": "25d830110e76b59e35de39ed0dfe5c8c0d8e409a",
-    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/49065115349"
+    "branch": "phase1/ws-exit-cp24-wip",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-d-batch-19",
+     "handoff": "governance/handoffs/phase1-ws-d-batch-19.md",
+     "commit": "25d830110e76b59e35de39ed0dfe5c8c0d8e409a",
+     "ci_run": "https://github.com/pmgarg/asmh/actions/runs/49065115349"
+    }
    },
    "integration_pending": [
     {
@@ -7830,19 +8286,29 @@
     {
      "with": "C",
      "item": "threat-model submission and review through the API/CLI with B's role records; requirement-set digest from asmh.req",
-     "exercise": "exercise in the A-B-C-D integration checkpoint (tools/integration_checkpoint.py, tests/dev/test_integration_flow.py) before phase 1 exit"
+     "exercise": "exercise in the A-B-C-D integration checkpoint (tools/integration_checkpoint.py, tests/dev/test_integration_flow.py) before phase 1 exit",
+     "cp24": {
+      "verdict": "OPEN",
+      "waits_on": [
+       "CR",
+       "CODE"
+      ],
+      "why": "no K4 operation exists for threat-model submission or review (design/baseline/05-contracts has none; the openapi is frozen), so an API route needs an owner-approved K4 CR first, then C builds the route/CLI with B's role records. The composed tests use the registry directly."
+     }
     },
     {
      "with": "A",
      "item": "SECURITY gate built with with_threat_model_items in gate.evaluate",
-     "exercise": "exercise in the A-B-C-D integration checkpoint (tools/integration_checkpoint.py, tests/dev/test_integration_flow.py) before phase 1 exit"
+     "exercise": "exercise in the A-B-C-D integration checkpoint (tools/integration_checkpoint.py, tests/dev/test_integration_flow.py) before phase 1 exit",
+     "exercised": "tests/dev/test_at_audit_product.py::test_at_fr_vr_28_derived_security_obligations_are_items_of_the_composed_security_gate[sqlite] (cp24, 84b8a59: ControlPlane.gates() reads threat_model.security_catalogue per evaluation: with_threat_model_items for the current reviewed model, mandatory SEC-TM-0 while none)"
     }
    ],
    "note": "CR-0008 (approved 2026-12-12 19:52 UTC): record:threat_model validated against the typed K5 ThreatModel schema (packaged byte copy of the CR text); the module's own schema removed",
    "evidence_scope": "COMPONENT",
    "integrated_tests": [
     "tests/dev/test_threat_model_composed.py::test_a_project_without_the_profile_adds_no_threat_model_binding",
-    "tests/dev/test_threat_model_composed.py::test_a_web_saas_spec_approval_needs_a_current_reviewed_threat_model_on_the_composed_plane"
+    "tests/dev/test_threat_model_composed.py::test_a_web_saas_spec_approval_needs_a_current_reviewed_threat_model_on_the_composed_plane",
+    "tests/dev/test_at_audit_product.py::test_at_fr_vr_28_derived_security_obligations_are_items_of_the_composed_security_gate[sqlite]"
    ],
    "limitations": "Open: threat-model submission and review through C's API/CLI (no endpoint yet; the composed test uses the registry directly), and the SECURITY gate built with with_threat_model_items in gate.evaluate (A; component test only)."
   },
@@ -7854,10 +8320,15 @@
    ],
    "independent_review": null,
    "candidate": {
-    "branch": "phase1/ws-b-policy",
-    "handoff": "governance/handoffs/phase1-ws-b-batch-07.md",
-    "commit": "941575acdbd55588f03d92548ce6457175cb8376",
-    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/48976802699"
+    "branch": "phase1/ws-exit-integration",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-b-policy",
+     "handoff": "governance/handoffs/phase1-ws-b-batch-07.md",
+     "commit": "941575acdbd55588f03d92548ce6457175cb8376",
+     "ci_run": "https://github.com/pmgarg/asmh/actions/runs/48976802699"
+    }
    },
    "requirements": [
     "FR-POL-13"
@@ -7885,10 +8356,31 @@
    "evidence_scope": "COMPONENT",
    "integration_pending": [
     {
-     "item": "RiskRegister, SupplierRegister (OrgContext(suppliers=)) and ConfigurationBaselines are not composed in the plane"
+     "item": "RiskRegister, SupplierRegister (OrgContext(suppliers=)) and ConfigurationBaselines are not composed in the plane",
+     "cp24": {
+      "verdict": "OPEN",
+      "waits_on": [
+       "CR",
+       "CODE"
+      ],
+      "why": "partly composed at cp24: SupplierRegister in the plane's model gateways (test_at_model_inventory_composed.py, test_at_audit_product.py::test_at_fr_pol_12_* incl. AT-FR-POL-13's unqualified supplier) and RiskRegister read by the plane's release-scope test plan (test_at_verify_compose.py::test_at_fr_vr_29_*). Open: the risk gate item (HIGH residual risk without acceptance fails the gate) is not an item of the plane's gates (FR-POL-13 held CR: risk gate item needs an owner CR); ConfigurationBaselines is composed nowhere (B/A code)."
+     },
+     "exercised": "cp24 round 4 (z1): ConfigurationBaselines on every reconciled merge: tests/dev/test_at_pv_merge_binding.py::test_s1_17_5_every_reconciled_merge_baselines_the_whole_configuration_together; RiskRegister/SupplierRegister composed in cp24 rounds 1-3"
+    },
+    {
+     "item": "risk gate item (FR-POL-13) needs an owner CR",
+     "cp24": {
+      "verdict": "OPEN",
+      "waits_on": [
+       "CR"
+      ]
+     }
     }
    ],
-   "limitations": "Integration (CP18-08): Component tests only."
+   "limitations": "Integration (CP18-08): Component tests only.",
+   "integrated_tests": [
+    "tests/dev/test_at_pv_merge_binding.py::test_s1_17_5_every_reconciled_merge_baselines_the_whole_configuration_together"
+   ]
   },
   "S1.17.6": {
    "status": "CANDIDATE_READY",
@@ -7910,36 +8402,56 @@
     "tests/dev/test_test_plan.py::test_inputs_are_checked_and_the_plan_goes_stale_when_they_change",
     "tests/dev/test_test_plan.py::test_profile_checks_must_match_the_executable_profile",
     "tests/dev/test_test_plan.py::test_missing_e2e_environment_fails_the_check_and_the_gate",
-    "tests/dev/test_test_plan.py::test_check_results_are_never_assumed"
+    "tests/dev/test_test_plan.py::test_check_results_are_never_assumed",
+    "tests/dev/test_at_verify_compose.py::test_at_fr_vr_29_missing_e2e_environment_fails_the_web_saas_release_scope_run_never_skipped",
+    "tests/dev/test_at_verify_compose.py::test_fr_vr_29_plan_inputs_trust_anchors"
    ],
    "candidate": {
-    "branch": "phase1/ws-d-batch-19",
-    "handoff": "governance/handoffs/phase1-ws-d-batch-19.md",
-    "commit": "25d830110e76b59e35de39ed0dfe5c8c0d8e409a",
-    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/49065115349"
+    "branch": "phase1/ws-exit-cp24-wip",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-d-batch-19",
+     "handoff": "governance/handoffs/phase1-ws-d-batch-19.md",
+     "commit": "25d830110e76b59e35de39ed0dfe5c8c0d8e409a",
+     "ci_run": "https://github.com/pmgarg/asmh/actions/runs/49065115349"
+    }
    },
    "integration_pending": [
     {
      "with": "B",
      "item": "risks from asmh.policy.risk RiskRegister entries",
-     "exercise": "exercise in the A-B-C-D integration checkpoint (tools/integration_checkpoint.py, tests/dev/test_integration_flow.py) before phase 1 exit"
+     "exercise": "exercise in the A-B-C-D integration checkpoint (tools/integration_checkpoint.py, tests/dev/test_integration_flow.py) before phase 1 exit",
+     "exercised": "tests/dev/test_at_verify_compose.py::test_at_fr_vr_29_missing_e2e_environment_fails_the_web_saas_release_scope_run_never_skipped, tests/dev/test_at_verify_compose.py::test_fr_vr_29_plan_inputs_trust_anchors (cp24, ea53945: the verification plane builds the release-scope test plan from B's RiskRegister entries)"
     },
     {
      "with": "C",
      "item": "NFRs with ISO 25010 characteristic and measurable acceptance from asmh.req",
-     "exercise": "exercise in the A-B-C-D integration checkpoint (tools/integration_checkpoint.py, tests/dev/test_integration_flow.py) before phase 1 exit"
+     "exercise": "exercise in the A-B-C-D integration checkpoint (tools/integration_checkpoint.py, tests/dev/test_integration_flow.py) before phase 1 exit",
+     "exercised": "tests/dev/test_at_verify_compose.py::test_at_fr_vr_29_missing_e2e_environment_fails_the_web_saas_release_scope_run_never_skipped, tests/dev/test_at_verify_compose.py::test_fr_vr_29_plan_inputs_trust_anchors (cp24: APPROVED NON_FUNCTIONAL requirements from asmh.req with their ISO/IEC 25010 characteristic and measurable target; an unmeasurable NFR refuses the plan)"
     },
     {
      "with": "A",
      "item": "profile gate items fed by profile_gate_evidence_outcomes in gate.evaluate; browser/load environments reported by the runner",
-     "exercise": "exercise in the A-B-C-D integration checkpoint (tools/integration_checkpoint.py, tests/dev/test_integration_flow.py) before phase 1 exit"
+     "exercise": "exercise in the A-B-C-D integration checkpoint (tools/integration_checkpoint.py, tests/dev/test_integration_flow.py) before phase 1 exit",
+     "cp24": {
+      "verdict": "OPEN",
+      "waits_on": [
+       "CR"
+      ],
+      "why": "the runner-reported environments half is composed (system.environments_of = test_plan.runner_environments, proven by the FR-VR-29 test); the WEB-* profile gate items in gate.evaluate are release-bound and wait on cp23-CR-DRAFT-D-release-bound-gate-items (FR-VR-29 held CR)."
+     }
     }
    ],
    "evidence_scope": "COMPONENT",
-   "limitations": "Component evidence only: the test plan is not built on any composed path. Risks from B's RiskRegister, NFRs from C's asmh.req and the profile gate items in gate.evaluate are not wired (all three items open)."
+   "limitations": "cp24: the test plan is built on the composed path (risks, NFRs, active profile, reported environments); the profile gate items stay open (release-bound CR).",
+   "integrated_tests": [
+    "tests/dev/test_at_verify_compose.py::test_at_fr_vr_29_missing_e2e_environment_fails_the_web_saas_release_scope_run_never_skipped"
+   ],
+   "limitations_before_cp24": "Component evidence only: the test plan is not built on any composed path. Risks from B's RiskRegister, NFRs from C's asmh.req and the profile gate items in gate.evaluate are not wired (all three items open)."
   },
   "S1.17.7": {
-   "status": "CANDIDATE_READY",
+   "status": "IN_PROGRESS",
    "evidence": [
     "tests/dev/test_requirements.py",
     "governance/handoffs/phase1-ws-c-batch-05.md"
@@ -7974,7 +8486,24 @@
      ]
     },
     "legend": "component < engine (persisted K2) < runtime (real process/container) / evidence (signed, stored) < composed (ControlPlane A+B+C+D)"
-   }
+   },
+   "integration_pending": [
+    {
+     "item": "FR-RQ-13 / AT-FR-RQ-13 not complete. Owner conditions: an independent human REQUIREMENT_REVIEW of every requirement against the eight C06.7 characteristics (Necessary, Unambiguous, Complete, Singular, Feasible, Verifiable, Correct, Conforming) and of the whole set (completeness, consistency), bound to the exact set digest, invalidated on change, missing/FAIL/UNVERIFIABLE blocking SPEC approval, reviewer independent of the author, and the stakeholder map in phase 1. Checkpoint 23 composes this on the production path (8c14aaa, 5026f42, 7e6266c, dd45665: signed reviewer_cli requirement-review / stakeholder-map, maintenance ingest job, bounded wait and owner escalation), but no person has signed a review yet, the K4 operations are proposed only (CR-DRAFT-F-runtime-02, openapi frozen), the automated reviewer is deferred and needs its own CR, the stakeholder map is not in the K5 discovery report (overlay), and whether only the owner may decide the REVIEW ask is an open owner question.",
+     "source": "checkpoint 22 re-review (S1.17.7 misrepresents readiness); owner decision 2026-12-18 10:24 UTC on CR-DRAFT-F-runtime-02 (Option B conditional)",
+     "since": "2026-12-18",
+     "from_builder_hold": true,
+     "cp24": {
+      "verdict": "OPEN",
+      "waits_on": [
+       "OWNER",
+       "CR"
+      ],
+      "why": "a person must sign a REQUIREMENT_REVIEW (owner key); K4 operations are proposed only (CR-DRAFT-F-runtime-02); stakeholder map not in the K5 discovery report; owner question on who may decide."
+     }
+    }
+   ],
+   "status_before_hold": "CANDIDATE_READY"
   },
   "S1.17.8": {
    "status": "CANDIDATE_READY",
@@ -8237,7 +8766,8 @@
     "ci_run": "https://github.com/pmgarg/asmh/actions/runs/49065115349"
    },
    "evidence_scope": "COMPONENT",
-   "limitations": "Component evidence only by design in phase 1: no production path calls a judge because calibrated_judge is a phase 4 capability; every judge-derived score routes to HUMAN_REVIEW (tests/dev/test_judges.py::test_before_phase_4_every_judge_routes_to_human_review)."
+   "limitations": "Component evidence only by design in phase 1: no production path calls a judge because calibrated_judge is a phase 4 capability; every judge-derived score routes to HUMAN_REVIEW (tests/dev/test_judges.py::test_before_phase_4_every_judge_routes_to_human_review).",
+   "cp24_note": "unchanged: no phase 1 production path calls a judge (calibrated_judge is phase 4), so no composed test can exist; COMPONENT_ONLY by design (PHASE)"
   },
   "S1.17.14": {
    "status": "IMPLEMENTED",
@@ -8266,11 +8796,17 @@
     "tests/dev/test_registers.py::test_every_registered_site_exists"
    ],
    "candidate": {
-    "branch": "phase1/ws-d-batch-27",
-    "handoff": "governance/handoffs/phase1-ws-d-batch-27.md"
+    "branch": "phase1/ws-exit-integration",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-d-batch-27",
+     "handoff": "governance/handoffs/phase1-ws-d-batch-27.md"
+    }
    },
    "evidence_scope": "COMPONENT",
-   "note": "batch 27: integration worker sites registered as non-decisions; IMPLEMENTED until CI of the exact commit"
+   "note": "batch 27: integration worker sites registered as non-decisions; IMPLEMENTED until CI of the exact commit",
+   "cp24_note": "unchanged: AT-FR-SM-16 is a class-level register check over the code (test_registers.py), there is no composed path to test; whether component evidence suffices is the reviewer's call"
   },
   "S1.18.1": {
    "status": "IMPLEMENTED",
@@ -8334,11 +8870,21 @@
     "tests/dev/test_product_page_full_body.py::test_a_page_over_4kb_keeps_every_row_and_control",
     "tests/dev/test_qa_signer_use.py::test_a_key_signs_only_bodies_of_its_own_use",
     "tests/dev/test_qa_signer_use.py::test_a_registered_trial_refuses_a_development_attestation_and_records_a_qualified_one",
-    "tests/dev/test_qa_signer_use.py::test_the_plain_path_and_unmatched_records_read_unsigned"
+    "tests/dev/test_qa_signer_use.py::test_the_plain_path_and_unmatched_records_read_unsigned",
+    "tests/dev/test_at_audit_product.py::test_at_fr_vr_32_runtime_defects_are_caught_while_unit_and_contract_tests_pass",
+    "tests/dev/test_at_audit_product.py::test_at_fr_vr_32_apv14_correct_product_passes_and_install_runs_only_the_committed_script",
+    "tests/dev/test_at_audit_product.py::test_at_fr_vr_36_apv16_apv17_apv18_manifest_rules",
+    "tests/dev/test_at_audit_product.py::test_at_fr_vr_36_p12_refuses_a_stale_manifest_after_a_requirement_change_on_the_composed_plane",
+    "tests/dev/test_at_audit_product.py::test_at_fr_vr_36_k08_replacement_needs_kept_coverage_and_a_qa_or_owner_decision_and_old_evidence_stops"
    ],
    "candidate": {
-    "branch": "phase1/ws-d-batch-47",
-    "handoff": "governance/handoffs/phase1-ws-d-batch-47.md"
+    "branch": "phase1/ws-exit-cp24-wip",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-d-batch-47",
+     "handoff": "governance/handoffs/phase1-ws-d-batch-47.md"
+    }
    },
    "evidence_scope": "COMPONENT",
    "note": "batch 45 (W4-D1 from phase 2 w4): pages parsed whole (was a 4,000-character prefix: rows/controls lost); stored API text is an excerpt + text_chars; IMPLEMENTED until exact-commit CI",
@@ -8346,12 +8892,34 @@
     {
      "with": "A+EXIT+owner",
      "item": "QA pre-attestation is SIGNED (asmh.verify.qa_signers): the owner provisions the human QA's SSH-Ed25519 key in a protected QA signer register (e.g. governance/reviewers/qa-signers.json, format asmh-qa-signer-register/1); A composes ProductValidation(..., qa_signers=lambda: QaSignerRegister.load(path)); the trial project's evaluation data names the slice; EXIT passes {body, signature} from the protected inputs to pv.register_preattested (scope and protocol digest are read from the project, never from the caller)",
-     "exercise": "phase 1 exit benchmark trials (after the QA key ceremony and owner approval of protocol v3)"
+     "exercise": "phase 1 exit benchmark trials (after the QA key ceremony and owner approval of protocol v3)",
+     "cp24": {
+      "verdict": "OPEN",
+      "waits_on": [
+       "OWNER",
+       "CODE"
+      ],
+      "why": "governance/reviewers/qa-signers.json has no entry (owner: QA key ceremony, protocol v3 approval); the verification plane takes qa_signers and requires it with merges, but no production root passes QaSignerRegister.load (A, after the key exists)."
+     },
+     "exercised": "cp24 round 4 (z1): ProtectedQaSigners from $ASMH_QA_SIGNER_REGISTER in the production root, fail closed while it has no ACTIVE QUALIFIED entry: tests/dev/test_at_production_root.py (synthetic key)"
+    },
+    {
+     "item": "owner QA key ceremony: an ACTIVE QUALIFIED entry in governance/reviewers/qa-signers.json on the protected ref; $ASMH_QA_SIGNER_REGISTER points at the fetched copy",
+     "cp24": {
+      "verdict": "OPEN",
+      "waits_on": [
+       "OWNER"
+      ]
+     }
     }
+   ],
+   "integrated_tests": [
+    "tests/dev/test_at_audit_product.py::test_at_fr_vr_36_p12_refuses_a_stale_manifest_after_a_requirement_change_on_the_composed_plane",
+    "tests/dev/test_at_production_root.py"
    ]
   },
   "S1.18.2": {
-   "status": "IMPLEMENTED",
+   "status": "CANDIDATE_READY",
    "evidence": [
     "governance/handoffs/phase1-ws-d-batch-07.md",
     "tests/dev/test_product_runtime.py",
@@ -8376,11 +8944,17 @@
     "tests/dev/test_test_interface.py::test_undeclared_requests_never_reach_the_candidate",
     "tests/dev/test_test_interface.py::test_caller_credentials_and_host_never_reach_the_candidate",
     "tests/dev/test_test_interface.py::test_real_sample_product_behind_the_gateway",
-    "tests/dev/test_test_interface.py::test_probe_cells_pass_against_the_gateway_and_fail_without_it"
+    "tests/dev/test_test_interface.py::test_probe_cells_pass_against_the_gateway_and_fail_without_it",
+    "tests/dev/test_at_audit_product.py::test_at_fr_vr_39_session_records_the_product_sandbox_and_coding_agents_are_refused_and_logged"
    ],
    "candidate": {
-    "branch": "phase1/ws-d-batch-19",
-    "handoff": "governance/handoffs/phase1-ws-d-batch-19.md"
+    "branch": "phase1/ws-exit-cp24-wip",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-d-batch-19",
+     "handoff": "governance/handoffs/phase1-ws-d-batch-19.md"
+    }
    },
    "integration_pending": [
     {
@@ -8395,10 +8969,12 @@
      }
     }
    ],
-   "note": "batch 19: product test interface route (test_interface_only): controller-owned gateway serving only the registered manifest's declared operations; candidate commit + CI to be recorded | batch 27: product_runtime.py gains the browser adapter container (same hardening, checked by sandbox_isolated)"
+   "note": "batch 19: product test interface route (test_interface_only): controller-owned gateway serving only the registered manifest's declared operations; candidate commit + CI to be recorded | batch 27: product_runtime.py gains the browser adapter container (same hardening, checked by sandbox_isolated)",
+   "evidence_scope": "COMPONENT",
+   "cp24_status_change": "IMPLEMENTED -> CANDIDATE_READY (builder, cp24): its integration item exercised (KVM role-sandbox run 49082553179); AT-FR-VR-39 proven on the real product sandbox (test_at_audit_product.py)"
   },
   "S1.18.3": {
-   "status": "IMPLEMENTED",
+   "status": "CANDIDATE_READY",
    "evidence": [
     "governance/handoffs/phase1-ws-d-batch-08.md",
     "tests/dev/test_product_validation.py",
@@ -8433,20 +9009,32 @@
     "tests/dev/test_product_browser.py::test_every_rendered_page_needs_a_screenshot",
     "tests/dev/test_product_browser.py::test_an_unhardened_or_bridged_browser_adapter_breaks_separation",
     "tests/dev/test_product_browser.py::test_a_missing_browser_image_is_unavailable_not_a_pass",
-    "tests/dev/test_product_page_full_body.py::test_a_page_over_4kb_keeps_every_row_and_control"
+    "tests/dev/test_product_page_full_body.py::test_a_page_over_4kb_keeps_every_row_and_control",
+    "tests/dev/test_at_audit_product.py::test_at_fr_vr_33_apv02_to_06_caught_by_journeys_and_by_exploration",
+    "tests/dev/test_at_audit_product.py::test_at_fr_vr_33_apv17_k_p06_and_apv19",
+    "tests/dev/test_at_audit_product.py::test_at_fr_vr_33_k01_k02_non_crud_products_are_covered_by_their_own_oracles",
+    "tests/dev/test_at_audit_product.py::test_at_fr_vr_35_runtime_evidence_is_bound_and_anything_else_is_not_current"
    ],
    "candidate": {
-    "branch": "phase1/ws-d-batch-45",
-    "handoff": "governance/handoffs/phase1-ws-d-batch-45.md"
+    "branch": "phase1/ws-exit-cp24-wip",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-d-batch-45",
+     "handoff": "governance/handoffs/phase1-ws-d-batch-45.md"
+    }
    },
    "note": "batch 45 (W4-D1 from phase 2 w4): pages parsed whole (was a 4,000-character prefix: rows/controls lost); stored API text is an excerpt + text_chars; IMPLEMENTED until exact-commit CI",
    "integration_pending": [
     {
      "with": "A",
      "item": "CI step `bash asmh/verify/images/browser/build.sh` before the python tests (tests build the image on demand otherwise); compose ProductValidationService with the default browser_image (asmh.verify.api.BROWSER_IMAGE)",
-     "exercise": "exercise in the A-B-C-D integration checkpoint (tools/integration_checkpoint.py, tests/dev/test_integration_flow.py) before phase 1 exit"
+     "exercise": "exercise in the A-B-C-D integration checkpoint (tools/integration_checkpoint.py, tests/dev/test_integration_flow.py) before phase 1 exit",
+     "exercised": "tests/dev/test_product_loop.py::test_requirements_view_and_environment_come_from_committed_records (cp24: ProductValidation, composed by asmh.sched.integration.plane.verification_plane with its default browser_image, picks the browser image for a UI design on the composed Platform and none for an API-only one); real browser sessions: tests/dev/test_at_audit_product.py::test_at_fr_vr_33_apv02_to_06_caught_by_journeys_and_by_exploration, ::test_at_fr_vr_35_runtime_evidence_is_bound_and_anything_else_is_not_current. The ci.yml step (presence-guarded, script present) runs in the cp24 CI https://github.com/pmgarg/asmh/actions/runs/50708274523"
     }
-   ]
+   ],
+   "evidence_scope": "COMPONENT",
+   "cp24_status_change": "IMPLEMENTED -> CANDIDATE_READY (builder, cp24): its integration item exercised; AT-FR-VR-33/35 proven on the real sample product"
   },
   "S1.18.4": {
    "status": "IMPLEMENTED",
@@ -8496,8 +9084,13 @@
     "tests/dev/test_judged_review_human.py::test_product_validation_binds_the_port_to_its_project_and_snapshot"
    ],
    "candidate": {
-    "branch": "phase1/ws-d-batch-52",
-    "handoff": "governance/handoffs/phase1-ws-d-batch-27.md"
+    "branch": "phase1/ws-exit-cp24-wip",
+    "commit": "8eb05768f047675888dde5a56afcb447553126de",
+    "ci_run": "https://github.com/pmgarg/asmh/actions/runs/50708274523",
+    "previous": {
+     "branch": "phase1/ws-d-batch-52",
+     "handoff": "governance/handoffs/phase1-ws-d-batch-27.md"
+    }
    },
    "evidence_scope": "COMPONENT",
    "integration_pending": [
@@ -8513,7 +9106,15 @@
       "tests": [
        "tests/dev/test_verification_plane.py::test_the_plane_composes_every_component_on_the_real_control_plane"
       ]
-     }
+     },
+     "cp24": {
+      "verdict": "OPEN",
+      "waits_on": [
+       "CODE"
+      ],
+      "why": "composed by asmh.sched.integration.plane.verification_plane (merge_checks product_validation_of, IntegrationWorker(product=pv)) and the merge rules are proven on the real integration controller (test_at_audit_product.py::test_at_fr_vr_37_k04_apv09_apv09n_*, test_product_loop.py), but no ControlPlane trial asserts that the merge waits for the manifest and then binds a PASS MERGE_CANDIDATE session into the MERGE (composed test missing; builder work)."
+     },
+     "exercised": "cp24 round 4 (z1): tests/dev/test_at_pv_merge_binding.py::test_at_fr_vr_37_the_trials_merge_binds_its_pass_session_and_fail_missing_or_stale_refuse"
     },
     {
      "with": "A",
@@ -8527,15 +9128,26 @@
       "tests": [
        "tests/dev/test_verification_plane.py::test_the_plane_composes_every_component_on_the_real_control_plane"
       ]
-     }
+     },
+     "exercised": "tests/dev/test_judged_review_human.py::test_without_a_human_decision_the_check_is_unverifiable_and_one_review_is_requested, ::test_a_human_reviewer_decides_pass_and_fail_bound_to_the_exact_snapshot, ::test_a_qa_human_without_bs_reviewer_role_is_refused_by_b (cp24 check: A's composed Platform with B's ApprovalService; the plane composes ProductValidation(judge=HumanJudgedReview(...)) and subject_binds['judged_review'])"
     },
     {
      "with": "A",
      "item": "CR-0017 part 1: DEVELOPMENT QA stand-in manifest for installer-state designs uses interfaces.cli [{name, argv with {artifact}/{target}, timeout_s}] and the journey cli -> restart -> {do: expect_stored, file: {path, digest|contains}} -> API call",
-     "exercise": "real-model run whose design's only state effect is the installer passes product validation through the cli/file journey"
+     "exercise": "real-model run whose design's only state effect is the installer passes product validation through the cli/file journey",
+     "cp24": {
+      "verdict": "OPEN",
+      "waits_on": [
+       "OWNER"
+      ],
+      "why": "the exercise named is a paid real-model run (installer-only design through the cli/file journey); the journey is component-tested (test_dev_qa_standin_cr0017.py, test_installer_state.py). FR-VR-37 is held CR (K-10 canary, phase 1 scope CR draft)."
+     }
     }
    ],
-   "note": "batch 27: durable product validation sessions/tickets (record:product_validation_session, record:defect_ticket), ProductValidation loop facade; IMPLEMENTED until CI of the exact commit | batch 52 (CR-0017): cli journey step + installer file expectation in the product sandbox (part 1), human judged-review port for prohibition code reviews (part 2)"
+   "note": "batch 27: durable product validation sessions/tickets (record:product_validation_session, record:defect_ticket), ProductValidation loop facade; IMPLEMENTED until CI of the exact commit | batch 52 (CR-0017): cli journey step + installer file expectation in the product sandbox (part 1), human judged-review port for prohibition code reviews (part 2)",
+   "integrated_tests": [
+    "tests/dev/test_at_pv_merge_binding.py::test_at_fr_vr_37_the_trials_merge_binds_its_pass_session_and_fail_missing_or_stale_refuse"
+   ]
   },
   "S2.1.1": {
    "status": "NOT_STARTED",
```
