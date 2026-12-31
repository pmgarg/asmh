# Phase 2 exit candidate, 31 December 2026

Status: candidate. Not accepted, no exit claimed, no paid run started. It replaces the candidate of 29 December (c3c4fc25890792c0a800388ebd4b2c321dc36b52), whose
record stays as it is, with its runs 52461901807, 52464657809, 52461910149 and 52480787004. The microVM run kvm-eval-trial was never started on c3c4fc25.

## What changed since c3c4fc25

| Part | Commit | Whose review |
|---|---|---|
| Phase 1's candidate ddaaa4ec: start faults of the protected run, setup faults, retry helper of its tests, CR-0106 | 88872c1a (merge) | phase 1's own |
| Phase 2's start checks: every question of its paid run asked in one free job (`tests/dev/kvm_real_phase2_start_checks.py`) | 4f8c931a | test code only |
| The list of the jobs that the paid workflow accepts names the two free start checks (`test_p2_internal_review_qa_drivers.py`) | 8f7dca53 | test code only |
| The stand-in of a stored evaluation carries what the task's runs did, like a real one (`test_p2_internal_review_repo.py`) | dec4e9ce | test code only |
| A run's result that is handed in beside the turn of the checkpoints counts as progress; before, it was taken off as bookkeeping and the trial could end STALLED while it was going on (`asmh/evals/conductor.py`; `test_cp26_runtime_stall.py`: `test_a_result_committed_beside_the_checkpoints_turn_is_progress_not_its_bookkeeping`). Found by this candidate's own CI | a9addf08 (merge of phase 1's 2a6588d8) | phase 1's own; phase 2's paid run needs it |
| The retry helper of the tests judges each call by itself (DEC28C-02, the reviewer's answer of 31 December on phase 1, point 2): only the engine's own record of a denial for time, written while it worked on exactly that call and its request, ends a try; a later call with the same request key, every other refusal and every other error are final (`tests/dev/timely.py`, `test_timely.py`) | 0ba34706 | phase 1's and phase 2's, the same text |
| Before each test file, the garbage of the earlier files is collected and what is left is set aside from later collections (`tests/dev/conftest.py`; `test_cp32_switch_interval.py`: `test_what_earlier_test_files_left_is_set_aside_and_the_collector_stays_on`). A full garbage collection stopped a long test process for 0.57 s, which no 250 ms decision survives. No limit and no other test changed; real runs keep the runner's own setting | 3296a1dc | test code only |
| `governance/heldout-suite-approvals.json` as the owner merged it on the governance line on 31 December (0862cb4e), unchanged | this commit | the owner's |
| P2-IR03, the three points of the reviewer's answer of 29 December | 3a10cd32 | phase 2 |
| The reviewer's later item: constraint evidence and the task's runs and tool calls | 868a8812 | phase 2 |
| The same kinds of mistake elsewhere: trace report, record of broken architecture rules | b8e1dea2 | phase 2 |

Six earlier pushes are records. The first five lack the test setup's garbage collection, the first four also the last correction of the retry helper, the first three also the correction in the conductor, and the first two also one or both corrected tests. Their runs are records, no evidence for this commit (CR-0100):

- 1302b70911504305ea3d43561f1f75da7f5261ce. Full CI by hand 52879255258 ended with three red parts: the list of jobs; the stand-in (two cases); and
  `test_trust_anchor_the_delivery_record[empty]`, whose setup needs one ordinary answer within the policy decision's time limit: the shared machine was too slow, so the
  answer was refused, as it must be. That test passed on the same commit in 52879250214 (pull request; stopped by the next push). Neither the limit nor that test is changed.
  kvm-phase2 52879257824 passed.
- 8f7dca535d9668bdc0b1243ac1a9bec5501fd06b. Its runs 52885508376 (CI) and 52885515078 (kvm-phase2) were stopped for the next push.
- dec4e9ced5dbe66407bcd73fc6ae64785a70addd. In its CI 52888144159 (pull request, stopped by the next push) `test_a_real_pi_dag_regression_is_restored_…`
  ended STALLED: this found the fault in the conductor. The same test passed in 52888160125 (by hand). kvm-phase2 52888157736 was stopped for the next push.
- 9eb23caaf740d22e86a238234cd42b9fffdda34b. Full CI by hand 52896587042 passed in all jobs (29,629 tests). In 52895894238 (pull request) `test_composed_the_scope_reaches_the_evidence_…`
  failed: a policy decision missed its time limit on the shared machine and was refused, as it must be. kvm-phase2 52908045782 and kvm-eval-trial 52908093811 were stopped for the next push.
- e8d25a31d8f442d95ebcffa2537478cf93639bac. Full CI by hand 52909416260 and 52917392460: in both, one test failed at the same place,
  `test_a_grant_that_ran_out_lets_the_next_run_ask_and_the_owner_answer[dependency]`, which was 0.6 s longer than in the two runs in which it passed. Cause: the garbage
  collection above. Shown with the same test files here: a collection forced at that decision takes 567 ms and the test fails in the same way; with the correction it takes
  10 ms and the test passes. In 52909413094 (pull request) `test_r1_same_key_retry_after_admission_invalidated_gets_no_decision[profile-altered-with-metadata]` failed: an
  answer was ready only after the server's budget, on a machine on which that whole test file took up to three times as long. kvm-phase2 52909418631 passed. kvm-eval-trial 52909421008 failed
  (trial ended at its wall limit): the builder had started both microVM runs at the same time, and the two runners are one machine. They run one after the other for this commit.
- 3296a1dc78c0efa45f8b278e4d0cd958b3ef1389. Its three runs 52930483771, 52930473857 and 52930476464 were stopped after two minutes: the held-out approvals were older than on the governance line.

## P2-IR03

| Point | Where | Test |
|---|---|---|
| The verification that is asked about counts itself, or the answer is UNVERIFIABLE | `asmh/verify/gate_checks.py` (`of_these_inputs`), used by `asmh/verify/controller_gates.py` and `asmh/sched/phase2_gates.py` | `test_controller_gates.py`: `test_an_older_run_never_speaks_for_the_latest_one`, `test_which_of_several_runs_count`, `test_the_runs_of_a_request_count_by_the_last_of_all` |
| A FAIL of another merge request blocks nothing here | `asmh/sched/phase2_gates.py` (`unmet`) | `test_p2_quality_review_fixes.py`: `test_a_second_request_of_the_same_commit_and_tree_is_judged_on_its_own_run` |
| The protected tests in force are in the signed digest and in every check before evidence is used again | `gate_checks.py` (`quality_suite`, `measuring_tests`), both callers | `test_p2_quality_review_fixes.py`: `test_signed_evidence_is_not_used_again_when_other_protected_tests_decide`; `test_controller_gates.py`: `test_a_measurement_of_tests_that_no_longer_decide_does_not_count` |

The later item: `test_controller_constraints.py`: `test_the_signed_evaluation_is_of_the_runs_and_their_tool_calls`; `test_p2_lane_b_composed.py`.
The same kinds: `test_controller_gates.py`: `test_a_trace_is_of_the_latest_run_or_of_none`; `test_p2_architecture_refuses.py`: `test_a_change_that_breaks_a_rule_goes_back_to_its_builder`.

## What is not shown

- A coverage run for traceability is of its own request and is its latest, but it is not refused only because a design or requirement changed after it. The digest of
  the trace evidence names the requirement versions and the design, and evidence of an older requirement version does not count.
- Which runs a task had and what tools they called, the task cut, accepted decisions and the start of coding are the control plane's word. The signed text names them.
- The test under a real systemd does not start the controller's own Docker, builds no images, and does not restart the machine. WSL itself was not used.

## What the exit still needs

As on 29 December, with full CI and both microVM runs on this candidate (CR-0100).
