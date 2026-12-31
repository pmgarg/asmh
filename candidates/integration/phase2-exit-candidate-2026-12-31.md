# Phase 2 exit candidate, 31 December 2026

Status: candidate. Not accepted, no exit claimed, no paid run started. It replaces the candidate of 29 December (c3c4fc25890792c0a800388ebd4b2c321dc36b52), whose
record stays as it is, with its runs 52461901807, 52464657809, 52461910149 and 52480787004. The microVM run kvm-eval-trial was never started on c3c4fc25.

## What changed since c3c4fc25

| Part | Commit | Whose review |
|---|---|---|
| Phase 1's candidate ddaaa4ec: start faults of the protected run, setup faults, retry helper of its tests, CR-0106 | 88872c1a (merge) | phase 1's own |
| Phase 2's start checks: every question of its paid run asked in one free job (`tests/dev/kvm_real_phase2_start_checks.py`) | 4f8c931a | test code only |
| The list of the jobs that the paid workflow accepts names the two free start checks (`test_p2_internal_review_qa_drivers.py`) | this commit | test code only |
| P2-IR03, the three points of the reviewer's answer of 29 December | 3a10cd32 | phase 2 |
| The reviewer's later item: constraint evidence and the task's runs and tool calls | 868a8812 | phase 2 |
| The same kinds of mistake elsewhere: trace report, record of broken architecture rules | b8e1dea2 | phase 2 |

The first push of this candidate, 1302b70911504305ea3d43561f1f75da7f5261ce, differs from it only in that list and in this record. Its full CI failed in the
test that holds the list (52879250214), and in the run by hand (52879255258) also in `test_trust_anchor_the_delivery_record[empty]`: the setup of that test needs one
ordinary answer within the policy decision's time limit, and the shared machine was too slow for it, so the answer was refused, as it must be. The same test passed in
52879250214 on the same commit. Neither the limit nor the test is changed. Its microVM run kvm-phase2 (52879257824) is no evidence for this commit (CR-0100).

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
