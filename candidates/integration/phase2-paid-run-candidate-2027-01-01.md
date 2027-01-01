# Phase 2: the candidate for the paid run after E07's stop (1 January 2027)

The reviewer released 56e85a82 with conditions (31 December, 18:51 UTC). It is withdrawn: E07 (phase 1's paid run on 2dc6be74) was stopped after USD 5.31 for a fault
that 56e85a82 has too. This commit joins phase 1's correction, written once for both phases. Nothing was merged to main and no paid run was started.

The reviewer closed E07-IR01 and E07-IR02 on phase 1's 7aabba0d4eb986b5a0c677ddb530caa39d752424 and approved its freeze (1 January, 06:20 UTC). Phase 1 is frozen at
7bb5c6921005bcd2959ad36048ca0844477ecfd7, which adds only the owner's two signed approvals in `governance/heldout-suite-approvals.json`; that commit was joined as 2b2ca676, with the suites list of the governance line (request 132). The microVM trial 53127998446 on 2b2ca676 failed and showed one more fault, which both phases have; its correction (4ecbc6a1, written once for both phases) is joined here. Phase 2's own part still
needs the reviewer's targeted review.

## What was wrong

1. Ordinary names were read as outside services ("read from PORT", "from OPEN to DONE"), and amounts of time as time limits ("30 minutes are free").
2. Tests were ordered, three attempts each, for obligations whose tests are always refused.
3. A person's open questions could wait although nobody could answer them.

## What is joined from phase 1, unchanged

| Part | Where |
|---|---|
| A name whose meaning only the design tells is a question to the design's author; a declared one is the product's own; a real need stays a need | `asmh/verify/capabilities.py`, `asmh/verify/reason.py`, `asmh/context/task_context.py` |
| An amount of time by its own form (a price per hour, a free half hour, an equation) is data; every other time stays a need | `asmh/verify/capabilities.py` (`_AMOUNT_RULES`) |
| Words of a requirement that no test can check are told to its author once, while the requirement is still a draft | `asmh/req/proposals.py` (`ask_about_words`) |
| No test job without a route; the obligation stays uncovered, and its gate stays shut | `asmh/verify/test_jobs.py` (`_no_route`) |
| The program stops itself in order 165 minutes after the job began (the reviewer's condition) | `tests/dev/kvm_real_model_trial.py` (`OrderlyStop`, `job_age_s`); the paid phase 2 program runs through the same driver |

Phase 2 had the signing round for escalations and the end of a run that nobody can answer already; those files are phase 2's own.

## What is different in phase 2

| Part | Where | Test |
|---|---|---|
| Orders and the question to the requirement's author are judged with the plane's own phase and calibrations | `asmh/verify/test_jobs.py`, `asmh/req/proposals.py`, `asmh/req/service.py`, `asmh/sched/composition.py` | `test_p2_e07_join.py` |
| Overlapping requests are no unmet need here, and a time limit is none once a calibration is in force: phase 2 has a route for both | `asmh/verify/capabilities.py` (`requirement_needs`) | `test_p2_e07_join.py` |
| The author of a compiled design is asked again when other names are open, at most three times for one criterion; then the owner is asked. Before, it was once whatever was open | `asmh/sched/phase2_design.py` (`_first_gap`) | `test_p2_e07_join.py` |

## The signed check of how each criterion is verified (E07-IR01, IR02; the reviewer's answer of 1 January, 01:54 UTC)

Joined from phase 1 (`asmh/verify/methods.py`, `asmh/verify/observation.py`): after the design a person signs, for every criterion, the route that observes it.
Without that signature planning, test orders, protected tests, merge, system verification and the product's qualification stay shut, and the verification service
checks the signature itself. A yes never opens a route that the verifier does not have. Phase 2 had begun a check of its own; it is deleted.

Two gaps that the reviewer named on 679751eb (1 January, 04:26 UTC) are closed in phase 1's 7aabba0d, joined here:

| Gap | Now | Test |
|---|---|---|
| A person's approval without a signature opened gates | every gate checks the signature of the kept decision again (`asmh/verify/observation.py` `granted`, `engine.confirmed_methods`) | `test_e07_methods_gates.py`, `test_verification_methods.py` |
| An approval that had ended still counted in the verification service | the service checks the expiry by its own clock and the key in its own register before each verification and each publication, and keeps a reported end for good (`controller_approved.py` `may_run`, `end_methods`) | `test_controller_approved.py` |

Limit: that an approval became stale or was revoked, the service knows only from the plane; the expiry and a revoked key it sees itself.

| Phase 2's part | Where | Test |
|---|---|---|
| The table is made with the plane's own phase and calibrations, by the control plane and by the verification service alike; a target that the controller measures is shown | `asmh/verify/methods.py`, `observation.py`, `controller_approved.py`, `approved_records.py` | `test_p2_verification_methods.py` |
| The question is put when the compiler's own review of the design has ended | `asmh/sched/design_stage.py` (`_methods_to_ask`) | `test_p2_verification_methods.py` |
| A verification waits while the question about a replaced design is open. Before, two refusals ended the task | `asmh/verify/methods.py` (`methods_awaited`), `flow.py`, `system.py` | `test_p2_verification_methods.py` |

## A failed or suspended run in a microVM can be started again (trial 53127998446)

One decision came late and was refused, as it must be, so a build run failed. Its task never got going again until the wall limit, for two reasons:

| Fault | Now | Test |
|---|---|---|
| The plane writes a run's checkpoints into the work tree on the host while the microVM works on a copy. At the VM's end the copy replaced that tree with its `.git`, and the checkpoints were gone: every RESTART was refused | the copy back keeps the plane's own `refs/asmh` with their commits; nothing the run wrote under these names stays (`asmh/core/checkpoints.py` `keep_checkpoints`, `asmh/security/agent_vm.py` `_copy_back`) | `test_vm_restart_checkpoint.py` |
| A RESTART after one that never started looked for that run's own checkpoint, and there is none | it takes the checkpoint of the run that wrote it, only through RESTART runs of the same task without one of their own (`asmh/adapters/runflow.py` `_restart_checkpoint`) | `test_vm_restart_checkpoint.py`, `test_vm_restart_composed.py`, `kvm_eval_trial.py` |

Limits: in a microVM a checkpoint holds the tree as the run got it, so a restarted run begins that step again. A run that leaves a broken repository is refused a restart, as before.

## Known limit

Two sentences with a real time still count as amounts: "the fee is charged 7 days after the due date" and "a late fee is added 14 days after the due date". They did on
2dc6be74 and 56e85a82 as well.

Evidence needed on this commit (CR-0100): full CI, the speed test on the reference computer, kvm-phase2, kvm-eval-trial and the run without repetition.
