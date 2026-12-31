# Phase 2: the candidate for the paid run (31 December 2026)

The reviewer accepted P2-IR03 at 239c23c3 and closed DEC28C-02 at 8db305bf (31 December, 13:49 UTC). This commit adds what that answer requires before the
paid run. It is joined with phase 1's 2dc6be74, so that no further join is needed when phase 1 is accepted on that commit. It was not merged to main and no paid run was started.

| Required | Where | Test |
|---|---|---|
| A test is ordered for a criterion that a change gives to an existing interface | `asmh/verify/test_jobs.py` (`served_criteria`): the tiers looked at are those that tests are ordered for | `test_ir2_e2e04.py` |
| The final wall limit of a run with its people present does not come before the job's end | `tests/dev/kvm_real_attended_trial.py`, and the same gap in `kvm_rm_attended_research_slice.py` and `kvm_rm_attended_slice2_t2.py` | `test_p2_attended_round.py`: `_the_job_ends_first`, used for all three |
| The network error behind a request without an answer is recorded | `asmh/verify/product_runtime.py` (`unanswered`), `asmh/verify/explorer_job.py` (in the finding) | `test_explorer_job.py`: `test_the_record_of_a_real_product_says_why_it_gave_no_answer`, `test_a_request_without_an_answer_keeps_what_the_network_said_in_its_finding`; `test_product_browser.py` |

The wall limit: the workflow's job ends after 180 minutes. Its end is an orderly stop, and a resume goes on from there under the same project budget. The final limit, which
no resume can pass, is now 300 minutes for the paid run (waiting included, at most 120 minutes of it) and 240 minutes for the two pairs (at most 60 minutes of waiting).
The poll is every 12 s for the paid run, because its 1500 rounds must last for the whole limit (`limits_problem` refuses a start otherwise). The budget, the stop after
15 minutes without progress and the round limit are unchanged. E07's program carries the same poll here, because this line checks it; phase 1's own commit has 10 s.

The network error: a request without an answer is judged exactly as before (DOWN, or a failed health probe). Beside it the record now holds the kind of the error, its number and the
time, or what became of the controller's own driver. It holds no word of the product, it does not count when two findings are compared, and the test that failed in CI
52930757203 prints it. The cause of that one failure is still not known.

Evidence needed on this commit (CR-0100): full CI, kvm-phase2, kvm-eval-trial and the run without repetition.
