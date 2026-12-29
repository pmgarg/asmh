# Phase 2 exit candidate, 29 December 2026

Status: candidate. Not accepted, no exit claimed, no paid run started. It replaces the candidate of 28 December (02798f4097efd317cf5e733d09c58c12cc43ef51), whose
record stays as it is, with its runs 52330073971, 52350498337 and 52360081850.

## What changed since 02798f40

| Part | Commit | Why |
|---|---|---|
| Time checks on a whole product; a wrong library is refused on the control plane | 2c9c0f91 | CR-0105, approved by the owner on 28 December |
| A test of a decision in time is repeated only for its own denied call | f9e67172 | DEC28C-02: "correct the retry helper in the next development version" |
| P2-IR01, P2-IR02, P2-IR03, signed UNVERIFIABLE evaluations, the installer's units | 30f503a0 | the reviewer's answer of 29 December and the setup faults of 28 December |
| Every test that may be repeated can be tried once (`tests/dev/timely_once.py`) | 955388d1 | the reviewer's recommendation, section 5 |

Run 52454971469 is **no acceptance evidence**: the builder had pushed its workflow file with 955388d1 without the owner's approval (`.github/` is a protected
folder; `baseline-integrity` named it). 49f3fc83 took the file out again. The incident record goes to the governance line, and the run that counts is made with the
approved workflow there. `tests/dev/timely_once.py` stays; it runs on any computer.

The full CI of 49f3fc83 (52455691640, 52455698103) failed in three tests whose stand-ins of a product did not know what the product now asks for:
`test_dec28_native_names.py` and `test_judged_review_human.py` (the time checks of CR-0105) and `test_p2_design_eval.py` (P2-IR03: a target is measured for a stored
merge request with its target revision, in a named environment). The stand-ins are corrected; no product file changed after 955388d1.

## The reviewer's findings of 29 December

| Finding | Where it is corrected | Test |
|---|---|---|
| P2-IR01: constraint evaluations name the exact commit and target | `asmh/sched/phase2_constraints.py`, `asmh/req/constraint_graph.py`, `asmh/req/constraint_evidence.py`, `asmh/verify/controller_constraints.py` | `test_controller_constraints.py` (`…_of_another_commit_…`, `…_of_another_target_…`), `test_p2_lane_b_composed.py`, `test_p2_constraints.py` |
| P2-IR02: the approved design is in the architecture evidence | `asmh/verify/gate_checks.py`, `controller_gates.py`, `asmh/sched/phase2_gates.py` | `test_controller_gates.py` (`test_architecture_evidence_is_of_the_approved_design`), `test_p2_lane_b_composed.py` |
| P2-IR03: a quality measurement is of its own request, run, environment, approvals and tests | `asmh/verify/controller_gates.py`, `controller_service.py`, `gate_checks.py`; the plane in `asmh/sched/phase2_gates.py` and `asmh/sched/integration/worker.py` | `test_controller_gates.py` (`test_a_measurement_…`), `test_p2_quality_targets_composed.py` |
| UNVERIFIABLE is signed as what it is and lets nothing merge | `asmh/verify/controller_constraints.py` | `test_controller_constraints.py`, `test_p2_lane_b_composed.py` |

## What is not shown

- Everything the record of 28 December names under this heading still holds.
- The trace gate rests on its own request's run too, but a run made before a design or requirement changed is not refused there for that alone: the digest of
  the trace evidence names the requirement versions and the design, and evidence of an older requirement version does not count.
- An evaluation that FAILED for another merge request with the same tree under the same rules still holds back this one on the control plane. It is never
  counted in signed evidence.
- The test under a real systemd does not start the controller's own Docker, builds no images, and does not restart the machine.

## What the exit still needs

As on 28 December, with full CI and both microVM runs on this candidate (CR-0100).
