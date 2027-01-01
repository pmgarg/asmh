# Phase 2 exit candidate, 28 December 2026

Status: candidate. Not accepted, no exit claimed, no paid run started. Acceptance is the owner's alone and needs phase 1's acceptance first.

## What it holds

| Part | Version |
|---|---|
| Phase 1's final version | 59b25214c0e2e0e57ac8d1f709496a68c3ca447c (replaces 20b7aae1, 4df0c984, 9b792dd1, 478d6f35 and b2a0709b) |
| Corrections of DEC28B-03 and DEC28B-04 | 4c181618db5653d2eb69bc87e129da07c45e5714 |
| Code of CR-0076 to CR-0080 and CR-0090 | 870c7f321b289861617e69b7e9a4563a8f1431ba, after the owner merged governance request 118 (be599221ba54d8027dfe3fc0942963838963a08b) |
| Data class of a signed design approval (CR-0077) | 5c023a777ee8d73fe90cf73781a36f40efcb7d02 |

The approved texts lie on `governance/phase1-controls`. This line holds their code; both lines join later.

## The reviewer's findings

| Finding | Where it is corrected | Test |
|---|---|---|
| DEC28B-03: signed constraint, architecture, quality and trace evidence | `asmh/verify/controller_gates.py`, `asmh/verify/controller_constraints.py`; the plane asks in `asmh/sched/phase2_gates.py`, `phase2_constraints.py`, `phase2_trace.py` | `tests/dev/test_controller_gates.py`, `test_controller_constraints.py`, the whole trials in `test_ir_protected_composition.py` |
| DEC28B-04: continued lines in the filter | `asmh/verify/test_declarations.py`, `asmh/repo/script_loads.py` | `tests/dev/test_p2_allowed_skips.py`, `tests/dev/data/script_loads_cases.json` |
| Question 9: a merge request without a new commit | `asmh/sched/integration/controller.py` (phase 1's commit) | `tests/dev/test_run29_merge_and_verify_paths.py` |

## Earlier runs, kept as records and no evidence for this candidate

| Run | Version | Result |
|---|---|---|
| Full CI 52271470955 | e8ac59ef | 1 of 34 jobs failed: a test called the broker without its project; corrected |
| kvm-phase2 52293153196 | 4c181618 | failed: a package download timed out |
| kvm-phase2 52294676261 | 4c181618 | every group passed |
| Full CI 52310707349 | 48f7a4a9 | cancelled by the builder: 13 jobs passed, 20 were unfinished, `baseline-integrity` failed (policy v5, below) |

## What is not shown

- Accepted decisions and rules, the task cut, the start of coding and a builder's statements are the control plane's word; the signed text names them.
- CR-0078's comparison run on the target branch is the control plane's own. It can only refuse and is no evidence.
- A response-time target needs the signed calibration of the machine; without it the result is UNVERIFIABLE and the merge waits.
- The stage gate QUALITY needs QLT-2 (static analysis, mutation score). Phase 2 makes no evidence for it.
- Deferred by CR-0102: the context guard (FR-CX-02), the recovery of a killed paid run, real staging logs.

## What the exit still needs

Phase 1's acceptance; dependency policy v5 (CR-0057, approved by the owner on 25 December) on the governance line, by its own request after that acceptance: until then the required check `baseline-integrity` is red; full CI and both microVM runs on this candidate (CR-0100); one successful run with a real model; the research pair and the simdjson pair; human QA calibration; the review of the nine archived defect cases.
