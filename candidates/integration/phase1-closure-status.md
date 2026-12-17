# Phase 1 closure status (2026-12-17, checkpoint 20, integration phase1/ws-exit-integration)

Builder evidence, not acceptance. Nothing here closes a finding or accepts a story. The reviewer closes findings and
the owner accepts phase 1. CI passing is not a closure argument (owner rule).

## Where phase 1 stands

- Finding register (`phase1-finding-register.md`): 91 findings, checker problems 0. The reviewer closes findings;
  checkpoint 19 closed CP18-02/04/05/06/07. CP19-01..07 are corrected by the builders and await the re-review.
- Phase plan (`governance/plans/phase1-workstreams.json`): 105 stories, none ACCEPTED. Evidence readiness
  (`phase1-traceability-register.md`, CP19-07 reconciliation by every owner): see the register header; the checkpoint 19
  figures were 31 OPEN_INTEGRATION, 5 COMPONENT_ONLY, 2 NO_EVIDENCE.
- Best real-model run: run 45 (50006116994, USD 2.18). Every stage SUCCEEDED, all 8 protected tests passed the
  analysis and the operator review, the build task was verified at attempt 0 (8/8 obligations PASS), and J03 and the
  install journey passed. Its merge waits only on the owner's human source review (CR-0017). Run 43 (49920591244)
  reached the same point earlier (its no-persistence PASS is invalidated, RM-43). Run 44 stalled on false
  test-analysis refusals (RM-49, fixed; a USD 0 replay gate now runs before every paid run). Real-model runs
  so far are DIAGNOSTIC development evidence. None is FUNCTIONAL_SDLC yet.
- After run 43, the verifier capability inventory was completed (owner condition), and CR-0022, CR-0023 and CR-0024
  were built and composed. RM-43 to RM-49 are in the register. Composed tests pass: the real-runtime trial 3 of 3, the
  CR test files 221, and the integration flow 254.

## What is still open, and who closes it

| # | Item | Findings / stories | Needs | Who |
|---|---|---|---|---|
| 1 | Human source review on a resumable run | CP17-01, CP19-01 | run 45 kept its state in memory and cannot be resumed (signing its packets would not complete it). The next paid run (under USD 5) runs on the persistent store, pauses AWAITING_HUMAN, and the owner signs its packets with the INDEPENDENT_VERIFIER key; a new process then resumes it (drill: tests/dev/test_cp19_durable_human_wait.py, 3 of 3) | owner, EXIT |
| 2 | A real-model run that reaches DONE (merged, traced, system-verified) and is independently verified | CP17-01, CP18-01 | item 1 | EXIT, owner |
| 3 | Owner approval of protocol v3 (operator rule v6 changes its digest) | CP16-03, CP17-03 | owner approval before any qualified trial | owner |
| 4 | Base policy bundle signature, after B's KVM dependency scenario (tests/dev/kvm_dep_mediation.py on kvm-dep-mediation.yml) | CP16-02, CP17-06, CP18 section 9 | B's scenario run (B's CP19-07 commits wait on an owner push approval), then the owner key ceremony | B, owner |
| 5 | Comparison arms A-E composed for qualified execution (F and its ablations are composed) | CP18-03, S1.15.2, S1.17.9 | EXIT build work; trials of uncomposed arms are refused today | EXIT, C (context identity) |
| 6 | Phase 1 exit report: mandatory-control suites plus the slice 1 comparison; baselines re-measured under the phase 1 controls | S1.15.1, S1.15.2, S1.17.9 | items 3-5, a model inventory composed by the owner (S1.17.3/S1.17.5: governance profile and model qualification are human acts), human QA and held-out verifier qualification, and a benchmark budget approval | EXIT, owner |
| 7 | B/C/D stories still OPEN_INTEGRATION after CP19-07 (release-bound gate items S1.9.8/S1.11.3/S1.17.4/S1.17.6/S1.18.4 wait on D's CR) | CP19-07 | per owner reconciliation files `ws-*-cp19-reconciliation.md` | B, C, D, owner (CR) |

Items 1 and 2 are the primary objective (CP17-01). Items 3-6 gate a qualified benchmark and the phase 1 exit report,
which phase 1 acceptance needs. They cannot be completed by builders alone.

## Not claimed

No phase 1 completion or acceptance. No qualified benchmark execution or superiority claim. No story ACCEPTED.
Development TEST_REVIEW approvals (automated, CR-0024) and the DEV QA stand-in never count as qualified evidence.
Results that rest on vacuous evidence are kept as history and not counted (RM-43, RM-44). No held-out material was used
in development runs.
