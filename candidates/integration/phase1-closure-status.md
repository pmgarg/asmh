# Phase 1 closure status (2026-12-17, integration phase1/ws-exit-realmodel)

Builder evidence, not acceptance. Nothing here closes a finding or accepts a story. The reviewer closes findings and
the owner accepts phase 1. CI passing is not a closure argument (owner rule).

## Where phase 1 stands

- Finding register (`phase1-finding-register.md`): 84 findings. The builders corrected 76, and the reviewer has not
  closed them yet. 8 are still IN_PROGRESS (below).
- Phase plan (`governance/plans/phase1-workstreams.json`): 105 stories. 85 CANDIDATE_READY, 14 IMPLEMENTED (component
  evidence, integrated evidence pending), 4 IN_PROGRESS, 2 NOT_STARTED. None ACCEPTED.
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
| 1 | Human source review of run 45 (2 packets on the runner; run 43 can follow) | CP17-01 | the owner signs or refuses with the INDEPENDENT_VERIFIER key via `tools/review_source.sh --run 50006116994` | owner |
| 2 | A real-model run that reaches DONE (merged, traced, system-verified) and is independently verified | CP17-01, CP18-01 | run 45 continues past merge once item 1 is signed (P10, P12, system verification) | A, owner |
| 3 | Owner approval of operator rule v5 (protocol operator_rule_digest sha256:6c20eb06...) and of protocol v3 | CP16-03, CP17-03 | owner approval before any qualified trial | owner |
| 4 | Base policy bundle signature and the owner's protected-roots.json on the runner | CP16-02, CP17-06 | owner key ceremony (tools/policy_sign.md) | owner, B |
| 5 | Comparison arms A-E and ablation settings composed in the plane | CP18-03, CP17-03, S1.17.9 | build work (EXIT, B, C, D); trials of uncomposed arms are refused today | EXIT + owners |
| 6 | Phase 1 exit report: mandatory-control suites plus the core-loop comparison on a fresh sealed set; baselines 1-3 re-measured under the phase 1 controls | S1.15.1, S1.15.2 | items 3-5, plus a separate owner budget approval for the phase 1 benchmark (the dev cap does not cover it) | EXIT, owner |
| 7 | Evidence-readiness classes and per-owner production-path tests | CP18-08 | owners fill their register entries | A, B, C, D |
| 8 | Human review of protected tests at qualification (CR-0024 C7/C8) | RM-46 | built: packet + `reviewer_cli.py test-review`, evidence-bound qualification subject; a qualified trial path that requests the human TEST_REVIEW is still to compose (with item 5) | EXIT |
| 9 | D stories S1.9.5, S1.9.6, S1.9.9 IN_PROGRESS; 14 IMPLEMENTED stories need integrated evidence | ledger | owners | C, D |

Items 1 and 2 are the primary objective (CP17-01). Items 3-6 gate a qualified benchmark and the phase 1 exit report,
which phase 1 acceptance needs. They cannot be completed by builders alone.

## Not claimed

No phase 1 completion or acceptance. No qualified benchmark execution or superiority claim. No story ACCEPTED.
Development TEST_REVIEW approvals (automated, CR-0024) and the DEV QA stand-in never count as qualified evidence.
Results that rest on vacuous evidence are kept as history and not counted (RM-43, RM-44). No held-out material was used
in development runs.
