# Integration checkpoint 2026-12-12 (A-B-C-D), owner review item 6

Builder record, not acceptance. Composition made by `tools/integration_checkpoint.py compose` (shared governance
records resolved mechanically; no hand edits), on branch `phase1/ws-exit-integration`.

| Input | Commit |
|---|---|
| base governance/phase1-controls | 7775ac2a9c4e353691e2707ed2805dae7aeb53f3 |
| A phase1/ws-a-core | 3332230636b1b8d05859aecdb042bdfb2a5b7342 |
| B phase1/ws-b-policy | 7e8a149fb7b76155e857858aaed01add013bff8a |
| C phase1/ws-c-requirements | 633e31de8f14baef89c1412c8d1cb47010557e88 |
| D phase1/ws-d-batch-05 | 09eea54a20195617d0c2f2ab2aa2f403894b2d69 |

Merge problems: none. Full suite on the composition (`ASMH_REQUIRE_GRADER=1`): 5,920 tests, 5 failures, 0 skips.

## Minimal end-to-end flow (`tests/dev/test_integration_flow.py`, 21 tests, memory + SQLite)

Real components: A scheduler/leases/project lifecycle/planner admission, B approval guards + in-transaction approval
and escalation effects + expiry, C requirement guards + discovery/draft/SPEC submission, D obligation derivation +
diagnosis/recovery routing. Covered: request to leased build task (P01, DISCOVERY approval, P02, Q01/Q02, P04, P07,
planner proposal, AUTH-2 lease); expired approvals (job and before the job); approval bound to superseded content;
lease fencing (zombie holder refused, current holder proceeds); failure recovery (undiagnosed retry refused,
diagnosed REPAIR retries, policy failure escalates to T15); independent verification (candidate self-report refused
for a controller-observed obligation, controller observation passes T12); budget exhaustion from the suspend side
(T07 BUDGET_EXHAUSTED releases authority, escalation created and expires, scheduler never leases); crash recovery
(SQLite reopen, rebuild equals live, scheduling continues). Mutation check: 8 of 8 seeded bugs across A, B and D
caught (approval digest/expiry, grant expiry, approval state, expiry job, self-report, undiagnosed retry, fencing
token, lease kept on suspend).

Stand-ins still used by the flow (no owner implementation yet): 19 predicates (design-phase predicates of P07,
`budget_reserved` (B gateway/ledger S1.5.4 not built), `run_result_valid`, `proposals_settled`, `repairable_class`,
`defect_cap_not_reached`, `evidence_current_signed`, `no_unresolved_gap`, `attempts_remaining`, `checkpoint_current`,
`runtime_negotiable`, `capability_available`, `terminal_condition`), runtime transitions R01/R03 (C's adapter
manager not composed into the flow yet), `run.create_or_resume`, and the control-plane trigger step
"approval granted -> Q02/P02" (A, next).

## Findings and owners

| # | Finding | Owner | State |
|---|---|---|---|
| 1 | Engine fenced run transitions with the run's own token; C's R03 refused | A | FIXED 3332230 (run fenced by its task's current lease, LLD C02.2); C fixtures must set the task's lease_token (3 failing tests) |
| 2 | SPEC approvals created by Q01 dropped C's `must_acknowledge` (FR-RQ-08) | B | FIXED 1d36d71 (after this composition) |
| 3 | Gate-state writer check flags `asmh/req/review.py`, `asmh/router/routing.py` writing NOT_APPLICABLE | C + D | OPEN (1 failing test) |
| 4 | C stories lack traceability fields (owner review item 3) | C | OPEN (1 failing test) |
| 5 | DiagnosisBook holds the current diagnosis in memory only; after a restart T14 refuses until re-diagnosed | D | OPEN |
| 6 | C's ApprovalPort (digest) and B's ApprovalService (binds mapping) differ; composition maps digest to `artifact_digests` | A (composition root) | adapter in the flow; moves to the composition root |
| 7 | No budget ledger owner yet: `budget_reserved` is a stand-in | B (S1.5.4) | OPEN |

## Re-run

`python3 tools/integration_checkpoint.py compose --into /tmp/integ` then `ASMH_REQUIRE_GRADER=1 python
tools/run_tests.py` in that tree. Inputs default to the stack tops of every phase1/ws-* branch.
