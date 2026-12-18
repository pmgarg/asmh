# Checkpoint 18: equivalent-defect search across agent stages (CR-0016 revision 2)

Owner direction 2026-12-15 01:41 UTC: before the next checkpoint, search every agent stage for the defect class
behind CP17-01 and CP18-01. The class is an agent's deliverable meeting a "no" (a deterministic check, an independent
review or an approval) with no path that tells the agent and lets it correct its work within a bound. The result is
a stall, a loop, or unbounded spend.

Method: for every row of C's stage-obligation table (`asmh/adapters/stages.py` STAGE_OBLIGATIONS, one row per K2
agent task kind and assurance type), list every point where the deliverable can be refused, and trace what happens
next in committed state. Builder evidence only. The reviewer decides closure.

## Owner points 1 to 8, per mechanism

| Point | Mechanism (all stages) | Evidence |
|---|---|---|
| 1 deliverables and completion conditions | one STAGE_OBLIGATIONS row per kind; completion gate refuses a run without its row's deliverable ACCEPTED in that run; a kind without a row is refused | `tests/dev/test_stage_obligations.py::test_every_agent_task_kind_of_k2_and_every_assurance_type_has_a_row`, `::test_a_kind_without_a_row_is_refused_at_completion_and_at_submission` |
| 2 deterministic findings in-run | every deliverable's committer returns findings as a REJECTED ack before anything is committed (requirement drafts, research plan C09.2, design compilation coverage, task graph admission) | `test_stage_obligations.py::test_the_research_plan_check_enforces_lld_c09_2_rules_1_to_4_and_derived_outcome`; real-model run 8 (drafts fixed in-run) |
| 3 independent review and approval unchanged | rework never grants, submits or changes a reviewer, approver or guard; P02-P07 and Q01 unchanged | `test_integration_flow.py::test_a_failed_specification_review_gets_bounded_elicitation_rework_then_escalates` (no SPEC submitted), `::test_a_denied_spec_approval_gets_bounded_elicitation_rework_then_escalates` (denials stand) |
| 4 durable maximum | record:stage_rework attempt slots (project, kind, slot), counted from committed records; MAX_REWORK 2, then ESCALATED | `::test_the_rework_bound_survives_a_controller_restart` |
| 5 exact findings and version | reason carries record, digest, version, findings, and the operator's recorded decision checks | `::test_a_rework_task_carries_the_exact_deliverable_and_the_recorded_decision_checks`, `::test_a_spec_denial_carries_the_evaluation_operators_recorded_checks` |
| 6 no duplicate rework | slot record created with expected_version 0; one record per denied digest | `::test_duplicate_or_concurrent_rework_events_create_one_task_per_slot` |
| 7 retries plus rework bounded | runtime retries: completion gate N=2, then FAILED OUTPUT_INVALID, then T09/T14 within max_attempts, then T15; rework: MAX_REWORK per stage kind; all runs draw on one project budget | `::test_rework_runs_share_the_project_budget_and_cannot_lease_once_it_is_spent` |
| 8 synthetic QA development only | QaSignerRegister `use` DEVELOPMENT for synthetic keys; every qualified path requires QUALIFIED | `test_trial_results.py::test_a_trial_on_a_synthetic_or_unsigned_qa_manifest_is_never_qualified`, `test_production_runner.py::test_the_runner_never_signs_a_trial_whose_qa_manifest_is_synthetic_or_unsigned`, `test_qa_signer_use.py` |

## Every refusal point, per stage

| Stage (row) | Refusal point | Path after the "no" | Status |
|---|---|---|---|
| DISCOVERY | report checks at submit | findings in-run | covered |
| DISCOVERY | DISCOVERY approval DENIED | bounded DISCOVERY rework (amendment 1) | covered |
| ELICITATION | draft checks at submit | findings in-run; same-title draft revises the DRAFT | covered |
| ELICITATION | automated spec review fails (FR-RQ-07) | bounded ELICITATION rework (SPEC_REVIEW_FAILED) | covered |
| ELICITATION | SPEC approval DENIED (Q03 back to DRAFT) | **was none: Q03 has no effect, so nothing asked the agent to revise (stall or resubmit loop)** | **found, fixed by A (ws-a-cp18f, reason SPEC_DENIED); C renders the context** |
| RESEARCH | plan check C09.2 at submit | findings in-run | covered |
| RESEARCH | plan REVIEW DENIED | bounded RESEARCH rework | covered |
| DESIGN | compilation coverage at submit | findings in-run | covered |
| DESIGN | design REVIEW DENIED | bounded DESIGN rework with derived coverage findings | covered |
| PLANNING | task graph admission (SR-24 selection) | findings in-run; gate N=2 then retry or T15 | covered |
| IMPLEMENTATION / REPAIR | merge.request refused at submit | findings in-run; gate N=2 then retry or T15 | covered |
| IMPLEMENTATION / REPAIR | independent verification FAIL | K2 T13/T14 retry with the defect report, bounded by max_attempts, then T15 | covered (K2) |
| VERIFICATION_JOB / TEST_AUTHORING | protected_test.submit refused | findings in-run; gate N=2 then retry or T15 | covered |
| VERIFICATION_JOB / TEST_AUTHORING | TEST_REVIEW DENIED (human, or the operator in evaluation projects) | **was none: reported and never asked again, so the obligation is never READY and P07 stalls** | **found, fixed by D (ws-d-cp27 5b9ff14: record:test_rework, bounded TEST_AUTHORING rework, then escalation; composed); context row by C (ws-c-cp16g d574230), composed test tests/dev/test_test_review_rework_context.py** |
| VERIFICATION_JOB / judges, claim check, trace discovery | output refused at submit | findings in-run; gate N=2 then retry or T15 | covered (their output is itself the independent decision) |
| OPERATIONS | not enabled in phase 1 | refused | n/a |
| every stage (run 9) | run refused at its run-token cap (BUDGET_EXHAUSTED) | **was none when the run had no checkpoint: T07 refused, R13 refuses the class, task RUNNING until the wall limit** | **found by real-model run 9, fixed by A: the budget suspension checkpoints the run first (ws-a-cp18i); C decides a bundle-only checkpoint for runs without a work tree (C-SW-03)** |
| every stage (run 9) | run ended with no accepted result (process gone, result refused) | **was startup recovery only: no periodic lease reaper in the composed plane or the trial conductor** | **found by run 9, fixed by A: per-project lease_reap maintenance job (ws-a-cp18j); the conductor runs the project's maintenance by default** |
| DESIGN (run 9) | adr.draft refused: evidence_claims not CLM-n ids | findings in-run, but the run is never told which claim ids exist, so it repeats the error until its budget ends | **found by run 9, assigned to C: instruction and refusal name the citable ids; same check for every id-pattern field of every row** |
| VERIFICATION_JOB / TEST_AUTHORING (run 11) | protected_test.submit refused: no run output with the body's digest | findings in-run, but neither the instruction nor the refusal named the hand-back (outputs/<name>, {{output:<name>}}), and the job's context held no obligation or interface, so 22 submissions failed alike | **found by real-model run 11, fixed by C (ws-c-cp16j 4e7a5fd: obligation/interface items, hand-back rule, in-run output-field check) and D (ws-d-cp29 3f9e626: actionable refusals); run 12 accepted all 9 tests** |
| VERIFICATION_JOB / TEST_AUTHORING (run 11) | design compilation replaced after jobs were ordered (obligation split) | **was none: the stale job kept asking for a removed obligation** | **found by run 11, fixed by D (ws-d-cp29: order_missing supersedes jobs whose design key changed, T18/T20)** |
| product validation (run 11) | specification prohibition needs a JUDGED source review; installer state needs a STATE_MODEL journey | **was none: no judge in phase 1 (UNVERIFIABLE) and no cli step / file view, so a spec with a prohibition or an installer could never pass** | **found by run 11; owner decisions 2026-12-15 09:03/09:04 UTC = CR-0017; D ws-d-cp30 02cc5cc (cli step, expect_stored.file, HumanJudgedReview); A composes the judge and subject binds and the DEVELOPMENT QA stand-in uses both** |
| DESIGN (run 12) | adr.draft that SR-04 can never accept (no claim ledger producer in phase 1) | **was none: stored PROPOSED, adrs_accepted blocks P07 forever (STALLED)** | **found by run 12, fixed by A (ws-a-cp18m 9bcda3e: in-run author-fixable SR-04 findings) and C (ws-c-cp16k 44d1010: ADR rule in DESIGN/RESEARCH instructions). C's search: adr.draft is the only offered kind that depends on a producer phase 1 lacks** |
| every stage (run 11) | only a person can move the project (open ESCALATION) in an unattended development run | **was none: the trial idled ~75 minutes to the wall limit** | **found by run 11, fixed by A (0c0f6e7: development trials end AWAITING_HUMAN after 300 s)** |
| every stage (run 13) | a budget suspension (C03.5 T07) whose resume guard asks only for the first-call floor while the gateway reserves a full call | **was none: T11 resumed at once, the new run was refused again: 101 runs, 105 owner escalations in one trial (owner item 7)** | **found by run 13, fixed by A (ws-a-cp18n bb87c60: T07 records the refused reservation as suspension_need; T11/T22 need headroom for it; composed test fails without the fix)** |
| PLANNING (run 14) | a task_graph.update task that T03 can never lease (required_policies no composed runtime serves, or a budget that cannot take a first call) | **was none: admitted, then READY forever with no reason anywhere (STALLED in IMPLEMENTATION)** | **found by run 14, fixed by A (ws-a-cp18o ce210b7: admission check 9, in-run findings naming the served policies; ce3a83e: the stall report dry-runs T03) and C (ws-c-cp16l 02bde9b: the planner is offered only probe-filtered served policies)** |
| PLANNING (run 15) | a build-task budget sized with no evidence of what an agent run costs | **was none: the first build run was suspended BUDGET_EXHAUSTED on its own task budget (project budget mostly unspent), and the report could not say which budget** | **found by run 15, fixed by C (ws-c-cp16m 3d0d513: observed run spend per kind and remaining project budget in the planner's parameters, with the budget rule) and A (5dcaecd: a budget stop reports the task's reason, refused reservation, budget and run account)** |
| DESIGN (run 16) | an interface_contract.update that differs from the accepted compilation's own definition (an UNDECIDED change needing a REVIEW nothing requests) | **was none: stored, then P07 waited forever (STALLED)** | **found by run 16, fixed by A (ws-a-cp18p 5284425: refused in run with the differing fields; only the latest contract per interface is in force, so a corrected contract supersedes)** |
| DESIGN (run 17) | a control-plane task budget (USD 1) smaller than one Sonnet run's spend plus its next worst-case call reservation | **suspended BUDGET_EXHAUSTED (correct C03.5 behaviour, owner escalation), project budget mostly unspent** | **found by run 17 through the new budget-stop report; development trial configuration fixed by A (control-plane task budget = 40% of the run budget); planned tasks size from observed spend (C cp16m)** |
| DESIGN (runs 17, 18, 20) | a design_compilation.submit longer than the runtime's fixed 8,192 output tokens | **was none: Pi cut the tool call, the harness never saw it (NOT_SENT), the run spent its budget retrying** | **found by run 20 (every call exactly 8,192 tokens), fixed by C (ws-c-cp16r: limits from the pinned model profile, bounded by the gateway route; stop_reason and refusals on spans, cp16o/cp16p). Search: the limit is per runtime, so every stage row shared it** |
| IMPLEMENTATION (run 19) | independent verification FAIL with no K2 transition fired | **was none: the task stayed VERIFYING (STALLED)** | **found by run 19, fixed by D (ws-d-cp31: defect report + T13) and C (cp16q: the builder sees delivered defect reports)** |
| IMPLEMENTATION (run 23) | a FAILED_RETRYABLE task inside its retry backoff | **the trial conductor reported STALLED (frozen trial clock)** | **found by run 23, fixed by A (conductor pending_retries is a timed wait; the real-model wait advances the platform clock)** |
| IMPLEMENTATION, TEST_AUTHORING (runs 24, 25) | the service or the protected tests could not reach each other under independent verification (own container, candidate:8080, ASMH_TARGET) | **was none: the agents were never told the verification environment; every attempt failed alike** | **found by runs 24/25, fixed by C (cp16t, cp16u context items composed from the product) and D (SERVICE_NOT_READY with log tail; black-box tests that ignore ASMH_TARGET refused at submit)** |
| IMPLEMENTATION (run 26) | a packaging criterion no protected-test mode can observe | **design conflict: the task could only end T10** | **owner decision CR-0018; A planner admission now refuses a build task whose criteria are all CLI-only (7bbce14)** |
| DESIGN (run 28) | a COMPLETE compilation refused in run by an informational key in the coverage result | **was refused: the agent could not correct a design that was right** | **found by run 28, fixed by A (63ac443: derive_coverage holds finding lists only; contract asserted by the differential test; composed test drives C's in-run check). Search: every consumer of derive_coverage (C stages, P07, DESIGN rework findings, operator) renders non-verdict keys; no other producer of a findings dict carries informational keys (operator checks, completion facts, isolation probe reviewed)** |

## Remaining limitations

* A contract sent BEFORE a revised compilation that redefines its interface is not refused in run (the compilation is
  the later, authoritative act); P07 names it, and a matching contract sent again supersedes it.

* A task's first lease (T03) is still judged on the first-call floor, so a task whose first call cannot fit runs once
  and is refused once (one suspension, one escalation), never in a loop.

* A human denial records no reasons (K5 approval has no reason field), so its rework carries the denial and the
  stage's checks, not free-text findings.

* Control-plane-created tasks (stage tasks under the project's planning budget, TEST_AUTHORING jobs, rework tasks) are
  not checked against two worst-case call reservations when they are created, as planner tasks are (check 9). A
  too-small configured budget shows as a lease refusal in the stall report or one budget suspension, not a loop. The
  real-model trial sets that budget to 40% of the run budget, which holds two Sonnet reservations.

* No real-model run has yet reached whole-product validation, so the CR-0018 install journey and the CR-0017 human
  source review are exercised only in composed tests.

* The real-model workflow's aggregate budget gate counts the run's own ledger reservation as committed and then
  asks for the run budget again from what remains (run 29's first dispatch was refused at USD 0). It fails closed;
  until it is corrected on the governance branch, a run is dispatched with a budget no larger than the remaining cap
  after its own reservation.

* Merge requests (run 29): source branch == target branch was accepted at submit and refused only when the integration
  controller brought the candidate in, after the task had SUCCEEDED, with no path back to the builder. D is moving the
  check in run and adding a bounded path; C adds the branch rule to the builder context.

## Checkpoint 19 addendum: checks stricter than real agent output (run 44, RM-49)

Class: a deterministic check that refuses a correct deliverable because it was written and tested only against the
shapes the builders imagined. In a paid run it shows as a denial the agent cannot fix by doing its work better, so
the run spends its rework slots and escalates. Run 44 hit it at TEST_REVIEW (CR-0024 analysis: a "/*" catch-all path,
assertions inside a helper).

Search: D swept every CR-0024 analysis check (operation naming, assertion, explicit values, negative case, route) for
other correct forms (D cp61, cp62). The other in-run refusal points in the table above (draft findings, request
coverage, design coverage and configuration, admission, merge-request checks) were already exercised by real agent
output in runs 28-45 with no false refusal recorded, except where a run row says so and was fixed.

Structural fix, so the next instance costs USD 0 rather than a run: every real-model run archives its committed
projections and protected tests on the runner (`asmh/evals/run_archive.py`, private, never uploaded), and
`.github/workflows/real-model-trial.yml` runs `tools/replay_checks.py` before any spend. The replay re-runs the current
test analysis over every archived run and refuses to start a paid run when a current check refuses a test whose
obligation a SUCCEEDED build task verified (`tests/dev/test_run_archive_replay.py`).

Limitations: run 44's state was in memory, so the gate covers runs from 45 on; it replays the static analysis, not the
null-candidate vacuity run (not composed in real-model trials, reported NOT_RUN); other stage checks are not replayed
yet (they have not produced a false refusal on archived output).

## Checkpoint 20 addendum: decisions taken on a state older than the key they are logged under

Class: a component decides an act from one read of the state but records the act (its idempotency or "already
decided" key) from a later read. When another writer changes the subject in between, the decision is made on stale
facts and the key says the current facts were decided, so the subject is never decided again. The CP19-01 drill on
C's real Pi runtime hit it in the evaluation operator: submitting one draft re-attaches the set review to the other
drafts, the operator checked a draft from the round's start snapshot (an old FAIL review) but keyed its LEFT_OPEN on
the new PASS review, and the trial stalled in ELICITATION. The scripted-agent drill did not show it (different
ordering), which is why both variants now run.

Search (every component that decides once per key over state another writer can change in the same round):

| Component | Reads decision facts from | Key from | Result |
|---|---|---|---|
| operator `submit_specs` | round snapshot | live attached review | defect, fixed: draft re-read for its turn, deferred if it changes while its review is read |
| operator `decide` (SPEC, REVIEW, DISCOVERY, TEST_REVIEW grants) | the approval's binds at decision time | the same binds digest (record:operator_decision) | consistent; B refuses a grant whose record does not bind its binds (CP12-E01) |
| operator `register_manifests` | manifest + requirements read in one view | the same view's digests | consistent |
| source and test review ports (CP19-01/05) | packet derived again from committed state | the packet digest | consistent; a changed packet is asked again |
| conductor `checkpoint_live_runs` | one read per run | task version from the same read | consistent; a refused write is reported |
| D `checkpoint_verifying`, verification controller | one read per task | task version | consistent (D cp72) |

Negative test: `tests/dev/test_run41_approved_coverage.py::test_the_operator_never_decides_a_draft_on_a_state_older_than_its_attached_review`
fails on the old operator (LEFT_OPEN on the stale copy) and passes on the fix.
