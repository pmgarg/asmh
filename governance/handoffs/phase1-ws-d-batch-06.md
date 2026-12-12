# Phase 1, workstream D, batch 6: integration controller and merge-tree verification (S1.17.1, S1.17.12)

Status: IMPLEMENTED (CANDIDATE_READY once CI of the commit is recorded). Builder handoff; no self-acceptance.
Branch `phase1/ws-d-batch-06`, stacked on `phase1/ws-d-batch-05` (PR 29).

Also in this batch: persisted current diagnosis (workstream A's checkpoint finding) and two reviewed entries in the
gate-state writer check for workstream C's other meanings of the word (stakeholder map, router).

## Stories

| Story | Requirements | Acceptance | Implementation | Tests (evidence) |
|---|---|---|---|---|
| S1.17.1 Integration controller: merge requests, authorise_merge and I01 MERGE recheck | FR-TG-12 | "AU7-H08 cases and merge_positive pass against the real repository host adapter." AT-FR-TG-12. | `asmh/sched/integration/controller.py`, `asmh/sched/integration/githost.py` | `tests/dev/test_integration_controller.py`: merge_positive (authorised MERGE through A's real engine, dispatcher, executor I01 claim and reconciler, CONFIRMED on a real Git host, trailer = intent id); H08n (RUNNING/VERIFYING/FAILED_RETRYABLE never authorised); H08n2 (other commit, missing/failing evidence, no integration); H08n3 (a MERGE intent created outside the controller is ABORTED at I01, head unchanged); evidence retired, policy denied or changed, dependency undeclared, trajectory violation after authorisation -> I01 refuses; only builders request; every merge check is required |
| S1.17.12 Integration verification of the exact merge tree | FR-TG-15 | "Two changes that pass alone and fail together are refused; a moved target invalidates evidence; merged tree reconciles MATCH (runtime)." AT-FR-TG-15. | `asmh/verify/integration.py`, `asmh/sched/integration/githost.py` | same file: J03-a (branch-only evidence refused), J03-b (A and B pass alone; after A merges B is stale; B on the new head FAILS integration, refused), J03-c (moved target invalidates), J03-d (target moved between authorisation and execution, MERGE refused), J03-e (conflict -> CONFLICT, refused), J03-f (host merged a different tree under the intent -> MISMATCH, incident, promotion blocked), J03-p (MATCH) |

## What the code does

* `GitHost` uses Git itself: `merge-tree --write-tree` for the prospective tree, `commit-tree` for merge commits,
  `update-ref` with the old value as compare-and-swap. `MergeAdapter` is the executor's MERGE target: it re-checks
  head and tree, writes the merge commit with trailer `ASMH-Merge-Intent: <intent id>`, moves the branch only if it
  still points at the authorised revision; `observe` finds the commit by trailer for the reconciler.
* `verify_merge_tree` verifies a dangling prospective merge commit (parents target revision and candidate) with the
  S1.9.1 service: clean rebuild, full suite of the merged tree, level 2 of the task's criteria. K5
  `integration-verification` record.
* `IntegrationController.merge_decision` is the one decision used by `authorise` and by the I01 guard
  (`intent_authorization_guard`), so the executor re-runs every check and requires the same binding (task, commit,
  evidence ids + digest, branch, revision, tree, integration digest, policy version).
* Diagnoses: `DiagnosisBook(engine=...)` stores the current diagnosis on the task entity through `record_data`, so a
  restart keeps it (test `test_current_diagnosis_survives_a_control_plane_restart`).

## For other workstreams

* A: register `IntegrationController.intent_authorization_guard(others=<release checker>)` as
  `intent_authorization_current`, and `MergeAdapter(GitHost(repo))` as the executor's and reconciler's MERGE target.
  Merge requests and integration records are stored through A's `TransitionEngine.put_record` (`record:merge_request`,
  `record:integration_verification`), so a controller restart keeps them (test
  `test_merge_requests_and_integration_records_survive_a_restart`); promotion blocking is derived from stored
  MISMATCH records.
* B and C supply the fact sources in `MergeChecks` (evidence, dependency admission, policy).

## Limits a reviewer should check

* The host is a real Git repository on the controller's machine (bare repo), not GitHub. A GitHub host needs the same
  five operations over the REST API (protected branch, merge queue) and is phase 4 work (SLSA source L3).
* Product validation of the merge tree (K04) and the constraint graph are fact sources from S1.18.x and P13; the
  tests supply them as "not runnable" and "no constraints".

## Checks run (local, 2026-12-12)

19 integration tests + 1 persistence test pass with Docker and the runner image. Full suite, pyflakes, lint-imports,
plan check: see the PR.
