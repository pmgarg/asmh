# Phase 1, workstream D, batch 22: CR-0010 baseline 0 (S1.17.1, item 2)

Status: builder handoff (no self-acceptance). Branch `phase1/ws-d-batch-22`, on main 3f78622 (checkpoint 8). No PR.
CR-0010 approved by the owner 2026-12-13 07:34 UTC (governance/phase1-controls 8d48f93).

`IntegrationController.record_intake_baseline(approval_id, *, approvals, approval_problems, target_branch="main")`
writes `record:verified_baseline` sequence 0 as the integration controller:

* the approval (`approvals.record(id)`, B's K5 view) must be a GRANTED DISCOVERY approval of this project
  (project_id and scope target), decided by a human, whose binds hold the digest of the project's current, intact
  discovery report, with binds_digest matching its binds; `approval_problems(record)` (B's currency check, composed by A)
  must be empty;
* commit: brownfield = the report's `brownfield_baseline.repo_commit` (must exist in the project repository);
  greenfield = head of `target_branch`, which must be the empty initial commit (no parents, git empty tree);
* data: commit = verified_commit, tree, evidence [], sequence 0, intake kind, basis {kind OWNER_ACCEPTED_INTAKE,
  approval_id, binds_digest, discovery_report_digest}; config/capability digests when BaselineSources is composed;
* idempotent (one sequence-0 record per project); Conflict once any record with sequence >= 1 exists. Later merges
  continue at sequence 1, 2, ...

Tests (`tests/dev/test_intake_baseline.py`, real B approvals and C discovery on A's checkpoint plane, memory + SQLite):
greenfield record and idempotency, refusal after sequence 1, six approval defects, not-current approval, non-empty
greenfield head, brownfield commit (missing commit refused).
