# Phase 2 workstream w2 (P2-2), batch 1: constraints, rule checkers, constraint graph, trajectory monitor

Branch `phase2/ws-w2-constraints` from main `af97e7a` (checkpoint 16). Builder evidence, not acceptance. Stories
S2.2.1 (FR-RQ-04), S2.2.5 (FR-RQ-09), S2.7.2 (FR-RQ-12); LLD C06.3, C06.6. The ledger is untouched: phase 2 stories
stay NOT_STARTED until A's phase 2 governance plan exists (check_phase_plan.py allows phases 0-1 only).

## New files only (asmh/req is C's package; no existing file changed)

* `asmh/req/constraints.py`
  * the twelve P13 Table 4 rule checkers over controller evidence: DIFF and SOURCE come from git
    (`diff_evidence`, `tree_files`), not simulated outcomes (closes the R25 gap for checkers);
  * checker/evidence-type matrix, so FINAL_RESPONSE is evidence only for reporting constraints. Missing evidence is
    UNKNOWN, never PASS;
  * `plan_graph`: structural refusals, parameter conflicts, and the resolutions ESCALATED, PREFERRED_DROPPED and
    RANK_APPLIED;
  * `evaluate_graph`: AND, THEN by first-event order, and PRIORITY, which never waives a MANDATORY atom. Reports
    ACR, CCR, IPR, FCCR and strict all-mandatory;
  * `evaluation_record`: a K5-validated `constraint-evaluation` record;
  * `ConstraintRegister`, the FR-RQ-09 amendment lifecycle:
    * a proposal binds nothing until an owner or architect (human) accepts it;
    * an acceptance that creates a MANDATORY conflict or cycle is refused, and a new version supersedes the old one;
    * scope widening for superseded requirements and dead tasks;
    * per-(version, tree) check records. Automated results come only from the verification controller, MANUAL and
      LLM_JUDGE results only from a QA human, and a result is never replaced;
    * `gate(project, task|None, tree)` gives the reasons to refuse.
* `asmh/req/trajectory.py`
  * SR-26 BEFORE and NEVER over the controller event log, with subject binding and withdrawn `first` events
    (REVOKED ... STALE);
  * NFKC/IDNA host and URL canonicalisation, with an unparsable host failing closed, and priorities that fail
    closed to MANDATORY;
  * `controller_events`: real core envelopes become monitor events: transitions, approval decisions and admitted
    K6 tool calls (DENY is excluded);
  * `platform_constraints` adds PLAT-NO-PROD-ACCESS plus the registered constraints. A BEFORE without bind is
    refused;
  * `trajectory_record` writes a K5 record;
  * `trajectory_gate(events, prod_hosts, registered, run_id, granted_reviews)` gives the T12 / merge refusal
    reasons.

## Tests (60, all pass): `tests/dev/test_p2_constraints.py`, `tests/dev/test_p2_trajectory.py`
* S2.2.1 acceptance: every checker executes on a real git repo; all twelve are covered; missing evidence is UNKNOWN.
* S2.2.5 acceptance:
  * seeded MANDATORY conflicts (path, dependency, count range, command) escalate;
  * PRIORITY never passes a failing MANDATORY member;
  * THEN in the wrong order FAILS;
  * metrics are reported;
  * a 600-graph property test passes.
* S2.7.2 acceptance:
  * AU7-H11n is detected and H11p passes;
  * H11k: a builder prod-db call is found in a real core log and blocks the gate until the REVIEW digest is granted;
  * H11kp: on the real log, MERGE executions follow a granted REVIEW of the same task. Deploy intents are disabled
    until phase 4 (R31), so the control uses merges;
  * regressions RV7/RV8/RV9/RV10-H11 pass.
* Checked: lint-imports KEPT, pyflakes clean, check_phase_plan PASS.

## Open items for owners (not done here: they change phase 1 modules)
1. A / D: call `trajectory_gate` from the T12 guard and from merge authorisation and its I01 recheck. Production
   hosts come from the environment registry. On a MANDATORY FAIL, open a REVIEW approval bound to the reported
   digest.
2. D: the verification controller runs `evaluate_constraints` with `diff_evidence` and `tree_files` on the merge
   tree, stores the results through `ConstraintRegister.record_check`, and the constraint gate reads
   `ConstraintRegister.gate`. At release composition and deploy, `gate(project, None, release_tree)` applies
   (A-R7-3).
3. C: export from `asmh/req/api.py` when the composition needs it. Persist register writes through the API
   (`constraint.add` proposal, accept endpoint).
4. A: phase 2 lane rules. `check_phase_plan.py --branch` accepts only phase1/governance branch names.
