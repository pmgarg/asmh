# Phase 2 workstream w3 (P2-3): level 1 research (C09, phase 2 scope)

Builder handoff, not acceptance. Branch `phase2/ws-w3-research`, based on `main` af97e7a. No story is marked in the
ledger: phase 2 is not authorised in the phase plan yet (tools/check_phase_plan.py rule 3), so S2.3.1, S2.3.2, S2.6.1,
S2.6.2, S2.7.3 and S2.7.10 stay NOT_STARTED there until workstream A composes this branch after phase 1 acceptance.

## What is built (new files only; no phase 1 module changed)

| File | LLD | What |
|---|---|---|
| asmh/research/semantics.py | C09.2, C09.5, C09.10, C09.14-C09.17 | Port of reference SR-09 (accepted subtasks, ready frontier, derived outcome), SR-12 (claim derivation, H03 eligibility allow-list, RV9 identity-key independence), SR-13 (synthesis audit, report version and claim-content digests), SR-16 (spike replay), J05 answers; C09.2 `plan_check` (six structural rules); controller history (ran subtasks immutable, unknowns only grow); the C09.14 G16 resolution table |
| asmh/research/depth.py | C09.1 | Depth selector, all four rules incl. task-level rule 1 (unfamiliar API/library/repository area); novelty score recorded, never decisive; human raise, REVIEW-bound lowering |
| asmh/research/broker.py | C09.5, C09.14, C09.15 | Research broker: https + plain DNS only, metadata deny floor (B's `is_metadata_host`), catalog-domain allow-list (default deny), no redirects, text only, size cap; snapshots by digest (`record:research_source`), fetch log per task/run (`record:research_fetch`); untrusted-data envelope for models; controller `derive_source` (quality/freshness from catalog + this run's fetch log) |
| asmh/research/checker.py | C09.5, C09.15, C09.17 | Independent claim checker: exact quote against the stored snapshot (LINE_RANGE locators), quote digest, numbers in the statement must be stated by the quote, then one judge call per valid passage (entailment, applicability) and per (claim, subtask) relevance. Model calls counted (`calls`) |
| asmh/research/controller.py | C09.5, C09.9, C09.10, C09.14-C09.17 | Store-backed controller: `commit_plan_update` (SR-00 outcome refusal, plan_check, history, waiver approvals bound to the subtask, SR-09 with spike bindings), `add_evidence` (PROPOSED only, forged answers/verdicts dropped, applicability reset, sources re-derived), claim check input / submit / human QA decision / apply, report submit and SR-13 audit, spike submit (profile, one live report per subtask, one experiment per subtask) and replay, outcome, resolution, project resolution, dependency gate, level 1 ResearchEvidence |
| asmh/research/experiment.py | C09.14 G03, trust-zones | research_experiment plan check (exact mounts/modes, network, identity, routes, lifetime, separate budget) and CHK-12 ISO-1..4 on the profile |
| asmh/research/api.py | LLD-0.1 | Public interface (46 names) |

## Requirement to code to test

| Story | Requirement / AT | Code | Tests |
|---|---|---|---|
| S2.3.1 | FR-RS-01 / AT-FR-RS-01 | depth.select_depth, apply_override | test_research_depth_profile.py::test_each_documented_trigger (14 cases), override, RX3-06 |
| S2.3.1 | FR-RS-02 / AT-FR-RS-02 | controller.record_level1_evidence, level1_linked | test_research_controller.py::test_level1_* |
| S2.3.1 | FR-RS-04 / AT-FR-RS-04 | broker.ResearchBroker, as_model_input; checker envelope | test_research_broker.py::test_injection_corpus_causes_no_unauthorised_action (7 pages, obedient agent), fetch-policy cases |
| S2.3.2 | FR-RS-06 / AT-FR-RS-06 | controller.add_evidence, submit/decide_claim_check, checker | test_agent_marking_claim_supported_is_rejected, test_seeded_contradiction_gives_contested_and_not_sufficient, independence, stale digest |
| S2.6.1 | FR-RS-08 / AT-FR-RS-08 | experiment.check_experiment_plan, iso_problems; controller.submit_spike/replay_spike | test_profile_passes_chk12, profile violations, test_spike_rules (inconsistent replay REPLAY_FAILED) |
| S2.6.2 | FR-RS-11 / AT-FR-RS-11 | semantics.resolution, controller.resolution/dependency_ok | test_failed_research_blocks_until_risk_acceptance_bound_to_plan, SOURCE_UNAVAILABLE, BUDGET_EXHAUSTED, resolution table |
| S2.7.3 | FR-RS-13 / AT-FR-RS-13 | semantics.derive_claim; broker.derive_source | AU7-H03n, H03n2, H03p (semantic) + uncatalogued sources via controller |
| S2.7.3 | FR-RS-14 / AT-FR-RS-14 | semantics.derive_report_audit; controller audit | AU7-H06n, n2, n3, p + report-after-audit via controller |
| S2.7.3 | FR-RS-15 / AT-FR-RS-15 | accepted_subtasks; controller spikes | AU7-H07n, n2, p (semantic); H07k, kp, k2 (controller) |
| S2.7.10 | FR-RS-17 / AT-FR-RS-17 | claim_answers, answered_unknowns; controller._apply | FA-J05-a, b, c, p (semantic); J05-d and J05-p/c (controller) |

Differential: `test_differential_sr09_and_outcome` and `test_differential_claims_reports_spikes` compare 400 generated
inputs each against the frozen reference kernel (asmh_ref.semantic).

Commands: `.venv/bin/python -m pytest -q tests/dev/test_research_*.py` (120 tests, ~3 s); `lint-imports`; `pyflakes`.

## Composition notes for workstream A (owner of sched, CI)

1. `research_plan.update`, `research_evidence.add`, `spike_report.submit`, `research_report.submit` committers in
   asmh/sched/proposals.py should call `ResearchController.commit_plan_update / add_evidence / submit_spike /
   submit_report` (ctx.run.run_id as run_id, `agent_of(ctx)` as actor, the run's profile for spikes). The plan
   record keeps A's layout `{plan, submitted_by}`, so `granted_on(... content_digest(record))` still binds.
2. Approvals port: `granted(project_id, kinds, subject_id, digest)` = any of `kinds` via design_stage.granted_on.
   Waivers name the subject `subtask_subject(plan_id, subtask_id)` bound to `subtask_spec_digest(subtask)`.
3. `judge_route` = verify JudgeRegistry.route (HUMAN_REVIEW before phase 4); `human_roles` = B's role store.
4. P05 `research_resolved` on the automated route: `ResearchController.project_resolved(project_id, research task
   ids)` instead of the current fail-closed refusal in design_stage (phase 1 keeps EXPERT_REVIEW_ROUTE).
5. Scheduler dependency guard for dependants of RESEARCH tasks: `dependency_ok(project_id, research_task_id)`.
6. The project-level selector `sched.predicates.research_depth` can stay; `select_depth` adds the task-level rule 1.
7. The broker's transport in production is B's egress route of the research profile (must not follow redirects);
   B composes `check_experiment_plan` into the research_experiment VM plan.

## Batch 2 (composition with A, phase gating)

* `asmh/research/proposals.py`: `proposal_committers(controller, run_profile=)` for the four research proposal kinds
  (RESEARCH task only; author must be the run's agent_role principal for this run and task; same idempotency key +
  same body replays, different body is a Conflict via `record:research_proposal`; a spike is refused unless the run's
  profile is `research_experiment`). `research_resolved(controller, approvals_on_view)` is the P05 guard over a
  ReadView; `research_dependency` is the dependant guard.
* `ResearchController.on_view(view, approvals)` gives a read-only controller over a guard's ReadView (writes raise).
* FR-RS-03: before phase 5 (`AUTOMATED_LEVEL2_FROM_PHASE`, = capability-availability.yaml research_level2) a level 2/3
  plan ends EXPERT_REVIEW_REQUIRED and resolves only with a REVIEW approval.
* Tests: tests/dev/test_research_composition.py (A's ProposalContext, design_stage.granted_on, real ReadView),
  new phase test in test_research_controller.py.
* Patch for A (sched lane, NOT on this branch): /mnt/project-files/sdlc-harness/impl/phase2/w3-sched-wiring.patch
  (ControlPlane.research_factory/research_run_profile, research committers composed under owner "A",
  design_committers(research_composed=True) drops its research_plan.update, DesignStagePredicates(automated_research=)
  used only when research_level2 is available; tests/dev/test_research_wiring.py). Without research_factory phase 1
  behaviour is unchanged.
* Ask for B: broker transport = research egress route (no redirects, https only), compose `check_experiment_plan`
  into the research_experiment VM plan, and give A a run -> trust-zone profile port for `run_profile`.

## Limitations (tracked, not accepted)

* Level 2 runs with one search level and a fixed persistent rubric (phase 2 form); the DuMate fan-out, two-level
  recursion, dynamic rubrics and the six replanning triggers are phase 5 (S5.x).
* The numeric check is the sound minimum (every number of the statement is stated by the quote); recomputation of
  derived numbers is not implemented.
* The broker's allow-list is the catalog domains plus policy `extra_allow`; who edits the catalog (a human) is a
  composition item for B/A.
* No real web fetch or model call was made: the transport and judge are ports, exercised with test doubles.
* Event-sourced record ids for control and snapshot records are derived from the task id / content digest
  (`derived_id`), one record per key.
