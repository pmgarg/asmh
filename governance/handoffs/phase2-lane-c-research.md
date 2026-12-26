# Phase 2 lane C: level 1 research on the running control plane

Branch `p2-c`. Stories S2.3.1, S2.3.2, S2.6.1, S2.6.2, S2.7.3, S2.7.10; review findings R4, R5, R7, R13, R19 (harness half).
Everything is active only on a ControlPlane with `deployed_phase >= 2` (default RUNTIME_PHASE).

## Where it is
* `asmh/sched/phase2_research.py`: composition (`compose_research`), depth selector, experiment task and budget, claim-check order,
  approvals, guards, `fetch`, QA decision. Policy comes in as `ControlPlane(research_settings=ResearchSettings(...))`; without it the
  catalog is empty and every fetch is refused.
* `asmh/research/quantities.py`, `checker.passage_problem`, `semantics.worst_applicability`: R5 and R4.
* `asmh/verify/claim_jobs.py`: the CLAIM_CHECK job; `ResearchController.submit_claim_check` reads job, lease and run from the store.
* Tests: `tests/dev/test_phase2_research.py` (composed), `test_research_checks.py`; world `phase2_research_world.py`.
* Development run: `python -m pytest -q -s -p no:cacheprovider tests/dev/research_level1_run.py` (USD 0; its docstring has the live
  fetch and paid settings).

## Decisions
* K5 `research-plan` starts at level 2, so level 1 research has no plan: its result is ResearchEvidence bound to the current claim
  ledger, with the committed task objective as the question.
* A run that commits a plan ends SUCCEEDED, so SPIKE nodes run in one follow-up RESEARCH task (`research_of`) under
  `research_experiment`, with its own grant reserved in T03.
* Deviations from the reference kernel: DEV-RS-1 (a DECISIVE claim not SUPPORTED prevents SUFFICIENT), DEV-RS-2 (worst
  applicability over all passages) and DEV-RS-3 (a passage found contradicting counts on whichever side it was filed); the differential tests count exactly these.
* Every claim check waits for a human QA decision until phase 4 (calibrated_judge).

## Open
* No runtime tool gives an agent the broker or computes a quote digest; `cp.phase2_research.fetch` is ready to be served by one.
* The container adapter has no stores for `research_experiment`; no spike replayer is composed; no owner catalog exists.
* Depth signals with no controller source yet: dependencies outside the stack, major decision, novel algorithm.
* `set_depth` has no K4 endpoint. CR draft: `failed-research-dependants.md`.
* The live fetch and the paid model run have not been executed (no direct DNS in the build container).
