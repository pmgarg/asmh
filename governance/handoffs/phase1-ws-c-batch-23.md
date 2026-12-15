# Phase 1 workstream C, batch 23: the DISCOVERY context states the project kind

Branch `phase1/ws-c-batch-23` (on batch 22 `bc457e2`). A's Haiku run 3: the agent sent `brownfield_baseline: null`
because nothing in its context said whether the project is GREENFIELD or BROWNFIELD. Extends S1.8.1 (task context);
no story changes state.

* `CONSUMES["DISCOVERY"] = ("project",)`; `TaskContext._project` adds a pinned item `project/kind` from committed
  project data, judged by the same rule as the discovery check (`asmh.req.api.is_brownfield`: anything but an explicit
  GREENFIELD project without a repository is brownfield), so the context and the check never disagree.
  * GREENFIELD: omit `brownfield_baseline` entirely (not even null).
  * BROWNFIELD: names the repository (when recorded) and that the report MUST carry `brownfield_baseline`
    {repo_commit = the workspace HEAD, index_ref = the repository baseline index artifactRef, existing_capabilities}.
    Phase 1 records no repository baseline index (C08 is phase 2), so the item tells the agent to ask with a blocking
    `consultation.request` rather than invent an index_ref. Open C-SW-04: point the item at the C08 index record when
    phase 2 lands it.
* Tests (tests/dev/test_task_context.py): GREENFIELD, BROWNFIELD with repository, GREENFIELD-with-repository and no
  kind (both brownfield by the check) produce the matching text; only DISCOVERY consumes it.
* Checked with A's test_integration_flow at phase1/ws-exit-realmodel b07be1e (not committed here): task context,
  requirements, proposals, runflow, Pi composed/greenfield/trial, trial runtime, API CLI pass; lint and plan check PASS.
