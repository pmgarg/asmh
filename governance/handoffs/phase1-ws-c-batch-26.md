# Phase 1 workstream C, batch 26: rework context after a DENIED stage review (CR-0016 part 2)

Branch `phase1/ws-c-batch-25` = batch 25 (`8c1c890`, frozen `phase1/ws-c-cp15a`) plus this batch. Answers A's ask for
CR-0016 (PROPOSED; A implements the recommended option at `phase1/ws-a-cp18b` 0893760). No story changes state. If
the owner rejects CR-0016, this code is inert (no task carries a REVIEW_DENIED reason).

## Change (asmh/context/task_context.py, exported `REWORK_RECORDS` in asmh.context.api)

* For a DESIGN or RESEARCH task whose `reason` holds `{type REVIEW_DENIED, id, record, digest, findings}` (as A's
  `open_planning_task(..., reason=)` writes it), TaskContext adds one pinned `DEFECT_REPORT` item `rework/<approval>`:
  the denial, the findings (JSON) and the ref of the context item that holds the denied record
  (`design_compilation/<id>@<version>` or `research-plan/<id>`, already in the bundle through CONSUMES, so the content
  is carried once). It says whether the record is still the denied version or has changed since, and tells the model
  to revise and resubmit with `design_compilation.submit` / `research_plan.update`, never the denied content unchanged.
* The reason is verified against committed state: the approval exists, is a DENIED REVIEW of this project whose
  subject is that record and whose binds name that digest, and the record belongs to the project. A reason that does
  not verify is not shown (fail closed: no revision against a denial that is not on record).

## Tests

`tests/dev/test_task_context.py`: the verified denial, findings and pointer; four mismatching reasons show nothing;
a record changed after the denial is reported as changed; REWORK_RECORDS proposal kinds are offered to the stage's
role. Run on A's realmodel b07be1e + cp18b design_stage.py + this branch: task_context 34, pi_proposals_composed +
protected_inputs + design stage 68 passed.
