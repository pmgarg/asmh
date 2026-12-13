# WS-A batch 36: the planner's capability list and SR-24 candidates through task_graph.update (CR-0013, PROPOSED)

Branch `phase1/ws-a-core`. Stories S1.2.4 (planner admission), S1.1.2 (C02.9 pipeline). CR-0013 is PROPOSED with a
decision card to the owner (recommended option implemented; reverted if the owner chooses otherwise).

* `asmh/sched/contracts/task-graph-update.cr-0013.schema.json`: byte copy of the governance overlay
  (governance/change-requests/CR-0013.task-graph-update.schema.json), pinned by sha256 in the test.
* `asmh/sched/admission.py` `body_problems(body)`: frozen K5 schema, or the overlay when the body carries
  `capabilities` or `planning_cycle`.
* `asmh/sched/proposals.py` `planner_committers(engine, leases, capabilities=None)`: planning members are validated,
  then committed in order through ProjectCapabilities.define (statuses never from the planner, SR-17) and plan_cycle
  (selection derived, SR-24), then the task graph is admitted against the derived selection. Without a composed
  register they are refused. The pipeline's envelope check validates the body without the planning members.

Tests: tests/dev/test_proposals.py `test_cr_0013_*` (accepted end to end, DESCOPED-only status, fail closed without a
register, objectives must match the derived selection with the cycle kept, frozen schema still applies otherwise,
overlay byte copy).

Addendum (36b): `asmh.sched.api.split_planning_proposal(message) -> (envelope message, overlay problems)` for every K1
proposal validator. C's run endpoint validates proposals against the frozen events/proposal envelope; with CR-0013 it
must validate the envelope without the planning members and add the overlay problems of the full body (asked of C).
