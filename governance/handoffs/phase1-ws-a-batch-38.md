# WS-A batch 38: CR-0012 amendment 1, request acceptance by the trial runner (engine side)

Branch `phase1/ws-a-core`. Story S1.1.2 (TransitionEngine write refusals). Owner decision 2026-12-13 10:52 UTC.

`asmh/core/evaluation.py` evaluation_refusal: the trial runner (`asmh-trial-runner`, service) creates only evaluation
projects, so its `request_accepted: true` at creation is always bound to evaluation data; it never records request
acceptance on a project later (its own or a production one). Production acceptance stays the owner's
`requests:accept`; the K4 project-create body (`api/project-create`, additionalProperties false) cannot carry
`request_accepted` or `evaluation`.

Test: tests/dev/test_evaluation_projects.py::test_the_trial_runner_accepts_the_request_only_of_the_evaluation_project_it_creates.
