# WS-A batch 37: AUTH-4 reads the K5 principal of a verification job's creator

Branch `phase1/ws-a-core`. Story S1.2.7 (task kinds / AUTH rules).

Found by driving an evaluation project through the trial conductor: D's ProtectedTestJobs and ReviewJobService order
VERIFICATION_JOB tasks with `created_by` = the K5 principal `{"id": "asmh-verification-controller", "kind": "service"}`
(K5 task.created_by is `common principal`), while A's scheduler compared `created_by` to the bare id string. Every
controller-ordered job was therefore BLOCKED on the composed plane ("AUTH-4: job not ordered by the verification
controller"). The AUTH-4 rule now requires the principal object with that id and kind `service`; a bare id string, a
human or an agent with that id stay refused (fail closed).

Tests: tests/dev/test_scheduler.py::test_auth_rules_for_operations_verification_jobs_and_pre_specification (bare id and
human kind refused), the scheduler property test and test_project_lifecycle use the principal form.
