# Phase 1, workstream D, batch 26: owner committers for the C02.9 proposal pipeline

Status: builder handoff. Branch `phase1/ws-d-batch-26` on batch 25 a71effe (= ref phase1/ws-d-cp11). No PR.

`asmh.verify.api.proposal_committers(*, protected_store_of, obligation_of, approved_criteria_of, critical_of,
test_body_of, request_test_review, integration_of, scorer_of, judge_job_of) -> {kind: committer}`; each committer is
`callable(ctx) -> {"entity", "id", "version"}` for A's ProposalPipeline. A kind whose ports are not all supplied is
left out (A's pipeline rejects it: no committer).

* `protected_test.submit` (SR-15, Z3 staging): only a VERIFICATION_JOB of assurance TEST_AUTHORING; same project;
  obligation from the CURRENT design compilation (`obligation_of(pid, obligation_id)`, None = refused); body bytes
  from the run's output by content digest (`test_body_of(ctx, digest)`, digest re-checked); `ProtectedTestStore.admit`
  as the controller (SR-15, K5); a critical test stays PROPOSED and `request_test_review(pid, handle, test, task)` asks
  for TEST_REVIEW. Returns {"entity": "protected_test", "id": handle, "version": 1}.
* `merge.request`: `integration_of(pid).request(task_id, body, requester={id: task role, kind: agent_role})` ->
  record:merge_request AWAITING_VERIFICATION.
* `rubric_score.submit`: only from a VERIFICATION_JOB; `judge_job_of(task) -> (JudgeJob, rubric, family, judge)` and
  `scorer_of(pid).submit(...)`; missing either = refused. trace_link.discover is not D's (no committer here).

Tests: `tests/dev/test_verify_proposals.py` (13: admission, critical review request, 8 refusals, missing ports,
merge request on the real integration controller with Docker, rubric fail-closed).
