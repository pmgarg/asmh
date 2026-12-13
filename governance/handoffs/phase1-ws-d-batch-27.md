# Phase 1, workstream D, batch 27: browser adapter and screenshot evidence (S1.18.3)

Status: S1.18.3 IMPLEMENTED (was IN_PROGRESS since batch 8). Builder handoff; no self-acceptance.
Branch `phase1/ws-d-batch-27`, based on main af397b7 (checkpoint 10). No PR (branch-only process).

## Story

| Story | Requirements | Acceptance | Implementation | Tests (evidence) |
|---|---|---|---|---|
| S1.18.3 Requirement-derived user journeys through UI and API adapters with bound runtime evidence | FR-VR-33, FR-VR-35 | "... evidence bundle (screenshots, trajectory, logs, API responses, DB diff) bound to artifact, environment, configuration, manifest and requirement versions." | `asmh/verify/images/browser/` (Dockerfile, requirements.txt, build.sh), `asmh/verify/product_runtime.py` (browser container, `_shoot`, separation), `asmh/verify/product_validation.py` (`browser_image`, `screenshot_problems`) | `tests/dev/test_product_browser.py` (7), plus the batch 8 real-product tests in `tests/dev/test_product_validation.py` (A-owned, unchanged), which now run with the browser |

## What changed

* Browser adapter image `asmh-browser-adapter:dev`: base `mcr.microsoft.com/playwright/python` v1.59.0 pinned by digest
  (Chromium 147, build 1217), Playwright driver wheels hash-pinned, built with `--network none` by `build.sh`.
* `ProductSandbox(browser_image=...)` starts a browser container on the session's internal network with the product's hardening
  (no capabilities, unprivileged user, no mounts; 1 GiB memory, 256 MiB shm). Every `page` observation also loads the page in
  Chromium and records a full-page PNG (sha256 checked against the bytes), the browser's requests, console errors and the live
  DOM (forms, displayed record ids). This is evidence only: the observation the oracles judge is unchanged, so the verdict logic
  and the differential tests against the reference kernel are unaffected.
* `separation()` reports the browser container; `sandbox_isolated` fails a browser that joined another network, keeps
  capabilities, runs privileged or as another user, or has mounts.
* `ProductValidationService.browser_image` defaults to `BROWSER_IMAGE`. A session that observed pages without a screenshot for
  each (no browser adapter, browser error, digest mismatch) is UNVERIFIABLE, never PASS. A missing image is
  `ExecutorUnavailable`.
* The screenshots sit in the evidence bundle whose digest the K5 session record binds (`evidence_digest`, with artifact,
  environment, configuration, manifest, requirements digest and session).

## For workstream A

* CI (needed before composing this batch): please add `bash asmh/verify/images/browser/build.sh` before the python tests (next
  to the runner and Pi images). The real-product sessions in your shared `tests/dev/test_product_validation.py` now run with the
  browser by default and need the image; D's new `tests/dev/test_product_browser.py` builds it on demand (`ensure_browser_image`,
  a failed build fails the test). The image is about 3.4 GB (Playwright base).
* Composition: `ProductValidationService(...)` with the default `browser_image` (`asmh.verify.api.BROWSER_IMAGE`).

## Checks run

* `tests/dev/test_product_browser.py` 7 passed; `test_product_validation.py`, `test_product_runtime.py`, `test_product_journeys.py`
  89 passed (real Docker sessions with the browser); `test_registers.py` + `test_structural_conformance.py` 167 passed;
  pyflakes, lint-imports, `check_gate_state_writers.py` PASS.

## Verification worker turn (S1.9.1, asked by A for the trial conductor)

* `VerificationController.work(project_id, *, build_job=None, expected_of=None) -> [actions]`: one turn over `pending()`.
  Non-build kinds (DISCOVERY, ELICITATION, RESEARCH, DESIGN, PLANNING ...): `settle_non_build` records the task's EMPTY
  expected obligation set for the current run as the controller (C13.2: no test obligation covers it), then `complete` fires
  K2 T12 as the controller; the composed guards decide and a refusal is reported (`T12_REFUSED` with the failed guards).
  Build kinds: `build_job(request)` returns `verify_task` keyword arguments, or None (action `WAITING`, nothing recorded).
* Fail closed: IMPLEMENTATION/REPAIR are never settled empty (INV-14); a non-build task with `acceptance_criteria_refs` needs
  `expected_of` (else `WAITING`, Unavailable), and a non-empty expected set is refused (it needs signed evidence); a stopped
  or finished run is not settled. Idempotent per run.
* Fix: `asmh.verify.obligations.verification_outcome` returned obligations_complete False for an EMPTY set of a non-build
  kind; the reference kernel's `obligations_complete` / `mandatory_obligations_pass` return True there (only build kinds
  need a non-empty set). It now follows the reference.
* Tests: `tests/dev/test_verify_worker.py` (6) on A's composed plane (to_requirements -> ELICITATION -> VERIFYING ->
  verification.enqueue drained -> work -> SUCCEEDED).

## Protected-test authoring orders for P07 (S1.16.3, S1.9.2; asked by A)

* `asmh.verify.api.ProtectedTestJobs(engine, clock, budget, protected_store_of).order_missing(project_id) -> [actions]`,
  idempotent, one call per conductor round. For each tier-2 test obligation of the CURRENT design record (C's
  `current_design_record`, K5 design-compilation checked) without a usable protected test it orders ONE
  VERIFICATION_JOB (assurance type TEST_AUTHORING, role verifier, created by the verification controller, ASSURANCE_ORDER
  basis, objective "author the protected test for obligation X", completion check `protected_test.submit` accepted,
  requirement_refs = the requirements of the obligation's criteria at their current versions). Order key = obligation +
  design record digest + those requirement versions: a new design record or requirement version orders again, the same
  key never does.
* Actions: ORDERED, JOB_OPEN, JOB_ENDED_TEST_MISSING (the job ended and the test is still missing: reported, not
  re-ordered), AWAITING_TEST_REVIEW (a critical requirement's test only lacks its human TEST_REVIEW, FR-VR-06), WAITING
  (criteria name no requirement of the project), NO_COMPILATION, NO_STORE (fail closed).
* `ProtectedTestStore.obligation_status(principal, *, purpose, obligation_ids)` -> READY | AWAITING_TEST_REVIEW | MISSING
  per obligation (controller only, logged, no bodies).
* Approval kinds on this path: only TEST_REVIEW, and only for tests of critical requirements (requested by D's
  `protected_test.submit` committer). It is a human decision.
* Tests: `tests/dev/test_verify_test_jobs.py` (7) on A's Platform with C's manual design record.

## TEST_REVIEW port and binding step (S1.9.2; asked by A)

* `asmh.verify.api.review_request_port(approvals, store_of, *, requested_by=CONTROLLER, required_role="reviewer")` ->
  `request_test_review(pid, handle, test, task)` for `proposal_committers`: B's `ApprovalService.request(kind
  TEST_REVIEW, subject ("protected_test", handle), scope approve.TEST_REVIEW / protected_test/<handle>, binds
  {artifact_digests: [body digest], requirement_versions: [requirement at the version in force]}, required_role
  reviewer, 7 days)`.
* `asmh.verify.api.protected_test_binds(store_of)`: binds provider for subject type `protected_test` (A: add it to
  `ControlPlane.subject_binds`), so B's `binds_digest_current` can check A01 against the test as it is now
  (`ProtectedTestStore.review_binds_now`). Without it every grant fails closed.
* `ProtectedTestJobs(..., approvals=cp.approvals).bind_reviews(project_id) -> [actions]`, idempotent: BOUND (GRANTED review
  recorded with `store.record_review`, which re-checks binds and the human approver), REFUSED, REQUESTED (live request),
  DENIED (reported, not asked again), REQUESTED_NEW (no request bound to the test as it is now: lost, expired or the
  requirement changed), WAITING (no approval service), NO_STORE.
* STR-08: `asmh/verify/test_jobs.py::bind_reviews` reads GRANTED approvals and hands them to `record_review`, which
  compares the binding itself; A must register it in `asmh/core/claims.py` GRANTED_USES (the structural test fails
  until then).

## Proposal ack reference (fix, found by A on the trial)

* `protected_test.submit` answered committed `{"entity": "protected_test", "id": <store handle t_...>}`, which is not a K5
  id, so C's sink turned the ACCEPTED ack into REJECTED while the test was admitted. It now answers
  `ProtectedTestStore.reference(handle)`: a stable `art_<ULID>` derived from project and handle, mapped back by
  `handle_of(ref)`. Tests: `tests/dev/test_verify_proposals.py::test_every_committed_reference_is_a_k5_id_so_the_ack_validates`
  (validates the K5 runtime/proposal-ack), merge.request ack validated too.

## Evaluation operator and TEST_REVIEW (CR-0012 amendment 2, owner decision 2026-12-13 10:53 UTC, relayed by A)

* `ProtectedTestStore(operator_allowed=...)`: port `(project_id) -> bool`, default `lambda pid: False`. `record_review`
  accepts approver `asmh.verify.api.EVAL_OPERATOR` (`{"id": "asmh-eval-operator", "kind": "service"}`) only when the port
  returns exactly True for the store's project; every other non-human approver, and the operator anywhere else, is
  refused as before. The binding checks (body digest, requirement at its current version, binds_digest) are unchanged.
* `review_facts(principal, handle, *, purpose)`: read-only, logged, no body; controller, and the operator where allowed:
  obligation, criterion, requirement at the version in force, body digest, critical, status, reviewed, the binds a review
  must carry, and `authored_by` as the committer recorded it (task, TEST_AUTHORING, profile test_author, its mounts,
  `saw_candidate` False because that profile mounts no workspace, product snapshot or candidate store).
* Tests: `tests/dev/test_protected_review_operator.py` (8).

## build_job port for IMPLEMENTATION / REPAIR (S1.9.1; asked by A)

* `asmh.verify.api.build_jobs(engine, *, repo_of, product_of, protected_store_of, run_result_of=default_run_result)` ->
  `fn(request) -> verify_task kwargs | None` for `VerificationController.work(pid, build_job=...)`. Ports:
  `repo_of(task data) -> repo path`; `product_of(project_id) -> {build_command, service_command, service_port,
  pythonpath, timeout_s}` (trusted controller configuration); `protected_store_of(pid)`; `run_result_of(view, task data,
  run_id) -> K1 run result` (default: `result` on the execution_run projection).
* Derived: candidate = run result commit, candidate_run = the task's current run, verifying_run = new `run_` id, builder
  = {id: task role, kind agent_role}, expected = `obligations.expected_obligations(current K5 design compilation, task
  criteria)` (tier 2 -> controller observation required, all mandatory), requirement_versions = task requirement refs,
  suite = {protected, store.suite_digest()}, plan claims = K1 claim strings, each supporting the ONE task criterion it
  names by id (otherwise an unsupported-claim gap, which blocks T12).
* Missing input (no compilation, no result or commit, no repo, product, build command or store) -> None -> WAITING.
* Tests: `tests/dev/test_verify_build_jobs.py` (5): one worker turn verifies a real candidate with a protected black-box
  test in Docker, signs evidence, records the obligation set and T12 succeeds on A's composed guards.

## current_versions_of from committed state (S1.9.1; asked by A)

* `verify_task` now also records on `verification_job` (same write as the obligation set, current run only):
  `candidate_digest`, `environment_digest` (the executor identity digest), `suite` {suite_id, digest}, `verified_at`.
* `asmh.verify.api.verification_versions(engine, store_of, *, policy_digest_of, environment_digest_of=None)` ->
  `fn(project_id, task data) -> B's CurrentVersions`: APPROVED non-stale requirement versions of the project; candidate
  and candidate digest of the CURRENT run's verification job (another run's job counts as none); the protected store's
  suite digest NOW; environment digest from `environment_digest_of()` if composed, else the job's; policy digest from
  the port. Unknown parts are left out (B treats them as not current).
* Tests in `tests/dev/test_verify_build_jobs.py`: the end-to-end test now uses this provider (no hook); a changed
  protected suite refuses T12; another run's job names no candidate.

## System-level verification (K2 P10 effect, P12 / P11 readers; asked by A)

* `asmh.verify.api.SystemVerification(engine, verifier, publisher, clock)`: `pending(pid)` = project-subject
  verification requests (from `verification.enqueue(system)`) of a project still in VERIFICATION with no record;
  `work(pid, system_job=...)` -> VERIFIED / WAITING actions; `verify(pid, request_id, *, candidate, repo, plan,
  requirement_versions, suite)` runs the protected suite of every in-scope criterion (APPROVED, non-stale requirements)
  against the integrated candidate in the isolated verifier (task kind SYSTEM: level 2, plus 3/4 by risk), signs
  CRITERION-scope evidence (K5 has no SYSTEM scope) and writes `record:system_verification` (one per request).
* `system_jobs(engine, *, repo_of(pid), product_of, protected_store_of)`: candidate = latest `record:verified_baseline`
  commit, else the latest SUCCEEDED build task's verified candidate.
* `system_evidence(*, evidence_store_of, protected_store_of, evidence_status, policy_digest_of, environment_digest_of=None)`
  -> `(view, pid) -> [outcome...]` for A's `system_evidence_current` (all PASS and non-empty): each cited record's signed
  outcome while CURRENT for the integrated candidate (requirements in force, suite now, policy), else its status; a
  record that no longer covers every in-scope criterion adds SCOPE_CHANGED. `system_failed(view, pid)` for P11.
* `tests/dev/test_verify_build_jobs.py`: the "no design" case now makes its own non-K5 design record (A's integration IF
  records a K5 compilation by default).
* Tests: `tests/dev/test_verify_system.py` (3, real Docker). P10 itself waits on B's `verifies` trace links, so the
  request-driven path is exercised at the checkpoint.

## Merge path on committed state (S1.17.1 with S1.17.12; A's checkpoint 12 ask)

`asmh/sched/integration/worker.py`:

- `merge_checks(engine, *, evidence_store_of, evidence_status, current_versions_of, policy_allows, policy_version,
  protected_store_of=None, product_validation_of=None, undeclared_dependencies_of=None, constraint_graph_of=None,
  host_of=None, target_branch="main") -> MergeChecks`, every fact from committed state:
  task = K2 state + `verification_job.candidate` written by the verification controller; obligations =
  `verification_outcome` over the `obligation_set` with every observation re-resolved in B's store (review A08);
  evidence = the cited signed records {id, outcome, current, candidate, obligation_id} (unreadable = current False with
  the reason); trajectory_open = non-PASS `monitor_audit` verdicts; undeclared dependencies = the port, else every
  dependency manifest the candidate changed since its merge base with the target (`GitHost.changed_paths`), else fail
  closed; constraint graph = the port, else "UNEVALUATED" when the task's requirements carry prohibitions (refused),
  None when they carry none; product validation = the port (ProductValidationService.merge_check), else refused
  unless every interface of the current design is of a kind a running product does not expose
  (`RUNTIME_INTERFACE_KINDS`); an unreadable design refuses.
- `IntegrationWorker(controller_of, verifier, *, job_of, clock).work(pid)`: AWAITING_VERIFICATION + task SUCCEEDED ->
  `verify_merge_tree` + `record_integration` -> `authorise` (AUTHORISED with the MERGE intent, or REFUSED with the
  decision's reasons; a CONFLICT tree is recorded and refused); AUTHORISED -> after the intent is CONFIRMED/RECONCILED
  `reconcile` (MERGED + verified baseline, or MISMATCH + incident); an ABORTED intent is reported (INTENT_ABORTED);
  otherwise WAITING with the reason. Settled requests produce nothing (idempotent rounds).
- `IntegrationController.project_requests()` (this project's requests), `GitHost.changed_paths(target, candidate)`.

Composition (A): one controller per project with `merge_checks(...)`; B's `ApprovalGuards(merge_binding_current=
controller.intent_authorization_guard())` (today None: every MERGE claim is refused at I01, fail closed); `job_of =
lambda t: build_jobs(...)({"subject": {"id": t}})`.

Tests: `tests/dev/test_integration_worker.py` (10; real Git host, Docker executor, A's SideEffectExecutor; composed
plane for merge_checks). Also green on A's draft origin/phase1/ws-exit-cp12c with these files (290 passed incl.
test_integration_flow and the structural suite).

## Product validation of the merge tree inside the loop (S1.18.4 with S1.17.1; FR-VR-36/37, K04; A's checkpoint 12 ask)

- Runtime manifest source: K5 has no builder proposal kind for it and LLD C13.23 says QA registers it. In the loop QA
  calls `pv.registry(pid).attest_obligations(journeys + checks, qa_human)` then
  `register(manifest, pv.requirements(pid), produced_by=qa_human)`; versions persist as `record:runtime_manifest` (unchanged).
- `ProductValidationService(engine=)`: sessions persist as `record:product_validation_session` and defect tickets as
  `record:defect_ticket` (written by the verification controller, reloaded on construction; session numbering continues).
  Evidence bundles stay in the ProductEvidenceStore (`store_of` port; in memory by default).
- `asmh/verify/product_loop.py` `ProductValidation(engine, clock, *, services_of, human_roles, image, browser_image, judge,
  store_of, workdir, runner)`: `registry`, `requirements` (`requirements_view(view, pid)`: threat-model requirements digest,
  mandatory criteria of APPROVED MANDATORY requirements, known criteria, their prohibition ids, the current design's interfaces),
  `environment` (images + dependency service specs), `service` (browser adapter only when the design has a UI_VIEW),
  `runtime_interfaces`, `manifest_ready`, `merge_check(pid)` (for `merge_checks(product_validation_of=)`),
  `validate_merge_tree(pid, host, tree=, target_revision=, candidate=)` (prospective merge commit + candidate frozen from the
  host; subject = tree; nothing runs while a CURRENT session exists).
- `IntegrationWorker(..., product=pv)`: after a PASS integration verification of a design with runtime interfaces, WAITING
  until QA's manifest is ACTIVE for the current requirements, then the MERGE_CANDIDATE session; `authorise` reads the persisted
  session (a FAIL refuses with K04; the binding names the session and I01 rechecks it).
- `asmh/verify/registers.py`: the worker's three scan hits are non-decisions (reasons given); the monitor filter is the
  module-level `monitor_findings` so the register entry resolves.
- Tests: `tests/dev/test_product_loop.py` (6: restart durability, ticket closure after restart, requirements view, worker waits
  for the manifest then merges, a regressing merge tree is refused). With these files on origin/phase1/ws-exit-cp12c: 350 passed.

## CR-0012 amendment 3: QA pre-attestation per slice, operator registration (S1.18.1)

Spec: governance/change-requests/CR-0012.md amendment 3 (governance/phase1-controls 953f023), owner cards 11:57 and
12:00 UTC.

- `asmh.verify.manifest.qa_preattestation(template, principal, *, criteria, human_roles, clock)`: only a human with
  role `qa`; record {qa, attested_at, template_digest, obligations {id: digest}, criteria {reference id: given/when/then},
  digest}. The reference criteria and obligations are protected inputs: the public protocol carries only the template
  and obligation digests (`approved_digests`).
- `RuntimeManifestRegistry.register_preattested(template, pre, req, *, registrar, approved_digests, protocol_digest,
  operator_allowed, criteria_texts)` and `ProductValidation.register_preattested(pid, template, pre, *, registrar,
  approved_digests, protocol_digest, operator_allowed, requirements_digest=None)` (requirements and criterion texts read
  from committed state; a named stale digest is refused). Refused unless: registrar == EVAL_OPERATOR and
  operator_allowed(pid); attester is a qa human (trusted roles); the record is intact; template and every obligation
  byte-identical (digests recomputed) and in approved_digests; coverage exact in BOTH directions after NFC + whitespace
  collapse + trim (no case folding, no punctuation/number/unit/negation change); unmatched trial criteria and unmatched
  reference criteria are both named; any mandatory prohibition refuses; then every FR-VR-36 rule. No attestation is
  created; the stored record:runtime_manifest carries `attestation` {qa, attested_at, preattestation, template_digest},
  `registrar`, and `mappings` [{requirement {id, version}, criterion, reference_criterion, obligations [digests],
  protocol_digest}] (digests and ids only). The operator cannot call `attest_obligations` (K07).
- Tests: tests/dev/test_manifest_preattested.py (10).

## Candidate commit into the repository host (S1.17.1)

(LLD-0.1 import rule: the worker imports asmh.verify only through asmh.verify.api, which now also exports MONITOR_AUDIT and design_compilation; lint-imports 1 kept, 0 broken.)

- `GitHost.fetch_commit(source, sha, branch)`: checks on the source itself that it has the commit (an object the host
  already holds never counts), fetches only that commit (no tags, no other refs, no FETCH_HEAD; source hooks and
  fsmonitor neutralised for the upload side), creates refs/heads/<branch> create-only at exactly `sha`; a branch already
  at `sha` is left as it is, at another commit -> Conflict.
- `IntegrationController.bring_candidate(mr_id, source)`: refuses a source branch equal to the target; a refused fetch
  refuses the request (reason recorded); success is recorded on the merge request (`fetched` {branch, commit, created,
  source}).
- `IntegrationWorker(..., candidate_source_of=task_id -> workspace path)`: before integration verification; no path yet
  -> WAITING.
- Tests: tests/dev/test_integration_fetch.py (4).
