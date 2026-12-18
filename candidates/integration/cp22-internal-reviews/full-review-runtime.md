# Checkpoint 22 full Phase 1 review: area `runtime` (workstream C)

Reviewer: independent cold read (subagent). Worktree `/tmp/w22-full` (detached checkpoint 22 candidate, `078be72`), read only; it was left clean.
Packages: `asmh/adapters/`, `asmh/req/`, `asmh/context/`, `asmh/api/`, `asmh/router/`. Stories: the WS-C list in `governance/plans/phase1-workstreams.json`.
Probes: `/tmp/w22-full-probe/runtime/`. All 20 probe tests pass, which means every defect below reproduces. Each probe runs on both the memory store and the sqlite store, and on A's composed `Platform`/`ControlPlane` unless its finding says otherwise.
Run with: `cd /tmp/w22-full && PYTHONPATH=. ASMH_REQUIRE_GRADER=1 /tmp/cp7/.venv/bin/python -m pytest -q -p no:cacheprovider --basetemp=/tmp/w22-full-bt-runtime /tmp/w22-full-probe/runtime/`

## 1. Stories and requirements checked

| Story | Req | Verdict | One line |
|---|---|---|---|
| S1.6.1 | FR-RT-01, 04-09 | DEFECT | FR-RT-08: a malformed B2 result is neither recorded nor does it fail the run, and stale or invalid B2 requests leave no event (F-runtime-03). FR-RT-05: a RESTART from a checkpoint is impossible after a control-plane restart (F-runtime-05). |
| S1.6.2 | FR-RT-11/12, FR-AD-03 | CANNOT TELL | Not re-probed here (needs the Pi container). Code read only: there is a tool allowlist and admission, and the shim has timeouts and caps. |
| S1.6.3 | FR-RT-02/03/13 | OK (code) | PiTrial sets `qualification_of` on the manager, and `select` drops unqualified runtimes. Note: `AdapterManager`/`runtime_path` default `qualification_of=None` is fail-open, but only PiTrial composes it. |
| S1.6.4 | NFR-PT-01 | CANNOT TELL | `ContainerAdapter` does not check the middleware manifest at start. It is not composed in production. |
| S1.6.5 | FR-MR-01/03 | OK | `routing_gate` refuses a start on an unreported pin change and records each route. `data_class_providers` and `params` changes are not "pin changes" (by design). |
| S1.6.6 | FR-RT-14 | OK (not re-run) | CHK-01/03 tests exist. |
| S1.6.7 | FR-RT-15 | CANNOT TELL | Not probed. |
| S1.6.8 | FR-MR-04 | DEFECT (P3) | The context bundle uses the fixed `profile_document`, not the routed profile (F-runtime-07). |
| S1.7.1 | FR-RQ-01/02/07 | OK | The draft committer refuses review findings and attaches the review per set. |
| S1.7.2 | FR-RQ-03 | OK | Q01 is bound to the review and version (CP12-C5 closed). |
| S1.7.3 | FR-RQ-06 | DEFECT | Crash or error window between T07 and the ASK request strands the task (F-runtime-04). |
| S1.7.4 | FR-RQ-08 | DEFECT (P1) | K4 `spec/submit` bypasses the BLOCKING-ambiguity check (F-runtime-01). |
| S1.7.5 | FR-RQ-10 | OK (code) | `submit_discovery` binds the accepted request and the DISCOVERY approval digest. |
| S1.8.1 | FR-CX-01 | OK | Known residual: paraphrase is not detected. Bundles are not durable (F-runtime-05). |
| S1.8.2 | FR-CX-02 | OK (code) | The strategy is recorded per run before start. |
| S1.8.3 | FR-CX-03 | OK (code) | `RunLoopMonitor` is composed by default in PiTrial. 4th identical call gives T07; denial is fail-closed. |
| S1.14.1 | FR-IN-03 | DEFECT (P3) | K4 idempotency is in memory and has no in-flight serialization (F-runtime-06). |
| S1.14.2 | NFR-OB-01 | OK (not probed) | |
| S1.14.4 | FR-EV-11 | CANNOT TELL | Not probed. |
| S1.16.7 | FR-RT-16 | OK | The Pi adapter refuses a missing or invalid manifest (sr22) at start. |
| S1.16.8 | FR-SM-14 | CANNOT TELL | The capability register lives in `asmh/arch`, outside these packages. |
| S1.16.9 | FR-RQ-11 | OK | `check_proposer`. Derived children are excluded from `revise_draft`. |
| S1.17.7 | FR-RQ-13 | NOT IMPLEMENTED (production path) | No REQUIREMENT_REVIEW quality job and no stakeholder-map check before SPEC (F-runtime-02). |
| S1.17.8 | FR-CX-05 | OK (code) | Evidence is re-verified, the checkout is fresh, the conversation is empty. |

## 2. Findings

### F-runtime-01 (P1): K4 `spec/submit` bypasses "BLOCKING ambiguity blocks submit"
- **Requirement:** FR-RQ-08, S1.7.4 (C06.5).
- **Where:**
  - `asmh/api/server.py:337-351` (`h_post_v1_projects_projectid_spec_submit`, line 348)
  - `asmh/req/service.py:211`
  - `asmh/req/records.py:341-346`
- **What is wrong:** The K4 body's `elicitation_report` is an artifactRef `{artifact_id, digest}` (`spec-submit.schema.json`). The handler passes that ref to `submit_spec` as if it were the report itself.
  - `blocking_open(ref)` finds no `ambiguities`.
  - `submit_spec` then overwrites the requirement's `blocking_ambiguity` (True since the draft) with False.
  - So Q01's `no_blocking_ambiguity` guard passes, and the SPEC approval is requested while a BLOCKING ambiguity is OPEN.
  - The ref is also never compared with the requirement's linked report.

  The service's own path (`submit_attached_spec`, which resolves the linked record) refuses the same requirement. This is the main human and CLI path to SPEC.
- **Probe:** `/tmp/w22-full-probe/runtime/test_probe_spec_submit_blocking.py`
  ```
  draft blocking_ambiguity: True linked report: {'artifact_id': 'art_04DT…', 'digest': 'sha256:ad95…'}
  K4 spec/submit: 202 {'approval_requests': ['PROPOSED']} | requirement: PROPOSED blocking_ambiguity: False
  ```
  The same probe shows `submit_attached_spec` raising ValidationError "BLOCKING".
  Negative result: the assumption acknowledgement (`required_acknowledgements ['ASM-4']`) does survive this path.
- **Fix:** In the K4 handler, resolve `elicitation_report` like `submit_attached_spec` does: read the `record:elicitation_report` by ref and require that it equals the requirement's linked ref and digest. Better, route the handler through `submit_attached_spec`. In `submit_spec`, never lower a recorded `blocking_ambiguity` from a caller-supplied report.

### F-runtime-02 (P2): FR-RQ-13 independent 29148 REQUIREMENT_REVIEW is not on the production path
- **Requirement:** FR-RQ-13, S1.17.7.
- **Where:**
  - `asmh/req/service.py:221` (`apply_quality_review`)
  - `asmh/req/review.py:107,137`
  - `asmh/req/records.py:328-356`
- **What is wrong:**
  - Nothing outside `asmh/req` calls `apply_quality_review` or `stakeholder_map_problems`.
  - No REQUIREMENT_REVIEW quality job is ordered.
  - Q01 and `spec_submit_problems` block only when `quality_defects` happens to be set. They never require a review of the current content.

  A drafted requirement therefore reaches SPEC approval with `quality_review=None`. The ledger lists S1.17.7 as CANDIDATE_READY on component tests only.
- **Probe:** `/tmp/w22-full-probe/runtime/test_probe_rq13_no_quality_review.py`
  ```
  state: PROPOSED quality_review: None quality_defects: None REQUIREMENT_REVIEW jobs: 0
  production callers outside asmh/req: []
  ```
- **Fix:**
  - Order the REQUIREMENT_REVIEW job (D's job port) when the set is ready.
  - Bind its result to the `spec_binding` digest of each requirement.
  - Make Q01 require a current, bound review with no defects, plus a valid stakeholder map from discovery.

### F-runtime-03 (P2): a malformed run result is not recorded and the run is not failed; stale B2 requests are not logged
- **Requirement:** FR-RT-08, plus LLD C03.3 ("mismatches are rejected with 409 and logged") and LLD §0 ("every rejected request that came from an agent is logged as an event").
- **Where:**
  - `asmh/adapters/runflow.py:421` (`_log` defaults to a no-op), and 574-581 (`output_invalid` and `stale_request` only call `_log`)
  - `asmh/sched/composition.py:1806` (`run_endpoints` passes no `log`)
  - `asmh/adapters/endpoints.py:136-141`
- **What is wrong:** On the composed plane, a schema-invalid or other-task result gets 400 OUTPUT_INVALID, but:
  - no event or record is written;
  - the run stays RUNNING at the same version;
  - the runtime can simply send another result later.

  A 409 STALE_FENCING_TOKEN heartbeat also writes nothing.
- **Probe:** `/tmp/w22-full-probe/runtime/test_probe_output_invalid.py`
  ```
  reply: 400 OUTPUT_INVALID
  run state after malformed result: RUNNING version 4 -> 4 failure: None
  replies: 409 STALE_FENCING_TOKEN 400 new events: []
  ```
- **Fix:**
  - Have `EngineRunSink.output_invalid` record the schema error and fire R13 with failure class OUTPUT_INVALID under the current token (same transaction or idempotent).
  - Have `stale_request` append a `request.rejected` event.
  - Or make the composition pass a durable `log`.

### F-runtime-04 (P2): blocking consultation: a crash or error after T07 strands the task SUSPENDED forever
- **Requirement:** FR-RQ-06, S1.7.3.
- **Where:** `asmh/req/service.py:246-275` (T07 at 264, ASK request at 267, consultation recorded after).
- **What is wrong:** `consult` commits T07 first (task and run SUSPENDED, the lease released). Only then does it request the ASK approval and record the consultation on the task. If B's approval service raises, or the process dies, between those steps:
  - the task is SUSPENDED with reason CONSULTATION;
  - there is no consultation and no ASK approval;
  - the resume predicate needs a GRANTED ASK approval bound to the task, and none will ever be requested;
  - the run can no longer re-deliver (its lease is revoked), and a same-key re-delivery is refused anyway with "idempotency key already used for a different request".

  Only a human cancel gets out of this state.
- **Probe:** `/tmp/w22-full-probe/runtime/test_probe_consult_crash.py`
  ```
  task state: SUSPENDED suspension: {'suspended_from': 'RUNNING', 'suspension_reason': 'CONSULTATION'} consultations: None run state: SUSPENDED
  ASK approvals: 0
  redelivery refused: Conflict idempotency key already used for a different request
  ```
- **Fix:** Record the consultation and request the ASK approval before T07, or carry them in T07's own transaction (an outbox effect). Alternatively, add a sweeper that re-requests the ASK for any SUSPENDED/CONSULTATION task without one.

### F-runtime-05 (P2): context bundles are process memory only, so a RESTART from a durable checkpoint fails after a control-plane restart
- **Requirement:** FR-RT-05 (RESTART from checkpoint), FR-CX-01/02.
- **Where:**
  - `asmh/adapters/trial.py:121` (`self.bundles = BundleStore()`)
  - `asmh/context/bundle.py:153-183`
  - `asmh/adapters/runflow.py:727-730`
- **What is wrong:** RUN checkpoints (state store) name their context bundle by digest. The bundle bytes, though, live only in an in-memory `BundleStore`. After a process restart, `checkpoint_context(digest)` returns None, and every RESTART start is refused with a Conflict. This applies to any suspended task: loop, consultation or budget.

  The outbox effect is then retried and parked. I did not trace the later lease-expiry path, so whether the task eventually recovers is unverified (speculation either way).
- **Probe:** `/tmp/w22-full-probe/runtime/test_probe_bundle_restart.py`
  ```
  before restart: RESTART {'ref': 'bundle/1', ...} 1
  after restart: run run_…: the context bundle of checkpoint 1 is not available: no RESTART from it (fail closed)
  ```
  The probe writes the stand-in `mode/checkpoint_seq/restart_of` and the new lease fields directly. The checkpoint itself is real.
- **Fix:** Persist the bundle bytes, content-addressed, in the state store or an artifact store, and rebuild `BundleStore` from it on start. Alternatively, store the bundle blob with the RUN checkpoint.

### F-runtime-06 (P3): K4 idempotency is per process and not serialized in flight
- **Requirement:** S1.14.1 (FR-IN-03), K4 Idempotency-Key semantics (`asmh/api/server.py` docstring step 4), FR-SM-09 spirit.
- **Where:**
  - `asmh/api/server.py:96-121` (`IdempotencyCache`) and 202-215 (lookup, then handler, then store, with no in-flight lock)
  - `asmh/api/server.py:263` (`POST /v1/projects` mints a new id, so the engine key `api:<key>` does not dedupe it; the same applies to `POST .../requests`)
  - `asmh/sched/composition.py:1831-1842` (`ControlPlane.api` passes no persistent cache)
- **What is wrong:** A retry after a restart, or two concurrent deliveries of the same Idempotency-Key, creates a second project.
- **Probe:** `/tmp/w22-full-probe/runtime/test_probe_api_idempotency.py`
  ```
  first: 201 prj_…GY6 retry after restart: 201 prj_…XD replay header: None
  statuses: [201, 201] projects: 2
  ```
- **Fix:**
  - Use the state store's idempotency repository, scoped by (principal, op, key), written in the handler's transaction.
  - Use a per-key lock, as B2's `_key_lock` does.
  - Derive created ids from the key.

### F-runtime-07 (P3, shown from code): the context bundle is built against the fixed `profile_document`, not the routed model's pinned profile
- **Requirement:** FR-MR-04, S1.6.8, FR-CX-01.
- **Where:**
  - `asmh/adapters/trial.py:325` (`model_of=lambda t: (model(t)[0], profile_document)`)
  - `asmh/context/bundle.py:119-122`
- **What is wrong:** With a routing table that routes kinds to more than one model, every run whose routed model is not `profile_document`'s fails at bundle build ("model profile does not describe the routed model"). This fails closed. Even with one model, data-class permissions come from the bind-time document, not from the pinned profile in the store (the profile that `RoutedModels` checked).
- **Probe:** none; this is shown from code.
- **Fix:** Use `profiles(model(t)[1])`, the pinned store document, in `TaskContext`'s `model_of`.

## 3. Observations, not findings
- `AdapterManager(qualification_of=None)` and `ControlPlane.runtime_path(qualification_of=None)` treat a missing port as "qualified" (fail-open default). PiTrial sets the port right after `runtime_path` returns, and it is the only production caller. Changing the default to fail closed is still worth it.
- `requirement.clarify` committer: a crash between `svc.clarify` and the `clarified` mark makes a redelivery answer "already used". This is a REJECTED ack for an applied clarification. Low impact.
- The K4 `requests/{id}:accept` handler makes three separate writes: the record set to ACCEPTED, the project data, then P01. If P01 fails, the request stays ACCEPTED and cannot be accepted again; the owner has to submit a new request.
