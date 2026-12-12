# Phase 1, workstream C, batch 7: K4 API and CLI, telemetry, capability register (S1.14.1, S1.14.2, S1.16.8)

Status: S1.14.1, S1.14.2 and S1.16.8 IMPLEMENTED (CANDIDATE_READY once the candidate commit and its CI run are recorded).
Builder handoff, no self-acceptance. Branch `phase1/ws-c-api`, on top of `phase1/ws-c-pi`, with `phase1/ws-b-policy`
merged in (the API calls B's `ApiAuthorizer` and `ApprovalService`). Per the 2026-12-12 process change there is no PR:
workstream A takes the branch into the combined checkpoint PR.

## Stories

| Story | Acceptance (backlog) | Delivered | Evidence |
|---|---|---|---|
| S1.14.1 K4 API and asmh CLI (FR-IN-03) | Every human operation reachable from the CLI. | `asmh/api/server.py` (ApiApp), `http.py` (HTTP transport), `cli.py` (`python -m asmh.api.cli`) | `tests/dev/test_api_cli.py`: 34 human operations equal the CLI table; every operation has a handler or a phase refusal; request to DISCOVERY, hold, listing, approval grant and deny, all over real HTTP through the CLI |
| S1.14.2 OpenTelemetry pipeline and trace completeness check (NFR-OB-01, FR-RT-09, NFR-PF-02) | Single trace tree per run; overhead under 10%. | `asmh/api/telemetry.py` (collector, completeness, overhead, OTLP/JSON); Pi runtime emits `asmh.run`, `gen_ai.client`, `asmh.tool`, `asmh.policy`, `asmh.error`; `ModelTap` reads usage from the model stream | `tests/dev/test_telemetry.py` (11); `test_pi_adapter.py::test_pi_run_produces_one_complete_trace_tree` (real Pi run: complete tree, cost from the profile, secret redacted, overhead 0.6% of wall) |
| S1.16.8 Capability register and phase fallbacks (FR-SM-14) | early_phase_fallbacks variant passes; each fallback is refused without its approval. | `asmh/arch/capabilities.py` (`CapabilityRegister.guards()` = K2 `capability_available`), packaged frozen `capability-availability.yaml` | `tests/dev/test_capability_register.py` (12): CHK-16 rules, the variant on the real engine (expert-review route, reviewed manual design record bound to its current digest, trace discovery and N-version refused), the reference kernel's variant passes; HUMAN_REVIEW decided only by reviewer/owner (`test_api_cli.py::test_unwired_components_fail_closed`) |

## Behaviour

* **API order.** Bearer token verified (OIDC/run token verifiers injected; B's S1.5.2/S1.5.3), then B's
  `ApiAuthorizer` (unknown path 404, roles 403, run tokens only on their own run with the current fencing token 403/409,
  Idempotency-Key and body schema 400), then the phase rule (owner review item 5): every `/releases` operation and every
  waiver operation (waivers bind a release) answers 503 `disabled: true` from `asmh.core.api.refusal`, whatever the
  role, before any handler. Then idempotent replay (same key and body: the first answer, `Idempotent-Replay: true`;
  same key, other body: 409), then the handler.
* **Handlers translate, components decide.** Project create, request submit/accept (record, then K2 P01/P15 with the
  real `request_accepted` guard), requirements read and spec submit (C's RequirementsService, Q01), task cancel (T18;
  for LEASED/RUNNING/VERIFYING the cancel is requested and T19 waits for cancel.confirmed), resume (T11/T22), reopen
  (T17), approvals grant/deny (B's ApprovalService: binds digest 409, role from the record 403), events (auditor).
  Components that are not wired here (verification decisions, intent resolution, evidence, trace) answer 503.
* **Hold.** `ProjectLifecycle.hold` keeps its service-only default; the composition adds `ApiApp.may_hold`, which is
  true only while this thread handles the authorised `:hold`/`:release-hold` request of that same human (agreed with
  A). A direct call by a human outside such a request is refused.
* **Telemetry.** Trace id = digest of the task id; root `asmh.task`; each run's `asmh.run` under the root; runtime
  spans under their run. The collector stamps project/task/run ids from the authenticated run record (a forged id is
  overwritten and flagged), re-issues span ids per run, redacts secrets and canaries, and prices model calls from the
  routed profile. The adapter takes the run's project from the control plane's run record (K1 start requests carry no
  project id); without a run record the start is refused.
* **Overhead finding.** The first permission check of a run took about 1.1 s (K5 validators compiled on first use),
  well over the 250 ms permission budget and 51% of a short run. `warm_validators()` now compiles them at process start
  (runtime and endpoints); the start-up time is recorded on the run span (`asmh.startup_s`), and `overhead()` reports
  `unattributed_s` instead of hiding it.
* **Fallbacks.** Never a silent pass: MANUAL_DESIGN_RECORD needs a GRANTED REVIEW approval binding the digest of the
  current manual record (a changed record stops counting); EXPERT_REVIEW_ROUTE gates level 2+ research tasks;
  STRUCTURAL_ONLY and SINGLE_VERSION refuse the work; HUMAN_REVIEW makes `judge_calibrated()` false so SR-07 (WS-D)
  yields HUMAN_REVIEW. The deployed phase is `RUNTIME_PHASE`.

## Open items

* Asked A: a `[project.scripts] asmh = "asmh.api.cli:main"` entry in pyproject (A-owned) so the CLI is the `asmh` command.
* Research depth (C09.1) is read from the project record's `research_depth` until the research component writes it.
* The OTLP export is JSON (any OpenTelemetry collector reads it); no OTel SDK dependency was added (pyproject is A's).
* NFR-PF-02 is an analysis over the phase 1 eval suite (AT-NFR-PF-02); this batch provides the analysis and one
  measured run, not the suite-wide result.

## Checks (local, 2026-12-12)

* New and changed suites: test_api_cli 20, test_telemetry 11, test_capability_register 12, test_pi_adapter 16, K1
  suites unchanged. Full regression `tools/run_tests.py` on this branch (C stack + controls + B policy): 5,726 passed,
  0 failed, 0 skipped (7 min 41 s). lint-imports kept; pyflakes clean on the changed packages.

## Follow-up: integration checkpoint 2 (SPEC approval payload)

Checkpoint 2 found that Q01's `payload.approval` did not fit WS-B's contract (it sent `binds_digest` and a subject with
`version`), so every composed flow stopped at Q01; C's own suite stayed green because it used a stand-in approvals
effect. Fixed on C's side as agreed with A and B: `spec_approval_request` sends kind, subject {type, id} and
`must_acknowledge`; what a SPEC approval binds comes from the new binds provider `asmh.req.api.requirement_binds`
(requirement_versions [{id, version}] + artifact_digests [spec_binding]). New test
`test_requirements.py::test_spec_approval_through_the_real_approval_effects_and_guards` drives Q01, B's
approval.request(SPEC) effect, ApprovalService.grant (409 on a wrong digest, acknowledgement required) and Q02 with B's
approval_current guard, with no stand-in on the approval path.

Also from checkpoint 2: `asmh.arch.api.design_binds(view, artifact_id)` is the binds provider for REVIEW approvals of
the manual design record (subject type `artifact`), so B's grant can bind the record's content digest; an edited record
makes the approval stale and P07 refuses until re-reviewed (A's flow test).

## API composition root (for checkpoint flows)

`asmh.api.compose.build_api(engine, *, verify_token, lifecycle=, approvals=, requirements=, run_endpoints=, extra=,
telemetry=, idempotency=)` (also exported from `asmh.api.api`) wires B's `ApiAuthorizer` with
`current_fencing` = the CURRENT `lease_token` of the run's task (never a value the run reports) and `record_role` from
the approval/waiver record being decided, and chains `lifecycle.may_hold` (previous rule OR the authorised :hold /
:release-hold request of that human). Components left out answer 503. tests/dev/test_api_cli.py now builds its app
only through `build_api`; `test_run_endpoints_accept_only_the_runs_own_current_token` fences against a real task lease.

## Candidate record

S1.14.1, S1.14.2, S1.16.8: commit 995dfe8ba03020d87f4dfc5762b9d8e907d36b55, CI run
https://github.com/pmgarg/asmh/actions/runs/48986580659 (14/14 checks green) -> CANDIDATE_READY (not accepted).
