# Phase 1, workstream C, batch 1: K1 adapter SDK, shim, B2 run endpoints, adapter manager (S1.6.1, S1.6.6)

Status: CANDIDATE_READY (builder handoff; no self-acceptance). Branch `phase1/ws-c-adapters`, branched from
`phase1/ws-a-core` (PR 18) per the phase 1 plan; rebase onto `main` once PRs 16-18 merge. Phase 1 start authorised by
the owner on 2026-12-12 07:58 UTC ("Start phase 1 now"); phase 0 is NOT accepted and this batch does not change that.
Only `asmh/adapters/` (workstream C package) plus shared `tests/` and `governance/` paths are changed.

## Stories

| Story | Acceptance (backlog) | Delivered | Evidence |
|---|---|---|---|
| S1.6.1 Adapter SDK and in-VM shim implementing K1 (FR-RT-01, -04 to -09) | K1 contract tests pass. | `asmh/adapters/sdk.py` (AdapterBase, K1 op table), `shim.py`, `endpoints.py` (B2), `manager.py` (C11.1), `wiring.py` (binding to the core dispatcher and engine) | `tests/dev/test_k1_contract.py`, `tests/dev/test_k1_shim.py`, `tests/dev/test_k1_wiring.py` |
| S1.6.6 Complete K1 message schemas; B2, K1 and OpenAPI run endpoints identical (FR-RT-14) | CHK-01 and CHK-03 green. | K1 table in `sdk.py` checked against `k1-operations.yaml`, `trust-zones.yaml` B2 and `openapi.yaml`; the K5 runtime schemas are the verbatim baseline copies | `tests/dev/test_k1_parity.py` (runs the baseline validator CHK-01, CHK-03) |

## Requirement to code to test

| Requirement | Code | Tests (file::test) |
|---|---|---|
| FR-RT-01 only through K1 | `AdapterBase`, `AdapterManager` (single owner of runtime.negotiate/start/resume/cancel), `register_runtime_effects` (registered with the core `OutboxDispatcher` as `C11.adapter_manager`) | contract: `test_manager_owns_only_the_four_runtime_effects`, `test_manager_drops_effects_for_a_stale_fencing_token`; wiring: `test_negotiate_then_start_through_the_dispatcher_reaches_running` (real engine, R01 -> R03 -> R04 coupled with T04, memory and SQLite), `test_effect_queued_under_an_old_lease_is_dropped`, `test_outcome_for_a_run_that_moved_on_is_not_recorded`, `test_trigger_map_comes_from_k2` |
| FR-RT-04 start fields | `AdapterBase.start` validates start-request, refuses any missing field, verifies bundle digest | `test_start_request_missing_any_field_is_refused` (16 fields), `test_start_refusals` (6), `test_restart_without_checkpoint_and_rw_pre_spec_workspace_are_refused` |
| FR-RT-05 resume / restart | `AdapterBase.resume`, `AdapterManager._resume`; RESTART start from checkpoint | `test_resume_both_outcomes_through_the_manager`, `test_resume_impossible_without_session_resume_or_with_expired_lease`, `test_restart_from_checkpoint_starts_a_fresh_session` |
| FR-RT-06 cancel | `AdapterBase.cancel` (deadline), `AdapterManager._cancel` (forced destroy + `cancel.timeout`, event `run.cancel_forced`, no fabricated cancel-result) | `test_cancel_kills_the_whole_process_group_within_the_deadline`, `test_cancel_deadline_missed_destroys_the_sandbox_and_fabricates_no_result`, `test_cancel_with_a_past_deadline_is_forced`, `test_cancel_result_cannot_say_not_terminated` |
| FR-RT-07 run result | `RunEndpoints` result path, `Shim.submit_result`, `Shim.artifact` (SHA-256) | `test_valid_result_is_accepted_once`, `test_full_run_path_heartbeat_permission_proposal_result` |
| FR-RT-08 malformed output | schema rejection + `RunSink.output_invalid` (OUTPUT_INVALID), adapter answers re-validated by the manager | `test_malformed_result_is_rejected_recorded_output_invalid_and_never_committed` (10), `test_fuzzed_results_are_never_committed` (Hypothesis, 150), `test_manager_rejects_an_adapter_answer_that_fails_its_schema`, `test_result_for_another_task_is_output_invalid` |
| FR-RT-09 telemetry (endpoint part) | events endpoint requires `asmh.project_id/task_id/run_id` on every span | `test_events_need_the_run_attributes` |
| FR-RT-14 K1 parity and header | `K1_OPERATIONS`, `RUN_ENDPOINTS`, `SHIM_HEADER` | `test_k1_parity.py` (33 tests incl. CHK-01/CHK-03 run) |
| K1 s2 fencing, A-LLD-01 | `RunEndpoints._lease_problem` (409 + `stale_request` logged), heartbeat REVOKED | `test_stale_fencing_token_is_rejected_with_409_logged_and_has_no_effect`, `test_revoked_lease_answers_heartbeat_revoked_and_refuses_the_rest`, `test_expired_lease_is_rejected`, `test_run_token_only_works_on_its_own_run` |
| K1 s2 permission 250 ms fail closed | `RunEndpoints._decide`, `Shim.request_permission` | `test_permission_fails_closed` (5), `test_permission_params_digest_must_match`, `test_permission_fails_closed_when_the_control_plane_is_unreachable` |
| K1 s4 idempotent start, FR-SM-09 | `AdapterBase._once` (key `run_id:fencing_token`), B2 idempotency in the core `IdempotencyRepository` (same transaction as the effect) | `test_duplicate_start_dispatch_starts_the_runtime_once` (8 concurrent dispatches, 1 launch), `test_same_start_key_with_a_different_request_is_a_conflict`, `test_idempotency_header_must_match_and_replays_are_stable`, `test_lost_responses_are_retried_with_the_same_key_and_take_effect_once` |
| K1 s5 heartbeat | `Shim.heartbeat` (REVOKED, 409 or two failures stop the runtime, then every request refused) | `test_revoked_heartbeat_stops_the_runtime_and_all_further_requests`, `test_two_failed_heartbeats_stop_the_runtime`, `test_stale_fencing_token_409_stops_the_shim` |
| FR-RT-11 (shim part), C12.2 offload | `Shim.run_command` (own process group, idle/absolute timeouts, group kill, leftovers killed), `_cap_output` (`.asmh/outputs/<n>.txt`, 500-char preview, explicit empty-output message) | `test_idle_timeout_kills_the_process_group_including_grandchildren`, `test_absolute_timeout_kills_a_chatty_command`, `test_processes_left_behind_by_a_finished_command_are_killed`, `test_output_above_the_cap_is_offloaded_with_a_preview`, `test_empty_output_gets_an_explicit_message` |

Research fidelity: K1 operations and the shim duties are the baseline's A-ARC-1..9 / A-LLD-01, -02, -05, -06
(K1 trace list). Output offloading with a preview follows P04 §2.3.2 and P02 §8.3 as adopted in LLD C12.2 (the
strategy selection itself is S1.8.2). The explicit empty-output message is the P24 amendment A-P24-2 in FR-RT-12.
No research mechanism was changed or dropped.

## Checks run (local, 2026-12-12)

* `pytest tests/dev/test_k1_*.py`: 119 passed (contract 64, shim 13, parity 33, wiring 9 over memory and SQLite).
* Full suite (`tools/run_tests.py`, runner image built so no grader test skips) on `phase1/ws-a-core` ecdf9ab + this
  batch: 4,799 passed, 0 failed, 0 skipped (5 min 19 s).
* `lint-imports`: LLD-0.1 import rule kept. `pyflakes asmh/adapters tests/dev/k1_support.py tests/dev/test_k1_*.py`: clean.
* Full suite and lane check: see the commit message and the CI run on the branch.

## Integration points (ports) and what is not in this batch

The adapter layer holds no authoritative state (K1 s1). It reaches committed state only through ports that other
workstreams implement; until they exist, the ports are exercised with test doubles in `tests/dev/k1_support.py`
(builder test code, not production adapters, counts toward nothing by itself):

* `ManagedRuns` recording is now real: `EngineRuns` applies each outcome trigger as the K2 run transition that names
  it (map derived from K2, not hard-coded) through workstream A's `TransitionEngine` with the fencing token and key
  `trigger:token`, and `register_runtime_effects` makes the manager the dispatcher's owner of the four effects; the
  fencing token passed to the manager is the one in the after-state of the event that queued the effect. Still
  ports: `ManagedRuns.build_request` (the scheduler, C03.2, builds K1 requests from committed task and run state),
  `RunSink` / `RunDirectory` for B2 (proposal validation C02.9 and the R12/R13 result transitions, WS-A), and the
  engine's guard registry (lease_token_current etc., WS-A; the wiring tests register allow-all guards).
* `PermissionDecider` (WS-B, C04 policy engine) and run workload-token authentication (WS-B, S1.5.3).
* `SandboxPort.destroy` (WS-B, C19 sandbox manager / microVM).

Explicitly later in workstream C: probe-based capability filtering and model-profile negotiation (S1.6.3, S1.6.8;
until then `negotiate` reflects only the adapter's own declaration, so negotiation is NOT yet a complete FR-RT-02
control), the first production adapter Pi (S1.6.2, which closes "passes for the first adapter" in AT-FR-RT-01),
portability stub (S1.6.4), tool-behaviour probes (S1.6.7), middleware binding (S1.16.7), OTel pipeline and trace
completeness (S1.14.2).

## Limits a reviewer should check

* K1 s11 names `tests/contract/k1/`; `pyproject.toml` (not a workstream C path) collects only `tests/dev` and
  `acceptance`, so the contract tests live in `tests/dev/test_k1_*.py`. Moving them needs a shared-path change.
* The B2 idempotency record and the recorded effect share one state-store transaction; the permission decision is
  computed before that transaction (it calls the policy engine with a 250 ms deadline) and stored with the reply.
  A fail-closed DENY is therefore replayed for the same idempotency key; the shim uses a fresh key per tool call.
* The manager re-validates every adapter answer, but `negotiate-result` from the adapter is still the adapter's own
  view until S1.6.3 adds the control plane's probe filtering on top.
* The output cap uses 4 characters per token as an estimate (FR-RT-11 cap only); budgets use provider counts.
* `ProcessAdapter` in the tests runs real process groups but is not a microVM; isolation properties (egress,
  secrets, fs) are C19/S1.5.x and the S1.6.3 probes.
