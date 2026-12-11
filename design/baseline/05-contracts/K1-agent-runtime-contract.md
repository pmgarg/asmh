---
title: "K1 Agent runtime contract"
doc_id: ASMH-K1
version: 1.0.0-draft.6
date: 2026-12-10
owner: Platform owner (Prateek)
status: Draft for review (draft.6; release gates not yet passed)
traces: [A-ARC-1, A-ARC-2, A-ARC-3, A-ARC-4, A-ARC-5, A-ARC-6, A-ARC-7, A-ARC-8, A-ARC-9, A-LLD-01, A-LLD-02, A-LLD-05, A-LLD-06]
---

# K1 Agent runtime contract

Every coding runtime (Pi, Codex, Claude Code, OpenHands or a future one) is wrapped in an adapter that implements this contract. The control plane talks only to this contract. Message schemas in `schemas/runtime/` are normative; this document explains the semantics. MUST, MUST NOT and SHOULD are used as in RFC 2119.

## 1. Roles of the parties

* **Control plane** owns tasks, leases, budgets, policy decisions and all committed state.
* **Adapter manager** (C11.1) is the only control-plane module that calls adapter control operations (`negotiate`, `start`, `resume`, `cancel`). It is invoked only by the outbox dispatcher for the effects `runtime.negotiate`, `runtime.start`, `runtime.resume` and `runtime.cancel` (K2 `effect_registry`). The scheduler, recovery manager and API never call an adapter.
* **Adapter (control-plane side)** translates contract operations to the runtime and runs the conformance suite.
* **Shim (inside the microVM)** starts the runtime, relays tool-permission requests to the policy engine, streams telemetry, submits proposals, enforces timeouts and output caps, and reports the result.
* **Runtime** does the model and tool loop. It is untrusted.

The adapter and shim MUST NOT hold authoritative state and MUST NOT commit to the default branch, the state store, the evidence store or any external system. Everything that would change state is submitted as a proposal (A-ARC-9).

## 2. Operations

This table is generated from `k1-operations.yaml`. The shim-to-control-plane operations are exactly the run endpoints of trust boundary B2 (`trust-zones.yaml`) and the `/runs/{run_id}/...` paths of `openapi.yaml`; `validate_contracts.py` check CHK-03 fails the build if the three lists differ.

| Op | Direction | Request schema | Response schema | Timeout | Run endpoint |
|---|---|---|---|---|---|
| `declare` | Adapter to control plane | - | `runtime/capability-declaration` | - | - |
| `negotiate` | Adapter manager to adapter | `runtime/negotiate-request` | `runtime/negotiate-result` | 1 s | - |
| `start` | Adapter manager to adapter | `runtime/start-request` | `runtime/start-ack` | 30 s | - |
| `heartbeat` | Shim to control plane (B2) | `runtime/heartbeat` | `runtime/heartbeat-ack` | every 30 s | `/v1/runs/{runId}/heartbeat` |
| `events` | Shim to control plane (B2) | `runtime/telemetry-batch` | - | stream, batched | `/v1/runs/{runId}/events` |
| `permission` | Shim to control plane (B2) | `runtime/permission-request` | `policy/decision` | 250 ms, fail closed | `/v1/runs/{runId}/permission` |
| `propose` | Shim to control plane (B2) | `events/proposal` | `runtime/proposal-ack` | 5 s | `/v1/runs/{runId}/proposals` |
| `result` | Shim to control plane (B2) | `runtime/run-result` | `runtime/result-ack` | 30 s | `/v1/runs/{runId}/result` |
| `resume` | Adapter manager to adapter | `runtime/resume-request` | `runtime/resume-response` | 60 s | - |
| `cancel` | Adapter manager to adapter | `runtime/cancel-request` | `runtime/cancel-result` | 60 s, then forced by the control plane | - |

Every shim-to-control-plane message carries the shim header `run_id, lease_id, fencing_token, idempotency_key` (schema-required) and is authenticated with the run's workload token. A message with a stale fencing token MUST be rejected with 409 and logged (A-LLD-01). A run token is accepted only on its own run's endpoints.

## 3. Capability negotiation and rejection

The capability declaration lists `runtime{name, version}`, `adapter{name, version, digest}`, `transport (acp|sdk|jsonl_rpc|cli)`, `capabilities[]`, `tools[]`, `sandbox_types[]`, `policy_hooks[] (pre_tool, post_tool, permission_request, subagent_spawn)`, `resume (none|checkpoint|session)`, `telemetry (otlp|jsonl)`, `model_profiles[]`, `subagents{supported, inherit_policy}`, `max_context_tokens`.

`negotiate-request` carries the task's `required_policies[]` (from `egress_control, secret_isolation, tool_policy_hook, fs_confinement, subprocess_containment, resume, cancel, telemetry, subagent_inheritance, private_model_route`), `required_model_features[]` (`IMAGES, LONG_CONTEXT, STRUCTURED_OUTPUT, REASONING_CONTROL, PARALLEL_TOOL_CALLS`), `min_context_tokens` and the routed `model_profile`.

1. Take the declared capabilities.
2. Remove every capability whose latest conformance probe for this exact adapter and runtime version failed, is missing or is older than 7 days (A-LLD-05).
3. Capabilities provided by the sandbox and broker (egress_control, secret_isolation, fs_confinement, subprocess_containment) are satisfied by ASMH and only need the adapter not to break them, which the probes check.
4. Check the model profile (section 12) against the required model features and context size.
5. If anything is unsatisfied, return `REJECTED` with `missing[]` and `missing_model_features[]` (schema-required when REJECTED). The task MUST NOT run on this runtime (A-ARC-2). If no registered runtime satisfies the task, the task goes FAILED_TERMINAL with reason `NO_COMPLIANT_RUNTIME` (K2 T21).

## 4. Start and restart

`start-request` required fields (A-ARC-3): `task_id, run_id, idempotency_key, mode (START|RESTART), lease{lease_id, fencing_token, expires_at}, role, task_kind, context_bundle{ref, digest}, credentials_handle, tool_allowlist[], policy_bundle{version, digest}, model{provider, model_id, model_version}, model_profile{ref, digest}, budget, workspace{ref, mode}, limits`. `checkpoint` is required when `mode` is RESTART. For pre-specification task kinds (DISCOVERY, ELICITATION, RESEARCH, PLANNING) the schema forces `workspace.mode = ro`.

The adapter MUST verify the context bundle digest before starting, MUST refuse a request missing any field, and MUST return the same `start-ack` for a repeated `idempotency_key` (the adapter manager uses `run_id:fencing_token`), so an at-least-once outbox dispatch starts the runtime once.

RESTART is used after a run ends EXPIRED, FAILED or SUPERSEDED: the control plane creates a new run with `restart_of` set, starting from the last good checkpoint (workspace commit and context bundle) with a fresh session. Those runs are never resumed (FR-SM-11, K2 INV-07).

## 5. Heartbeat and lease

The shim sends `heartbeat` every 30 s. `heartbeat-ack.status` is `OK` (with the current `expires_at`, schema-required) or `REVOKED`. On `REVOKED`, or after two failed heartbeats, the shim MUST stop the runtime and stop issuing requests. The broker independently refuses credentials for revoked tokens, so a paused worker that wakes up cannot act (A-LLD-01).

## 6. Resume

Only a SUSPENDED run is resumed (K2 R06). `resume-request{run_id, idempotency_key, new_lease, checkpoint{seq, workspace_commit, context_bundle_digest, adapter_resume_token?}}`. The adapter either restores the session and returns `RESUMED` (K2 R07), or returns `RESUME_IMPOSSIBLE` with a reason (schema-required); the run is then SUPERSEDED and a RESTART run is created (K2 R10).

## 7. Cancel

`cancel-request{run_id, idempotency_key, reason, deadline}`. The adapter MUST stop the runtime, kill the process group in the microVM, release the lease and return `cancel-result{run_id, terminated: true, partial_result_ref?}` before the deadline; `terminated` is the constant `true` (a cancel-result is only sent when termination happened). If the deadline passes, the control plane revokes the lease and credentials and destroys the microVM itself, and records the event `run.cancel_forced`; no cancel-result is fabricated. The run goes CANCELLED (K2 R11) after either confirmation, and the task after its coupled transition (A-LLD-02).

## 8. Proposals and result

Proposals are submitted during the run on the `proposals` endpoint (`events/proposal.schema.json`, body validated per kind; allowed kinds per role and task kind in `proposal-kinds.yaml`). `proposal-ack.status` is ACCEPTED, REJECTED (with `errors`) or DUPLICATE.

`run-result` (A-ARC-6) carries the shim header plus `task_id, status (COMPLETED|FAILED|CANCELLED), commit (required when COMPLETED), changed_files[], artifacts[{path, digest, bytes, media_type}], local_tests[], proposal_ids[] (proposals already submitted), final_message, claims[], usage, failure{class, detail} (required when FAILED)`.

The control plane validates the result against the schema. A malformed result MUST be rejected and recorded with failure class OUTPUT_INVALID; it is never repaired (A-ARC-8). `claims[]` are never accepted as evidence; the verifier checks them and records unsupported claims as gaps.

## 9. Telemetry

`events` batches OTLP spans: `asmh.run` (root), `gen_ai.client` per model call (GenAI semantic conventions plus the usage split of FR-EV-11: uncached input, cache read, cache write, output, reasoning tokens and the input breakdown), `asmh.tool` per tool call (name, args digest, duration, exit code, output bytes), `asmh.policy` per decision (decision, bundle digest), `asmh.error`. Attributes always include `asmh.project_id, asmh.task_id, asmh.run_id`. Secrets and personal data are redacted by the collector before storage (A-ARC-7, NFR-PR-05).

## 10. Enforcement independent of the runtime

Policy hooks in the runtime are defence in depth only. Filesystem, network, credential and process controls are enforced by the microVM, egress proxy and broker, so a shell command, subprocess or plugin cannot bypass them (A-LLD-06). Subagents inherit the parent's sandbox, identity scope, policy bundle and budget, and receive at most the parent's tools (FR-RT-13).

## 11. Conformance

An adapter is conformant when it passes the probe suite in LLD C11.4 for every capability it declares (including fencing, restart and the tool-behaviour probes), and the contract tests in `tests/contract/k1/`: schema round-trip of every operation, idempotent start under duplicate dispatch, stale-token rejection, cancel within deadline, resume both outcomes, restart after expiry, malformed-result rejection.

## 12. Model profiles

Each model a runtime may use has a versioned `model-profile` record (K5 `artifacts/model-profile.schema.json`; LLD C05.2): context window, maximum output, streaming, tool-call format, parallel tool calls, reasoning control, prompt caching, input modalities, structured output, cancellation, token counting, data-class permissions, pricing, conformance probe reference and known quirks. The start request pins the profile by digest. Provider-specific handling (cache breakpoints, reasoning parameters, tool-call encoding, stream shapes, cancellation calls) lives only in the adapter's compatibility layer (C11.3) and the gateway (P26 §16.2 Rec. 2); the control plane uses the normalised profile only.

## 13. Lifecycle hooks and protected middleware (draft.3, G09)

Normative source: `05-contracts/middleware-baseline.yaml`; design in LLD C11.7; rule SR-22 (manifest) and SR-23 (optimisation candidates).

The adapter exposes eight lifecycle hooks: `before_context_build`, `before_model_call`, `after_model_response`, `before_tool_call`, `after_tool_result`, `before_checkpoint`, `before_completion` and `after_verification`. Every run has a middleware manifest (`artifacts/middleware-manifest.schema.json`) that the control plane derives during negotiation (`runtime_negotiable`), never the adapter.

Six mandatory entries are always present, protected and BLOCKING at their hook, and are enforced outside the worker (control-plane proxy or shim, never runtime-native): `mw.policy` (before_tool_call), `mw.budget` (before_model_call), `mw.secret_scan` (after_tool_result), `mw.completion_gate` (before_completion), `mw.compaction_guard` (before_context_build) and `mw.checkpoint` (before_checkpoint). Within a hook, mandatory entries run first in that order, then project entries, global before project (P04 merge order). A runtime that cannot bind a mandatory entry is rejected for the task (A-ARC-2). A harness-optimisation candidate that removes, reorders or weakens a mandatory entry is rejected (SR-23, A-GOV-4). Optional middleware needs an evaluation record before it is enabled.
