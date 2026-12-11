---
title: "K6 Policy decision contract"
doc_id: ASMH-K6
version: 1.0.0-draft.6
date: 2026-12-10
owner: Platform owner (Prateek)
status: Draft for review (draft.6; release gates not yet passed)
traces: [A-SEC-11, A-CMP-04, A-LLD-04, A-SEC-01, A-SEC-12, A-GOV-1]
---

# K6 Policy decision contract

The control plane is the policy enforcement point (PEP); OPA is the policy decision point (PDP). This contract fixes the decision input and output, so the engine can change without changing callers. Schemas: `schemas/policy/decision-input.schema.json`, `schemas/policy/decision.schema.json`.

## 1. Action types (every one is decided before it executes)

| Action type | Raised by | Example targets |
|---|---|---|
| `tool.call` | Shim permission hook; PEP for control-plane tools | tool name, args digest |
| `net.egress` | Egress proxy | host, port, method |
| `dep.add` | Builder proposal (IMPLEMENTATION and REPAIR only), build service | ecosystem, name, version, hash, registry |
| `git.merge` | Control plane intent | repo, source, target, commit |
| `deploy` | Release pipeline intent | target, artifact digests |
| `spend.reserve` | Model gateway, sandbox manager | account, amount |
| `memory.write` | Memory proposal | project, entry kind |
| `cred.issue` | Broker | credential handle, scope |
| `model.call` | Model gateway | provider, model, data classes |
| `approval.grant` | Approval service | kind, approver, bound items |
| `waiver.grant` | Approval service | gate items |
| `policy.change` | Policy registry | bundle digest |
| `proposal.commit` | Control plane, before committing an agent proposal (LLD C02.9) | proposal kind, task kind, role, body digest |
| `api.call` | API layer, before a handler runs (LLD C04.5) | operation ID, principal, record IDs |

## 2. Decision input

`{action{type, target, params_digest, params}, subject{principal, kind (agent_role|service|human), role, run_id?, task_id?, task_kind?, fencing_token?}, project{id, profile, risk_class, lifecycle_state}, data_classes[], budget{remaining}, context{time, environment, change_type}, history{prior_denials_same_params}}`.

Conditional rule (schema-enforced): when `subject.kind` is `agent_role`, `run_id`, `task_id`, `task_kind` and `fencing_token` are required, so every agent action is decided against its task kind and current lease. The PEP evaluates the task-kind authorization rules AUTH-1 to AUTH-3 (K2 `task.authorization_rules`) before OPA: for example a pre-specification task kind is denied `git.merge`, `deploy`, `dep.add` and workspace writes regardless of bundle content.

## 3. Decision output

`{decision_id, decision (ALLOW|DENY|MODIFY|ASK|DEFER), reasons[] (>= 1), obligations[], params_digest, modified_action?, ask?, defer?, bundle{version, digest}}`.

Conditional payloads (schema-enforced; each decision carries only its own payload):

| Decision | Required | Forbidden |
|---|---|---|
| ALLOW, DENY | - | `modified_action`, `ask`, `defer` |
| MODIFY | `modified_action{type, target, params, params_digest}` | `ask`, `defer` |
| ASK | `ask{approval_kind, required_role, expires_in_s}` | `modified_action`, `defer` |
| DEFER | `defer{until_condition, recheck_after_s}` | `modified_action`, `ask` |

Semantics follow the OWASP Agent Control Standard verbs (allow, deny, modify, ask, defer). Combination rule: worst wins in the order DENY > ASK > DEFER > MODIFY > ALLOW. A decision is valid only for its `params_digest` (FR-POL-08); a MODIFY decision is valid only for the modified action's own `params_digest`, which the PEP re-checks before executing.

## 3a. Autonomy policy matrix (FR-POL-11)

Each profile carries a versioned matrix `(task_kind, action_type, risk_class) -> ALLOW | ASK | DENY` (LLD C04.4). It is one more input to the combination rule, so it can only tighten: the loader refuses a row that would loosen a base-bundle decision or the deny floor.

## 4. Failure behaviour

Timeout (250 ms), engine error, missing bundle or unverified bundle signature returns DENY with reason `fail_closed` (A-LLD-04). The deny floor (FR-POL-09) is evaluated before OPA and cannot be overridden by any bundle, profile or autonomy setting.

## 5. Decision log

Every decision is logged: `{decision_id, input_digest, decision, reasons, bundle_digest, latency_ms, ts}` with the full input stored redacted. Decision logs are part of the audit trail and are non-waivable audit evidence.

## 6. Bundle rules

Bundles are signed, versioned and changed only through a POLICY_CHANGE approval by a security approver. Each bundle ships tests and decision examples evaluated at load; failure refuses the bundle. Profiles may add rules but may not remove or relax a rule tagged `mandatory` (FR-AD-01).

## 7. Proposal commit decisions

Before an agent proposal is committed, the PEP raises `proposal.commit` with the proposal kind, the submitting role and task kind, and the body digest. The decision is DENY when the (kind, role, task kind) triple is not in `proposal-kinds.yaml`, when the body fails its kind schema, or when the task-kind rules forbid it (for example `merge.request` or `dependency.add` from a pre-specification task). Only then does the control plane run the transition that commits the proposal (LLD C02.9).
