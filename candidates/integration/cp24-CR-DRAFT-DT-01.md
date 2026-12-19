# CR-DRAFT-DT-01: K5 entity fields the frozen K2 lifecycle cannot provide (run before start; rule-denied waiver)

Status: DRAFT (needs an owner decision). Raised by checkpoint 24 worker y2 (branch cp24-y2) while building FR-DT-01
(AT-FR-DT-01: "Schema validation on write; version history queries return every prior version").

## Item 1: execution-run fields that exist only once a run has started

### Conflict

* K5 `entities/execution-run.schema.json` (frozen) lists `runtime`, `model`, `policy_bundle`, `config_digest` and
  `context_bundle_digest` in `required`, so they are required in EVERY state of the run, REQUESTED included.
* K2 `execution_run` (frozen, state-machines.yaml) creates the run in REQUESTED when the lease is granted (T04/T06
  effect `run.create_or_resume`, T15/R10 `run.create_restart`). The runtime is the outcome of negotiation (R01
  REQUESTED -> NEGOTIATING, R02 -> REJECTED or R03 -> STARTING); the context bundle is built, the model routed and the
  start request sent by `runtime.start`, an OUTBOX effect of R03 that runs after R03 commits (K1 start-request carries
  the bundle; LLD C02.2 INV-10). R16 cancels a REQUESTED or NEGOTIATING run when "nothing was started"; R02 rejects one.
* So a REQUESTED, NEGOTIATING, REJECTED, or nothing-started CANCELLED/EXPIRED run has no model and no context bundle
  digest, and cannot have them. The implementation records them per run in `record:run_route`, `record:run_model` and
  `record:run_context` (asmh/adapters/runflow.py) when the run starts.

Every other core entity is validated against its frozen K5 schema on every write (asmh/core/entities.py,
TransitionEngine._write_entity / _apply; refused writes commit nothing and are logged as request.rejected).

### Interim behaviour on cp24-y2 (listed, not silent)

`asmh.core.entities.PENDING_CR_REQUIRED["execution_run"][None]` = the five properties above (every state). For a run, a `required`
failure of exactly these five is not enforced; every other K5 rule of the run is (present values' types, formats and
`additionalProperties`, the other required fields `id, version, project_id, data_class, created_at, created_by,
task_ref, state, mode`, and RESTART's `restart_of` + `checkpoint_seq`). `pending_decision()` returns the fields not
enforced for a record. FR-DT-01 stays held in candidates/integration/phase1-requirement-open.json (blocked_on: CR)
until this is decided.

### Proposed change (choose one)

A. K5 overlay (CR-0005 style, separate `$id`, frozen file unchanged): `execution-run.cr-dt01.schema.json` = the frozen
   schema with the five properties removed from `required`, plus
   `allOf += {if: {properties: {state: {enum: [RUNNING, SUSPENDED, RESUMING, COMPLETED]}}, required: [state]},
   then: {required: [runtime, model, policy_bundle, config_digest, context_bundle_digest]}}`
   (states reachable only after a start: R04 STARTING -> RUNNING and its successors). Implementation once approved:
   R04 records the five fields in the run's after-state (engine state recorder for R04, from the run's
   `record:run_route` / `record:run_model` / `record:run_context` and the plane's config snapshot digest), and the
   engine validates runs against the overlay with no pending exemption.

B. Keep the frozen schema and create the ExecutionRun entity only at R03 (start), keeping REQUESTED/NEGOTIATING in
   the lease record. This changes the K2 run machine (initial state, couplings T04/T05/R02/R16) and is a broad
   redesign; not recommended.

Recommendation: A.

## Item 2: a waiver DENIED by rule has no human approver

### Conflict

* K5 `entities/approval.schema.json` (one table for approvals and waivers) `allOf`: a record in GRANTED, ACTIVE,
  DENIED or REVOKED requires `approver` and `decided_at`, and `approver.kind` must be `human`.
* K2 W02 (frozen, round 6) has two branches: `human.deny` and `rule.non_waivable` ("the waiver names a non-waivable
  item"). The rule branch is taken by the control plane itself (asmh/policy/approvals.py ApprovalService.request, W02
  with actor asmh-control-plane): there is no human approver to record, and naming one would be a forged attribution.

### Interim behaviour on cp24-y2

The rule branch now records `decided_at` and `denial_rule: "non_waivable"` (controller-internal key, stripped from the
K5 view) in the W02 after-state. `PENDING_CR_REQUIRED["waiver"]["DENIED"] = {"approver"}`: only the `required` failure
of `approver` is not enforced for a DENIED waiver; `decided_at`, every other required field and every present value
(a present approver must still be a human) are enforced.

### Proposed change

K5 overlay of entities/approval: in the `allOf` rule for GRANTED/ACTIVE/DENIED/REVOKED, accept instead of `approver` a
`denial_rule` (enum [non_waivable]) when `record_type` is WAIVER and `state` is DENIED; `decided_at` stays required.

## Decision record (owner)

(empty: awaiting decision)
