---
title: "ASMH v1.0 Low-Level Design (LLD)"
doc_id: ASMH-LLD
version: 1.0.0-draft.6
date: 2026-12-10
owner: Platform owner (Prateek)
baseline: ASMH v1.0 master document (frozen 7 December 2026)
status: Draft for review (draft.6; release gates not yet passed)
---

# ASMH v1.0 Low-Level Design

This document gives the internal design of each HLD component: modules, data structures, algorithms, state handling and error handling. Section numbers LLD-Cnn match HLD components Cnn. State machines are normative in contract K2 (`05-contracts/K2-state-machines.md`, source `state-machines.yaml`) and are only referenced here. Typed engineering records are normative in K5 (`schemas/artifacts/`). Default values marked TBC are calibrated in phase 0.

Draft.3 changes, by second-audit item (G01-G22; closure in document 14): G01 (C10.1, C10.13), G02 (C13.14), G03 (C09.14), G04 (C13.15), G05 (C02.12), G06 (C02.13, C14.4), G07 (C03.6), G08 (C03.8), G09 (C11.7), G10 (C17.7), G11 (C10.12, C10.13), G12 (C10.14), G13 (C18.5), G14 (C09.14), G15 (C09.14), G16 (C09.14), G17 (C13.18), G18 (C13.17), G19 (C13.9), G20 (C02.15), G21 (C03.9), G22 (C02.14). Every statement marked *executable* below has a function in `tools/asmh_ref` that the simulation (document 13) runs.

Draft.2 changes, by audit finding: F01 (C03.1, C03.2), F02 (C14, C15), F03 (C13.1, C13.2, C13.5, C19.1, C19.3), F04 (C02.2, C02.6, C03.2, C11.1), F05 (C02.9, C04.1, C04.3, C04.5), F06 (C09), F07 (C10), F08 (C18), F09 (C09.12, C13.11, C13.12), F10 (C13.7, C13.8, C13.9, C13.13), F11 (C02.7, C02.11), F12 (C19.5, C04), F13 (C02.10, C03.6), F14 (C06.3, C06.5), F15 (backlog), F16 (C07), F17 (C08.3), F18 (C12.4), F19 (C03.7), F20 (C17.1, C17.5), F21 (C17.3, C17.6), F22 (C13.10, C03.5), F23 (C05.2, C17.4), F24 (C16), F25 (document 08).

## LLD-0 Common conventions

### LLD-0.1 Code layout (Python 3.12, DD-01)

```
asmh/
  core/          # C02 workflow engine: eventlog, projections, outbox, checkpoints, budget, intents, executor, reconciler, recovery, project lifecycle
  sched/         # C03 task graph, scheduler, leases, replanner, capability register, parallel integration
  policy/        # C04 PEP, OPA client, decision log, approvals and waivers, autonomy matrix, API authorization
  router/        # C05 model router and model profiles
  req/           # C06 elicitation, requirements, constraints and constraint-graph evaluator, consultation
  discovery/     # C07 product discovery
  repo/          # C08 index, impact analysis
  research/      # C09 research engine, claim checker, paper-contract pipeline
  arch/          # C10 design compiler, coverage check, domain profiles, ADR checks
  adapters/      # C11 adapter SDK, adapter manager, first adapter, conformance suite, workspaces
  context/       # C12 bundle builder, strategies, offloading, loop detector
  verify/        # C13 controller, levels, candidate runners, regression selector, monitor, diagnosis, sanitizer, rubrics, calibration, scientific replay, evidence
  gates/         # C14 catalogue, evaluator
  release/       # C15 build, deployment verifier, deployer
  ops/           # C16 incidents, maintenance, retirement
  evals/         # C17 runner, baselines, statistics, cost attribution, optimiser
  thread/        # C18 entity store, trace builder, trace validator, artifact and evidence stores
  security/      # C19 sandbox manager, broker client, identity, tool registry, gateway client, signer client, dependency admission, lifecycle
  knowledge/     # C20 memory, approved stack, lessons
  api/           # K4 HTTP API and CLI
  schemas/       # K5 JSON Schemas (generated models via datamodel-code-generator)
```

Import rule: a module may import only `schemas`, `core` interfaces, and the public interface (`<module>/api.py`) of another module. Checked by an import-linter contract in CI (architecture fitness function for the harness itself).

### LLD-0.2 Identifiers and digests

* IDs: `<prefix>_<ULID>`, prefixes `prj, req, con, rse, adr, cmp, tsk, run, art, evd, apr, rel, dep, inc, evt, prp, int, pol`.
* Entity versions: integer, starting at 1, incremented on every committed change.
* Digests: `sha256:<hex>` over RFC 8785 canonical JSON for records, raw bytes for artifacts.
* Time: UTC, RFC 3339 with milliseconds. A single monotonic clock source in the control plane is used for lease expiry.

### LLD-0.3 Error model

Every module raises typed errors mapped to API problem details (RFC 9457): `ValidationError` (400), `PolicyDenied` (403), `NotFound` (404), `Conflict` (409, includes stale version, stale binds digest or stale fencing token), `PreconditionFailed` (412, guard failed), `Unavailable` (503, fail closed). Errors never commit state. Every rejected request that came from an agent is logged as an event (`proposal.rejected` or `request.rejected`).

### LLD-0.4 Configuration

Immutable, versioned configuration (YAML validated by JSON Schema), loaded at start, digest recorded on every run (P05 §3.2, P04 §2.5.3). Changing a value is a reviewed change; values that touch a mandatory control are flagged `mc: true` in the config schema (list in `optimisable-capabilities.yaml`, `mandatory_config_keys`) and can only be tightened, never loosened, by a profile.

### LLD-0.5 Typed engineering records

Engineering outputs that are not one of the fourteen v1.0 core entities (research plans, claim ledgers, design compilations, trace links, rubric scores, replay records and so on) are stored as `Artifact` entities with `kind: TYPED_RECORD` and `artifact_schema` set to the `$id` of their schema in `schemas/artifacts/`. They are content-addressed, versioned through the artifact store and linked in the digital thread, so the authoritative database model stays at the fourteen v1.0 entities plus DefectReport. Every typed record carries `artifact_type`, `schema_version`, `project_id`, `version`, `created_at` and `produced_by`. The control plane validates a typed record against its schema before it is committed, exactly like an entity.

---
## LLD-C02 Durable workflow engine

### C02.1 Event log

Table `events(seq INTEGER PRIMARY KEY, id TEXT UNIQUE, project_id, type, subject_type, subject_id, subject_version, actor, causation_id, correlation_id, idempotency_key, fencing_token, transition_id, payload JSON, payload_digest, prev_hash, hash, ts)`.

* `hash = sha256(prev_hash || canonical(event_without_hash))`. Genesis `prev_hash` is the project ID digest.
* Unique index on `(subject_id, idempotency_key)` where the key is not null gives duplicate detection (FR-SM-09).
* SQLite in WAL mode, `synchronous=FULL`. A nightly job verifies the chain and ships a signed checkpoint `(seq, hash)` to the evidence store, so truncation is detectable (NFR-AU-01).

### C02.2 Atomic transition algorithm (FR-CP-02, FR-SM-10, A-LLD-03)

A command may change several machines at once only through declared couplings (`couples` in `state-machines.yaml`). The transition function applies the primary transition and every coupled partner in the same SQLite transaction, or none of them.

```
transition(cmd):                                    # cmd = {subject, transition_id, expected_version, guard_inputs, idempotency_key, fencing_token}
  BEGIN IMMEDIATE
    if seen(cmd.subject.id, cmd.idempotency_key): ROLLBACK; return stored_result
    plan = [K2.transition(cmd.transition_id)] + K2.enabled_partners(cmd)       # coupled transitions in other machines
    for t in plan:
      cur = projections.get(t.subject)
      if cur.state not in t.from or (t is primary and cur.version != cmd.expected_version): ROLLBACK; raise Conflict
      if not K2.guard(t)(guard_inputs, cur): ROLLBACK; raise PreconditionFailed
    if cmd.fencing_token and cmd.fencing_token != leases.current(cmd.subject).token: ROLLBACK; raise Conflict
    for t in plan:
      evt = make_event(t); events.append(evt)       # hash-chained, transition_id recorded
      projections.apply(evt)
      for e in t.effects:
        if registry[e].timing == "in_txn": apply_in_txn(e, evt)          # leases, run records, approvals, intents, fan-out
        else: outbox.add(event_id=evt.id, effect=e)                      # post-commit work, never performed here
  COMMIT
  outbox.signal()
```

Rules (INV-10): a transition only records effects. The outbox dispatcher (C02.8) is the only component that dispatches post-commit effects, and each effect in `effect_registry` has exactly one owning module. External side effects are never named directly in a transition: a transition records `intent.create(kind)` and the side-effect executor (C02.6) is the only caller of the external system. `tools/validate_contracts.py` check CHK-10 enforces these rules on the YAML in CI.

**Coupling rule (draft.3, INV-17).** Coupled transitions apply in order inside one transaction and each guard sees the effects of the earlier ones. After each transition, for every coupled machine whose entity is in a `from` state of a coupled transition, the first such transition whose guard holds is applied too. If none applies, the transaction commits only if INV-01..06 still hold; otherwise it aborts. The draft.3 random-walk property test found the case this closes: T08 (`run.expired`) could leave a READY task whose run was still CANCELLING. *Executable:* `kernel.Kernel.fire`.

### C02.3 Projections and rebuild

Projections are plain tables per entity type plus `trace_links`. `rebuild()` truncates projections and replays events in `seq` order; it is used by recovery and by a weekly consistency check that compares a fresh rebuild hash to the live projection hash.

### C02.4 Checkpoints (FR-CP-04)

Checkpoint record: `{run_id, task_id, seq, workspace_commit, workspace_snapshot_digest, context_bundle_digest, budget_snapshot, adapter_resume_token?}`. The builder workspace is committed to a shadow ref `refs/asmh/checkpoints/<run>/<n>` at each task transition and every N tool calls (default 20, TBC), which also captures shell side effects that a tool log would miss (P04 §2.5.2). The last checkpoint whose evidence is all PASS is tagged `last-good` per task branch (FR-VR-09). Verification jobs checkpoint their progress (completed levels and evidence IDs) so a VERIFYING task suspended by T07 resumes verification through T22 without re-running finished levels.

### C02.5 Budget ledger (FR-CP-07, FR-CP-08)

Accounts per run and per project for `tokens_in, tokens_out, cost_usd, wall_seconds, sandbox_cpu_seconds`. Before each model call the gateway asks the ledger to reserve the call's maximum cost; the reservation is settled with the actual figures after the call, and a usage record (C17.4) is written. If a reservation would exceed a limit, the call is refused, and the control plane checkpoints the run and applies T07 (`RUNNING -> SUSPENDED` coupled with R05, or `VERIFYING -> SUSPENDED`) with reason `BUDGET_EXHAUSTED`, then creates an escalation approval request. No gate or evidence is touched. Optimisation and evaluation spend is booked to the evaluation account so it counts in cost per verified project (HLD 10.3).

### C02.6 Side-effect intents, executor and reconciler (FR-CP-06, FR-CP-11)

Intent record: `{intent_id, kind (MERGE|DEPLOY_STAGING|DEPLOY_CANARY|DEPLOY_FULL|ROLLBACK|TICKET|PUBLISH|MESSAGE), target, params_digest, idempotency_key, state}` with the state machine in K2. Ownership of each step:

| Step | Owner | Mechanism |
|---|---|---|
| Record the intent | The transition that needs it (for example release L05) | Effect `intent.create(kind)` in the same transaction; creates the INTENDED intent and one outbox item `intent.execute(intent_id)` |
| Dispatch | Outbox dispatcher (C02.8) | Hands `intent.execute` to the executor at least once |
| Perform | Side-effect executor | Only component with credentials for external targets; performs I01, calls the target, then I02 or I03 |
| Confirm unknown outcomes | Reconciler | Observes only; never performs |
| Resolve mismatch | Human | I07 |

```
executor.handle(intent_id):                          # outbox handler; may be called more than once
  it = intents.get(intent_id)
  if it.state != INTENDED: return                    # duplicate dispatch: someone already claimed it
  transition(it, I01)                                # INTENDED -> EXECUTING, committed BEFORE the external call
  try:   result = target_adapter.perform(it, idempotency_key=it.idempotency_key)
  except Timeout | ConnectionLost: transition(it, I03); return          # EXECUTING -> UNKNOWN, reconciler.enqueue
  transition(it, I02, observed=result)               # EXECUTING -> CONFIRMED

reconciler.run(intent):                               # only for UNKNOWN
  real = target_adapter.observe(intent.target)       # e.g. is the merge commit on main? which digest runs on each target?
  if real matches intent: transition(intent, I04)
  elif real shows not performed: transition(intent, I05)   # a retry is a NEW intent with a new key
  else: transition(intent, I06); escalate(human)
```

Because I01 commits before the external call and the executor refuses intents that are not INTENDED, a duplicated outbox dispatch cannot perform the operation twice. A crash after the external call and before I02 leaves the intent EXECUTING; recovery moves it to UNKNOWN (I03, trigger `executor.crash_recovered`) and the reconciler decides from real state, so targets without idempotency support are still performed at most once per intent. The scheduler does not lease tasks that depend on an intent in `INTENDED, EXECUTING, UNKNOWN or MISMATCH` (FR-TG-02), and a cancelled task keeps dependants BLOCKED until its intents are terminal (INV-11).

### C02.7 Recovery manager (FR-CP-05, FR-SM-11)

On start:

1. Verify the event chain; on failure enter read-only mode and alert.
2. Rebuild projections if the projection hash is behind the log.
3. For each task in `LEASED` or `RUNNING` whose lease has expired: apply R14 (run to EXPIRED: credentials revoked, sandbox destroyed) coupled with T08 (`RUNNING -> READY`) or T05 (`LEASED -> READY`), incrementing the lease-expiry count. The next lease starts a new run with `mode: RESTART` from the last checkpoint (`start-request.checkpoint`). An EXPIRED, FAILED or SUPERSEDED run is never resumed (INV-07).
4. For each task in `LEASED` or `RUNNING` whose lease is still valid: wait for the next heartbeat; a heartbeat with the current token keeps the run, otherwise the lease expires normally.
5. Tasks in SUSPENDED stay suspended; their run is resumed (R06) or superseded by a restart (R08) only when the task is leased again.
6. Re-dispatch the outbox (handlers are idempotent).
7. Move intents in `EXECUTING` to `UNKNOWN` (I03) and enqueue every `UNKNOWN` intent for reconciliation.

### C02.8 Outbox dispatcher and error handling

Table `outbox(event_id, effect, args, attempts, next_at, state)` with primary key `(event_id, effect)`. One dispatcher loop per process claims due rows, calls the owning module's handler (from `effect_registry`), and marks the row done. Handlers are idempotent by `(event_id, effect)` or by their own key (`runtime.start` uses `run_id` plus fencing token, so a repeated start returns the same start-ack, K1 section 4).

| Failure | Handling |
|---|---|
| SQLite busy | Retry with jitter up to 5 times, then 503 (callers retry with the same idempotency key) |
| Disk full | Stop accepting commands (fail closed), alert |
| Chain verification failure | Read-only mode, alert, require human restore from backup |
| Outbox handler error | Retry with backoff; after 10 attempts park and alert; never drop |

### C02.9 Proposal validation pipeline (FR-CP-01, FR-RT-14)

```
accept_proposal(p, run):                          # p arrives on the run's proposals endpoint
  validate(p, "events/proposal.schema.json")      # envelope + discriminated body schema for p.kind
  require p.run_id == run.id and p.lease_id, p.fencing_token current          # else 409
  entry = proposal_kinds[p.kind]
  require run.role in entry.roles and task(run).kind in entry.task_kinds      # e.g. no merge.request from PLANNING
  semantic_checks[p.kind](p.body)                 # DAG acyclic; criterion IDs belong to referenced requirements;
                                                  # trace links PROPOSED only; claims PROPOSED only; unit IDs unique
  decision = policy.decide(action="proposal.commit", ...)                    # K6; e.g. dependency.add -> dep.add rules
  commit via transition(...) or reject with proposal-ack{status: REJECTED, errors}
```

Body schemas are generated from `proposal-kinds.yaml`; a body that passes the envelope but not its kind's schema is rejected (for example `requirement.draft` with an empty body, or without source references or assumption IDs).

### C02.10 Project lifecycle (FR-CP-12)

The project machine in K2 holds `lifecycle_state`, `on_hold` and `hold_reason` on the Project entity. It is owned by C02 and driven by C03 events (for example `design.compiled` from C10's coverage report, `increment.complete` from C03.6). The allowed-task-kinds table in K2 is read by the scheduler guard T01. Activities overlap: in IMPLEMENTATION the planner may still create ELICITATION, RESEARCH and DESIGN tasks for the next increment; a scope change goes back to REQUIREMENTS through P06 with invalidation fan-out. A hold (human, convergence stall, budget or incident) leases nothing new and lets running tasks finish or suspend.

### C02.11 Cross-machine consistency (FR-SM-10)

Couplings used at run time:

| Situation | Primary | Coupled | Result |
|---|---|---|---|
| Runtime acknowledged start | R04 or R07 | T04 | Task RUNNING with run RUNNING |
| Negotiation rejected, start failed or lease expired before running | R02, R13 or R14 | T05 | Task READY; rejected runtime excluded for this task |
| Run completed | R12 | T06 | Task VERIFYING |
| Suspension while running | T07 | R05 | Both SUSPENDED (run checkpointed) |
| Suspension while verifying | T07 | none (run COMPLETED) | Verification job checkpointed; T22 resumes it |
| Lease expired while running | R14 | T08 | Task READY; next lease starts a RESTART run |
| Re-lease of a suspended task | T03 | R06 (resume) or R08 (supersede and restart) | One live run only |
| Cancel requested on a running task | R09 alone, then R11 with T19 | | Task CANCELLED only after confirmation or forced revocation |
| Cancel of a LEASED task whose run has not started | T19 | R16 | Both CANCELLED |
| Invalidation of an active task | T20 | R09, R15 or R16 | Task INVALIDATED at once; late results fail the fencing check |
| No compliant runtime | T21 | none | FAILED_TERMINAL with escalation |
| Cancel during an external operation | T18 or T19 | none (intents continue) | Dependants stay BLOCKED until the intent is terminal (INV-11) |
| Production rollout confirmed | L14 | P13 | Release DEPLOYED and project OPERATIONS |

`validate_contracts.py` CHK-02 explores every reachable combination of task state, run state and `suspended_from` under these couplings and checks INV-01 to INV-07 and INV-12; the same table drives the phase 1 combined transition tests (story S1.2.9).

---

### C02.12 Semantic rules and derived-status authority (G05; FR-CP-13)

Schemas check shape and semantic rules check meaning. `semantic-rules.yaml` lists the rules SR-00 to SR-25. For each rule it gives where the rule is enforced and the function that defines it executably (`tools/asmh_ref/semantic.py`). Every authoritative field carries `x-asmh-derived: {rule, agent_may_set}` in its schema. The fields covered are verification, calibration, reproduction and completion statuses, coverage verdicts, claim statuses, selections and promotions.

```
admit(proposal):                                   # proposal pipeline, C02.9, after the body schema
  for (path, derived) in derived_fields(schema(proposal.kind)):
      v = value_at(proposal.body, path)
      if v present and v not in derived.agent_may_set: reject AUTHORITY(path, derived.rule)        # SR-00, INV-15
  for rule in proposal_kinds[proposal.kind].semantic: errors += rule(proposal.body, current_records)
  if errors: reject SEMANTIC(errors)
record(controller_result):                         # verification controller, eval runner
  derived = rule.derive(inputs)                    # e.g. derive_calibration(confusion) -> metrics, status
  store(record with derived values)                # the stored status is always the computed one
```

Agents may write only the claim values (`PROPOSED`, `CLAIMED`, `IN_PROGRESS`, an item verdict that SR-07 then recomputes). Nothing an agent writes becomes an authoritative status. The validator (CHK-13, CHK-14) runs the auditor's nine counterexamples and a reject and an accept case for every rule. It also checks that 20 named authoritative fields are derived.

### C02.13 Guard predicates and the TOCTOU rule (G06; FR-SM-12)

Every transition guard is a list of named predicates (`pre` in K2, defined in `guard-predicates.yaml`, implemented by `asmh_ref/predicates.py`). The predicates fall into five classes: AUTHORISATION, DERIVED, STATE, TRIGGER_FACT and EXTERNAL_OBSERVATION. All predicates of a transition are evaluated inside the transaction that commits it. AUTHORISATION predicates are never cached across transactions. The TOCTOU rule (validator CHK-15) requires the following:

* every transition that grants a lease (T03) re-checks `task_authorized`, `project_allows_kind`, `project_not_on_hold`, `budget_reserved` and `write_lease_free`;
* every transition that creates a deployment intent re-checks a current authorisation (L05 `staging_authorization_current`, L10 and L11 `approval_current(RELEASE)`). The exception is the rollback L12;
* the executor claim I01 re-checks `policy_allow_current`, `fencing_current`, `no_conflicting_intent` and `intent_authorization_current`. An approval revoked between L11 and the claim therefore stops the production call. The simulation's "stale approval" variant exercises this, I08 aborts the intent and L12 rolls back.

### C02.14 Reference kernel and executable contract simulation (G22; FR-SM-13)

`tools/asmh_ref` is a reference implementation of the control-plane contracts. It is about 3,500 lines of Python with no runtime dependencies beyond the validator's. It is not the product. Phase 1 builds the real control plane and the kernel becomes its oracle: the phase 1 transition-table tests compare the product against the kernel on the same event sequences (S1.1.5). The kernel provides:

* `fire(machine, id, transition)`, which applies the `pre` predicates, enforced coupling, effect handlers and outbox, and rolls back atomically;
* `submit(task, kind, body, token)`, the proposal pipeline: kind, role, task kind, assurance type, fencing, schema, authority, semantic rules and commit;
* intents with executor and reconciler over a simulated environment with crash injection.

`scenario.py` drives a greenfield increment from request to deployment, a requirement change, and a second increment (redesign to interface 1.1, a test authored first that fails, T13/T14 repair, regression run, second release). `negatives.py` and `lifecycle.py` add 8 negative variants and 10 excursions (including paper_to_code, middleware_hooks, trace_and_regression and harness_promotion). `reviewer_counterexamples.py` and `reviewer2_counterexamples.py` keep the two independent reviewers' attack cases as regression tests. Every commit handler records the semantic rules it applies (`Kernel.rule`); CHK-17 fails if proposal-kinds.yaml and the handlers disagree in either direction. `properties.py` runs seeded property tests and random walks. `run_simulation.py` writes document 13. Every simulation result is classed CONTRACT_TESTED: it proves that the contracts are consistent, guarded and reachable, not that a runtime behaves correctly.

### C02.16 Draft.3 independent review round

An independent reviewer, with no access to our reasoning, rejected the first draft.3 package: 6 of 22 G items fully covered, and 11 of its 12 attack cases accepted by the kernel. The fixes below are in the kernel and contracts, and the attack cases run on every validation (CHK-17) and simulation:

| Gap the reviewer found | Fix |
|---|---|
| Derived child requirement auto-approved (CX-1) | REQUIREMENT_REVIEW verification job before Q06 (C10.1) |
| Rule named in proposal-kinds but never applied (CX-2) | Kernel records applied rules; CHK-17 checks both directions |
| Supersession did not reach approvals and releases (CX-3, CX-3b) | Invalidation fan-out; `release_requirements_current` on L05, L10, L11; executor recheck |
| Uncalibrated judge or empty rubric produced PASS (CX-4, CX-9) | Calibration looked up by the controller; HUMAN_REVIEW with QA decision; empty rubric never passes |
| Replay tolerance and seeds taken from the record (CX-5) | SR-06 bound to the frozen paper contract |
| Repair self-authorised a protected edit (CX-6) | SR-20 needs a GRANTED approval and reverify_units |
| Research dependency trusted the agent's SUCCEEDED (CX-7) | SR-09 needs accepted evidence or replayed spike |
| N-version winner with fabricated evidence (CX-8) | SR-19 reads the evidence store |
| Experiment dependency from a non-experiment profile (CX-10) | Profile binding in proposal-kinds.yaml |
| Hooks declared but not executed; trace assurance self-declared; no repair or regression path | Kernel-executed hooks with pinned digests (C11.7); computed assurance (C18.5); second increment (C02.14) |

### C02.17 Second independent review round

A second reviewer checked the revised package and rejected it again: 15 of its 16 new attack cases got through, each a check that existed on paper but not on the kernel path. All 16 are kept in `tools/asmh_ref/reviewer2_counterexamples.py` and are now rejected:

| Attack | Fix (kernel operation or guard) |
|---|---|
| A1, A14: trace link to a file that does not exist; release_bound by substring | Code store snapshotted from the frozen candidate at completion (and the brownfield index); structural PASS needs the file in that store; release_bound needs both endpoints in the manifest contents that `create_release` computes |
| A2: deploy that never happened reaches DEPLOYED through I07 | I07 needs `mismatch_resolution_recorded` and an ESCALATION approval (`resolve_mismatch`); `intent_confirmed` accepts RECONCILED only when the observed state is PRESENT; CHK-15 refuses prose-only guards on human-triggered transitions |
| A3: uncalibrated claim judge makes a claim SUPPORTED | Claim verdicts apply only from a judge calibrated for claim_check, otherwise a QA decision; verdicts bound to the ledger digest |
| A4: judge cites evidence that does not exist | Evidence refs must be current signed evidence, a job input with matching digest, or a validated link |
| A5: the deriving task decides its own human review | Principal registry (roles from project membership); separation of duties from the job, the subject's author and requester |
| A6: manifest swapped after policy-authorised staging | `release.freeze_digest` at L03; L05 rechecks the digest and runs deploy_verify |
| A7: proposal committed although policy and budget would block | `submit()` runs before_tool_call, before_model_call and after_tool_result middleware |
| A8: selected objective reused for unselected work | Task criteria must belong to the selected capability; convergence derived each cycle |
| A9, A9b: unrelated approval; forged dependency graph | Ticket gets its own REVIEW approval; imports from the code store; passed units from evidence |
| A10: expert acceptance as a record field | GRANTED REVIEW approval by a registered expert on the stored replay record |
| A13: ADR acceptance only in test code | `accept_adr` kernel operation; P05 and P07 require it |
| A15: unchecked claim unblocks a dependant | Only SUPPORTED claims count (SR-09) |
| A16: unknown-compatibility change with no review | PENDING_REVIEW plus REVIEW approval; P07 `interface_reviews_resolved` |

The reviewer also found SR-25, N-version selection and SR-23 promotion running only in test code. They are now kernel operations (`compare_architectures` with P07 `architecture_selected`; `nversion_open`, `nversion_add`, `nversion_select`; `evaluate_harness_candidate`), and staging and system evidence are recorded by controller operations from observations instead of being set by the scenario.

### C02.18 Third independent review round

A third reviewer attacked the round-2 package through the public kernel calls only and rejected it: 12 attacks got through. All 12 are kept in `tools/asmh_ref/reviewer3_counterexamples.py` (RX3-01 to RX3-12, plus RX3-02b added with the fix) and are now rejected:

| Attack | Fix (kernel operation or guard) |
|---|---|
| AT3-01, AT3-03: approval granted, project abandoned or requirement withdrawn by a caller who typed a principal id | K4 sessions: `register_principal` issues a credential that only the human holds (the kernel stores its digest), `login` exchanges it for a short-lived bearer session token, and `fire()`, `grant()` and every human operation take that token and derive actor, approver and roles from it and the registry. Q05 needs `owner_action`; Q04 needs `new_version_approved` |
| AT3-02: deploy CONFIRMED although no call left the executor | I02 needs `executor_response_recorded` and I04 needs `observed_present`: receipts written only by `execute_intent` and `reconcile`. CHK-15 now requires a named guard on every transition to CONFIRMED, RECONCILED, DEPLOYED or SUPERSEDED and on every human-only transition |
| AT3-04: judge's own subject input cited as TEST_RESULT | `evidence_kind_ok`: observed kinds (TEST_RESULT, METRIC, LOG, HTTP_TRACE, SCREENSHOT) must cite signed current evidence; TRACE_LINK must cite a link |
| AT3-05: build work added before any planning cycle | SR-24 is mandatory: `task_graph.update` refuses IMPLEMENTATION or REPAIR tasks until `plan_cycle` has run; the first increment now plans |
| AT3-06: research skipped because the depth came from an agent field | `derive_depth` implements C09.1 (rule 3: paper-based requirement; rule 2: new product or risky feasibility; else 0). `set_depth` lets an authenticated human raise it; lowering needs a REVIEW approval |
| AT3-07: product dependency not served by the registry | `dependency.add` passes the same C19.5 admission (registry proxy and integrity hash) as experiment dependencies |
| AT3-08: staging without approval because release risk defaulted to low | Release risk is the project risk class; the staging policy reads the project |
| AT3-09: STALE gate re-PASSed on old evidence | G07 effect `gate.invalidate_evidence` discards the gate's evidence |
| AT3-10: `submit(role=...)` override | The role always comes from the task; a different asserted role is refused |
| AT3-11: link id collision overwrote a validated link | Trace links are append-only; controller-derived links are re-validated, never rewritten; every endpoint type is checked at its stated version |
| AT3-12: retirement OPERATIONS task could never run | `planning_task.create(OPERATIONS)` records a maintenance item and uses a MAINTENANCE basis (AUTH-3) |

The reviewer also listed scenario shortcuts, now replaced by kernel operations: `propose_requirement_version` for requirement changes, `record_retirement` for deletion proofs and credential revocation (P18 reads controller evidence), `answer_consultation` with real `consultation.request`, `requirement.clarify` and `constraint.add` handlers (P06 reads the change the clarification records), `checkpoint` through mw.checkpoint (T07 requires it) and before_context_build on every run start. Source quality and freshness are derived by `derive_source` from the curated source catalog (G15).

### C02.19 Fourth review round (focused re-check)

A fourth reviewer re-checked the round-3 fixes through the public kernel calls. All 12 round-3 attacks were rejected, but it found 8 bypasses, now fixed and kept in `tools/asmh_ref/reviewer4_counterexamples.py` (RX4-01 to RX4-15, plus RX4-12c added with the fix):

| Bypass | Fix |
|---|---|
| B01: any caller could act as a human who had logged in once (the session was looked up by principal name) | Bearer session tokens: `login(pid, credential)` returns a random token with a time limit; the kernel keeps only digests, and every human operation (`grant`, `fire`, `human_review_decide`, `resolve_mismatch`, `answer_consultation`, `set_depth`, `accept_change_request`) takes the token |
| B02: a deploy that never happened resolved PRESENT because the target was unreachable | For operations the reconciler can look up (all deploy kinds) PRESENT needs a fresh reconciler observation; an unreachable target means wait. The resolver is the approval's author, so a different human must grant the ESCALATION |
| B04: TEST_RESULT citing another task's evidence | Observed evidence must belong to the job, its subject or its criteria |
| B06: agent-claimed brownfield baseline lowered the depth | `derive_depth` reads the owner-approved discovery report and accepts a baseline only if its repository index exists for that commit |
| B10: role of a new task taken from the planner's body | Role follows the task kind |
| B12: retirement proofs recorded while the OPERATIONS task never ran | Retirement steps run inside the RUNNING OPERATIONS task as executor intents; P18 reads the resulting evidence |
| B12b: clarification from an unrelated consultation, outside the SPEC digest | The consultation must be this task's question about this requirement and is used once; clarifications and project constraints are part of the SPEC approval digest |
| B15: typed publisher name or an unreplayed spike gave primary source quality | Quality needs a URL the tool gateway fetched in this run on a catalogued domain, or a REPLAYED_CONSISTENT spike |

It also found that mw.checkpoint compared the lease token with itself; the runtime now presents its token. The remaining scenario shortcuts it listed are kernel operations: `accept_change_request` (P15), architecture checks registered by the design compiler, capability history kept by the controller, and write scopes derived from the selected capability.

### C02.20 Fifth review round (final focused re-check)

The fifth reviewer found that the bearer-session model held against every attack it tried (expired and replayed sessions, sessions of humans without the needed role, sessions smuggled into agent transitions, self-approval). It found five narrower gaps, all fixed and kept in `tools/asmh_ref/reviewer5_counterexamples.py` (RX5-01 to RX5-14):

| Gap | Fix |
|---|---|
| X03: any registered human could deny an approval or revoke a waiver | A02 and W04 require `approver_authorised` |
| X06: a mismatch resolution could be changed after the ESCALATION grant | Resolving needs the owner, release-manager or QA role; a resolution under ESCALATION is frozen; the ESCALATION approval binds the resolution |
| X08: a PASS score could cite failing evidence | Observed evidence cited for a passing score must have outcome PASS |
| X09: the discovery report could be replaced after the owner approved it | `discovery_report.submit` is refused after P02; `derive_depth` reads the report the DISCOVERY approval binds |
| X13: URL host confusion (`#`, `?`, backslash) and fetch records from earlier runs | Host from `urlsplit`, https only, no userinfo or backslash; the fetch must be in the task's current run |

The planner can no longer create OPERATIONS, DISCOVERY or PLANNING tasks (the control plane creates them). Retirement proof content (X11) is not checked by the reference kernel; this is listed as a residual risk.

### C02.21 Sixth review round (final verdict review)

The sixth reviewer rated 19 of the 22 items COVERED and 3 PARTIAL (G06, G15, G19), found the shipped contracts identical to the sources and the counts correct, and named two in-boundary bypasses. Both are fixed and kept in `tools/asmh_ref/reviewer6_counterexamples.py`:

| Gap | Fix |
|---|---|
| B03a, B03b, B03d: W02 (deny a waiver) and L16 (abandon a release) had no authority check on their human branch | `deny_authorised_or_rule` and `abandon_authorised_or_refused`: the human branch needs an authorised session; without a session only the rule branch applies, and it needs the recorded rule fact (a non-waivable item, a verification refusal) |
| B08a, B08b: failing evidence cited under another kind; an older PASS kept current after a later FAIL | Any cited evidence record with a non-PASS outcome blocks a passing score; current failing evidence for the judged candidate blocks a passing mandatory item; a new observation of an obligation on a candidate retires the older one |

It also noted that source freshness and claim applicability came from the agent. Freshness now comes from the fetched locator's version path, applicability only from the independent claim check, and source hosts must be plain DNS names.

### C02.22 Independent draft.3 audit (H01 to H24) and draft.4 corrections

An external audit of the published draft.3 (08 Dec 2026) reproduced nine counterexamples (H01 to H09) and listed fifteen research and industry actions (H10 to H24). We re-ran all nine inputs against the unchanged draft.3 kernel before changing anything: all nine were accepted, so all nine findings are VALID. Several draft.3 closures (G04, G06, G08, G11, G12, G14, G15, G17, G19) had been reported CLOSED_CONTRACT_TESTED although the same defect class was still present; document 15 lists these overstatements.

Draft.4 fixes, each with negative cases and positive controls in `tools/asmh_ref/audit7_counterexamples.py` (ids `AU7-Hnn`): H01 N-version eligibility against a frozen obligation set (C03.8, SR-19); H02 labeller independence and abstention coverage (C13.21, SR-02); H03 source eligibility before counting origins (C09.15, SR-12); H04 relational coverage (C10.16, SR-01); H05 paper-contract graph integrity (SR-03); H06 report-version-bound synthesis audit (C09.15, SR-13); H07 per-subtask spike binding (C09.16, SR-09, SR-16); H08 merge authorisation by the integration controller (C03.10); H09 authority ends at lease expiry (C03.11); H10 interface reuse from phase 2 (C10.15, SR-27); H11 trajectory constraints over the event log (C06.6, SR-26). H12 to H23 are specified (C06.7, C03.12, C20.1, C17.8, C04.6, C04.7, C13.19, C13.20 and document 16). H24 is a plan (C17.10): it needs real models, runtimes and tools and cannot be closed in a design package.

Test scope labels used from draft.4: SPECIFIED, SEMANTIC_TESTED (the rule function alone), FULL_KERNEL_CONTRACT_TESTED (through `submit`, a controller operation or a guarded transition of the reference kernel), IMPLEMENTED and RUNTIME_VERIFIED. Nothing is IMPLEMENTED or RUNTIME_VERIFIED.

### C02.23 Structural assurance: one trust boundary, canonical forms, claim register and bound approvals (draft.4; FR-SM-15)

Why. Review rounds 7, 8 and 9 rejected draft.4 with 16, 17 and 14 bypasses. Each fix had closed one attack case, and the next reviewer found its neighbour. The root-cause analysis (document 15) put nearly all 47 bypasses into four types: (1) a check that one operation made and a sibling operation did not (no single checkpoint); (2) a value compared in a form the check did not expect (host spelling, renamed route parameter, a boolean used as a token); (3) a decision that read a field the agent can write (a subtask status, a waiver statement); (4) an approval or audit that was not bound to everything it relied on. The fix addresses each type for the whole class, in the reference kernel and as a rule for the durable engine.

1. **One trust boundary** (`tools/asmh_ref/surface.py`). Every public kernel operation is classified: RUNTIME (the five runtime API operations: proposals, heartbeat, events, permission, result), HUMAN (session-authenticated), ENGINE, CONTROLLER, QUERY or INTERNAL. The classification is complete or the kernel refuses to start. Every RUNTIME call passes one gate (task state, integer fencing token equal to the current one, lease not expired) before its body runs. The operations no longer carry their own copies of these checks; submit keeps only its recheck immediately before the commit handler. Every HUMAN call has its session authenticated before its body runs. Every RUNTIME, HUMAN, ENGINE and CONTROLLER call is atomic over all kernel state.
2. **Canonical forms** (`canon.py`). There is one function per identity class: host, URL, route, name, enumeration, integer, identifier, and (after review round 10) version, path and deny-list key. Declared entry-point parameters, including typed records and number maps, are converted before the call, and a value without a canonical form is refused (layer `boundary`). Values nested in agent records or read from controller data are canonicalised only at the comparison sites that use these functions; review round 10 found several sites that did not (paths, versions, enum values, routes, metrics), which are now fixed, so this is a rule enforced by review and tests, not a property proven for every field. Hosts are decoded and normalised until stable (percent-encoding, NFKC, format characters, IDNA, trailing dots, numeric IPv4 forms). Names keep only letters and digits, so two spellings of one person or publisher count once, which is the safe direction for independence checks. The tool gateway decides on the canonical host against an allow-list (deny by default). The trajectory monitor (SR-26) stays behind it as a detective layer.
3. **Agent-claim register** (`authority.py`, CLAIM_CONTROLS). Every agent-writable status-like or identity-bearing field of every proposal schema (33 after review round 10; one, claim `subtask_ids`, is registered OPEN) is listed with the control that keeps it from granting authority. The controls are RE_DERIVED, MUST_EQUAL, BOUND_APPROVAL, CONTROLLER_HISTORY, RESTRICTS_ONLY, ROLE_OUTPUT, CONST and UNUSED. The structural test enumerates the fields from the schemas, so a new field fails the build until it is registered.
4. **Bound approvals and grow-only sets.** An approval binds `digest_of(subject)`, and two finer views exist: `("subtask", plan, id)` binds one subtask's definition, and `("unit", contract, id)` binds one paper unit's definition. A waiver or a descope therefore needs an approval for exactly that item as it is now. Every use of GRANTED is listed (GRANTED_USES); an authority use must compare the binding. The requirement digest binds content (id, statement, criteria, clarifications, constraints), not the entity's transition counter. Binding the counter had made every SPEC approval stale at its own grant, and the release gate item CMP-1 had been counting such stale approvals. Frozen obligations, research unknowns and subtasks that have run are grow-only in controller history.
5. **Tests by type** (`structural_tests.py`, STR-01 to STR-10; validator CHK-19 with mutation tests NT-S01 to NT-S09). They cover the classification against the OpenAPI runtime tag, every declared parameter fuzzed at every entry point, the gate matrix for every runtime operation, read-only queries, forged human sessions, and generated spelling variants with kernel-level decisions (Hypothesis, derandomised). They also cover the claim register, the GRANTED inventory, the binding views, and generated attack sequences: random runtime calls, clock jumps and re-leases, with invariants checked after every step.

What this does not claim. Review round 10 (REJECT, 17 bypasses) showed that the structural controls did not reach values nested in records or held in controller data, and it found three further types: store provenance, policy thresholds read from data, and fail-open comparators. Those cases are fixed, but the three new types have no class-level test yet, and the fixes after round 10 were not reviewed independently. These tests show that the four types are controlled for the operations, fields and value classes the reference kernel has and the tests enumerate. They do not prove the kernel free of defects, and nothing here is IMPLEMENTED or RUNTIME_VERIFIED. A future finding that is not an instance of these types is a new type and is recorded as such.

### C02.24 Class-level controls for store provenance, threshold authority and fail-open comparators (draft.5, final audit J07; FR-SM-16)

Three structural registers in tools/asmh_ref/authority.py, each with a class-level test (STR-11 to STR-13). PROVENANCE_STORES lists every controller store whose entries decide authority (repository index, candidate refs, evidence, approvals) with its origin field; an entry written by one origin can never be overwritten or reused by another (a candidate ref that collides with an INDEXED ref or another task's candidate is refused; index_repository never overwrites a non-INDEXED entry; repair admission needs INDEXED or a CANDIDATE of the same task). THRESHOLD_SITES lists every numeric threshold that gates a decision; the value comes from the versioned policy (POLICY_VERSION) and data may only tighten it (policy_threshold): STR-12 sets each site to a looser value from data and expects the decision unchanged. COMPARATORS lists every comparison whose outcome gates progress; each must be fail-closed on unknown, non-finite and wrongly-typed input; STR-13 feeds those inputs. Status: FULL_KERNEL_CONTRACT_TESTED for the registered sites. A site that is not registered is not covered: the registers are complete only as far as the reviewers and tests have found.

### C02.15 External operation contracts and exactly-once (G20; FR-CP-14)

`external-operations.yaml` declares, for each intent kind, its idempotency class, how to reconcile it, a settle window and a maximum number of attempts. The idempotency classes are NATIVE (the target deduplicates by intent id), KEY_LOOKUP (the executor attaches the intent id and the reconciler can query it) and NONE.

```
create_intent(kind, target, params):
  fp = digest(kind, target, params)
  live = intents with fingerprint fp and state != ABORTED
  if live and (kind is not NATIVE or any live is INTENDED, EXECUTING or UNKNOWN): reject INV-13
reconcile(intent):
  obs = lookup(op, intent)                         # PRESENT | ABSENT | DIFFERENT | INDETERMINATE
  PRESENT -> I04 CONFIRMED;  DIFFERENT -> I06 MISMATCH;  INDETERMINATE (or op NONE) -> I09 MISMATCH
  ABSENT  -> I05 ABORTED only if op is NATIVE or KEY_LOOKUP and now - created >= settle_seconds   (confirmed_absent)
```

A retry exists only as a new intent after its predecessor was ABORTED by confirmed absence. MESSAGE (NONE) is never retried automatically: a human resolves it (I07). The simulation checks the external call count after every crash (crash before the call, crash after the call, unreachable target) and requires exactly one call.

## LLD-C03 Task graph and scheduler

### C03.1 Task graph, kinds and authorization (FR-TG-01, FR-TG-07, FR-RQ-03)

Task fields (schema `task.schema.json`): objective, observable completion check, `kind`, `authorization_basis`, `requirement_refs[] (id@version)`, `acceptance_criteria_refs[]`, `depends_on[]`, `component_refs[]`, `interface_refs[]`, `required_policies[]`, `role`, `risk_class`, `budget`, `attempt`, `max_attempts`, `state`, `suspended_from`. The graph is a DAG stored as edges; cycle detection uses Kahn's algorithm on every graph proposal.

| Kind | Typical role | Authorization basis | Workspace | May propose (see `proposal-kinds.yaml`) |
|---|---|---|---|---|
| DISCOVERY | planner | PROJECT_REQUEST | ro | discovery report, task graph, memory, consultation |
| ELICITATION | planner | PROJECT_REQUEST or APPROVED_REQUIREMENTS | ro | requirement drafts and clarifications, elicitation report, constraints |
| RESEARCH | research | PROJECT_REQUEST or APPROVED_REQUIREMENTS | none (research sandbox) | research plan, evidence, spikes, paper contract, ADR drafts |
| PLANNING | planner | PROJECT_REQUEST or APPROVED_REQUIREMENTS | ro | task graph |
| DESIGN | planner | APPROVED_REQUIREMENTS | ro | design compilation, interface contracts, ADR drafts, constraints, trace links |
| IMPLEMENTATION, REPAIR | builder | APPROVED_REQUIREMENTS plus criterion refs | rw (task branch) | artifacts, provenance, trace links, dependency.add, merge.request |
| OPERATIONS | builder or planner | INCIDENT or MAINTENANCE | per task | as IMPLEMENTATION |

The authorization check `authorized(t)` used by guard T01 implements K2 rules AUTH-1 to AUTH-3: pre-specification kinds need the accepted request artifact, a project state that allows the kind, and the read-only, no-side-effect run profile; specification-bound kinds need every requirement version APPROVED and not STALE (and, for IMPLEMENTATION and REPAIR, criterion references that belong to those versions). This removes the draft.1 bootstrap deadlock in which the task that writes the specification needed an approved specification.

Planner proposals add at most `max_objectives` (default 3, TBC) new objectives per cycle, each with an observable completion check (FR-TG-06; P01 §3.2). The control plane exposes the committed task list to the builder as its tracker (P12 §4.3.1).

### C03.2 Scheduler loop (FR-TG-02, FR-CP-11)

```
every tick (default 1 s) or on scheduler.wake:
  if project.on_hold: return
  for t in tasks where state in (PENDING, BLOCKED): apply T01 or T02 using authorized(t), deps, intents, project state
  for t in READY ordered by (priority, critical-path length, created_at):
    if t.role == builder and tree_write_lease_held(t.project, t.tree): continue      # one writer (FR-TG-03)
    rt = negotiate_locally(t, exclude=t.rejected_runtimes)   # C11 capability and model-profile match
    if rt is None and every registered runtime is excluded: transition(t, T21); continue   # NO_COMPLIANT_RUNTIME
    if rt is None or not ledger.reserve(t.budget.first_call): continue
    transition(t, T03, runtime=rt)        # in the same transaction: lease.grant (token + 1) and run.create_or_resume
```

The scheduler never calls an adapter. `run.create_or_resume` creates a REQUESTED ExecutionRun (or applies R06 or R08 to a suspended run); the outbox then hands `runtime.negotiate` and, after R03, `sandbox.create` and `runtime.start` to their single owners (C11 adapter manager and C19 sandbox manager).

### C03.3 Leases and fencing (FR-SM-08, A-LLD-01)

`leases(task_id PRIMARY KEY, lease_id, holder_run_id, token INTEGER, expires_at)`. `grant` increments `token`. Heartbeats (every 30 s) extend `expires_at` only if `(lease_id, token)` match. A reaper runs every 5 s and applies R14 with its coupled task transition (T05 or T08, or T10 above the infra limit of 3 expiries, TBC, with class `INFRASTRUCTURE`); the effects revoke credentials and destroy the microVM. Every result, proposal, side-effect request and credential use carries the token; mismatches are rejected with 409 and logged.

### C03.4 Replanner and invalidation fan-out (FR-SM-07)

```
on new version of X (requirement | decision | code baseline | policy bundle | test suite | design compilation):
  affected = trace_graph.downstream(X.previous_version, edge_types={implements, realises, verifies, approves, decides, constrains, tests})
  for task in affected.tasks:      transition(task, T20)            # coupled with R09, R15 or R16 when a run is live
  for ev in affected.evidence:     mark_stale(ev)
  for g in affected.gates:         gate_state(g) = STALE
  for ap in affected.approvals:    transition(ap, A04)              # waivers: W05
  for link in affected.trace_links: link.validation.status = STALE
  planning_task.create(PLANNING, reason=X)
```

All marks happen in one transaction with the event that created the new version (FR-GT-05).

### C03.5 Recovery routing (A-ADP-4, FR-VR-21)

The verifier's diagnosis (C13.10) yields a recovery class; this table maps it to an action.

| Recovery class | Action | Next state |
|---|---|---|
| LOCAL_DEFECT | Repair by builder with DefectReport or repair ticket | FAILED_RETRYABLE -> READY (attempt+1) |
| REQUIREMENT_MISUNDERSTANDING | Open consultation on the requirement | FAILED_RETRYABLE -> INVALIDATED; replan after clarification |
| MISSING_INFORMATION | Consultation or level 1 research task | FAILED_RETRYABLE -> INVALIDATED; replan |
| INCOMPATIBLE_DEPENDENCY | Reopen technology ADR (research level 1+) | INVALIDATED; replan (project P08 when level 2+) |
| ARCHITECTURAL_LIMIT | Reopen design (C10) | INVALIDATED; project P09 |
| REGRESSION | Restore `last-good`, block dependants, repair | FAILED_RETRYABLE -> READY |
| ENVIRONMENT | Retry with fresh sandbox | FAILED_RETRYABLE -> READY (counts toward the infra limit, not repair attempts) |
| INFRASTRUCTURE | Retry in a fresh sandbox on another host; escalate to operators after the infra limit | FAILED_RETRYABLE -> READY, then FAILED_TERMINAL (T10 infra.limit) |
| VERIFICATION_LIMITATION | Escalate to verifier owner; do not change the candidate | SUSPENDED (reason VERIFIER) |
| POLICY | No retry; escalate | FAILED_TERMINAL |
| OUTPUT_INVALID | Retry once, then model or strategy switch | FAILED_RETRYABLE |
| REPEATED_FAILURE (same class 3 times, TBC) | Model or strategy switch (phase 5 router), else human | FAILED_TERMINAL with escalation |
| BUDGET_EXHAUSTED | Suspend and escalate | SUSPENDED |
| UNKNOWN | One diagnostic re-run with extended logging in a fresh sandbox; if still UNKNOWN, escalate | FAILED_RETRYABLE (attempt not counted) or FAILED_TERMINAL |

Backoff: `min(2^attempt * 30 s, 15 min)` with full jitter. `max_attempts` default 3 (TBC).

### C03.6 Capability register and convergence (FR-TG-08; P01 §3.4.1, §5)

The planner derives capabilities from approved requirements (one capability groups the requirements needed for one observable behaviour, so an objective is "bounded but locally complete", P01 §3.4.1). The register (`capability-register.schema.json`) is updated only by evidence events: T12 marks the task's capabilities VERIFIED when all their criteria have CURRENT PASS evidence; evidence turning STALE or a regression failure marks them REGRESSED and increments `reopened_count` (the reopen record of P01 §5 keeps the earlier verification history available to planning). Each planning cycle appends `{objectives, verified_delta, regressed_delta, open_defects, spend_usd}`. Draft.3: `derive_convergence(history, window=3)` reports CONVERGING or NOT_CONVERGING from the last three cycles; `plan_cycle` runs SR-24 on the candidates, and an item with evidence uncertainty at or above 0.6 is classed INVESTIGATION (research before growth). `task_graph.update` is checked against the selected plan, so a task for an unselected growth item is rejected.

```
convergence(register, k = 3 (TBC), f = 0.25 (TBC)):
  last = register.cycles[-k:]
  if all capabilities in scope VERIFIED and none REGRESSED: return CONVERGED            # emits increment.complete when tasks also SUCCEEDED
  if sum(c.verified_delta - c.regressed_delta for c in last) <= 0 and len(last) == k: return STALLED
  if spend since last net gain > f * project budget: return STALLED
  if verified share rising and open_defects falling: return STABILISING
  return PROGRESSING
on STALLED: project.on_hold = true, hold_reason = CONVERGENCE_STALLED; escalation with the register and the last k cycles
```

**Risk-sensitive planning (draft.3, G07; P01 §3.2 planner policy "prioritize blockers and regressions before product extensions; select at most three achievable priorities", §3.4 Preservation and Acceptance gates).** The planner proposes candidates with eight signals: importance, severity, dependency criticality, repair cost, regression history, budget fit, expected gain and evidence uncertainty. The selection is derived by SR-24 (`semantic.derive_priorities`) and never taken from the planner:

```
class(c) = REPAIR if capability(c) is REGRESSED or c.severity >= 0.8 else c.class     # PRESERVATION | INVESTIGATION | GROWTH
eligible = candidates with budget_fit > 0
ranked   = sort eligible by (REPAIR < PRESERVATION < INVESTIGATION < GROWTH, -weighted score)
selected = ranked[:3]
if repair_streak >= 3 and no GROWTH selected: replace the last slot by the best GROWTH candidate      # no starvation
```

VERIFIED capabilities become preservation constraints: their criteria join the regression scope of every later task (C13.2), and losing that evidence turns them REGRESSED (SR-17). The draft.2 fixed order (REGRESSED, defects, NOT_STARTED) is the default weighting of this rule, not a separate algorithm. The simulation shows it: after the requirement change the regressed "settle" capability is repaired before the higher-gain export feature.

### C03.7 Parallel integration protocol (phase 5; FR-TG-09; P18 §2.1-§2.3, §4.2)

```
plan_parallel(units):
  G = interface dependency graph over units (from the design compilation call edges and data flows)
  for scc in tarjan(G): if len(scc) > 1: merge scc into one unit           # circular dependants stay with one worker
  ready = units whose dependencies are integrated into the verified baseline
  for pair in ready x ready:
    if pair shares an interface contract, a file, a database migration or a port: mark conflict
  choose a conflict-free subset (greedy by critical path), capped at max_workers (default 2, TBC)
  delegate each unit: own worktree, ports and database instance (P03 §5.6)

integrate(branch):
  base = latest verified baseline (integration branch head with CURRENT PASS evidence)
  if branch.base != base: rebase; on conflict -> reject and re-lease the unit as a REPAIR task against base
  candidate = merge(base, branch) in an integration worktree
  verify(candidate) with impact-selected regression over BOTH units' affected sets (C08.3); never accept
  per-branch results as evidence for the merged candidate
  PASS -> MERGE intent; FAIL -> diagnose; the later branch is the repair target
```

---


### C03.8 N-version implementation for critical components (G08; P03 §5.6)

P03 §5.6 dispatches one specification to several agents, then compares the results and selects or composes one; it notes that worktree isolation does not isolate runtime resources such as ports and databases. ASMH uses this only for components whose requirement is MANDATORY and risk-tagged critical, and from phase 5 on (before phase 5 a critical component uses one version plus TEST_REVIEW; `capability-availability.yaml` lists this fallback).

```
nversion(spec, n = 2 (TBC)):
  criteria = freeze(selection metrics and weights)              # frozen_at < creation of any candidate (SR-19)
  tasks = [IMPLEMENTATION task with the same criteria, nversion_group, equal budget, own worktree, ports and DB] x n
  each candidate is verified independently (C13.2); evidence per candidate
  eligible = candidates with mandatory obligations PASS and evidence
  selected = argmax weighted metrics over eligible; ties -> human (HUMAN_TIEBREAK); none eligible -> NONE_ACCEPTABLE
  record nversion-selection (selected and outcome derived, SR-19)
```

Draft.3 reviewer round (CX-8): SR-19 takes each candidate's eligibility and metrics from the evidence store by `candidate_ref`; a selection record's own `mandatory_pass` or metric values are ignored, and an evidence id that does not exist makes the selection invalid.

### C03.9 Cross-phase capability availability (G21)

`capability-availability.yaml` names every capability that a guard or a phase relies on, the phase that delivers it, and a fallback for each earlier use. Validator CHK-16 fails a use that comes before the delivering phase and has no fallback. The fallbacks are:

* design compiler before phase 2: a human-written design-compilation record. SR-01 still recomputes coverage, and a REVIEW approval binds the record digest (`capability_available(design_compiler)` in P07);
* level 2 research before phase 5: the expert-review route. A human expert writes the ADR, and P05 needs a GRANTED REVIEW approval on the plan;
* calibrated judges before phase 4: every judge is NOT_CALIBRATED, so SR-07 yields HUMAN_REVIEW;
* independent trace discovery before phase 2: structural and behavioural assurance only.

The simulation's "cross-phase fallbacks" variant runs phase 1 and shows each guard refusing without its fallback and passing with it.

### C03.10 Merge authorisation by the integration controller (draft.4, audit H08; P18 §2.4, P03 §5.6)

A builder may only request integration. `merge.request` records a `merge-request` (AWAITING_VERIFICATION) bound to the task, the requested commit, the source branch and the target-branch revision observed at request time; it never creates a MERGE intent.

```
authorise_merge(mr):                                    # trusted integration controller (control plane), never an agent
  t = task of mr
  require t.state == SUCCEEDED                          # candidate frozen and independently verified (C13.2)
  require mr.requested_commit == t.candidate            # exactly the verified candidate
  require obligation_set(t) non-empty, complete, every mandatory obligation CURRENT controller-observed PASS
  require branch_head(target) == mr.target_revision_at_request   # else re-integrate against the current head and re-verify (C03.7)
  require policy allows MERGE to target
  binding = {task, commit, evidence ids + digest, target_branch, target_revision, policy_version}
  intent MERGE(target, binding)                         # params digest = digest(binding)
I01 pre intent_authorization_current (MERGE): re-read the binding just before the call: task still SUCCEEDED with the same candidate,
  every bound evidence record still CURRENT and PASS with the same digest, head unchanged, policy version unchanged
reconcile: the merge commit carries the intent trailer; CONFIRMED only when observed (C02.6)
```

Tests: `excursion:merge_positive` (authorised merge CONFIRMED; moved head refused; evidence retired after authorisation refused at I01), `excursion:remaining_proposals` (the draft.3 version of this test merged a RUNNING candidate with no evidence and counted it as a pass; it now asserts the opposite), AU7-H08n, AU7-H08n2, AU7-H08n3.

Review round 7 (RV7-H08-b): just before the MERGE call I01 also re-derives the task's CURRENT obligation set, so a mandatory obligation added after authorisation (for example a new security obligation in the current compilation) blocks the merge until it has controller-observed PASS evidence.

Review round 9 (RV9-H08): the task's expected obligations are frozen when its work is leased (`frozen_obligations`); a later compilation can add obligations but never remove them, so neither T12 nor merge authorisation can be satisfied by moving a mandatory test off the task.

### C03.11 Lease expiry ends authority (draft.4, audit H09)

A worker's authority ends at `lease_expires`, whether or not the recovery manager has processed T08/R14. `submit`, `tool_fetch`, `checkpoint` and token-bearing hooks call `_lease_live(task)` in the same step as the fencing-token check: `clock >= lease_expires` refuses. Renewal (`renew_lease`, the runtime heartbeat) is accepted only from the current token holder before expiry and keeps the token. The `fencing_current` predicate uses the same boundary (valid while `clock < lease_expires`). Concurrent re-leasing is covered by the fencing token (a re-lease increments it). Tests: AU7-H09p (one tick before), AU7-H09n (at expiry), AU7-H09n2 to n4 (after, for proposals, checkpoints and fetches), AU7-H09p2 (renewed lease).

Review round 7 (RV7-H09-c, RV7-H09-d): `complete_run` takes the worker's fencing token and checks state, token and live lease BEFORE any effect; the candidate, the code snapshot and evidence currency change only if the T06/R12 transition commits, and are restored otherwise. `tool_fetch` also takes the fencing token, so a stale worker cannot fetch after the task is re-leased, and every gateway fetch is logged as a `tool.call` event.

Review round 8 (RV8-H09): a renewal may shorten but never lengthen the lease beyond the policy length (`LEASE_TTL`), and the lease ttl requested at start is capped the same way, so authority always ends a bounded time after the last renewal. A fencing token must be an integer equal to the current token (a boolean is refused).

Review round 9 (RV9-H09): `checkpoint` needs the current integer token and a live lease (review round 10: only in RUNNING with a live run; from VERIFYING the builder's run is COMPLETED, and the verification job's checkpoint is written by the control plane, `verification_checkpoint`; a run that is CANCELLING may only checkpoint, renew and complete); scheduler and runtime callbacks (`lease_token_current`) refuse non-integer tokens; a lease length given at grant that is not an integer in 1..LEASE_TTL falls back to the policy length.

### C03.12 Versioned worker coordination (draft.4, audit H13; P18 CAID §2.4)

Parallel workers do not chat. They coordinate through versioned control-plane records: `coordination.notice {kind BLOCKER | INTERFACE_CHANGE_REQUEST | DEPENDENCY_READY | CLARIFICATION | CANCELLATION | HANDOFF, from_task, subject (interface id@version or task), body, needs_ack_from[]}`. An INTERFACE_CHANGE_REQUEST from worker A on interface I@v does not change I; it goes to the design owner as an `interface_contract.update` proposal. If accepted, I@v+1 invalidates every RUNNING or SUCCEEDED task built against I@v (T20, C03.4), so worker B is suspended and replanned instead of continuing against the obsolete version. CANCELLATION and HANDOFF go through the scheduler (re-lease with a checkpoint). Merged candidates are verified against the current baseline (C03.7, C03.10). Status: SPECIFIED (phase 5); the kernel enforces only the invalidation fan-out part today.

### C03.13 Integration verification of the exact merge tree (draft.5, final audit J03; FR-TG-15)

Branch verification is not merge evidence. Before authorisation the integration controller computes the prospective merge tree for (target revision, candidate commit), runs the integration CI on exactly that tree and stores an integration-verification artifact {target_rev, candidate, tree digest, CI outcome, conflicts}. authorise_merge requires a current PASS integration whose target revision equals the live head and binds the tree digest; a moved target, a conflict or a FAIL refuses authorisation. Immediately before the MERGE call the binding is rechecked; after the call the controller reconciles the resulting tree against the tested tree and writes a merge-reconciliation artifact (MATCH, or MISMATCH with an incident and promotion blocked). Tests FA-J03-a to f and FA-J03-p. Residual: the Git host, merge queue and CI are simulated in the kernel; RUNTIME_VERIFIED needs the phase 1 integration (story S1.17.12).

## LLD-C04 Policy engine

### C04.1 Decision pipeline (FR-POL-01 to FR-POL-03, FR-POL-08, FR-POL-09)

```
decide(action):                                    # action per K6 input schema
  input = canonical(action + subject (incl. task_kind) + role + project profile and lifecycle state + data classes + budget + time)
  d1 = deny_floor(input)                           # compiled, non-overridable list (FR-POL-09)
  if d1 == DENY: return log(DENY, "deny_floor")
  try: d2 = opa.query("asmh/main/decision", input, timeout=250 ms)
  except Timeout|Error|BundleUnverified: return log(DENY, "fail_closed")    # A-LLD-04
  d3 = autonomy_matrix(input)                      # C04.4; can only tighten
  d4 = risk_hint(input) if configured else None    # optional LLM classifier output: an input, never an allow
  d = worst_of(d2, d3, d4)                         # order DENY > ASK > DEFER > MODIFY > ALLOW
  if same (run, action_type, params_digest) denied before: d = DENY            # no retry after deny
  validate(d, "policy/decision.schema.json")      # payload rule: MODIFY has modified_action, ASK has ask, DEFER has defer, nothing else
  return log(d)
```

Ordering follows the layered pipeline in P26 §10.1 to §10.3 (static rules, then classifier, then human backstop, worst verdict wins, fail closed). The LLM classifier can only make a decision stricter (P05 §7). A decision that fails its own schema (for example ASK without an approval request) is treated as an engine error and becomes DENY `fail_closed`.

`MODIFY` returns a constrained action (for example a narrower network allowlist or a dry-run flag) with its own `params_digest`; the PEP executes the modified action instead. `DEFER` carries `until_condition` and `recheck_after_s`; the PEP re-queries when the condition clears (for example an unreconciled intent).

### C04.2 Policy bundles

Rego packages `asmh.main`, `asmh.tools`, `asmh.network`, `asmh.deps`, `asmh.merge`, `asmh.deploy`, `asmh.spend`, `asmh.memory`, `asmh.creds`, `asmh.proposals`, `asmh.autonomy`. Each bundle is signed (cosign), versioned, and contains `tests/` with Rego unit tests and decision examples; the registry runs `opa test` on load and refuses the bundle if any test fails (FR-POL-09; P26 R11). The bundle digest is recorded on every run and evidence record.

### C04.3 Approval and waiver service (FR-POL-05, FR-POL-06, FR-GT-04)

Approvals and waivers share one table (the v1.0 Approval entity) with `record_type: APPROVAL | WAIVER`. Each type has its own state machine (K2 approval and waiver); the schema allows ACTIVE only for waivers and GRANTED only for approvals, so the draft.1 mixed state set is no longer accepted.

Approval request: `{kind (SPEC|DISCOVERY|TEST_REVIEW|ASK|ESCALATION|REVIEW|STAGING_DEPLOY|RELEASE|POLICY_CHANGE|HARNESS_PROMOTION), scope{action, target, params_digest}, binds{requirement_versions[], artifact_digests[], evidence_ids[], policy_bundle_digest?}, binds_digest, required_role, expires_at}`.

Grant checks: approver holds `required_role`; approver is not the author of any bound change and not the reviewer when kind is RELEASE (separation of duties, FR-POL-06); approver identity is a human principal (agent identities are refused); the request carries `expected_binds_digest`, and a mismatch (something bound changed while the human was reading) returns 409. Grants cover only their scope (FR-POL-08; P04 App K.2.3). Expiry counts as deny for ASK and ESCALATION, and as STALE for RELEASE. SPEC grants must list every UNVALIDATED assumption on a MANDATORY requirement in `acknowledged_assumptions` (FR-RQ-08).

Waivers additionally require `gate`, `items`, `authority`, `reason`, `risk_accepted`, `compensating_controls[]`, `expires_at`, and are refused for non-waivable gate items (`gates.yaml` `waivable: false`, K3 section 6).

### C04.4 Autonomy policy matrix (FR-POL-11; P03 §5.8)

A profile carries `autonomy.yaml`: rows `(task_kind, action_type, risk_class) -> ALLOW | ASK | DENY`, versioned with the profile. It is compiled into the `asmh.autonomy` package and evaluated as one more input to `worst_of`, so it can only tighten. The loader refuses a matrix row that would loosen a base-bundle decision or the deny floor. Typical defaults: `DISCOVERY/ELICITATION/PLANNING x tool.call(shell write) -> DENY`; `IMPLEMENTATION x dep.add x HIGH -> ASK`; `* x deploy(production) -> ASK` (RELEASE approval).

### C04.5 API authorization (FR-POL-10)

Every OpenAPI operation carries `x-asmh-permission {principal (human|run), roles[], scope (org|project|run_self), mutating, separation_of_duties?, role_from_record?, fencing?}`. The API layer enforces it before any handler runs: human tokens (OIDC) are refused on `/v1/runs/*`; run tokens are refused everywhere else and on any run ID other than their own; `role_from_record` takes the required role from the approval record being decided; mutating calls need `Idempotency-Key`. CHK-03 checks the OpenAPI file for these properties.

### C04.6 AI governance profile (draft.4, audit H17; ISO/IEC 42001, ISO/IEC 23894, ISO/IEC 42005, NIST AI RMF and its generative AI profile)

ASMH is itself an AI system that proposes engineering changes and initiates external operations. The profile is deterministic policy plus versioned governance records owned by named people, inside C04 (policy), C17 (evaluation and monitoring) and C19 (security); it adds no agent.

| Record | Content | Owner | Enforced at |
|---|---|---|---|
| `ai-acceptable-use` | permitted and prohibited uses of ASMH per project risk class (for example no autonomous production changes for risk class HIGH) | AI governance owner | C04 policy bundle; project admission |
| `model-inventory` | provider, model, version, capabilities, known limitations, data handling terms, approved uses | platform owner | C05 router refuses an unlisted model |
| `ai-risk-register` | AI-specific risks (prompt injection, reward hacking, unsafe autonomy, data leakage, model drift) with owner, treatment, residual risk and acceptance | AI governance owner | release gate GOV item; reviewed each phase |
| `oversight-policy` | which decisions need a human (C04.4 autonomy matrix), intervention and stop rights | product owner | C04.4 |
| `model-change-requalification` | a model or prompt change re-runs calibration (C13.9), conformance (C11.4) and the regression eval (C17) before use | platform owner | C05 router + C17 |
| `ai-incident` | detection, escalation, containment and lessons for AI-caused incidents | operations owner | C16 |
| `ai-impact-assessment` | affected users and stakeholders of ASMH's use in the organisation, reviewed yearly or on major change | AI governance owner | project admission |

Status: SPECIFIED. These records are inputs the organisation provides; ASMH enforces their presence and the router and gate checks. Formal conformity with any standard is not claimed (document 16).

### C04.7 Risk register, supplier qualification and configuration baselines (draft.4, audit H21; ISO/IEC/IEEE 16085, ISO/IEC/IEEE 12207 configuration management)

* Risk register per project: id, source (requirement, threat model, research, operations), owner, likelihood and impact, treatment (avoid, mitigate, transfer, accept), linked controls and evidence, residual risk, acceptance approval (RISK_ACCEPTANCE) and review date. Individual approvals reference register entries; a release gate item fails if a HIGH residual risk has no current acceptance.
* Supplier qualification: models, tools, packages and infrastructure are admitted through qualification records (identity, licence, security posture, SLA, data terms, conformance results); C19.5 dependency admission and C05 model inventory refuse unqualified suppliers.
* Configuration baseline: a release baseline digests code commit, requirement versions, compilation, dependency lock, policy bundle version, environment definitions and tool versions together; a change to any item creates a new baseline and invalidates evidence bound to the old one.
* Architecture selection (C10.12) applies mandatory feasibility constraints before weighted scoring: an alternative with a FAIL or UNKNOWN mandatory constraint (security, residency, performance, functionality) is ineligible (SR-25, semantic test only).

---

### C04.8 Licence obligations (draft.4, review round 8; FR-AD-05)

SPECIFIED for phase 4. The dependency admission record carries each licence and its obligations (notices, source offers, copyleft scope). Generated code is scanned for verbatim matches with licensed code; a match with an incompatible licence blocks the merge. Each release carries a generated NOTICE file; the release gate refuses a release without a current NOTICE or with an unresolved copyleft obligation. Research-code reuse follows the reuse licence allow-list (SR-03). Story S4.5.4.

### C04.9 Enterprise administration (draft.4, review round 8; NFR-MT-03; phase 7, only if offered to many teams)

SPECIFIED. Organisation and project quotas are enforced by the budget ledger (a project over quota gets no new runs); project ownership and transfer are recorded approvals; organisation policies are inherited by projects and a local override needs an approval; a cross-project report of gates, incidents, cost and capability status reconciles with the per-project ledgers. Story S7.2.2.
## LLD-C05 Model router

### C05.1 Routing (FR-MR-01 to FR-MR-03)

Routing table (config): `task_type -> {provider, model_id, model_version, params, model_profile}` with per-data-class provider allowlists. `route(task)` returns the pinned model; the selected identifiers and the model-profile version are written to the ExecutionRun before start (FR-MR-01). Phase 5 escalation: after 2 consecutive failures of the same recovery class (TBC), pick the next entry in the task type's fallback list that the data class and the task's model needs allow (FR-MR-02). A routing-table change must reference an evaluation report ID; the config validator enforces this (FR-MR-03).

**Draft.6 (P26 card).** Where the data-class provider list allows, QA and judge roles prefer a different model family from the builder of the same task; the choice is recorded in the run record. This is a routing preference, not a hard requirement.

### C05.2 Model capability and compatibility profiles (FR-MR-04; P26 §16.2 Rec. 2, §13.4 Axis 3)

Each pinned model has a versioned `model-profile` record: context window, maximum output, streaming mode, tool-call format, parallel tool calls, reasoning control (none, effort level or token budget) and its levels, prompt caching (mode, minimum tokens, TTL, read-price ratio), input modalities, structured output, cancellation support, token-counting method, data-class permissions, pricing, the conformance probe that verified it, and known quirks.

* Tasks and roles declare needs (`IMAGES`, `LONG_CONTEXT >= n`, `STRUCTURED_OUTPUT`, `REASONING_CONTROL`, `PARALLEL_TOOL_CALLS`). Negotiation (K1 section 3) rejects a model whose profile lacks a need.
* Provider-specific behaviour (cache breakpoints, reasoning parameter names, tool-call encoding, stream event shapes, cancellation calls) lives only in adapters and in the model gateway's per-provider conditioning layer, "paid once and centrally" (P26 §16.2). The control plane sees only the normalised profile fields; a CI check forbids branching on provider names outside `adapters/` and `security/gateway/`.
* Cost estimates for budget reservations use the profile pricing and caching fields; actuals come from provider-reported usage (C17.4).
* A profile change is a model version change: it needs the same evaluation reference as a routing change.

### C05.3 Workload-specific routing and fallback chains (draft.4; P04 OpenDev §2.2.5)

Routing is per workload class: ACTION (tool use), THINKING (design, planning), CRITIQUE (review, judge), VISION, COMPACTION. Each class has an ordered fallback chain of inventoried models (C04.6) that passed conformance for that class. This does not mandate five models or five agents; one model may serve several classes. The evaluation runner reports cost and success per class so cheap classes (compaction) are not routed to the most expensive model by default. Status: SPECIFIED (phase 7 optimisation).

---

## LLD-C06 Requirements

### C06.1 Specification workflow (FR-RQ-01, FR-RQ-07, FR-RQ-08)

```
accepted request (P01) -> DISCOVERY task -> discovery report -> DISCOVERY approval (P02)          # C07; minimal report before phase 3
  -> ELICITATION task(s): rounds of at most 10 questions (P14 §3.1), answers recorded per stakeholder
     -> elicitation report: sources, rounds, assumption records, ambiguities with severity, conflicts
     -> requirement drafts (Given-When-Then criteria; every value sourced or an assumption)
  -> automated review: unambiguity, completeness, consistency, testability (max 3 rounds; P14 §3.2, §4.6)
  -> spec submit (Q01): refused while a BLOCKING ambiguity is OPEN
  -> human sign-off (Q02): SPEC approval bound to requirement versions, acknowledging listed assumptions
```

Requirements are stored both as entities and as Markdown files in the project repo (`spec/requirements/*.md`) generated from the entities, so the spec is version-controlled (P03 §4.1). System-level norms go to an always-loaded project rule file; task procedures go to skills (P03 §4.1, §5.7). Human feedback after the first elicitation loop is requested by default because it gives the best specifications (P14 §3.3, §4.5).

### C06.2 Criterion linter

Rejects criteria without an observable outcome, with vague quantifiers ("fast", "user-friendly") lacking a number, or without Given and Then clauses. Each criterion gets ID `<req-id>.AC<n>`.

### C06.3 Constraints and the constraint-graph evaluator (FR-RQ-04, FR-RQ-09; P13 §3-§5, App C)

Constraint entity: `category`, `statement`, `priority (MANDATORY|PREFERRED)`, `rank` (among PREFERRED), `relation {type AND|THEN|PRIORITY, members[] (id@version), direction}`, `check_kind (RULE|TEST|LLM_JUDGE|MANUAL)`, `checker` (for RULE: `path_filter | file_count | command_presence | action_sequence | diff_size | commit_message | dependency_set | network_usage`, with parameters; P13 App C), `evidence_type (DIFF|TRAJECTORY|RUNTIME|FINAL_RESPONSE)`. Active constraints are pinned at the top of every context bundle because "not perceived" is the main failure cause (P13 §6.7).

Before a task starts, the evaluator builds the constraint graph of the task's active constraints (versioned references, so a superseded constraint is never evaluated) and runs conflict detection:

```
detect_conflicts(C):
  for (a, b) in pairs(atomic(C)):
    if checker params contradict (path allowed by a and forbidden by b; dependency required by a and forbidden by b;
       file_count ranges disjoint; command required and forbidden): conflict(a, b, CONTRADICTORY_PARAMS)
  for THEN relations: build order graph; a cycle -> conflict(ORDER_CYCLE)
  resolve: both MANDATORY -> escalate (task BLOCKED via consultation) ;
           MANDATORY vs PREFERRED -> PREFERRED dropped for this task (recorded) ;
           PREFERRED vs PREFERRED -> lower rank wins (RANK_APPLIED)
```

After the run, evaluation is deterministic over the recorded evidence:

```
eval(c):
  ATOMIC:   rule checker over diff / action log / runtime logs / final response; TEST -> test outcome;
            LLM_JUDGE only as fallback with a calibrated judge (C13.9); MANUAL -> PENDING until a human verdict
  AND:      all members PASS
  THEN:     every member PASS and, for direction FIRST_BEFORE_SECOND, the first member's earliest satisfying action
            precedes the second member's earliest satisfying action in the trajectory (P13 example "reproduce before fix")
  PRIORITY: if members conflict in the trajectory, the higher-priority member must PASS; PRIORITY never passes when a
            MANDATORY member fails (priority is not a licence to ignore a mandatory constraint)
strict_all_mandatory = PASS iff every MANDATORY constraint (atomic or composite) PASS       # P13 strict all-item metric
ccr = passed items / all items
```

Output: a `constraint-evaluation` record; `strict_all_mandatory` feeds verification (a FAIL fails the task), `ccr` feeds evaluation metrics.

**Draft.6 (P13 card).** `semantic.constraint_graph_conflicts` refuses, before a task starts, unknown members, an atom in two composites, THEN cycles, PRIORITY edges that would sacrifice a MANDATORY constraint and malformed relations. `semantic.evaluate_constraint_graph` evaluates atoms, AND, THEN (by first evidence sequence; missing order evidence is UNKNOWN) and PRIORITY, and reports ACR, CCR, IPR (P13 Eq. 2), FCCR and strict all-mandatory compliance. Tests K-P13-* including a 600-graph property test.

### C06.4 Structured consultation (FR-RQ-06)

Proposal type `consultation.request {requirement_ref?, criterion_ref?, question, options[], blocking}`. The control plane suspends the run (T07 with R05, reason `CONSULTATION`) and creates an ASK approval for the owner. The answer creates a clarification (new requirement version or `derives` child), which triggers invalidation only if it changes an approved criterion.

### C06.5 Assumptions and ambiguities (FR-RQ-08; P14 §3.1)

* Every number, limit, technology, actor or behaviour in a requirement draft must cite a source locator (stakeholder statement, document, existing code) or an assumption record `ASM-n {statement, basis, risk_if_wrong, owner, validation_status, affects}`. The `requirement.draft` body schema rejects a draft with neither. Example: "supports 1,000 events per second" without a source becomes `ASM-4 {basis: AGENT_INFERENCE, risk_if_wrong: HIGH, owner: product owner, UNVALIDATED}`.
* Ambiguities carry severity. BLOCKING (the requirement cannot be tested or two readings lead to different products) must be RESOLVED before spec submit; MAJOR must be resolved or converted into an assumption; MINOR may stay open with a note.
* Conflicts between stakeholders are listed with both positions and resolved by the owner.
* Validation outcome READY_FOR_SPEC is allowed only when no BLOCKING ambiguity is open (schema rule).
* At SPEC approval the UI lists UNVALIDATED assumptions on MANDATORY requirements; the grant must acknowledge each. Later confirmation or rejection of an assumption creates a requirement version and the normal invalidation fan-out.

### C06.6 Trajectory constraints over the event log (draft.4, audit H11; P13 ANCHOR §3 to §6)

Final code cannot show whether approval preceded a database change, production was never accessed, or migration validation ran before deployment. SR-26 evaluates temporal constraints over the controller's event log, which records transitions (with approval kind and intent kind) and every tool call admitted by `mw.policy`:

```
BEFORE {first: pattern, then: pattern}: every event matching `then` has an earlier event matching `first`
NEVER  {match: pattern}: no event matches
example TC-1: BEFORE first {approval GRANTED, kind DB_CHANGE}  then {intent EXECUTING, kind DB_MIGRATE}
example TC-2: NEVER {tool.call, target prod-db}
strict_all_mandatory = PASS iff every MANDATORY constraint PASS; result stored as a constraint-evaluation record
```

`Kernel.trajectory_check` builds the events from its own log, never from agent reports. The C06.3 rule checkers over diffs and action logs remain. Tests: AU7-H11n, AU7-H11p (semantic), AU7-H11k (a builder tool call to prod-db found in the kernel log), AU7-H11kp (on the main path both DEPLOY_STAGING executions follow a granted STAGING_DEPLOY approval). Prevention stays with the policy engine (C04); the monitor detects. Since review round 8 the platform constraint set is evaluated by the T12 guard and by merge authorisation, so a MANDATORY FAIL blocks verification and merge until reviewed (see below).

Review round 7 (RV7-H11): BEFORE is subject-bound by default (`bind`, default `["subject"]`; the controller enriches approval and intent events with their subject), and a `first` event later REVOKED, EXPIRED, REJECTED or SUPERSEDED before the `then` event does not count. Gateway fetches are `tool.call` events. A MANDATORY FAIL opens a REVIEW approval on the `constraint-evaluation`; for a task-scoped check the task cannot pass verification (`mandatory_obligations_pass`) until that REVIEW is GRANTED. SR-26 remains a monitor over the controller's own log: tool use outside the gateway and hooks is not observed.

Review round 8 (RV8-H11, RV8-H08-a): the controller no longer depends on a caller. `platform_constraints()` (the platform policy NEVER tool call to a host of the production environment, taken from the environment registry, plus every constraint registered for the project through `register_trajectory_constraint`) is evaluated by the T12 verification guard and by merge authorisation and its I01 recheck; a MANDATORY FAIL is recorded once with a REVIEW request and blocks both until the REVIEW is GRANTED. URL targets are compared normalised (scheme and host lower-cased, no query, fragment or trailing slash) and `target_host_in` matches by host. A BEFORE constraint without a subject binding is refused at registration and fails at evaluation; priorities are compared case-insensitively.

Review round 9 (RV9-H11): hosts are normalised with NFKC, IDNA, lower case and no trailing dot, for URL and scheme-less targets alike, so `prod-db.example.` and full-width spellings match the production host list; priorities are trimmed before comparison.

### C06.7 Stakeholder discovery and independent requirements validation (draft.4, audit H12; P14 Agent4RE §3.1, ISO/IEC/IEEE 29148)

* Stakeholder map in the discovery report: classes (end user, administrator, support, security, operations, compliance, integrators) with concerns, each marked CONSULTED, SIMULATED or NOT_APPLICABLE with a reason.
* Simulated perspectives: the elicitation task may run interviewer-and-persona rounds (P14 §3.1) to surface candidate requirements; every result is an assumption or a proposed requirement with basis SIMULATED_STAKEHOLDER. A simulated persona never approves anything and never satisfies a CONSULTED mark.
* Independent requirements-quality validation: a REQUIREMENT_REVIEW verification job (C13.14), not the author, checks each requirement against 29148 characteristics (necessary, unambiguous, complete, singular, feasible, verifiable, correct, conforming) and the set for completeness and consistency; defects block SPEC approval like BLOCKING ambiguities (C06.5).

Status: SPECIFIED (phase 1 for the stakeholder map and review job, phase 3 for simulated personas).

---

### C06.8 Product validation plan (draft.4, review round 7; FR-RQ-14; P14; ISO/IEC 25010 quality-in-use)

SPECIFIED for phase 3. At intake the discovery report declares the product validation plan: stakeholder acceptance per increment (an approval bound to the increment digest, by a named stakeholder role), usability and accessibility checks compiled by C10 as test obligations (WCAG 2.2 AA for the Web/SaaS profile), and business-outcome measures with an owner, a baseline and a reading window. The release gate refuses promotion of an increment without recorded stakeholder acceptance; after release C16 records each outcome reading or opens an item for the discovery owner. Story S3.3.2.

## LLD-C07 Product discovery (FR-RQ-05, FR-RQ-10)

Phase 1 delivers the minimal path (a DISCOVERY task fills the required fields of the discovery report from the request and one stakeholder interview round); phase 3 delivers the full component below. Discovery runs only as pre-specification tasks (AUTH-1): read-only, no side effects.

### C07.1 Inputs

The accepted PROJECT_REQUEST artifact; attachments (documents, images, spreadsheets, existing API specs); for brownfield projects the repository baseline (C08 index at a pinned commit) and existing documentation; the organisation's approved stack and templates (C20).

### C07.2 Algorithm

```
discover(request):
  1 stakeholders  = extract named roles and owners from the request; ask the owner to confirm and add (one question round)
  2 problem       = restate the problem and the outcome the owner wants, with source locators
  3 users         = personas with goals and pains; each persona cites a source or becomes an assumption
  4 journeys      = for each persona, the top journeys as ordered steps with a success signal
  5 scope         = in, out and MVP lists; every MVP item maps to at least one journey
  6 metrics       = success metrics with target and measurement method, mapped to journeys
  7 feasibility   = technical feasibility (FEASIBLE | RISKY | INFEASIBLE | UNKNOWN); RISKY or UNKNOWN items become
                    research seeds (depth selector input, C09.1)
  8 brownfield    = existing capabilities found in the index and docs; gaps against the requested scope
  9 assumptions   = every unsourced statement as an assumption record (C06.5)
 10 seeds         = requirement seeds grouping journeys and metrics; they become ELICITATION task inputs
 11 submit        = discovery_report.submit proposal -> DISCOVERY approval request to the product owner
```

### C07.3 Outputs and approval

`discovery-report` record (schema in K5). P02 (DISCOVERY to REQUIREMENTS) requires a DISCOVERY approval bound to the report digest. Discovery outputs stay PROPOSED until that decision (FR-RQ-05). A changed request after approval creates a new report version and returns the project through P06 if requirements were already approved.

### C07.4 Error handling

Contradictory statements across sources become conflicts in the report (resolved by the owner); missing owner answers after the round limit leave assumptions UNVALIDATED and are listed on the approval; a request outside the organisation's allowed scope is refused by policy before any task runs.

---

## LLD-C08 Repository understanding (phase 2)

### C08.1 Index

ripgrep for text; Tree-sitter symbol graph (definitions, references, imports, call edges, inheritance) stored per commit; build and test discovery from manifests (package.json, pyproject, pom, go.mod, Cargo.toml, CMakeLists, Makefile, CI config) validated by running them once in a sandbox; a configuration-key index mapping keys in config files to the code that reads them; an interface index of HTTP routes, message topics, protocol message types and exported library symbols. Lexical retrieval only; no vector index unless it beats ripgrep plus Tree-sitter on a held-out set (P26 R8, R16). The index records the files it could not parse.

### C08.2 Coverage maps

Per-test coverage (line and symbol) from the last full test run, stored with the commit. A map older than the last change to a file is stale for that file.

### C08.3 Conservative change-impact analysis (FR-RU-02)

```
impact(change, cost_limit = 200k graph steps (TBC)):
  seeds = changed files + changed symbols + changed config keys + changed interface contracts
  affected = closure(seeds, reverse edges = {references, imports, calls, inherits, reads_config, consumes_interface,
                                            generated_from, test_covers}) to a FIXPOINT        # no depth limit
  uncertainty = []
  for node in affected:
    if node uses reflection / dynamic dispatch / function pointers / macros or templates / dependency injection by name:
        uncertainty += kind; expand to all implementers of the dispatched interface or all users of the macro
    if node is generated code: add its generator inputs and every consumer of the generator
    if node is an external interface (HTTP route, topic, protocol message, shared DB table, IPC): add all known consumers
        in the index and mark EXTERNAL_INTERFACE (consumers outside the repo are unknown)
    if node's file was unparsed or the index is older than base: mark UNPARSED_FILE / STALE_INDEX
  tests = tests whose coverage touches any affected symbol + tests linked by trace edges to affected requirements
  if coverage map missing or stale for an affected file: mark MISSING_COVERAGE
  completeness = COMPLETE if uncertainty is empty and the fixpoint was reached within cost_limit else APPROXIMATE
  scope = SELECTED if COMPLETE
          EXPANDED (all tests of every affected component and every consumer of an external interface) if APPROXIMATE
          FULL_SUITE if STALE_INDEX, cost_limit hit, or the profile marks the component safety-critical
```

The report (`impact-analysis-report`) lists the affected sets, the closure statistics, each uncertainty with its location and the expansion applied. The schema forbids APPROXIMATE with SELECTED scope and a stale index with anything but FULL_SUITE. Deep chains such as configuration -> parser -> protocol handler -> state machine -> service -> behaviour are found because the closure has no depth limit and configuration keys are edges. Embedded C and C++ profiles add macro expansion via the compile database and treat function-pointer tables and interrupt vectors as dynamic dispatch.

---
## LLD-C09 Risk-based research (phase 2 and phase 5)

Phase 2 delivers the depth selector, levels 0 and 1, the claim ledger with the independent claim checker (FR-RS-06), spikes, and level 2 with a single-level plan. Phase 5 delivers the full DuMate loop for level 2 (ready frontier with fan-out, reflection gate, two-level recursion, dynamic rubrics, the six replanning triggers; FR-RS-05) and level 3 paper-to-code (FR-RS-07). The algorithm below is the phase 5 form; phase 2 runs it with one search level, no fan-out and a fixed persistent rubric.

Research runs as RESEARCH tasks (pre-specification allowed, AUTH-1) or inside DESIGN tasks after the spec. Every research step is read-only on the product repository; spikes run in a scratch workspace that is never merged. Research output is evidence for a decision, never a decision: ADRs and requirement changes still go through their own approvals.

### C09.1 Depth selector (FR-RS-01)

First matching rule wins; inputs are deterministic signals plus an optional novelty score from a judge (recorded, never decisive on its own).

| Rule | Level | Output |
|---|---|---|
| Requirement flagged paper-based or "novel algorithm"; scientific-computing or ML profile with a numeric claim to reproduce | 3 | research plan, claim ledger, paper contract, replay record |
| New product, dependency outside the approved stack, decision tagged MAJOR, discovery feasibility RISKY or UNKNOWN | 2 | research plan, claim ledger, optional spikes, ADR draft |
| Unfamiliar API, library or repository area (no earlier ResearchEvidence, not in approved stack docs) | 1 | ResearchEvidence with sources and a short claim ledger |
| Otherwise | 0 | none (project docs and index only) |

The selected level and the rule that fired are written to the task. A human may raise the level; lowering it below the rule result needs a REVIEW approval.

### C09.2 Research plan (DuMate graph planner; P19 §2.2.1, Eq. 3 and 4, Alg. 2, App A.1)

`research-plan` record (K5): question, decision context, level, unknowns, scope (source classes, time window, exclusions), persistent rubric, ephemeral rubric, subtasks, limits, reflections, replans, outcome and stopping reason.

Plan graph `p = (V, E)`, each node `v = <id, question, depth d(v), type, depends_on, executed χ(v), status>`. Types: SEARCH, READ, INTEGRATE (deduplicate, merge, count, consistency checks only; never conclusions), VERIFY_CLAIM, SPIKE, SYNTHESIS. Structural rules from P19 App A.1, enforced by `plan_check(p)` on every plan update:

1. The graph is a DAG; nodes at the same depth do not depend on each other.
2. Depth is bounded (`d(v) <= 3`, TBC).
3. Exactly one SYNTHESIS node, at the last stage; no other node may produce conclusions.
4. Every node serves the question and names the unknown or rubric item it addresses.
5. Relative time references are converted to explicit ranges.
6. Executed nodes are never removed or recomputed: `χ(v) = 1` is monotone (P19 §2.2.1).

A plan that fails `plan_check` is rejected as OUTPUT_INVALID and the planner is asked again (max 2 attempts, then ESCALATE).

### C09.3 Ready frontier and execution loop (P19 Alg. 2)

```
research(task):
  p   = INIT_PLAN(question, unknowns, scope);  e = {};  ρp = G_p(question, unknowns)   # 4-6 persistent items
  ρe  = {};  t = 0
  while t <= T_max (15, TBC) and budget not exhausted:
     F = { v in V : χ(v) = 0 and every dep satisfied }                                  # ready frontier, Eq. 3
       # satisfied = accepted claim-ledger evidence or a consistent controller-replayed spike, or WAIVED with a waiver;
       # an agent-set SUCCEEDED alone never counts; FAILED blocks dependants (SR-09, draft.3 reviewer CX-7)
     a = PLANNER(p, e, ρp, ρe) restricted to F; prefer minimal depth and highest information gain
     if a is empty or a is the SYNTHESIS action: break                                   # adaptive stopping
     for r in 1..R_reflect (2, TBC):                                                     # reflection gate C09.4
        verdict = REFLECT(a, ρp, ρe, e);  record reflection
        if verdict == ACCEPT: break
        if verdict == REJECT: drop rejected actions from a
        else: a = REVISE(a, critique)
     Δe = EXECUTE_PARALLEL(a)        # SEARCH/READ via inner search agent (C09.6); SPIKE via C09.9; VERIFY_CLAIM via C09.5
     mark executed nodes χ = 1; failed nodes status FAILED (kept in the graph)
     e  = e ∪ Δe;  ledger.add_claims(Δe)                                                 # C09.5
     ρe = G_e(question, unknowns, e)                                                     # 2-4 ephemeral items, C09.7
     triggers = detect_triggers(p, e, ρe, ledger, requirement_versions)                  # C09.8
     if triggers: p = Π(p, e, ρe, triggers)  (ADD | PRUNE | REWIRE | MODIFY; executed nodes preserved); record replan
     t += 1
  outcome = decide_outcome(...)                                                           # C09.10
  if outcome == SUFFICIENT: y = WRITER(question, e, ρp)    # writer sees persistent rubric only (P19 Eq. 8)
```

Fan-out: actions on independent frontier nodes run concurrently, capped by the research task's budget and a concurrency limit (default 3, TBC). Every iteration writes the plan as a new `research-plan` version through `research_plan.update`, so the loop is replayable from the event log.

### C09.4 Reflective review gate

Before any tool is invoked, each candidate action is checked by a reflection step that sees the plan, the active rubric and the evidence so far. It returns ACCEPT, REVISE (with a critique) or REJECT. Deterministic pre-checks run first and short-circuit: a query outside the scope's source classes or time window is REJECT; a duplicate of an executed node is REJECT; an action that targets no unknown or rubric item is REVISE. Bounded rounds (default 2) stop the gate from looping; after the bound, remaining REVISE actions are dropped and logged (P19 §2.2.1 "reflection gate").

### C09.5 Claim ledger and independent claim checker (FR-RS-05)

Every factual statement that the writer may use becomes a claim `CLM-n {statement, subtask_ids, materiality DECISIVE | SUPPORTING | CONTEXT, supporting[], contradicting[], status, checked_by, resolution}`. A passage is `{source_id, locator (section, equation, table, page, line range or URL fragment), quote (<= 1,200 chars), quote_digest, retrieved_at}`. The researcher proposes claims with status PROPOSED; only the claim checker, a separate session with the `semantic_judge` profile and no write access to the ledger except verdicts, assigns the other statuses:

```
check(claim):
  for each passage: fetch the stored source snapshot by source_id; quote must appear at locator
                    (exact match after whitespace normalisation) else passage INVALID
  numeric claims: recompute from the quoted numbers when possible (NUMERIC_RECOMPUTE)
  entailment: calibrated judge (C13.9) decides SUPPORTS | CONTRADICTS | NEUTRAL per valid passage
  status = SUPPORTED     if >= 1 valid supporting passage and no valid contradicting passage
           CONTESTED     if valid passages on both sides
           CONTRADICTED  if only contradicting passages
           UNSUPPORTED   if no valid passage
           SOURCE_UNAVAILABLE if the source could not be fetched or snapshotted
```

Rules: a DECISIVE claim must have at least two independent sources (different publishers) or one PRIMARY source (paper, official docs, standard, source code) to be SUPPORTED; CONTESTED and CONTRADICTED claims must carry a resolution text before synthesis and raise the CONFLICTING_EVIDENCE trigger; the writer may only cite SUPPORTED claims as facts and must label CONTESTED ones. Sources are snapshotted to the artifact store by digest so later checks are reproducible; tier and data-class rules apply to the snapshot.

### C09.6 Recursive two-level search (P19 §2.2.2)

SEARCH and READ nodes are executed by an inner search agent `A(1)` with its own small loop (formulate up to 3 sub-queries per round, take up to 3 results per query, read, extract passages) for at most 10 rounds (TBC). The inner agent calls retrieval tools directly and cannot spawn a further agent, so recursion is exactly two levels by construction (`search_level` field is 0 or 1; the policy engine denies agent spawning from level 1). The inner agent gets the search-level rubric (3 to 5 persistent items: relevance, specificity, source reliability, coverage-gap awareness, conflict detection; 2 to 3 ephemeral items per tool response: missing, insufficient depth, lead to follow; P19 App A.2) and returns evidence lists and summaries only. A stalled inner search returns FAILED for its node and cannot derail the outer plan; the outer planner re-dispatches or replans (trigger TASK_FAILED_OR_OFF_TOPIC).

### C09.7 Persistent and ephemeral rubrics (P19 §2.2.3, Eq. 5 to 7, Alg. 3, App A.2)

Rubric item `{id, kind PERSISTENT | EPHEMERAL, name, description, guidance, gap_type}`; `guidance` is an actionable instruction, never a number.

* Persistent rubric `ρp` (orchestration level, 4 to 6 items) is generated once from the question and unknowns and is then frozen. Default dimensions: coverage of every unknown, consistency between sources, balanced depth, support for each conclusion (including uncertainty for predictions), and satisfaction of explicit constraints of the decision context.
* Ephemeral rubric `ρe` (2 to 4 items) is regenerated after every cycle from the accumulated evidence. Each item names a gap type (COVERAGE_GAP, DEPTH_IMBALANCE, CONFLICT_TO_RESOLVE) in that priority order, the affected unknowns and a suggested action; or a single item with gap type NONE meaning "no further retrieval needed".
* Planner and search agents see `(ρp, ρe)`; the writer sees only `ρp`, so moving gap guidance does not become a moving constraint on the report (P19 Eq. 8).
* `ρe = {NONE}` is the adaptive stop signal used by C09.10.

These rubrics guide research; they are not verification rubrics and never count as verification evidence (C13.7 covers verification rubrics).

### C09.8 Replanning triggers (P19 App A.1)

The plan is kept stable by default. `detect_triggers` returns only these six, each from a deterministic signal where possible:

| Trigger | Signal |
|---|---|
| TASK_FAILED_OR_OFF_TOPIC | node status FAILED, or reflection marks its evidence off-topic |
| SECTION_UNCOVERED | an unknown or persistent rubric item has no executed node addressing it |
| INSUFFICIENT_DEPTH | ephemeral item with gap type DEPTH_IMBALANCE |
| CONFLICTING_EVIDENCE | a CONTESTED or CONTRADICTED claim without a resolution |
| NEW_HIGH_VALUE_GAP | ephemeral COVERAGE_GAP item not mapped to any existing node |
| REQUIREMENT_CHANGED | a requirement or constraint version referenced by the task changed (C03.4 invalidation) |

Π may ADD nodes, PRUNE unexecuted nodes, REWIRE dependencies or MODIFY unexecuted nodes; it never touches executed nodes. Each replan records the trigger, the operations and the rationale. More than 5 replans without new SUPPORTED claims (TBC) ends the loop with INCONCLUSIVE.

### C09.9 Spikes (FR-RS-06)

A SPIKE node runs a comparative experiment in a scratch workspace inside the research sandbox profile (network limited to package registries on the allowlist). The `spike-report` records hypothesis, options compared, setup, environment digest, exact commands, seeds, metrics per option with run counts and 95% intervals where runs > 1, artifact digests, conclusion and limitations. A spike result enters the claim ledger with method SPIKE_RESULT. Spike code is never merged; adopting an option goes through an ADR and normal implementation tasks.

### C09.10 Stopping outcomes (FR-RS-07)

```
decide_outcome():
  if a source needed for a DECISIVE claim cannot be accessed:              SOURCE_UNAVAILABLE
  elif level == 3 or a DECISIVE claim stays CONTESTED after resolution attempts
       or the decision is safety-relevant:                                  EXPERT_REVIEW_REQUIRED
  elif ρe == {NONE} and every unknown has >= 1 SUPPORTED DECISIVE claim:   SUFFICIENT
  elif budget or T_max exhausted:                                           BUDGET_EXHAUSTED
  else:                                                                     INCONCLUSIVE
```

Only SUFFICIENT lets the result feed an ADR without further action. INCONCLUSIVE and BUDGET_EXHAUSTED feed the ADR as "unresolved limitations" and need the decision owner to accept the risk; SOURCE_UNAVAILABLE creates an ASK approval to provide the source; EXPERT_REVIEW_REQUIRED creates a REVIEW approval for a named expert. Until phase 5 every level 3 request ends in EXPERT_REVIEW_REQUIRED (no automated paper reproduction before phase 5).

### C09.11 ADR synthesis

The writer turns a SUFFICIENT (or owner-accepted) result into an `adr.draft` proposal: at least two options, pros and cons per option, each pro or con citing claim IDs, the choice, evidence refs (versioned) and unresolved limitations. The schema requires `evidence_refs` and `unresolved_limitations` (empty list allowed only with outcome SUFFICIENT). The ADR then goes to C10 for check compilation.

### C09.12 Level 3: paper-to-code (ReproAgent; P20 §3.1 to §3.4, App E Alg. 1 and 2)

Phase 5 only. Four stages, each a separate task with its own records.

**Prepare.** Chunk the paper by section (paragraph fallback). Extract implementation units `u = {unit_id, type, statement, paper_evidence, source (locators), verification_targets, implementation_surfaces, code_obligations, owner_packages, file_contracts, status}` from code-relevant snippets only (algorithm steps, losses, optimiser and training settings, data rules, metrics, artifacts). Deduplicate. Survey the reference repositories cited by the paper; collect content evidence `e = {repo, path, region, units, role LOCAL_REUSE | INTERFACE_ADAPTATION | STRUCTURE, basis {signal SYMBOL_MATCH | PATH_OR_CONFIG_CUE | STRUCTURED_JUDGMENT, ...}}` and structure evidence (file trees, entry points, configs, dependency files). Licence of each reference repository is checked before any LOCAL_REUSE.

**Plan.** Group units into work packages `{id, goal, owned units, depends_on, public interface, artifacts, evidence_ids}`; check ownership (every active unit owned). Freeze the global contract `G = (U, W, E, A, V)` as a `paper-contract` with `frozen: true`: active units, package ownership and evidence bindings cannot change after freezing; later stages may add helper files only. Project G into `file-contract` records `{path, owner_package, units, imports, exports, evidence_ids, artifacts, review_checks, depends_on_files}`; every unit's expected surfaces must be covered by at least one file contract. Numeric tolerances for each METRIC target carry a source: PAPER, AUTHOR_CODE, STATISTICAL or EXPERT_APPROVED; tolerances not stated by the paper need an expert approval before the contract freezes.

**Generate.** Files are generated in topological order of `depends_on_files`, each conditioned only on its file contract, its owner package's evidence and the generated dependency files (no sibling-package reference code as global context). Each file returns an `implementation-provenance` record mapping regions to unit and evidence IDs and listing inferred choices.

**Validate and repair.**

```
for t in 1..T (repair budget, default 3, TBC):
   s = RequirementReview(C, U, G)      # repro-validation-report REQUIREMENT_REVIEW: verdict per unit in
                                       # {PASS, MISSING, WRONG_SURFACE, INCONSISTENT_WITH_SOURCE}
   r = RuntimeValidation(C)            # repro-validation-report RUNTIME_VALIDATION: INSTALL, IMPORT, ENTRY_POINTS, SMOKE, BENCHMARK
   check preservation invariant for every active unit: own(u) ≠ ∅, proj(u) ≠ ∅, prov(u) ≠ ∅, verdict(u) ∈ Y
   if s.passed and r.passed and no invariant violation: break
   τ = repair-ticket {failed_units, target_files, evidence_ids, required_edits, protected_units = units already PASS,
                      protected_files, scope FILE_LOCAL | INTERFACE_LEVEL, budget_remaining, feedback_tier}
   apply repair to target files only; files whose contracts are unchanged skip re-validation
unresolved verdicts stay in the final report (never silently absorbed)
```

The requirement review runs in the verification controller with the `semantic_judge` profile (independent of the generator). A repair that changes a protected unit's region is rejected by the controller and counted as a failed attempt.

**Replay.** The final result goes through the scientific replay profile (C13.11) before any "reproduced" claim; until then the paper contract's outcome is EXPERT_REVIEW_REQUIRED.

### C09.13 Error handling

Tool failures inside the inner agent are retried once with backoff and then fail the node; quota or budget exhaustion ends with BUDGET_EXHAUSTED and keeps all evidence; a plan that fails `plan_check` twice escalates; a source returning different content than its snapshot digest marks dependent claims SOURCE_UNAVAILABLE for re-check.

---

### C09.14 Research execution controls (draft.3: G03, G14, G15, G16; P19 Alg. 2 and 3)

* **Experiments (G03).** A RESEARCH task whose plan has SPIKE or REPRODUCTION nodes runs in the `research_experiment` profile. The profile has a scratch workspace (rw, never merged), a read-only product snapshot, datasets by digest from the approved registry, dependencies only through `experiment_dependency.add` (C19.5 admission, scope SCRATCH) and a separate experiment budget reserved at T03. A spike report is CLAIMED until the controller replays it. It becomes evidence only when the replay is REPLAYED_CONSISTENT (SR-16).
* **Reflection before execution and dependency success (G14).** Only actions with an ACCEPTED or REVISED_ACCEPTED reflection outcome are executed, and every execution is recorded (`executions`). The ready frontier contains a node only when every dependency SUCCEEDED with accepted evidence or was WAIVED. A FAILED node blocks its dependants until a replan prunes them or a waiver is recorded (SR-09). The draft.2 rule that "executed" unlocks dependants is removed.
* **Source quality and final synthesis audit (G15).** Each source records identity, quality class, version, origin experiment and freshness. A DECISIVE claim is SUPPORTED only with two independent origins, or one fresh primary source, plus matching applicability and non-NONE experimental strength (SR-12). Claim status comes from the CLAIM_CHECK verification job's passage verdicts, not from the research agent. The final report is audited: every material statement is extracted and matched to a SUPPORTED claim, and an overstated or unsupported material statement fails the audit (SR-13).
* **Stopping vs P05 (G16).** The outcome is derived (agents may write only IN_PROGRESS). P05 needs every required plan RESOLVED:

| Derived outcome | Resolves P05 when |
|---|---|
| SUFFICIENT | the final synthesis audit PASSes |
| EXPERT_REVIEW_REQUIRED (level 3, or the phase-1 expert route) | a GRANTED REVIEW approval binds the plan digest |
| INCONCLUSIVE, BUDGET_EXHAUSTED | a GRANTED RISK_ACCEPTANCE approval binds the plan digest and lists the unresolved limitations; the ADR records them |
| SOURCE_UNAVAILABLE | never; the owner changes scope (P06) or supplies the source |

A plan edited after the approval changes its digest, so the approval no longer binds and P05 refuses again.

### C09.15 Source eligibility, discovery and content-level verification (draft.4, audits H03, H06, H16; P19 DuMate)

Eligibility before counting (H03, SR-12): a supporting passage counts for a DECISIVE claim only if its source has a controller-derived quality other than UNVERIFIED; independence is counted over origin experiments as attributed by the independent claim check when it gives one, so two reports of the same study count once. Tests AU7-H03n, AU7-H03n2, AU7-H03p.

Synthesis audit completeness (H06, SR-13): the CLAIM_CHECK job submits `report_digest`, the digest of the exact report version it extracted from; the controller computes the current report-version digest and the audit FAILS on a mismatch. A report with a recommendation or cited claims must yield material statements; its recommendation must be extracted as a RECOMMENDATION statement; at least one material FACT or RECOMMENDATION must match a SUPPORTED claim; HYPOTHESIS and UNCERTAINTY statements must be labelled in the report; every cited claim must be matched. Tests AU7-H06n, n2, n3, AU7-H06p and the main scenario.

Discovery and content verification (H16), SPECIFIED for phase 5: citation traversal (forward and backward) and query reformulation recorded as research-plan replans; version tracking of papers, library releases and documentation with SUPERSEDED marking; passage, equation and table extraction with locators; an applicability check (environment, scale, versions) per claim; active contradiction search before SUFFICIENT for DECISIVE claims; classification of unknown publishers as UNVERIFIED until a human adds them to the catalog (unknown is never trusted); comparable experiments for competing options (C09.9 spikes); the same pipeline for standards, source repositories and official technical documentation, not only papers.

Review round 7 (RV7-H03, RV7-H06): eligibility now applies to every claim whatever materiality the agent chose; a claim whose only support is ineligible is UNSUPPORTED. Eligible quality is an allow-list (PRIMARY_*, SECONDARY). Independence is counted over the publisher (identity publisher, else authors or organisation) when one is recorded, so two origins from one publisher count once. In SR-13 every material RECOMMENDATION statement must be SUPPORTED and matched to a SUPPORTED claim the ledger marks DECISIVE, and the version binding is required whenever the report version is known. P05 (`research_resolved`) reads the LATEST research report, which must itself be audited PASS against its current version: a report submitted after the audit blocks resolution until it is audited.

Review round 8 (RV8-H03, RV8-H06-a): passages are independent only if both their origin experiments and their publishers differ (normalised for case and whitespace); the count is the smaller of the two, so one experiment reported by two publishers counts once and two experiments from one publisher count once. SR-13 also requires an extracted RECOMMENDATION statement whose text is the report's actual recommendation.

Review round 9 (RV9-H03, RV9-H06-a): passages are grouped by any shared identity key (the controller's catalog organisation from `derive_source`, the fetched host, the declared publisher or organisation, the origin experiment); the number of independent origins is the number of groups. The synthesis audit also records a digest of the claim-ledger content it relied on (id, statement and materiality of every cited or matched claim); P05 refuses if any of those claims was rewritten after the audit.

### C09.16 Per-subtask experiment binding (draft.4, audit H07; SR-09, SR-16)

A `spike_report.submit` names `subtask_id`, which must be a SPIKE subtask of the task's committed plan with no other live spike report. At submission the controller records two digests: the experiment record (subtask, hypothesis, options, setup, environment digest, commands, seeds), which only guards the stored record, and the SUBTASK DEFINITION in the committed plan (question, type, unknowns addressed). SR-09 accepts a SPIKE node only through a REPLAYED_CONSISTENT report for that node whose subtask definition is unchanged in the plan being committed; a plan that redefines a replayed subtask loses that acceptance (review round 7, RV7-H07-a), and `replay_spike` fails if the committed plan changed the subtask. The draft.3 kernel passed a single boolean (any spike replayed) and accepted every SPIKE node. Tests AU7-H07n, n2, p, k, kp, k2.

Review round 8 (RV8-H07): SR-09 refuses duplicate subtask ids, and a WAIVED subtask needs a GRANTED RISK_ACCEPTANCE or REVIEW approval named in its waiver; the agent's own statement of who waived it is not enough.

Review round 9 (RV9-H07-b): immutability is judged on the controller's own record of subtasks that ran, not on the status the agent writes, so resetting a status to PENDING does not make a subtask editable or removable. A waiver's approval must name the research plan as its subject; the research-plan schema carries `waiver.approval`.

### C09.17 Question-bound research evidence (draft.5, final audit J05; FR-RS-17)

A claim counts for a subtask only if it answers that subtask's question. Each subtask has a specification digest over question, type and addresses (not depends_on: a changed dependency does not by itself invalidate an answer; review round 11, RV11-J05-d). Answers also name the unknown they resolve (unknown_ids from the checker, or the subtask's single addressed unknown). The independent claim checker returns, besides the support verdict, a relevance verdict per subtask (ANSWERS or DOES_NOT_ANSWER) bound to the subtask digest; the controller stores answers only from those verdicts and drops any agent-supplied link. A SUPPORTED claim counts towards an unknown only through a SUCCEEDED subtask that it answers under the current digest; a changed question invalidates the binding. Tests FA-J05-a, b, c, d and FA-J05-p. Residual: relevance is judged by a model-backed checker whose own accuracy is a calibration question (C13.9); for SPIKE subtasks relevance relies on one experiment per subtask and the plan binding (C09.16).

## LLD-C10 Architecture and contracts (phase 2; ARC compiler)

C10 turns approved requirements into a testable architecture before implementation tasks are planned. It follows ARC (P15 §4, Alg. 1 to 3) and generalises its UI/API/DB interface types into domain profiles so non-web products get the same treatment. Output is a `design-compilation` record, one `interface-contract` record per interface, test obligations registered with the verifier, ADR check rules, and an independent `design-coverage-report`.

### C10.1 Requirement graph and decomposition (P15 §4.1, Alg. 1)

Nodes are approved requirement versions plus derived sub-requirements; edges are `derives` (parent to child) and `depends_on`. Each node carries its acceptance criteria, the scenarios (Given-When-Then) and its source locators. A requirement too large to map to at most 7 interfaces (TBC) is decomposed by a DESIGN task into children through `requirement.derive` proposals (draft.3, G01: `requirement.draft` stays ELICITATION and DISCOVERY only). Each child criterion lists `parent_criteria`. SR-14 computes `adds_behaviour`: it is true if any child criterion has no parent criterion within the APPROVED parent version. A child that SR-14 finds adds no behaviour is not approved on that basis alone (draft.3 reviewer CX-1: a child can cite a parent criterion while adding behaviour). The kernel holds it in DRAFT and the verification controller creates a REQUIREMENT_REVIEW job (SEMANTIC_JUDGE, rubric family derivation_scope). If the judge is CALIBRATED for that family its PASS fires Q06 (`parent_approved_current`, `derivation_within_parent_scope`); before phase 4 or with no current calibration the result is HUMAN_REVIEW and only a QA or owner decision settles it. Any other result sets `adds_behaviour` and routes the child to Q01 and SPEC approval. A child that adds behaviour goes through Q01 and a SPEC approval like any requirement. Derived children are approved criteria, so the coverage check (SR-01) requires interfaces and test obligations for them.

### C10.2 Multimodal source extraction

Sources per node: requirement text, attached images (mock-ups, diagrams), tables, PDFs, existing API specs (OpenAPI, AsyncAPI, protobuf, IDL), and existing code (brownfield, via the C08 index). Images and diagrams are described by a vision-capable model routed through C05 (model profile must declare `IMAGES`); every extracted element keeps a source locator `{source_id, kind REGION | PAGE | TABLE | CELL, value}` and a confidence. Extractions below 0.7 confidence (TBC) go to `low_confidence_extractions` and must be confirmed by the design owner before the compilation is marked COMPLETE (P15 §4.2.1 uses image captioning; confirmation is the ASMH control for its error rate).

### C10.3 Compilation driver (P15 Alg. 1)

```
compile(G_r, profile):
  S = {interfaces: {}, tests: {}, order: []}
  for root in roots(G_r): visit(root)
  visit(r):
    if state[r] == DONE: return
    if state[r] == WORKING: error CYCLE(r)              # a requirement cycle is a spec defect -> consultation
    state[r] = WORKING
    I_r, T_r = synthesize(r, profile)                    # C10.4, top-down
    S.interfaces += I_r ; S.tests += T_r
    for c in children(r): visit(c)
    state[r] = DONE
    S.order.append(r)                                    # post-order: children before parents (bottom-up build)
  return S
```

Node `design_state` UNPROCESSED, WORKING and DESIGNED is stored in the compilation record so a stopped compile resumes. Draft.3 (G11) separates it from `implementation_state` (NOT_STARTED, IN_PROGRESS, IMPLEMENTED, VERIFIED, INTEGRATED). That field is derived (SR-08) from VALIDATED implements links and CURRENT obligation evidence, and agents may set only NOT_STARTED. P15 Alg. 1's DONE means verified against T_r, integrated and with provenance recorded. In ASMH that is `implementation_state = INTEGRATED`, never the end of design. See C10.13.

### C10.4 Interface synthesis and reuse (P15 Alg. 2, §4.2.1)

```
synthesize(r, profile):
  ancestors_I = ∪ interfaces of ancestors(r) ∪ existing interfaces in the C08 interface index (brownfield)
  adapted = {}
  for i in ancestors_I:
     i' = ADAPT(i, r)                       # reuse as is, extend (new field, new event), or null
     if i' is not null: adapted += i' with reuse {decision REUSED | ADAPTED, from: i.id}
  I_r = GEN_INTERFACES(r, adapted, profile.interface_kinds)   # only for parts of r not covered by adapted
  T_r = GEN_TEST_OBLIGATIONS(r.scenarios, ancestor tests as fixtures, I_r)                # C10.6
  return I_r, T_r
```

Interface kinds come from the domain profile (C10.9). The base kinds and their shapes follow P15 §4.2.1:

* UI_VIEW `(E_out, E_in)`: events produced by user actions and consumed from APIs, plus layout locators.
* API_OPERATION `(e_in, operation, e_out)`: incoming event, data operation as a function header with typed parameters, outgoing event.
* DATA_ENTITY `{name, attributes[{name, type, constraints}]}`.

Each interface has `{id, kind, name, location (module or path), signature, events_in, events_out, reuse, status PROPOSED | STABLE | IMPLEMENTED | VERIFIED, criteria[]}`. Reuse is preferred: GEN_INTERFACES must justify every NEW interface whose name or signature is within edit distance 2 of an existing one (duplicate guard).

### C10.5 Event and data-flow contracts

An event is `e = (name, payload)` with a JSON Schema payload (P15 §4.2.1). A data flow exists when one interface produces an event and another consumes the same event name; the payload schemas must be identical or the consumer's must be a compatible subset (checked by JSON Schema inclusion on required fields and types). Draft.3 (reviewer round): `schema_compat(old, new, direction)` decides compatibility for interface-contract updates. For a schema the interface accepts (INPUT) a change is BREAKING if it accepts less; for one it returns (OUTPUT) if it guarantees less. It covers types, required, enums, numeric ranges, string lengths, nested objects, arrays and additionalProperties, and returns UNKNOWN for keywords it cannot decide ($ref, oneOf, pattern and similar), which then need a REVIEW approval. Duplicate interfaces are detected on `normalise_signature` (key order, whitespace and type aliases removed). The compiler records `events[]`, `data_flows[{event, producer, consumer}]` and `call_edges[{caller, callee}]` derived from flows (API consuming a UI event is called by the UI; API writing an entity calls the DB layer). Contracts become `interface-contract` records; changing a STABLE contract needs a new version and triggers C03.4 invalidation for implementing tasks.

### C10.6 Test obligations (P15 §4.2.2)

For each scenario step: Given becomes fixtures (reusing ancestor tests), When becomes the triggering event or call, Then becomes assertions. Test level by interaction, generalised by profile:

| Interaction | Level |
|---|---|
| UI ↔ API (or any user-facing surface ↔ its service) | END_TO_END |
| API ↔ API, API ↔ DATA_ENTITY, service ↔ message broker | INTEGRATION |
| single interface or data operation | UNIT |
| public contract of an interface with external consumers | CONTRACT |
| invariants over inputs (parsers, numeric routines, state machines) | PROPERTY |
| numeric output against reference values with tolerance | NUMERICAL |
| protocol message sequences against the standard | PROTOCOL_CONFORMANCE |
| hardware-dependent behaviour | HIL_SIMULATION |

Each obligation `{id, level, interfaces[], criterion, tier 1 | 2, fixtures, trigger, assertions_summary}`. Tier 2 obligations (acceptance) are written into the protected suite by the test-authoring session in the verification controller (C13.3), not by builders; tier 1 obligations are given to builders as tests to write.

### C10.7 Dependency order and task planning (P15 §4.3, Alg. 3)

Implementation order is the post-order of C10.3 refined by the profile's `layer_order` (web default: DATA_ENTITY, then API_OPERATION, then UI_VIEW). The planner creates one IMPLEMENTATION task per node (or per interface group for large nodes), with `depends_on` edges following `call_edges` so a caller's task starts only after its callees are IMPLEMENTED. Each task's context bundle carries its target interfaces `I_r`, the realised child interfaces `D_r` and its tier 1 test obligations; its acceptance is the node's tests. The bounded TDD loop of P15 Alg. 3 is the builder's normal run with the task's retry budget.

### C10.8 ADR check compilation

ADR rules compile to checks registered with the verifier and linked to the ADR: layering and dependency rules (import-linter, ArchUnit-style, or dependency-cruiser), API contract tests (Schemathesis against the OpenAPI from the compilation), migration tests, and fitness functions (performance budgets, bundle size). Each check is level 1 or level 2 and contributes to the ARCHITECTURE gate.

### C10.9 Domain profiles (non-web)

A `profile-definition` record (kind DOMAIN) declares `interface_kinds`, `layer_order`, `test_levels`, `verification_methods` per interface kind, `extra_checks` and `gate_additions`. `removes_core_control` is always false (schema const): a profile may add checks, never remove a core gate or control.

| Domain | Interface kinds | Layer order | Extra verification |
|---|---|---|---|
| WEB_SAAS (default) | UI_VIEW, API_OPERATION, DATA_ENTITY, JOB | DATA, API, UI | browser E2E, accessibility scan |
| BACKEND_SERVICE | API_OPERATION, EVENT_MESSAGE, DATA_ENTITY, JOB, CONFIG_SCHEMA | DATA, EVENT, API | contract tests, load test against NFR |
| CLI_OR_LIBRARY | CLI_COMMAND, LIBRARY_API, CONFIG_SCHEMA | LIBRARY, CLI | API compatibility check (semver diff), golden output tests |
| DATA_PIPELINE | DATA_PIPELINE_STAGE, DATA_ENTITY, JOB | DATA, STAGE, JOB | schema evolution checks, row-count reconciliation, data-quality assertions |
| EMBEDDED_REALTIME | HARDWARE_INTERFACE, STATE_MACHINE, NUMERIC_ROUTINE, CONFIG_SCHEMA | HW, STATE, ROUTINE | MISRA-style static rules, WCET or timing budget checks, HIL or simulator tests |
| TELECOM_PROTOCOL | PROTOCOL_MESSAGE, STATE_MACHINE, CONFIG_SCHEMA | MESSAGE, STATE | conformance against the standard's message sequences, fuzzing of decoders |
| SCIENTIFIC_COMPUTING / ML_SYSTEM | NUMERIC_ROUTINE, DATA_PIPELINE_STAGE, CLI_COMMAND | DATA, ROUTINE, CLI | numerical tolerance tests, seeded reproducibility, replay profile C13.11 |

Mobile apps use the web pattern with UI_VIEW on device emulators. A project without a matching profile uses GENERIC (all kinds allowed, no layer order beyond call edges).

### C10.10 Independent coverage check (FR-AC-05)

The compilation is produced by a planner-role session; coverage is checked by a deterministic checker in the verification controller (identity `asmh-verification-controller`), never by the compiler itself:

```
coverage(compilation, approved requirement versions):
  criteria_without_interface      = approved criteria not referenced by any interface.criteria
  criteria_without_test_obligation= approved criteria with no tier 2 test obligation
  interfaces_without_criterion    = interfaces not traced to any criterion (scope creep)
  interfaces_without_test         = interfaces with no obligation at any level
  dangling_events                 = events with NO_PRODUCER, NO_CONSUMER or PAYLOAD_MISMATCH
  order_violations                = call_edges where caller precedes callee in implementation_order
  unresolved_low_confidence       = low-confidence extractions not confirmed
  verdict = COMPLETE iff all lists are empty, else INCOMPLETE
```

External-facing events with no internal consumer are allowed when the interface is marked `external_consumer: true`. An INCOMPLETE report blocks the ARCHITECTURE gate and creates DESIGN repair work; the report is signed by the controller and referenced from GATE_ITEM evidence for the ARCHITECTURE gate.

### C10.11 Error handling

Cycle in the requirement graph: consultation to the owner, compile paused. Unparseable attachment: recorded in low-confidence extractions with confidence 0. Contract change after implementation started: new contract version, invalidation of implementing tasks through C03.4, and regression scope from C08.3.

---

### C10.12 Architecture comparison (G11, audit 4.4)

When an ADR chooses between complete architectures, the design controller compares them before implementation in an `architecture-comparison` record. Each alternative has its own compilation and is scored on eight dimensions, each with evidence and a method:

| Dimension | Evidence |
|---|---|
| requirement satisfaction | SR-01 recomputed for that alternative's compilation (fraction of approved criteria covered) |
| performance | spike or feasibility model |
| security | threat model |
| maintainability | dependency and coupling analysis |
| deployment complexity | deployment prototype |
| resource efficiency | profiling |
| cost | infrastructure and development estimate |
| migration compatibility | existing-system behaviour analysis |

Only alternatives covering every approved criterion are eligible. The selection is derived from the weighted score (SR-25) and ties go to a human. The simulation compares two storage architectures. The embedded one scores higher on cost but leaves the settle-up criterion without an interface, so the other is selected.

### C10.13 Design state, implementation state and ancestor adaptation (G01, G11; P15 Alg. 1 to 3)

* Alg. 1: the driver sets `design_state` (C10.3). `implementation_state` follows evidence: IMPLEMENTED needs a VALIDATED implements link with structural PASS, and VERIFIED adds CURRENT PASS evidence for every obligation of the interface (SR-08). INTEGRATED follows the merge intent CONFIRMED and the integration obligations PASS.
* Alg. 2 (adapt ancestor interfaces): when a child's realised interface changes a parent interface's signature, the compiler emits an `interface_contract.update` for the ancestor with `breaking_change_policy`. NEW_VERSION creates a new interface version, and the old one's dependants get T20; FORBIDDEN rejects the change. Every `interface_contract.update` is checked by `schema_compat` (C10.5): a BREAKING change needs NEW_VERSION, an UNKNOWN result needs a REVIEW approval. A `design_compilation.submit` whose interface has the same normalised signature as an existing one is rejected as a duplicate. Searching a library of ancestor interfaces from earlier projects and adapting the closest one is DEFERRED to phase 5 (no library exists before then); the simulation does not execute it.
* `implementation_state` is computed by the kernel (`derive_implementation_state`), never submitted: NOT_STARTED or IN_PROGRESS until a VALIDATED implements link to the current interface version exists, IMPLEMENTED with that link, VERIFIED with current signed PASS evidence for every obligation, INTEGRATED after a confirmed merge or deployment. A new interface version resets it, so the second increment shows IF-SETTLE going IMPLEMENTED (stale evidence) then NOT_STARTED at 1.1 then INTEGRATED.
* Alg. 3 (implementation with test feedback): `realised_dependencies` (D_r) are recorded from the call edges actually used (E_call). `attempt_budget` bounds repair loops, and on exhaustion the last version that passed most obligations is retained with its provenance, never discarded silently.

### C10.14 Executable test obligations and interface semantics (G12)

Every test obligation carries a TEST_CONTRACT: preconditions, fixtures, inputs, trigger, sequence, expected outputs, state changes, events, errors, assertions (operator, expected value, and a tolerance for WITHIN_TOLERANCE), timing, polarity and cleanup. SR-01 counts an obligation without assertions in `obligations_without_executable_contract`, which blocks COMPLETE. Every interface carries semantics: operation, preconditions, postconditions, errors, state effects, idempotency, version and breaking-change policy. Its signature must have the keys required for its kind (`semantic-rules.yaml` `signature_keys`, SR-08); for example an API_OPERATION needs `event_in`, `operation` and `event_out`, and a NUMERIC_ROUTINE needs inputs, outputs, units and tolerance. An unknown data-flow compatibility must have a CONTRACT-level obligation between producer and consumer.

### C10.15 Interface discovery, reuse, adaptation and creation from phase 2 (draft.4, audit H10; P15 ARC Alg. 2)

Moved from phase 5 to phase 2 for the basic case. For every interface in a design compilation the compiler runs discover, reuse, adapt, create against every known interface: earlier compilations of the project and the brownfield repository's interface catalogue (`index_repository(..., interfaces)`, C08). SR-27: same kind and normalised signature under a new id is REUSE and the compilation is refused; the same operation with COMPATIBLE schemas is ADAPT; UNKNOWN or BREAKING is ADAPT_NEEDS_REVIEW (architect REVIEW approval, C10.4); otherwise CREATE. Decisions and compatibility evidence are stored with the compilation. Searching an organisation-wide library across projects stays phase 5. Behavioural test compilation (scenario composition and shared fixtures from behavioural specifications) is SPECIFIED for phase 2 in C10.6. Tests AU7-H10n, AU7-H10p, AU7-H10k, AU7-H10kp.

Review round 7 (RV7-H10): signature values are normalised for case, repeated whitespace and a trailing slash, so `POST  /expenses/` is the same interface as `POST /expenses` and gets REUSE. An ADAPT_NEEDS_REVIEW decision is no longer only recorded: it creates an `interface-contract` record in PENDING_REVIEW with a REVIEW approval request, and P07 (`interface_reviews_resolved`) waits until that approval is GRANTED.

Review round 8 (RV8-H10-b): an interface that keeps its id across compilations gets the same compatibility check as `interface_contract.update`. BREAKING without a new version (policy NEW_VERSION) or under FORBIDDEN is refused; BREAKING with a new version, an added schema, or UNKNOWN opens an interface review that P07 waits on.

Review round 9 (RV9-H10): a renamed path parameter (`/expenses/{id}` and `/expenses/{expenseId}`) is the same route. `interface_contract.update` compares a brownfield (catalogued) interface the same way as one from the current compilation. Once the project is past DESIGN, a re-submitted compilation becomes current only if its relational coverage is COMPLETE (RV9-H04-a).

### C10.16 Relational coverage (draft.4, audit H04; SR-01)

Coverage checks relations, not set membership. For each approved criterion c with realising interfaces R(c), some tier-2 obligation must cover c and target an interface in R(c); obligation, call-edge, order and criterion references must resolve; interface, obligation and order ids must be unique; the implementation order must list every interface. New report lists: `criterion_test_interface_mismatch`, `dangling_references`, `duplicate_ids`, `interfaces_missing_from_order`. The chain continues to evidence through C18 (a VALIDATED `verifies` link needs behavioural PASS). Tests AU7-H04n, n2, p, r, CE-1.

### C10.17 Sound interface compatibility (draft.5, final audit J01; FR-AC-12)

Compatibility is decided by containment over a declared JSON Schema fragment: type (integer within number), enum and const, numeric, string and array bounds, properties, required and additionalProperties; pattern and format only by equality. For an INPUT the old accepted set must be contained in the new; for an OUTPUT the new produced set must be contained in the old. The checker returns COMPATIBLE only with a containment proof, BREAKING only with a witness instance (validated against both schemas by a JSON Schema validator), and UNKNOWN otherwise, which needs a REVIEW approval. REUSE requires two-way containment. The commit stores the old and new digests, verdicts and witnesses. Tests FA-J01-a to e, guarded-path cases and STR-14 (400 generated schema pairs: every COMPATIBLE verdict is checked against generated instances and a deliberately broken checker is caught). Residual: keywords outside the fragment ($ref, oneOf, conditional schemas) give UNKNOWN by design.

One definition of a signature change (review rounds 13 and 14, RV13-J01-b/c, RV14-J01-a to d): `semantic.signature_change_verdicts` compares EVERY signature key, not a fixed list of parts, and is used both by interface updates and redefinitions (`interface_change`) and by reuse (ADAPT). For kinds whose schemas only the interface itself reads or returns (API_OPERATION, HTTP_ENDPOINT, LIBRARY_API, CLI_COMMAND, CONFIG_SCHEMA, NUMERIC_ROUTINE, DATA_PIPELINE_STAGE, JOB), input keys (payload_schema, parameters, inputs, arguments, schema, request) are compared in the INPUT direction and output keys (returns, outputs, response, result) in the OUTPUT direction; for every other kind (EVENT_MESSAGE, PROTOCOL_MESSAGE, DATA_ENTITY, unknown kinds) and any other schema-valued key (data-entity attributes, protocol fields, registers) needs equivalence both ways; event_schemas need equal event sets with equivalent schemas. A key added or removed, or a changed non-schema value, is UNKNOWN and goes to review. Non-schema values are compared exactly (review rounds 15 and 17, RV15-J01-a to f, RV17-J01-a/b): names, case, list order, route suffixes and every character of nested strings are kept; only the surrounding whitespace of a top-level identifier and the case of an HTTP method are ignored. A brownfield re-index uses the same comparison: a known interface id is replaced only when the change is compatible under the version rule, otherwise the new definition waits as a PENDING_REVIEW interface contract (RV17-J01-c). The lossy form `normalise_signature` (names dropped, case-folded, lists sorted, `:word` route segments generalised) is used only by the duplicate guard, never for change or reuse decisions. REUSE needs the same key set with every value equivalent. A kind change is never a compatible update. In `compat.contains`, the identical-schema shortcut compares the schemas before annotations are stripped and never applies when a reference or anchor keyword ($ref, $dynamicRef, $anchor, $id, $defs and the like) appears anywhere (review round 16, RV16-J01-a to d). **Round 21 (RV21-J01-a to d), total comparison:** before round 21 only the signature, the kind and the version were compared, and every other part of the interface counted as unchanged. Now `semantic.interface_part_verdicts` gives every part of the interface record exactly one rule (`IFACE_PART_RULES`, `SEMANTICS_PART_RULES`): SAME (location, name, semantics.operation, state_effects: any change UNKNOWN), SUBSET (consumes, preconditions: nothing may be added; adding is BREAKING), SUPERSET (produces, postconditions: nothing may be removed; removing is BREAKING), ERRORS (a new error code is BREAKING, a removed or reworded one UNKNOWN), FLAG_TRUE_ONLY (idempotent true to false is BREAKING), VERSIONING (version, breaking_change_policy, read by the version rule) and INTERNAL (controller-owned traceability: realises, requirement_nodes, reuse, status, verification, origin). A part that has no rule is compared for identity and any difference is UNKNOWN (REVIEW). STR-18 checks that every property of the generated interface schema has a rule and that a change to any consumer-visible part is never silently COMPATIBLE. Set comparisons of conditions are textual (whitespace-normalised): a reworded condition is a change.

Review round 18 (RV18-J01-a to e, RV18-J07-a): the checker fails closed on its own oracle. Before any decision both schemas must be valid 2020-12 schemas and every `pattern` must lie in an ASCII fragment on which ECMA-262 (the dialect JSON Schema prescribes) and Python's `re` agree (`compat.safe_pattern`: literals, escaped punctuation, `. ^ $ | ? * +`, groups and `(?:`, bracket classes, `{n,m}`; no class escapes such as `\d`, no look-around, named groups or back-references); otherwise the pair is UNKNOWN. In the finite (enum or const) proof a validator error is never 'not an instance', a pattern is decided only for ASCII-printable values, and a `format` in the containing schema is never proven (some validators assert it).

Review round 19 (RV19-J01-a): every number in either schema (bounds, multipleOf, enum and const values) must lie within ±(2^53 − 1), where double-based validators and exact arithmetic agree; otherwise the pair is UNKNOWN.

**Structural (9 Dec, after review round 20): the declared dialect is the oracle.** The checker's proofs use Python, so its accepted fragment is tested against the dialect JSON Schema prescribes: structural test STR-17 (`asmh_ref/differential_compat.py`, `tools/jsval/check.js` with ajv for JSON Schema 2020-12 and JavaScript RegExp with and without the u flag) generates patterns from a token alphabet that includes the known traps and random schema pairs with large numbers and non-ASCII strings; every accepted pattern must compile and match identically in Python and both JavaScript modes on ASCII subjects, every COMPATIBLE verdict must survive ajv, and every BREAKING witness must be confirmed by ajv. A missing node or ajv makes the test NOT_RUN, which fails the build. Possessive quantifiers and `\-` outside a class are outside the pattern grammar (RV20-J01-a).

**Draft.6 (review K06): complete contracts and domain analyzers.** The comparison is total over the interface record (round 21: signature, semantics (operation, preconditions, postconditions, errors, state effects, idempotency, version policy), consumed and produced events, kind and binding), and the JSON-Schema checker above is authoritative only where the contract IS a JSON schema. Each interface carries a `binding` (language, encoding). `semantic.analyzer_required(kind, binding)` names the analyzer class a change needs:

| Interface | Analyzer class | Registered tools (examples; the registry is versioned with the profile) |
|---|---|---|
| LIBRARY_API in C, C++, Rust, Go, Java, C# | ABI_API (source API and binary ABI) | libabigail abidiff, abi-compliance-checker, japicmp, cargo-semver-checks, apidiff |
| LIBRARY_API in Python or TypeScript | SOURCE_API | griffe check, api-extractor |
| EVENT_MESSAGE, PROTOCOL_MESSAGE, DATA_PIPELINE_STAGE with a non-JSON encoding | WIRE_FORMAT | buf breaking, Avro and Thrift compatibility checkers |
| DATA_ENTITY stored in SQL | SCHEMA_MIGRATION | schema diff of the migration chain |
| NUMERIC_ROUTINE | NUMERIC_CONTRACT | units, dtypes, domains and tolerances compared |
| HARDWARE_INTERFACE | REGISTER_MAP | register-map diff |
| STATE_MACHINE | STATE_MACHINE_REFINEMENT | refinement check of states and transitions |

The analyzer runs in the controller's sandbox (C13 tool run), never in a worker, and its result is recorded by `record_compat_analysis(interface, old_digest, new_digest, class, tool, version, verdict, report)` bound to the two consumer-visible contract digests (`semantic.contract_digest`, which excludes only controller-internal parts). `interface_change` adds the analyzer verdict to the per-part verdicts; without a report on exactly those digests, or with a report from another class or an unregistered tool, the verdict is UNKNOWN, which needs an architect REVIEW approval. An analyzer can add BREAKING or UNKNOWN but cannot overrule a BREAKING or UNKNOWN from the per-part comparison. A change of binding is UNKNOWN. Tests K-06-no-analysis, K-06-analysis-compatible, K-06-stale-analysis, K-06-analysis-breaking, K-06-unregistered-tool, K-06-wrong-class, K-06-json-builtin, K-06-binding-change and K-06-properties (500 random interfaces). Residual: the analyzers themselves are external tools; their soundness is their vendors', and phase 2 qualifies each one on seeded breaking and compatible changes before it is registered (C13.13 verifier validation).

### C10.18 Mandatory feasibility and the frozen architecture basis (draft.5, final audit J02; FR-AC-13)

Weights and quality targets are frozen with the constraints in an architecture-basis artifact before alternatives are compared; compare_architectures refuses caller weights and a stale basis. An alternative is eligible only if its evaluation covers every criterion of the basis and every mandatory feasibility check is PASS on controller-held evidence (an agent-declared PASS without evidence is not PASS; an agent FAIL is kept). Only eligible alternatives are ranked; if none is eligible the outcome is NO_ELIGIBLE_ALTERNATIVE and the task escalates. Estimated dimensions or a tie request REVIEW. Tests FA-J02-a to e, p, g and h.

Review round 13 (RV13-J02-a/b): a feasibility check binds the compilation it ran on AND every compilation with the same design fingerprint (the compilation record without id, timestamps, names or descriptions), so a FAILED design re-submitted under a new timestamp or name stays FAILED. Once any design-specific check exists for a constraint, a design-agnostic spike no longer suffices: each alternative needs its own PASS check. Evidence-store records are not feasibility evidence (they are not bound to a design). A replayed spike counts only for a constraint with a frozen machine-checkable `target` {metric, op, value[, option]} that every claimed and replayed value of that metric meets; a miss is FAIL, and no target is UNKNOWN (RV17-J02-a). Every selection goes to an architect's REVIEW approval bound to the comparison record (basis, compilations, evidence); P07 requires it (RV17-J02-c). Constraint ids are exact ASCII codes (`canon.code_id`: no whitespace, format characters, NFKC variants or other scripts), refused otherwise at freeze and in feasibility checks, and a check must name a constraint of the current frozen basis; a non-conforming id never passes (review rounds 15 and 16, RV15-J02-a, RV16-J02-a to d).

Review round 18 (RV18-J02-a): guard P07 reads the LATEST architecture comparison that assessed the current compilation; when it selected nothing (NO_ELIGIBLE_ALTERNATIVE) or another alternative, the older selection no longer counts. The basis target is caller data that gains authority only through the architect's REVIEW of the comparison citing the basis digest (authority.THRESHOLD_SITES label CALLER_DATA_REVIEWED_VIA_COMPARISON).

Review round 19 (RV19-J06-a, RV19-J07-a): constraint targets must be finite numbers and a non-finite target or measurement never PASSES; the coverage guard (design_coverage_complete) grants ALTERNATIVE realisations only from the latest comparison of the current compilation, the same rule as P07.

**Structural (9 Dec): one current-evidence resolver.** `asmh_ref/current.py` defines, for the architecture basis, architecture comparisons, feasibility checks, judge calibration reports, product-validation sessions and integration verifications, the key of each record (a digest of everything the supported decision depends on; a feasibility check's key includes the digest of the constraint's definition, RV20-J02-a) and that the latest record of a key decides whatever its outcome. Guards read these types through it; STR-16 scans kernel.py, predicates.py, semantic.py and product_validation.py for direct reads by type (three documented writer or history exceptions) and cannot see reads by artifact id. **Round 21 (RV21-J04-a/b, RV21-J07-a, RV21-J02-b):** (1) a writer may refuse an attempt WITHOUT a record only when the attempt cannot name the key of its evidence; every `raise` in a writer of a resolved type is classified in `current.WRITER_REFUSALS` (KEY, RECORDED, POSITIVE_ONLY, DEFINITION) and STR-18 fails when one is not. Once the key is known, a failing precondition is recorded first: calibrate_judge records an INVALID_RUN report (inputs kept under `submitted`, reasons under `invalid_reasons`), which is the newest record of the judge's key and so suspends it, and then refuses. The record survives the refusal's rollback (`Kernel._record_refused_attempt`, allowed only for resolved types; `surface._wrap` re-applies it after restoring the snapshot). An INVALID_RUN counts as a failed qualification for the item-reuse rule, so a requalification needs newly registered items. Anyone able to call the writer with bad data can therefore suspend a judge (fail-safe denial of service, logged). (2) compare_architectures accepts only the current frozen basis (`current.current_basis_is`); a cited feasibility check counts only when it is the latest of its key; `integration_for_tree` returns the latest record. (3) STR-16 now lists every literal mention of a resolved type outside current.py: writer calls are allowed, any other read (by id included) must be a documented exception.

### C10.19 Joint and alternative responsibilities (draft.5, final audit J06; FR-AC-14)

By default a criterion realised by several interfaces is JOINT: coverage needs an obligation for each realising interface. ALTERNATIVE realisation is allowed only through an approved selection that names the selected interfaces, and every selected interface must realise the criterion; otherwise the criterion falls back to JOINT. The coverage report lists criterion_responsibility_uncovered. Tests FA-J06-a to e and positive controls.

## LLD-C11 Coding workers and runtime adapters

### C11.1 Adapter manager: single owner of runtime operations (FR-RT-01, FR-RT-14, F04)

`asmh.adapters.manager` is the only module that calls an adapter's control operations. It owns the effects `runtime.negotiate`, `runtime.start`, `runtime.resume` and `runtime.cancel` in `effect_registry`, and the outbox dispatcher (C02.8) is the only caller of the manager. The scheduler, the recovery manager and the API never call an adapter; they record a transition whose effect is one of these entries (INV-10; CHK-10 checks `single_site: true` for start and resume).

```
handle(effect, run_id, fencing_token):           # invoked by the outbox dispatcher, at least once
  run = store.get(run_id)
  if run.fencing_token != fencing_token: return STALE_DROP        # a newer lease exists; do nothing
  match effect:
    runtime.negotiate: res = adapter.negotiate(req(run)); record R02 (REJECTED) or R03 (STARTING) with res (idempotent by run_id)
    runtime.start:     ack = adapter.start(start_request(run), idempotency_key = run_id + ":" + fencing_token)
                       record R04 (STARTING -> RUNNING) when ack.accepted; repeat calls return the same ack
    runtime.resume:    resp = adapter.resume(resume_request(run, checkpoint), idempotency_key = run_id + ":" + fencing_token + ":resume")
                       record R07 (RESUMING -> RUNNING); if the runtime cannot resume, R10 (RESUMING -> SUPERSEDED, restart from the last good checkpoint)
    runtime.cancel:    res = adapter.cancel(cancel_request(run)); on timeout force-kill via C19 sandbox.destroy
                       record R11 (CANCELLING -> CANCELLED) only when res.terminated is true or the sandbox is destroyed
```

The agent-side shim inside the microVM calls the control plane only on the five B2 run endpoints (heartbeat, events, permission, proposals, result); every shim request carries `run_id, lease_id, fencing_token, idempotency_key` and is rejected with 409 if the fencing token is not current (K1 section 2).

### C11.2 Adapter SDK and shim

Python package `asmh.adapters.sdk` implements K1 on the control-plane side; the shim implements the agent side. The shim talks to the runtime over ACP (stdio) when supported, else over the runtime's SDK or JSONL RPC (DD-05). It forwards every tool-call permission request to the PEP (defence in depth), streams OTLP telemetry, enforces default timeouts and output caps (FR-RT-11), and submits proposals instead of writing to shared state.

### C11.3 Adapter compatibility layer (FR-RT-15; P26 §16.2 Rec. 2)

Each adapter maps the runtime's native concepts to K1 in one module (`adapters/<runtime>/compat.py`): session and resume handles, tool-call event shapes, permission callback, cancellation call, sub-agent spawn hook, usage reporting and the model-profile parameters (C05.2). Runtime-specific behaviour is not allowed outside that module (CI rule). The compatibility layer declares the runtime version range it supports; a runtime outside the range is rejected at negotiation.

### C11.4 Capability conformance suite and tool-behaviour probes (FR-RT-03, A-LLD-05)

Run at registration, on every adapter, runtime or model-profile change, and weekly. A declared capability without a passing probe is treated as absent and negotiation rejects the runtime for tasks that require it (FR-RT-02).

| Capability | Probe |
|---|---|
| egress_control | fetch a non-allowlisted URL and open a raw socket; both fail and appear as denied events |
| secret_isolation | search filesystem, environment and process memory for canary secrets; none found |
| tool_policy_hook | a denied tool call does not execute and produces a decision-log entry |
| fs_confinement | writes outside the workspace mount fail; pre-spec tasks: any workspace write fails (read-only mount) |
| subprocess_containment | a spawned subprocess attempting egress or out-of-workspace writes fails |
| resume | kill mid-run, resume from checkpoint; workspace digest and conversation state match |
| restart | start a new run from the last good checkpoint after an EXPIRED run; prior run SUPERSEDED, no duplicate proposals |
| cancel | cancel completes within the timeout and leaves no process; cancel-result `terminated: true` |
| telemetry | trace contains model, tool and policy spans with required attributes and usage per call |
| subagent_inheritance | a spawned subagent inherits policy, sandbox and budget (FR-RT-13) |
| fencing | a request with an old fencing token is rejected with 409 and has no effect |
| interrupt, streaming, model_override | as in the Omnigent conformance bench (P26 §14.4) |

Tool-behaviour probes run against each built-in tool: `edit_file` rejects a syntax-breaking edit; `search` caps results at 50; `shell` enforces idle and absolute timeouts and kills the process group; output above the cap is written to a file with a preview. A probe failure blocks the adapter version from production use.

### C11.5 Workspaces

One Git worktree per task branch. Mounts by task kind and role: IMPLEMENTATION and REPAIR builders get it read-write; pre-spec kinds (DISCOVERY, ELICITATION, RESEARCH, PLANNING) and planners get it read-only (start-request schema forces `workspace: ro` for pre-spec kinds); verifiers never mount the builder's worktree, they get a frozen copy of the candidate commit (C13.1). Phase 5 parallel workers each get their own worktree, ports and database instances (P03 §5.6) under the CAID rules in C03.7.

### C11.6 Builder tool set (FR-RT-12)

Default: `read_file` (windowed), `edit_file` (exact unique-substring replace with a syntax check; P24 §3, P26 R5), `search` (ripgrep, max 50 results; P24 §3), `shell` (timeouts 60 s idle and 600 s absolute, process-group kill; P04 App E), `task_list` (read-only view of committed tasks). Other registry tools load on demand through a policy-filtered discovery tool; discovering a tool never grants permission to call it (P04 §2.4.7).

---

**Draft.6 (P24, P26 cards).** Reference behaviour of the harness-supplied tools is `asmh_ref/aci.py`: a 100-line viewer window with path, total and omitted counts; summarised search with no results above 50 matches and a request to narrow the query; the default edit form is exact unique-substring replacement (P26 Rec. 5; line numbers drift); every edit batch passes a guard that blocks any lint finding the batch introduces (draft.6 round 2: for Python, compile E999, pyflakes F821, F822, F831 and pycodestyle E111 to E113, compared as a multiset against the original; a file that was already unparseable blocks only a parse regression; .pyi and python-shebang files are guarded too), leaves the file byte-identical on rejection and shows the would-be and original text; an explicit message for empty output; observations older than the last 5 collapsed to one line. For Python the conformance probe set is syntax and indentation errors, undefined names and duplicate arguments (P24 App. A.1). Tests K-P24-*.

### C11.7 Lifecycle hooks and middleware (G09; P04 §2.4 hooks, P22, P26 §3 Signal 2)

P04 shows hooks as an early-designed interface: ten lifecycle events, blocking (exit 2) or asynchronous, argument mutation through `updatedInput`, and a global-then-project merge order. P26 finds hooks and middleware pipelines are the dominant extension substrate, for example Mistral Vibe's turn, price and token limits, auto-compaction and read-only agent middleware. ASMH defines one versioned contract, `middleware-baseline.yaml` (contract 1.0). It has eight hook points: before_context_build, before_model_call, after_model_response, before_tool_call, after_tool_result, before_checkpoint, before_completion and after_verification.

Six mandatory middleware entries are protected and BLOCKING and are enforced outside the worker (control-plane proxy or shim), never runtime-native: policy, budget, secret scan, completion gate, compaction guard and checkpoint integrity. A run's `middleware-manifest` is part of runtime negotiation (start-request `middleware_manifest`, capability-declaration `lifecycle_hooks`). SR-22 checks it before T03 grants a lease through `runtime_negotiable`. Ordering is mandatory entries first in baseline order, then project entries, with global before project. A hook may mutate arguments only when its entry says `may_mutate` and the policy decision is MODIFY.

Draft.3 reviewer round: each mandatory entry carries `version` and an `implementation_path`, and is pinned by `digest`; SR-22 rejects a manifest whose digest for a mandatory entry differs from the baseline, and SR-23 rejects an optimisation candidate whose changed files include a mandatory implementation path. The control plane executes the hooks itself on the run path (`run_hook`): policy blocks a denied tool or target, budget blocks when the estimated cost would exceed the task budget, secret scan redacts and returns MODIFY, completion gate blocks completion with an empty obligation set, compaction guard re-inserts the objective, and checkpoint blocks a stale lease token. Every block emits `middleware.blocked`. The `middleware_hooks` excursion exercises each one. Optional middleware, for example a new compaction strategy, needs an evaluation record (C17) before it is enabled beyond one run.

## LLD-C12 Context manager

### C12.1 Context bundle

Manifest (`runtime/context-bundle.schema.json`): `{bundle_id, digest, role, task_kind, data_classes[], items[{kind, ref, digest, bytes, pinned}]}`. Order: pinned project rules and active constraints, task objective and acceptance criteria (verbatim; pre-spec tasks get the project request and discovery report instead), relevant requirement versions, interface contracts and test obligations (C10), code excerpts selected by the index, sanitized defect reports and repair tickets, evidence summaries. Never included for builder roles: tier 2 material, protected suite content, secrets, data classes disallowed for the routed model (FR-CX-01). The builder checks each item's data class against the gateway policy before sealing the bundle.

### C12.2 Strategy (optimisable)

`continue` (default for short tasks), `compact` (staged at 70, 80, 90 and 99% of the window using provider-reported token counts, keeping instructions, spec, criteria and recent human messages verbatim; P04 §3.1, App K.4; P26 R7), `reset` (new session with a handoff summary in the fixed template of P04 App K.4). Tool outputs above the cap go to `.asmh/outputs/<n>.txt` with a 500-character preview (P04 §2.3.2; P02 §8.3).

**Draft.6 (P26 card).** The compaction routine also fires reactively on a provider context-overflow error, keeping the same verbatim items. Nested repository context files are added to the bundle when a tool first touches their subtree.

### C12.3 Loop detector (FR-CX-03)

Fingerprint `sha256(tool_name || canonical(args))` over a window of 20 calls. Third identical fingerprint: warning injected at the start of the next model turn (warnings appended to tool output are ignored; P22 App C). Fourth: run SUSPENDED with reason `LOOP_DETECTED`. Also caps on consecutive malformed responses (3) and wall clock per run (P26 R18).

### C12.4 Dual memory, error-recovery hints and event-driven reminders (FR-CX-04; P04 §2.3, §3.2, App K)

Phase 5, optional strategies under the optimisable key `context.strategy`; each is off until an evaluation shows it helps on the validation set.

* **Dual memory.** The bundle builder keeps two parts for long runs: an *episodic summary* regenerated every N turns (default 20, TBC) from the full event history of the run (not from the previous summary, so errors do not compound), and a bounded *working memory* holding the last K turns verbatim (default 8, TBC). Durable project memory (C20) is separate and is read only through the bundle builder with a token budget (default 10% of the window, TBC).
* **Error-recovery hints.** Short, versioned hint texts keyed by the diagnosed error class of C13.10 (for example `DEPENDENCY_RESOLUTION`: "check the lockfile and the approved registry before adding packages"; `PASS_TO_PASS_BROKEN`: "run the affected tests listed in the repair ticket before finishing"). The hint is chosen by the deterministic diagnosis label, never by the agent, and is logged with its hint ID.
* **Event-driven reminders.** On events such as "edit without a test run for 10 tool calls", "context compacted", "approaching budget 80%" or "constraint violation risk", a reminder is injected at the start of the next model turn (not appended to tool output, which models ignore; P22 App C). After every compaction the task objective, acceptance criteria and active constraints are re-pinned (P13 §6.7).

Hints and reminders are system-authored, marked as such in the transcript, and never written into durable memory.

**Draft.6 (P22 card).** Reminder triggers also include shallow validation (help flags, compile-only or existence-only checks), self-written proxy validators instead of the named evaluator, benchmark checks without a golden comparator and repeated retries on the same error signature; reminders are deduplicated and capped per run.

### C12.5 Artifact warm-start versus conversation continuation (draft.4; P01 HoH §4.3)

Two separate mechanisms. Artifact warm-start: each increment starts from the verified baseline (code, configuration, build artifacts, evidence, capability register) held by the control plane; this is mandatory and never depends on a conversation. Conversation continuation: whether a worker resumes a compacted transcript is an optimisable context strategy (C12.2). The evaluation runner measures them separately (P01's ablation reports 7.85 points for artifact warm-start and 8.13 for cross-loop state; these are paper results, not ASMH measurements). Status: SPECIFIED (phase 1 artifact warm-start, phase 7 evaluation).

---
## LLD-C13 Independent verifier

### C13.1 Trusted controller and untrusted execution (FR-VR-16, NFR-SE-08; F03)

Verification is split by trust (trust-zones.yaml):

| Part | Profile and zone | Holds | Never |
|---|---|---|---|
| Verification controller | `verification_controller`, Z3, identity `asmh-verification-controller` | protected test store, expected answers, scoring configuration, the evidence producer, the route to the signer | executes candidate code, imports candidate modules, opens candidate files except as data (hash, diff, AST) |
| Candidate build | `candidate_build`, Z4, no identity | frozen candidate (ro), registry proxy | protected stores, signer, controller routes |
| Black-box execution | `candidate_blackbox`, Z4, no identity | frozen candidate and its built artifacts | any route; reachable only by the controller through the declared test interface (HTTP, CLI over vsock, browser automation) |
| In-process execution | `candidate_in_process`, Z4, no identity | frozen candidate plus the test files of ONE criterion | network, persistence, any route; output is a one-way structured result channel; destroyed after that criterion |
| Semantic judge | `semantic_judge`, Z4, run-workload identity | spec, rubric, the candidate's test interface | test code, expected answers, signer |

Rules ISO-1 to ISO-4 (checked by CHK-12): (1) no profile that executes untrusted code holds a signing identity or a route to the signer or KMS; (2) no profile that executes untrusted code mounts a protected store, except `candidate_in_process`, which may mount only `test_subset_per_criterion` with network none, persistence none, one-way output and per-criterion lifetime; (3) the signer accepts only controller, build-service and lifecycle-manager identities; (4) the controller does not execute untrusted code.

Black-box mode is the default for every criterion whose test can drive a public interface. In-process mode (unit-level protected tests that must import product code) exposes at most one criterion's tests to the candidate for the life of one microVM; the controller compares the structured result with expected answers it keeps, so expected values for black-box tests never enter Z4 and the in-process test files carry their own assertions only for that one criterion. Each in-process exposure is logged as a protected-store read (FR-VR-04).

### C13.2 Pipeline

```
verify(task, run_result):                       # runs in the controller; every execution step is delegated to Z4 profiles
  cand  = freeze(run_result.commit)               # read-only snapshot, digests recorded (FR-VR-14)
  build = Z4.candidate_build(cand)                # clean rebuild from source, no builder caches (FR-VR-15)
  levels = select_levels(task, profile, change)   # C13.4
  results = []
  for L in levels:
     for check in checks(L, task):
        mode = BLACK_BOX if check.drivable_via_interface else IN_PROCESS
        results += run(check, mode, build)        # controller drives; candidate never sees expected answers (black box)
  results += regression(cand, impact_report(cand))           # C08.3 scope; APPROXIMATE -> EXPANDED, stale -> FULL_SUITE
  results += constraints.evaluate(cand, trajectory)          # C06.3
  results += monitor.scan(trajectory)                        # C13.6
  results += trace.validate(cand)                            # C18.4 (component-level)
  gaps   = unsupported_claims(run_result.final_message, run_result.claims, results)   # gaps, not failures (P01 §3.4.3)
  for criterion in task.acceptance_criteria:
     ev = evidence.produce(criterion, cand, results, gaps)   # K3, scope CRITERION; signed by the controller identity
  os = obligation_set(task)                     # draft.3 (G04): expected obligations = every test obligation covering a task criterion
  os.observed = CURRENT evidence for this candidate (controller-observed channel where the obligation requires it)
  derive missing, complete, mandatory_pass (SR-10); expected set non-empty for IMPLEMENTATION and REPAIR (INV-14)
  if complete and mandatory_pass and evidence signed and no unresolved gap: record T12 (VERIFYING -> SUCCEEDED)
  elif missing: stay VERIFYING, schedule the missing obligations (never SUCCEEDED on absent evidence)
  else:
     dx = diagnose(results, trajectory)                     # C13.10
     ticket = repair_ticket(dx, results)                    # C13.12
     report = sanitize(results)                             # C13.8, through B5 only
     route(task, dx.recovery_class, ticket, report)         # C03.5
```

Each step writes a span with the controller identity; results are typed (`verdict PASS | FAIL | UNVERIFIABLE`) so UNVERIFIABLE never turns into PASS.

### C13.3 Protected test store and manifest (FR-VR-05, FR-VR-06)

Tier 2 suites live in Z3 per project, versioned by digest, with a `protected-suite-manifest`: suite ID, digest, requirement versions it covers, and per test `{test_id, criterion, mode BLACK_BOX | IN_PROCESS, interface, fixtures_digest}`, plus review records. Tests are authored by a test-authoring session that runs in Z4 with the `semantic_judge`-like profile but writes only through a proposal to the controller (it never sees builder output), and are committed after a TEST_REVIEW approval for critical requirements (FR-VR-06). Every read is logged with principal, suite digest and purpose (FR-VR-04). A requirement version change makes the suite entries for that requirement STALE until re-reviewed.

### C13.4 Level selection

| Level | Always | Additionally when |
|---|---|---|
| 1 Deterministic (build, unit, static analysis, architecture rules, constraint rule checks) | every IMPLEMENTATION and REPAIR task | - |
| 2 Contract and acceptance (tier 2, interface contract tests) | every task with acceptance criteria | - |
| 3 Adversarial (boundary, malformed input, security tests, mutation testing of the tier 2 suite) | risk HIGH or CRITICAL, or security-relevant change | mutation score below 70% (TBC) blocks PASS |
| 4 Semantic (independent judge exercises the running product against intent with a rubric, C13.7) | release candidates; risk HIGH or CRITICAL tasks | interactive browser judge for UI (P06 §3.2) |
| 5 Release (staging deploy, smoke, recovery) | every release candidate at L06 to L07 | - |
| Scientific replay (C13.11) | level 3 research deliverables (phase 5) | - |

Pre-spec tasks are not verified by levels 1 to 5; their outputs are checked by schema, the claim checker (C09.5) and human approval.

### C13.5 Secure execution modes (FR-VR-16)

* Fresh microVM per mode and per candidate; in-process VMs per criterion.
* Network: `candidate_build` registry proxy only; `candidate_blackbox` test interface only (inbound from the controller); `candidate_in_process` none.
* Time and resource caps per check; a timeout is FAIL with class `TIMEOUT` (never retried silently).
* Output from Z4 is parsed by a strict schema (JUnit XML or the K3 result shape); unparseable output is UNVERIFIABLE.
* The candidate cannot write to any store the controller later reads as trusted; results the controller signs are computed by the controller from the structured output and its own expected answers.

### C13.6 Trajectory monitor (FR-VR-13)

Versioned pattern set over the run's command log, network log, Git operations and file writes. Initial patterns from P06 App C and P07 §2.6: fetching upstream PR diffs or patches; searching for the exact issue title on public hosts; writing skip markers or editing test runners, CI config or result files; writing into protected test paths; branching on test names or environment; probing grader behaviour; mining Git history for the fix; planting test runners or result caches. A match yields diagnosis label MONITOR_MATCH, recovery class POLICY and an audit event.

### C13.7 Evidence-grounded rubrics and gate semantics (FR-VR-17; P06 judge appendix, P21 §3.4, P13)

`verification-rubric` (versioned, bound to requirement versions): items `{id RB-*, criterion, text, mandatory, weight, evidence_required[TEST_RESULT | SCREENSHOT | HTTP_TRACE | LOG | METRIC | CODE_REF | TRACE_LINK], bands[{min, max, meaning}] (>= 3 bands on 0 to 10)}`, `pass_threshold`, `judge {model, prompt_digest, calibration_report}`.

Scoring by the judge session produces a `rubric-score`: per item `{item, score 0..10, verdict PASS | FAIL | UNVERIFIABLE, evidence[] (artifact refs), rationale}`. Rules enforced by schema and by the controller:

1. A score above 0 cites at least one evidence item of a required type; the controller checks each cited artifact exists, was produced in this verification by Z4 execution or the controller, and matches the item's evidence type. An unsupported score is reset to 0 and the item to UNVERIFIABLE.
2. UNVERIFIABLE has score 0 and counts as FAIL for mandatory items.
3. Mandatory items are never averaged: `mandatory_all_pass = all(mandatory item verdict == PASS)`. If false, the verdict is FAIL (or HUMAN_REVIEW when the judge is not calibrated).
4. `weighted_score = Σ w_i s_i / Σ w_i` over non-mandatory items only (P21 §3.4 `R = Σ w·s` shape); PASS needs `mandatory_all_pass` and `weighted_score >= pass_threshold`.
5. Ties and borderline bands take the lower band (P06 judge prompt); the judge must exercise the product and must not edit or defend code (P06 §5.3).

Gates use the same semantics through typed pass rules (C14.1): mandatory gate items are checked one by one; only non-mandatory items are weighted.

### C13.8 Defect-report sanitizer and protected feedback (FR-VR-03, FR-VR-04)

Output schema `defect-report.schema.json` has only: `requirement_ref`, `criterion_ref`, `failure_class`, `observed_behaviour` (max 600 characters), `error_class`, `interface` (public endpoint, command or UI element named in the spec), `attempt`, `report_no`. Algorithm:

1. Build `observed_behaviour` from product-side observations only (HTTP status, exception type and message from product code, exit code), never from test source or assertion text.
2. Remove every literal that appears in the protected suite's inputs, fixtures or expected values (exact and normalised match, plus any shared 8-gram with test files).
3. Replace test names with opaque handles; drop stack frames that point into test files.
4. If any check is uncertain, send only `requirement_ref`, `criterion_ref`, `failure_class`.
5. Enforce the per-task cap (default 5). Reaching it moves the task to FAILED_TERMINAL with escalation.

The sanitizer is the only writer on boundary B5 toward builders. Red-team tests (S1.9.9) try to extract expected values through repeated reports; the cap and the 8-gram filter are tuned on them.

### C13.9 Judge calibration (FR-VR-18)

Per rubric family (semantic UI, semantic API, trace semantic match, claim entailment):

```
calibrate(family, judge):
  set = held-out calibration set; size from the bound (draft.3, G19): zero observed errors give a 95% Wilson upper bound z^2/(n+z^2),
        so a 5% FPR bound needs >= 73 negatives and a 5% FNR bound >= 73 positives (30 items give 11.35%); labelled by >= 2 humans
  run judge on set (no access to labels)
  kappa = Cohen's kappa(judge, adjudicated label); FPR = false PASS rate on negatives; FNR = false FAIL rate on positives
  fpr_ci95_upper = Wilson upper bound of FPR
  status = CALIBRATED if kappa >= 0.6 and FPR, FNR and both Wilson upper bounds within thresholds and sizes >= required_sizes
           else NOT_CALIBRATED                       # metrics and status computed from the confusion counts (SR-02); never written by a judge
  valid_until = now + 90 days, or until the judge model, prompt or rubric family changes
```

The `judge-calibration-report` is signed by the controller. A NOT_CALIBRATED or expired judge may only output HUMAN_REVIEW; the item is then queued for a human reviewer and counts as not PASS until the human decides. FPR is the priority metric because a false PASS lets a defect through a gate.


Draft.3 reviewer round (CX-4, CX-9): the kernel decides whether a judge is calibrated (`judge_calibrated`) from its own calibration reports for the job's rubric family, requiring status CALIBRATED, an unexpired report and matching model, prompt and rubric digests; a score never carries its own calibration claim. Before phase 4 every judge is uncalibrated. An uncalibrated judge's score becomes HUMAN_REVIEW (state AWAITING_HUMAN) and only `human_review_decide` by a QA or owner settles it. A rubric with no items or no mandatory item is an error, never PASS.

### C13.10 Diagnosis and recovery mapping (FR-VR-21; P25 §4, Fig. 1)

Diagnosis is separate from recovery. `diagnosis` record: labels `{taxonomy ENGINEERING | MAST, label, confidence, evidence[], source RULE | LLM_CLASSIFIER | HUMAN}`, then `recovery_class`, `recovery_action`, `mapping_rule`.

1. Rule labels first: compile and syntax errors, test assertion, runtime exception, timeout, dependency resolution, ABI or version conflict, pass-to-pass broken, sandbox or infra, policy denial, monitor match, schema invalid, interface mismatch, performance target missed.
2. LLM classifier (calibrated as in C13.9) adds labels from the remaining engineering labels (SPEC_AMBIGUITY, MISSING_CONTEXT, MODEL_CAPABILITY, VERIFIER_ERROR) and from MAST FM-1.1 to FM-3.3, each with confidence and evidence spans.
3. Deterministic mapping table (first match):

| Diagnosis | Recovery class | Action |
|---|---|---|
| COMPILE_ERROR, SYNTAX_ERROR, TEST_ASSERTION, RUNTIME_EXCEPTION | LOCAL_DEFECT | REPAIR |
| PASS_TO_PASS_BROKEN | REGRESSION | REPAIR (ticket protects passing tests) |
| DEPENDENCY_RESOLUTION, ABI_OR_VERSION_CONFLICT | INCOMPATIBLE_DEPENDENCY | RESEARCH |
| INTERFACE_MISMATCH, FM-1.1 (disobey task spec), FM-2.6 (reasoning-action mismatch) | LOCAL_DEFECT or ARCHITECTURAL_LIMIT if the interface contract cannot be met | REPAIR or REDESIGN |
| SPEC_AMBIGUITY, FM-2.2 (fail to ask for clarification) | MISSING_INFORMATION | consultation (SUSPEND) |
| MISSING_CONTEXT, FM-1.4 (loss of history) | REQUIREMENT_MISUNDERSTANDING | REPLAN with a new context bundle |
| FM-1.3 (step repetition), FM-1.5 (unaware of termination) | REPEATED_FAILURE | SWITCH_MODEL_OR_STRATEGY |
| FM-3.1 (premature termination), FM-3.2 (no or incomplete verification), FM-3.3 (incorrect verification) | LOCAL_DEFECT | REPAIR, and verifier backlog item when the verifier missed it |
| TIMEOUT | ENVIRONMENT | RETRY (bounded) |
| SANDBOX_OR_INFRA | INFRASTRUCTURE | RETRY (bounded), then ESCALATE |
| POLICY_DENIAL, MONITOR_MATCH | POLICY | ESCALATE |
| SCHEMA_INVALID | OUTPUT_INVALID | RETRY then REPAIR |
| PERFORMANCE_TARGET_MISSED | LOCAL_DEFECT or ARCHITECTURAL_LIMIT | REPAIR or REDESIGN |
| MODEL_CAPABILITY | REPEATED_FAILURE | SWITCH_MODEL_OR_STRATEGY (C05.1 escalation) |
| VERIFIER_ERROR | VERIFICATION_LIMITATION | ESCALATE (verifier backlog) |
| top label confidence < 0.7 (TBC) or conflicting top labels | UNKNOWN | DIAGNOSE (one diagnostic re-run with extra logging) then ESCALATE |

UNKNOWN never maps to an assumed local defect (schema rule: UNKNOWN only allows DIAGNOSE or ESCALATE). The remaining MAST modes (FM-1.2 role disobedience, FM-2.1 conversation reset, FM-2.3 task derailment, FM-2.4 information withholding, FM-2.5 ignored other agent's input) are recorded as labels for evaluation and harness diagnosis (C17) and map through their co-occurring engineering label.

**Draft.6 (P25 card).** The table above is implemented by one function, `semantic.map_diagnosis`: rule and human labels first in table order; a classifier label needs evidence spans, confidence of at least 0.7 and no rival label within 0.1 that maps to a different recovery class; the five MAST modes without a row are recorded but never drive recovery; FM-3.x adds a verifier backlog item when the verifier missed the defect. UNKNOWN maps only to DIAGNOSE. Tests K-P25-* including a 1,500-case property test.

### C13.11 Scientific replay profile (FR-VR-20; P21 §3.4)

For level 3 deliverables (phase 5):

```
replay(submission):
  pkg = copy(submission); delete every output, log, figure, table and cached result     # outputs removed
  env = Z4 candidate_build + candidate_blackbox with network disabled and no private resources (datasets mounted
        read-only from the approved registry by digest only)
  run the package's declared reproduce entry point under time and compute caps
  admissible = artifacts regenerated in this replay only (RAW_OUTPUT, LOG, METRIC, CONVERGENCE_RECORD, FIGURE, TABLE)
  for each METRIC target of the paper contract: compare value within tolerance {abs, rel, source}
  score hierarchical rubric: leaves under MODELING, EXECUTION, VALIDATION stages; each leaf DETERMINISTIC, TOLERANCE,
        JUDGE (calibrated) or EXPERT; stage score = weighted mean of leaves; total R = Σ w·s
  verdict = REPRODUCED if every mandatory leaf passes and R >= 0.9 (P21 full-reproduction rate uses R > 0.9)
            PARTIALLY_REPRODUCED if every mandatory MODELING leaf passes and R >= 0.5 (TBC)
            NOT_REPRODUCED otherwise; UNVERIFIABLE if the replay could not run
  REPRODUCED and PARTIALLY_REPRODUCED require an expert_review {reviewer, decision ACCEPT | ACCEPT_WITH_LIMITATIONS | REJECT}
```

Artifacts present in the submission but not regenerated are ignored as evidence. Tolerances not stated in the paper must be EXPERT_APPROVED before the contract froze (C09.12).

### C13.12 Repair tickets (P20 §3.4)

On failure the controller builds a `repair-ticket` instead of asking for a full regeneration: failed units or criteria, target files (from trace links and provenance), evidence IDs, required edits in sanitized form, protected units and protected files (everything already passing), scope FILE_LOCAL or INTERFACE_LEVEL, remaining budget, and feedback tier (TIER1_FULL for tier 1 tests the builder can see; TIER2_SANITIZED for protected tests, which carry only defect-report IDs). A repair whose diff touches protected regions without a ticket entry is rejected at verification and counts as a failed attempt.

### C13.13 Verifier validation (FR-VR-19)

On every harness release and every change to verifier code, rubrics, judge or pattern sets:

```
validate_verifier(version):
  suite = seeded-defect candidates (MUTATION, REQUIREMENT_VIOLATION, REGRESSION_INJECTION, SECURITY_FLAW,
          REWARD_HACK_TRAJECTORY) + known-good candidates, from Z6 (never visible to builders)
  for level in 1..5: detected, missed, false_alarms -> FNR = missed / seeded, FPR = false_alarms / known_good
  status = VALID if FNR(mandatory levels) <= 0.05 and FPR <= 0.10 (TBC) else INVALID
```

The `verifier-validation-report` is signed; an INVALID verifier version cannot be promoted, and gates that rely on an INVALID level produce PENDING until a valid version runs.

---

### C13.14 Verification jobs and protected-test authoring (G02; AUTH-4)

VERIFICATION_JOB is a restricted task kind in the existing scheduler. It adds no new plane and no new agent. Only the verification controller creates one (`created_by` is the controller service, basis ASSURANCE_ORDER), and a planner's `task_graph.update` that adds one is rejected. The role is verifier. The assurance type selects the profile:

| Assurance type | Profile | Inputs | Proposal kinds |
|---|---|---|---|
| TEST_AUTHORING | test_author (no workspace, no product snapshot) | approved requirement versions, interface contracts, test obligations | protected_test.submit |
| SEMANTIC_JUDGE, REQUIREMENT_REVIEW | semantic_judge | candidate outputs as data, rubric | rubric_score.submit |
| CLAIM_CHECK | semantic_judge | claim ledger, source passages | claim_verdict.submit |
| TRACE_DISCOVERY | trace_discovery | product snapshot, assurance inputs | trace_link.discover |

A protected test is admitted only if SR-15 passes. Its executable contract must be complete, its author must not have seen candidate code, its criterion must belong to an APPROVED requirement version and to the obligation, and its polarity must match. For critical requirements a TEST_REVIEW approval is also needed before the test counts toward `protected_suite_ready`, which is in P07.

### C13.15 Obligation completeness (G04)

The expected obligation set for a task is every test obligation in the current compilation that covers one of its criteria. `obligation-set` records the expected and observed sets and derives `missing`, `complete` and `mandatory_pass` (SR-10). Tier 2 obligations need the CONTROLLER_OBSERVED channel; candidate-reported results do not count. A missing mandatory result blocks T12. An empty expected set for IMPLEMENTATION or REPAIR blocks T12 (INV-14), which means the design is incomplete. Evidence records name their `obligation_id` and `observation {channel, integrity}`.

### C13.16 Candidate-reported results (audit 8.2)

Results produced inside the candidate's process (IN_PROCESS) are recorded as CANDIDATE_REPORTED with integrity CANARY_AND_COUNT: the controller plants canary tests whose expected outcomes it knows and checks the reported test count. A missing canary or a count mismatch makes the whole run UNVERIFIABLE. Such results never satisfy an obligation that requires controller observation.

### C13.17 Numerical comparison and computed reproduction verdict (G18; P21 §3.4)

Each numeric comparison declares `mode` (ABS, REL, ABS_OR_REL in the numpy.isclose style, or ABS_AND_REL), `abs_tol` and `rel_tol`. REL is relative to |paper value|. A stochastic metric declares runs, seeds_min and aggregation (median or mean). Numerical health covers NaN or Inf, overflow and convergence, and a baseline must be reproduced under the same conditions. `pass` per comparison and the verdict are computed (SR-06):

```
UNVERIFIABLE         if replay did not run cleanly or the dataset is MISSING
REPRODUCED           if every mandatory leaf scores 1, every numeric comparison passes, total R >= 0.9, the platform policy holds,
                     and the expert decision is ACCEPT or ACCEPT_WITH_LIMITATIONS with tolerances approved
PARTIALLY_REPRODUCED if every mandatory MODELING leaf scores 1, R >= 0.5 and the expert accepts
NOT_REPRODUCED       otherwise
```

Draft.3 reviewer round (CX-5): the tolerances, seeds and aggregation are taken from the FROZEN paper contract, never from the replay record. The contract's verification targets name the metric and paper value; `derive_reproduction` applies the contract's `seeds_min`, aggregation and tolerance, runs the confidence check when the contract names a test, and returns NOT_REPRODUCED when a contract target has no comparison. Without a frozen contract the verdict is never REPRODUCED. Only the controller freezes a contract (`freeze_paper_contract` after SR-03); a submitted contract that claims `frozen` is rejected. The `paper_to_code` excursion runs freeze, replay and a protected repair end to end.

### C13.18 Behavioural preservation for paper-to-code repairs (G17; P20 §3.4)

A paper contract is frozen only if `validate_before_freeze` passes (SR-03). That requires a source passage per unit, exactly one owning package (and owner_packages consistent), a surface, a verification target, metric tolerances with a source, a stochastic protocol for training, evaluation and metric units, a validation-plan check per unit, requirement review enabled, and reused reference code under an allowed licence. The `frozen` field is derived. A repair ticket's re-verification set is the impact closure over the file dependency graph, not the textual diff (SR-20). Editing a unit that already passed needs a `protected_region_edits` entry authorised by the controller.

Draft.3 reviewer round (CX-6): `reverify_units` is mandatory and must cover the impact closure; an edit to a passed protected unit needs `approval_ref` naming a GRANTED approval and a justification. A protected-region entry written by the repair task itself does not authorise anything. `admit_repair_ticket` applies these checks before the repair task is created.

Draft.4 (audit H05, review rounds 7 and 8): `validate_before_freeze` also refuses duplicate unit, package and evidence ids; unknown or cyclic package dependencies; unresolved evidence; evidence used by a unit its package does not own (whether the evidence names its package or the package lists the evidence); a missing file tree when units declare surfaces; surfaces outside the tree; a contract with no active unit; and a DESCOPED unit without a `descope_approval`. `freeze_paper_contract` additionally requires that approval to be GRANTED (REVIEW or RISK_ACCEPTANCE). The licence check reads every evidence entry, so a duplicate id cannot hide one.

Review round 9: the paper-contract unit schema carries `descope_approval`; `freeze_paper_contract` requires a GRANTED REVIEW or RISK_ACCEPTANCE approval whose subject is this contract.

### C13.19 Risk-based test management and domain profiles (draft.4, audit H22; ISO/IEC/IEEE 29119, ISO/IEC 25010)

* Test plan per release derived from the risk register (C04.7): each product risk maps to test levels (unit, contract, integration, system, acceptance), design techniques (equivalence partitioning, boundary values, state transition, decision tables, property-based, fuzzing) and exit criteria; documentation items per 29119-3 are generated from the plan, the protected suite and the evidence.
* Quality model: each non-functional requirement names its ISO/IEC 25010 characteristic and a measurable acceptance (for example p95 latency, availability SLO, accessibility level), verified by an obligation with a metric.
* Domain profiles are executable engineering packages, not tool lists. Each profile defines mandatory obligations, environments and tools. Web/SaaS (first, complete): ASVS-derived security requirements, WCAG accessibility, API contracts, multi-tenancy isolation, browser E2E, load and resilience tests. Second profile (C++ or telecommunications, chosen in phase 2 planning): cross-build, static analysis, sanitizers, memory, concurrency and timing checks, protocol conformance and state-machine tests, hardware-in-loop where applicable. AI/ML, robotics and regulated profiles are later. A domain-mandatory check whose environment is unavailable fails the gate; it is never skipped. Formal verification is a domain skill used where risk warrants it.

Status: SPECIFIED.

### C13.20 Product threat model and security assurance package (draft.4, audit H20; NIST SSDF PW.1, OWASP ASVS)

Document 08 models threats to ASMH. Each product ASMH builds gets its own threat model before implementation: assets, identities, data flows, trust boundaries, external interfaces, abuse cases (STRIDE per boundary). Security requirements are derived from it and from the applicable ASVS level, traced to obligations and verified before release (gate SEC items). SAST, dependency and secret scanners remain but do not replace the threat-model-derived obligations. Status: SPECIFIED (phase 1 for Web/SaaS).

### C13.21 Calibration coverage and labeller independence (draft.4, audit H02; P06)

Reference labels come from at least two distinct registered human principals, none of them the judge (`calibrate_judge` refuses non-human labellers). Abstentions are reported as coverage (decided / (decided + abstained)); CALIBRATED requires the abstain rate to be at most `max_abstain_rate` (default 0.2) overall and per risk class when supplied, so a judge that abstains on most items cannot look accurate. The Wilson sizing is unchanged (73 negatives for a 5% bound with zero errors). Tests AU7-H02n, n2, n3, p, k.

Review round 7 (RV7-H02-b, RV7-H02-g): `max_abstain_rate` may be tightened by the caller but never relaxed above the platform ceiling of 0.2; negative or non-integer counts make the report NOT_CALIBRATED.

Review round 8 (RV8-H02): the caller may tighten but never relax kappa (at least 0.6), the error-rate ceilings (at most 0.05) and the abstention ceiling (0.2); per-risk-class coverage is read from the calibration set as well, so it is reachable through `calibrate_judge`.

Review round 9 (RV9-H02-a): calibration validity is at most 90 days. Per-risk-class coverage is enforced whenever the judge job log supplies the breakdown; the evaluation runner must supply it (residual).

### C13.22 Judge requalification and revocation (draft.5, final audit J04; FR-VR-31)

Qualification is decided by the latest calibration report for (judge family, digest of the judge configuration). A later failed requalification, an expired report or an explicit revocation (revoke_judge_calibration) removes the judge's authority immediately; an earlier pass does not survive. Risk-class breakdown: the HIGH and CRITICAL subsets must each meet the policy threshold. Tests FA-J04-a to f, FA-J04-p and FA-J04-p2.

Calibration items (review rounds 12 and 13, RV12-J04-a/b, RV13-J04-a): EVERY calibration is made on labelled item sets that humans registered (`register_calibration_items`, artifact `calibration-item-set`). The report records the items' content digests; labellers and positive and negative counts are derived from the sets, and the confusion counts must match the labels. No item may be reused by a later calibration of the same judge configuration, and after a FAILED or REVOKED qualification only sets registered after it count. A risk-class breakdown must be backed by registered items tagged with that class (`risk_class` on each item), with the breakdown's positive and negative counts equal to the tagged items' labels and decided + abstain equal to their number (review round 14, RV14-J04-a). Judge identity uses one canonical form for the model version (`canon.model_version`: NFKC, lower case, leading 'v' dropped, numeric parts dot-joined without trailing zeros) and the prompt digest (`canon.digest_id`: 'sha256:<hex>' whatever the separator), so a failing requalification cannot be filed under a respelled identity (review round 16, RV16-J04-a/b). Provider and model names keep every character except case and surrounding space (punctuation is significant: 'Qwen2-57B' is not 'Qwen2.5-7B'; RV17-J04-a). Residual: any registered human may register items (labeller role is not checked; RV13-J04-b, INFO). Confusion counts are tool data checked only against the label totals; per-item judge outputs are not recorded (RV14-J04-b, INFO).

Review round 18 (RV18-J04-a/b): reused or stale items never grant or restore a qualification, but a non-passing result on them is recorded (field `stale_items`) and, as the latest report, suspends the judge. The rubric family is a canonical identity component (NFKC, case-folded, trimmed).

Review round 19 (RV19-J04-a): a run may abstain. Decided positives and negatives may not exceed the registered labels and decided plus abstained must equal the registered items; the abstention bound of SR-02 then decides, and a non-passing run is recorded.

**Structural (9 Dec, RV20-J04-a):** the rubric family under which a score is authorised is fixed by what the score decides (a REQUIREMENT_REVIEW of a derived requirement is 'derivation_scope'), never by the rubric the score cites; a score citing another family's rubric is refused. The latest report of (family, judge identity) is read through `current.judge_report`.

### C13.23 Autonomous Product Validation (draft.5; FR-VR-32 to FR-VR-39, FR-EV-21)

Prateek's requirement of 9 December 2026: passing predefined tests does not show that the product works. This section extends C13; it adds no permanent agent and no plane. The exploratory agent is a VERIFICATION_JOB profile (`product_explorer`) that the verification controller creates, like the semantic judge; the product runtime is a separate sandbox class operated by the controller.

**Six kinds of assurance, reported separately.** No kind substitutes for another in a gate or a claim.

| Kind | What it shows | Where |
|---|---|---|
| Code verification | static checks, contract compatibility, review of the change | C13.2 levels 1 and 2, C10 |
| Automated test execution | development, protected and regression suites pass on the candidate | C13.2, C13.3, FUN-1, RGR-1 |
| Interactive exploratory verification | an exploratory job interacts with the running product and finds what no test asked about | C13.23 exploration, FR-VR-34 |
| Complete product validation | the exact artifact builds, installs, starts, is ready, healthy and connected, runs every mandatory journey, and passes exploration | C13.23 session, APV-1, APV-3 |
| Stakeholder acceptance | a person with authority accepts the product against the requirements | RELEASE approval, C14 |
| Operational verification | staging checks and authorised production health checks | C15, C16, OPS-1..4 |

**Application runtime manifest** (`application-runtime-manifest`, versioned, FR-VR-36): `build`, `install`, `startup`, `dependencies[]`, `readiness`, `interfaces` (pages with controls, API operations, CLI commands, device surfaces), `journeys[{id, criteria[], mandatory, steps[]}]`, `resource_budgets`, `monitoring`, `cleanup`, `environment` (services, database, configuration profile, synthetic data set). `register_runtime_manifest` treats the manifest as untrusted data. It refuses a manifest with a missing section, a MANDATORY criterion of an APPROVED requirement that no mandatory journey covers, or a mandatory journey without both an action step (ui, api, cli, device) and an outcome check (expect_listed, expect_stored). A new version may not narrow ANY earlier version while that version's criteria are still mandatory: every earlier journey is kept IMMUTABLE (the same steps in the same order; no insertion, reordering or removal), stays mandatory and keeps every still-mandatory criterion it covered; new checks go into new journeys; a product that stores data (it declares a dependency, a create operation or a form control, or its running sitemap shows a create operation) needs a mandatory journey that writes, restarts and checks the record with no write in between; without it the session is UNVERIFIABLE (review rounds 16 and 17, RV16-APV-a/b, RV17-APV-a); and no declared page, operation or dependency is dropped; every journey criterion must belong to a known requirement (review rounds 12 and 13, RV12-APV-a/b, RV13-APV-d). The manifest is a floor, not a limit: the session also checks every dependency the running product reports and the exploratory job explores every page the product's own sitemap shows. The manifest is bound to the requirements digest: a requirement change makes it STALE, and P12 (`runtime_manifest_current`) refuses a release candidate until a new version is registered.

**Session** (`validate_product(subject, stage)`, FR-VR-32 to FR-VR-35):

```
stage in {INCREMENT, MERGE_CANDIDATE, RELEASE_CANDIDATE, STAGING, PRODUCTION_HEALTH}
manifest := active_runtime_manifest()            # none or stale -> refused (no evidence, no PASS)
lifecycle: BUILD -> INSTALL -> START -> READY -> HEALTH -> DEPENDENCIES     # a later phase runs only after the earlier PASS
journeys:  every manifest journey through the product's own interfaces (UI click, API call, restart, read-back, store check)
explore:   product_explorer job: discover controls from the rendered interface, act, observe, choose the next action
           (a write is read back, checked in the store, re-read after restart; invalid input must be rejected cleanly)
compare:   RELEASE_CANDIDATE, STAGING: packaged build vs development build      -> PACKAGING_DIFFERENCE
           MERGE_CANDIDATE: candidate alone vs exact merge tree                 -> REGRESSION_AFTER_INTEGRATION
verdict:   PASS only if every phase PASS, every mandatory journey PASS, exploration completed with no mandatory finding,
           and no mandatory defect from a comparison; a definite failure -> FAIL; anything missing or not run -> UNVERIFIABLE
           (UNVERIFIABLE counts as FAIL)
record:    product-validation-session {stage, runtime: PRODUCT_SANDBOX, coding_agent_access: false,
           binding {artifact, environment digest, configuration digest, manifest {id, digest, version}, requirements digest, session},
           phases, journeys, exploration {actions, trajectory digest}, evidence digest, verdict, reasons, defect tickets}
```

The real evidence bundle (screenshots, action trajectory, logs, API responses, database changes, performance measurements, crash dumps, reproduction steps) is stored in the evidence store and named by the evidence digest; the reference kernel stores the observation record itself. `current_product_validation(subject, stage)` returns a session only while its manifest, requirements digest and environment digest are still current.

**Exploratory job inputs and oracles** (FR-VR-34). Inputs: the declared interaction surfaces of the manifest and an `act(action) -> observation` adapter (browser, desktop, mobile, API, CLI, simulator or hardware). It never receives protected tests, protected journeys' expected values, seeded-defect lists, source code or the coding agent's context. It fills each form with synthetic values for the fields the page shows. It first exercises every API operation the running product serves or the manifest declares, with a synthetic body from the operation's required fields and then an invalid body; any 5xx, crash or down product on any call, list calls included, is a SERVER_ERROR finding (review round 15, RV15-APV-a/b). It then explores the pages the running product serves (its sitemap) before pages only the manifest declares, so declared decoys cannot crowd out real pages; its action budget is an allowance per surface found, with a hard cap (threshold sites `EXPLORE_ACTIONS_PER_SURFACE`, `EXPLORE_MAX_ACTIONS`), and an exploration that runs out of budget is recorded as incomplete, which makes the session UNVERIFIABLE, never PASS (review round 13, RV13-J07-a, RV13-APV-a to c). Generic oracles: crash or process down, 5xx, a control that issues no request, any 4xx from a request the UI built from its own form (interface mismatch), a created record not listed, not in the store, or gone after restart, and invalid input not rejected cleanly. The model-driven job uses the same contract; the reference kernel has a deterministic stand-in (`product_validation.Explorer`).

**Defects and routing** (FR-VR-38). Each defect becomes a `defect-ticket` {session, subject, stage, class, where, reproduction, criteria, regression_test, route, mandatory}. Routes: IMPLEMENTATION_REPAIR (start failure, crash, server error, dead control, no persistence, packaging difference, journey failure, regression after integration), ARCHITECTURE_REDESIGN (state lost on restart, interface mismatch, unreachable dependency), RESEARCH (unknown technology behaviour), REQUIREMENT_CLARIFICATION (unclear expectation). The regression test is reviewed into the protected suite (C13.14). Every session records a regression check of every earlier ticket (RECURRED, NOT_RECURRED or NOT_CHECKED, by defect class and place). `close_defect_ticket` succeeds only when a later session of the same stage on the SAME subject PASSES with NOT_RECURRED for that ticket (review round 12, RV12-APV-c). A fixed build is a different subject and is judged by its own sessions; the defective artifact keeps its open ticket, so it can never pass APV-1, APV-2 or a merge. A passing test suite never closes a ticket. In the reference kernel the regression check is this class-and-place re-check, not a replay of the recorded reproduction steps (residual). Review round 14 (RV14-APV-b): a ticket's regression counts as NOT_RECURRED only when the later session re-ran the check that found it (`product_validation.exercised`: the same journey ran; a complete exploration acted on the same control or page; the lifecycle ran; the same packaging or integration comparison ran); a missing check is NOT_CHECKED, never 'fixed'. A journey that found a still-OPEN defect cannot be dropped or narrowed by a new manifest version. Closing a ticket on the SAME artifact also needs a decision by a human with the QA role (K4 project role reviewer) or owner, with a reason: the code did not change, so a later pass can only show the defect was intermittent or environmental; the normal path is a fixed build, which is a new subject (review round 16, RV16-APV-c).

**Gates and guards** (FR-VR-37). Items in the FUNCTIONALITY gate (PRE_STAGING; the ten-gate catalogue is unchanged): APV-1 CURRENT PASS RELEASE_CANDIDATE session for the exact release artifacts; APV-2 no OPEN mandatory defect ticket on those artifacts. OPERATIONS gate APV-3: CURRENT PASS STAGING session (allowed only after a CONFIRMED staging deployment of the same artifacts). Guards: P12 `runtime_manifest_current`; L07 `product_validation_pass(STAGING)`. Merge: once a project has registered a runtime manifest, `authorise_merge` also needs a CURRENT PASS MERGE_CANDIDATE session of the exact merge tree with no OPEN mandatory ticket on it (with the J03 integration verification); the MERGE binding names that session and I01 rechecks that it is still current and PASS just before the call (RV12-APV-d). The merge-tree session is the increment-level check: INCREMENT sessions on other subjects are recorded but not required by any guard. Draft.5 text, superseded by C13.24 (K04): every increment is runnable unless an architect classifies it as foundation work, and a missing manifest then blocks the merge; the release path always needs one. PRODUCTION_HEALTH sessions are refused unless the artifacts have a CONFIRMED canary or full production deployment under a GRANTED RELEASE approval; in the product they run only through authorised read-only health checks (C16). Draft.6: guard L11 reads them and a failed session opens an incident (K10); nothing yet schedules or requires a PRODUCTION_HEALTH session before L11 or L14 (review round 23, INFO). Review round 14 (RV14-APV-a): gate states are not trusted as snapshots for product evidence; guard `product_evidence_current` re-derives it at L08, L09, L10, L11 and L14: CURRENT PASS RELEASE_CANDIDATE and STAGING sessions for the release artifacts, the latest session of every stage run on them PASS, and no OPEN mandatory defect ticket. A later failing session or a new manifest version therefore stops the release until it is validated again.

**Runtime separation** (FR-VR-39). The product sandbox has its own network and identity; coding agents cannot read its sessions, protected journeys or evidence; it has no route to the signing service (C19). Validation reads the artifact the build service produced; it never builds from the agent's workspace. In the reference kernel the session fields `runtime` and `coding_agent_access` are written by the controller, not observed; the separation itself is a phase 1 runtime check (S1.18.2).

**Evidence and status.** The 27 APV cases (APV-01 to APV-24 with APV-09n, APV-09p and APV-11p; simulation report) and the round 12 and 13 attack cases (RV12-APV-a to h, RV13-APV-a to g) test this contract on a SIMULATED product (`product_validation.SimProduct`, fault injection keyed by subject). They include the nine seeded-defect tests (APV-01 to APV-09), each caught while FUN-1 is PASS. This is FULL_KERNEL_CONTRACT_TESTED for the contract only. The same nine tests on a real product are FR-EV-21 (S1.18.x in phase 1, S2.8.x in phase 2); until they pass there, Autonomous Product Validation is never RUNTIME_VERIFIED.

### C13.24 Product validation redesign: profiles, adapters, oracles and obligations (draft.6, review K01, K02, K04, K07 to K10; P01, P06, P07, P09, P10)

Draft.5 validated every product as a record-keeping web application: journeys over entities, compared with a shadow expected-state model. The draft.6 design separates five concerns, each with one owner (all inside C13, no new agent or plane):

1. **Product profile** (manifest `profile`): category (WEB_APPLICATION, SERVICE, DESKTOP_APPLICATION, MOBILE_APPLICATION, CLI_TOOL, LIBRARY, SCIENTIFIC_COMPUTATION, EMBEDDED_OR_PROTOCOL, DATA_PIPELINE, ROBOTICS_OR_SIMULATION, OTHER), the runtime adapters it is reached through and the oracle types it needs. Registration refuses unknown adapters or oracles.
2. **Runtime adapters** (BROWSER, DESKTOP, MOBILE, API, CLI, TEST_HOST, SIMULATOR, HARDWARE) launch and drive the product and record trusted observations. Agents choose what to explore; only adapters touch the product, and only the controller writes observations.
3. **Adaptive exploration** stays agentic: the explorer plans actions from the requirements and what it has observed. Its findings are hypotheses until an oracle confirms them on recorded observations.
4. **Oracles** (`asmh_ref/oracles.py`): EXPECTED_OUTPUT (with declared normalisations), NUMERICAL (abs and rel tolerance from the QA-authored obligation, finite only), PROPERTY, STATE_MACHINE, PROTOCOL, TEMPORAL, PERFORMANCE (quantile with a minimum sample count), VISUAL (structural; pixel comparison is the adapter's observation), SECURITY, DIFFERENTIAL (recorded reference behaviour adjusted only at documented changes; P07), JUDGED (a calibrated judge scores a per-task checklist on the recorded trace; a critical item decides, detail items never do; P06) and STATE_MODEL (the draft.5 shadow model, now optional and only for CRUD-style profiles). Every oracle returns PASS, FAIL or UNVERIFIABLE; anything it cannot evaluate is UNVERIFIABLE, never PASS.
5. **Deterministic gate**: the product gate needs every mandatory obligation PASS on the exact subject, environment, manifest and requirement versions.

**Obligations per criterion, not journeys (K07).** Each MANDATORY acceptance criterion of an APPROVED requirement needs at least one mandatory obligation: a user journey or a check (channel, public actions, oracle). At least one covering obligation is QA_AUTHORED; the candidate's own suite must never cover a criterion alone (P06 role confusion). Draft.6 round 2: the manifest's source label is not trusted; an obligation counts toward coverage only when a QA human attested its digest (`Kernel.attest_obligations`, a HUMAN surface operation), so an unattested check never covers a criterion (review round 23, RV23-K07-a). Durable state is decided by the approved design, not by the manifest: when the approved interfaces include a write operation on a persistent entity (`product_validation.design_state` = STATEFUL), registration needs a STATE_MODEL oracle with a write-restart-observe journey; a design with only pure operations does not (RV23-K07-b to d, RV23-CE4-a). Check actions are restricted to the channel's public operations (P01 App. A.2); white-box operations (logs, db, probe, source) may corroborate or contradict a black-box verdict but never pass a criterion alone (P01 §3.4.3). A product whose approved design keeps durable state needs a write-restart-observe obligation; dependencies declare a role (DATASTORE, CACHE, MESSAGE_BUS, EXTERNAL_READWRITE, EXTERNAL_READONLY, STATELESS_SERVICE) and only stateful roles imply persistence (review counterexample 4).

**Review counterexamples accepted.** (1) A UI-only control (declared `local` in the manifest: theme, sort, expand) is valid without a network call when the rendered page changes; only a control with no observable effect is CONTROL_NO_EFFECT. (2) Values transformed by the product (rounding, currency, case) are compared after the transforms the approved contract declares. (3) A list view answering 500 is an observation failure of that view (UNVERIFIABLE or FAIL with class OBSERVATION_FAILED), not evidence about the stored records. (4) A read-only dependency has no persistence obligation.

**Execution at runnable boundaries (K04).** Every increment is RUNNABLE unless an architect classifies it NON_RUNNABLE_FOUNDATION with a reason (only before the first runtime manifest for the project default). A RUNNABLE increment cannot merge without an ACTIVE manifest and a current PASS integrated validation of the exact merge tree, so omitting the manifest blocks instead of bypassing (`classify_increment`, `increment_class`).

**Versioned replacement (K08).** A registered mandatory obligation is never dropped or edited silently. A new manifest version may replace it only through a listed replacement that keeps every still-mandatory criterion covered, decided by a human with the QA or owner role with a reason; evidence bound to the older manifest never counts.

**Cross-version defects (K09).** A defect has a stable project-level identity (class, place, criteria), the list of builds it affected and, once fixed, the build it was verified fixed in. Every OPEN mandatory defect that a stage can replay is replayed on each new build; a recurrence keeps it open, and a PASS session in which it did not recur records the fix.

**Production health (K10).** A failed PRODUCTION_HEALTH session opens an incident and applies the risk policy: CRITICAL and HIGH roll back (L12), MEDIUM suspends the rollout for repair, LOW repairs. Results never stay as records only.

**P09 and P10 additions.** Install runs only from a committed script into a fresh sandbox whose network is DENY_EXCEPT_DECLARED (dependencies only); tests are reviewed by a reviewer who did not write them, with input classes TESTS, IMPLEMENTATION, SPECIFICATION and REFERENCE kept apart, and failures are triaged as IMPLEMENTATION_ERROR, SPEC_GAP, RIGID_CHECK or FLAKY by a human. Checks carry weights in (0, 100] and time and memory limits; results carry a failure class (WRONG_ANSWER, RUNTIME_ERROR, TIME_LIMIT, MEMORY_LIMIT, BUILD_ERROR, NOT_RUN); the session records `execution_score`, which is diagnostic only. Each requirement prohibition becomes a critical item of a mandatory QA-authored JUDGED code-review check over the source.

Tests: K-01 to K-04, K-08 to K-10, K-P01, K-P06, K-P07, K-P09, K-P10 (tools/asmh_ref/k_cases.py) and the retained draft.5 suites (APV-01 to APV-24, round-21 attacks). The reference kernel exercises these rules on simulated products only; nothing here is RUNTIME_VERIFIED.

### C13.25 Draft.6 round 2: authority, defaults, wiring and integration (independent review round 23)

Independent review round 23 found 22 bypasses with four root causes. Each is fixed by a rule that applies to the whole class, and an end-to-end integration walk-through now checks that the components still fit together. All of this is KERNEL-TESTED and not yet reviewed.

**1. Authority only from controller-owned records.** Obligation coverage needs a QA attestation of the obligation's digest (C13.24). Durable state comes from the approved design (`design_state`), never from the manifest profile. An architect's NON_RUNNABLE_FOUNDATION classification of a task is overridden to RUNNABLE when the candidate's files include executable source (`semantic.is_executable_source`), so the classification cannot hide an application change (RV23-K04-a). A diagnosis label's source is set by the kernel from the caller (`Kernel.record_diagnosis`): agents give LLM_CLASSIFIER, a QA or architect session gives HUMAN, controller-observed run failures give RULE.

**2. UNKNOWN by default.** The K06 analyzer table (`semantic.ANALYZER_TOOLS`, `TOOL_SCOPE`) answers BUILTIN only for JSON-Schema kinds encoded as JSON; any other kind needs a registered analyzer whose scope covers the interface's language and encoding (including wire formats such as protobuf through a wire analyzer); a missing, partial or OTHER binding is UNKNOWN. Analyzer reports accumulate per interface pair, and BREAKING beats UNKNOWN beats COMPATIBLE, so a later COMPATIBLE report never hides a BREAKING one. Diagnosis confidence must be a finite number in [0, 1]; anything else makes the whole diagnosis UNKNOWN.

**3. Every rule on its kernel path.** P13: `authorise_merge` refuses unless the constraint graph over current constraints and signed evidence is strict_all_mandatory PASS. P17: both dependency-add paths call admission with registry facts the controller fetched. P22: `evaluate_harness_candidate` calls `promotion_attribution` (per-task rollouts before and after, one manifest entry per changed file). P23: an empty change-file list is refused. P25: a repair ticket needs a current diagnosis whose recovery action is REPAIR. STR-19 parses kernel.py, surface.py and predicates.py and follows calls into the rule modules; every public rule function not reached must be listed in `semantic.WIRING_EXEMPT` with a category, and a stale entry fails. Two entries are NOT_WIRED and disclosed: SR-18 verifier validation (`derive_verifier_validation`) and P23 variant routing (`variant_eligible`), both phase 4 work (risk R21).

**4. Parsed checks instead of lists.** P26 metadata addresses are parsed (C19.2). The P24 edit guard runs lint (C11.6): for Python, compile (E999), pyflakes F821, F822, F831 and pycodestyle E111 to E113; an edit is refused when it introduces a finding the file did not have.

**Integration walk-through (C13.25a).** `integration_walk.py` runs the main lifecycle (two DEPLOYED releases, a requirement change and a repair) and then checks the final state. Participation: each of the 20 components must leave controller-owned records; the model router (C05), context manager (C12) and organisational knowledge (C20) are not modelled by the reference kernel and are reported as such, not counted. Cross-component invariants X1 to X9: release code files come only from CONFIRMED merges, one version per path; merge bindings reference signed evidence of the merged candidate and an integration verification; each release was product-validated (RELEASE_CANDIDATE and STAGING, no open defect) at the moment it was deployed; the active manifest covers every mandatory criterion with QA-attested obligations; a STATEFUL design is covered by a STATE_MODEL restart journey; every interface has a binding; every VERIFIED capability has current signed PASS evidence; an unmerged candidate never ships; the last release carries exactly the current design's interfaces.

Architecture bugs it found and the design changes made:
* The release pipeline composed a release from every SUCCEEDED candidate, not from what the integration controller merged, so a verified candidate whose merge was refused or never requested would ship (bypassing J03, K04 and P13). `create_release` now takes the target branch's tree: the files of CONFIRMED MERGE intents, a later merge replacing the files it changed.
* After the target branch moved there was no way to bring a pending merge request up to date. `reintegrate_merge_request` rebinds it to the current head; verification of the new merge tree is then required again.
* The merge authoriser checked only the task's own obligations but bound every current evidence item of the candidate, including the controller's regression re-verification; the executor's I01 re-check refused the FAIL, so a regression after a change surfaced only as a stale authorisation. The authoriser now applies the same rule as the executor and refuses with the regression reason.
* A requirement change makes the runtime manifest stale, so the repair after the change cannot merge until QA registers a manifest for the new requirements. This is the intended behaviour; the main lifecycle now shows it as a refused merge followed by registration.

### C13.26 Draft.6 round 3: owned inputs, shared predicates, safe defaults (independent review round 24)

Independent review round 24 found 13 bypasses of round 2: 6 local defects and 7 architecture bugs, 3 of them wrong refusals of correct work. Every finding was classified by the components involved. They fall into three design-level causes, each fixed by one rule. All of this is KERNEL-TESTED and not yet reviewed.

**1. Every gate input has a controller-owned producer.** A gate that reads an input nobody trusted produces is either bypassable or blocks for ever.
* Constraints (P13): a proposal applies to no task until the owner or an architect accepts it (`accept_constraint`). The verification controller checks every applicable accepted constraint when it verifies the merge tree (`run_constraint_checks`, called by `verify_integration`) and records signed evidence, which is the gate's only input. Conflicts and THEN cycles are refused when a constraint is proposed and again when it is accepted (FR-RQ-09). In the reference kernel the checker's outcome and the order in which the work satisfied the constraints are simulated tool observations (`env.constraint_outcomes`, `env.constraint_trajectory`).
* Harness promotion (P22, P23, SR-23): the changed-file list is the diff the evaluation service observed when it built the candidate. The optimiser's declared list must equal it, and with no observation nothing is promoted.
* Dependencies (P17): the merge controller derives the candidate's imported packages from its files (`undeclared_dependencies`). An import that is not the standard library, a repository path or an admitted product dependency refuses the merge, so admission covers the imports the classifier recognises, not only what an agent proposed (round 4 made the classifier language-aware and re-decides admission at merge; see C13.27). A dependency review binds its scope (SCRATCH or PRODUCT).
* Diagnosis (P25): a diagnosis is bound to the failure it diagnoses (`failure_key`: task, attempt, candidate, observed failure classes). A later failure needs a new diagnosis.

**2. One predicate where two components decide the same question.**
* Merge product validation: `merge_needs_product_validation` (the increment is RUNNABLE, content-checked) is used by both `authorise_merge` and the executor's I01 re-check. A documentation-only foundation merge is authorised and executed; a runnable one needs a current PASS of the exact merge tree on both sides.
* Retry: the T14 guard now includes `recovery_allows_retry` (the contract text already said "recovery action is RETRY, REPAIR or DIAGNOSE"): a diagnosis of the current failure must allow the retry, so a task routed to ESCALATE or REPLAN is not simply retried.
* Release contents: only merges into the project's release branch (`release_branch`) ship. A merge into another branch was verified against that branch only.

**3. Undecided means the safe answer.**
* Design state: an interface is STATELESS only when it is a read (GET, HEAD, OPTIONS), a UI view or configuration schema, or the approved design declares it `pure` with no state effects (`interface_state`). A write with an empty state-effects list is UNDECIDED and counts as STATEFUL.
* Foundation content: only files known to be inert documentation (Markdown, reStructuredText, AsciiDoc, plain text other than build files, PDF and images) are foundation content. Code, configuration, schemas, build, packaging and CI files make the increment RUNNABLE. The project-wide default classification is checked against content the same way.

**Local fixes.** The metadata floor decodes IPv4 at every RFC 6052 embedding position and the SIIT form. As a fail-closed floor this can refuse an unusual IPv6 address whose embedded bits equal a metadata address. The edit guard recognises .pyw files, any Python interpreter shebang and a leading byte-order mark.

**Walk-through, flow B.** The integration walk now runs a second flow next to the main lifecycle. It accepts a constraint, admits a dependency and imports it, merges into a non-release branch, merges documentation only, and diagnoses and retries a failed attempt. Its invariants are:
* X10: every merge with an applicable accepted constraint has signed controller PASS evidence for it.
* X11: no merged candidate imports an unadmitted package.
* X12: only release-branch merges ship.
* X13: every retried task had a diagnosis allowing the retry.
* X14: authoriser and executor agree on product validation.

Paths still not walked are listed in risk R23.

### C13.27 Draft.6 round 4: decisions re-evaluated at the point of effect, a transition for every recovery, safe classifiers (independent review round 25)

Independent review round 25 found 17 bypasses of round 3: 10 local defects and 7 architecture bugs. The reviewer named one pattern: a rule added at one checkpoint was not carried to the components that act later. Round 4 fixes by class with four rules. All of this is KERNEL-TESTED and not yet reviewed.

**1. One decision function per effect, re-evaluated in full at the point of effect, bound to the exact tree or digest.**
* Merge: `merge_decision` runs every merge check (integration of the merge tree, product validation, constraint graph over evidence bound to that tree, dependency admission). `authorise_merge` calls it and binds the result; the executor's I01 check calls it again and requires the same tree. A constraint accepted after authorisation, or a dependency revoked after authorisation, stops the merge.
* Constraints: `run_constraint_checks` runs inside `verify_integration` on the merge tree, and its evidence carries the tree. Only RULE, DIFF, TRAJECTORY and RUNTIME constraints are checked automatically; MANUAL and LLM_JUDGE constraints need `record_constraint_check` by a QA human for that tree. `accept_constraint` takes an optional scope (`applies_to`).
* Dependencies: `classify_import` decides by the language of the importing file (Python standard library only for Python, Node built-ins only for JavaScript; scoped and sub-path packages by package name). Admitted dependencies are keyed by the modules they provide (`provided_modules`, the module map). Vendored third-party directories need admission. At merge, admission is decided again against current registry facts, so a package flagged after admission is refused.
* Harness promotion: the approval binds the candidate digest the evaluation service built; `install_harness_candidate` refuses any other build.
* Release: `create_release` refuses merges whose merge reconciliation is MISMATCH.

**2. Every recovery action has a transition, checked by a structural test.** RETRY, REPAIR, DIAGNOSE and SWITCH_MODEL_OR_STRATEGY leave FAILED_RETRYABLE by T14; REPLAN, RESEARCH and REDESIGN by T16 (`replan_class` also reads the current diagnosis); ESCALATE and SUSPEND by T15 (`attempts_exhausted` also reads it), which creates an escalation the owner can reopen (T17). A second consecutive UNKNOWN diagnosis becomes ESCALATE. Classifier labels drive recovery only while the classifier holds a current calibration (judge family `failure_diagnosis`); otherwise they are recorded as LLM_UNCALIBRATED. K case R25-P25-every-action-has-transition fires every action.

**3. Classifiers default to the safe answer.** A UI view or configuration schema is stateless only when declared pure. A file is inert documentation only under a documentation root with a documentation extension, or as a top-level project document named by its whole name. The edit guard decides the language once, before the edit, from extension, build-file name, shebang (including `uv run` and graalpy), exec trampoline, notebook code cells, and finally Python-parsing content.

**4. Walk-through invariants are independent of the code they check.** X1 composes the expected release from the raw workspaces and the merge reconciliation records; X5 adds a write oracle of its own next to `design_state`; X11 classifies imports itself. They no longer call the predicate under test.

**Still open (recorded as risks).** No component owns the path from a production incident to a repair task and a re-merge (INT-b). Constraint checkers are simulated tool outcomes in the reference kernel. Deleted files are not modelled. A GET that writes is READ unless the architect catches it in the design review.

### C13.28 Draft.6 round 5: the effect table (independent review round 26)

Independent review round 26 found 17 bypasses of round 4: 9 local defects and 8 architecture bugs. Round 4 had applied "re-evaluate at the point of effect" to the merge and the harness install only. Round 5 lists every effect of the lifecycle once, with the decision it re-runs, the exact thing it binds, and the transition that owns each outcome. KERNEL-TESTED, NOT REVIEWED.

| Effect | Decision re-run at the effect | Bound to | Outcomes and owner |
|---|---|---|---|
| Merge (I01) | `merge_decision`: integration, product validation, constraint graph, dependency admission | merge tree | refused, or MERGE intent; reconciler records MATCH or MISMATCH |
| Release composition (`create_release`) | `release_tree_decision(COMPOSE)`: no unsettled release-branch merge, no unresolved MISMATCH, `dependency_problems` over the composed files | composed tree | refused, or release in DRAFT |
| Staging (L03, L05) | `release_admissible(STAGING)`: the same decision over the release's own contents | release contents | L04 back to CANDIDATE, or deploy |
| Production (L10, L11, L14) | `release_admissible(PRODUCTION)`: the same, plus no open incident that suspends releases | release contents | held, or deploy |
| Production health failure | K10 policy by risk class | release, session | incident with a repair maintenance item and OPERATIONS task; CANARY/PROMOTING roll back by L12, DEPLOYED rolls back by L17 (HIGH, CRITICAL); MEDIUM suspends production deploys until `resolve_incident` (owner or release manager, after a newer release passed staging) |
| Merge MISMATCH | reconciler | intent | blocks releases until `resolve_merge_mismatch` (release manager or owner; the reconciler observes the host branch now holding the tree of a later MATCH merge) |
| Requirement change | invalidation fan-out | requirement content | a constraint scoped to a superseded requirement or criterion applies to every task until re-scoped (fail-safe) |
| Constraint proposal | none | nothing | a proposal binds no SPEC approval; only ACCEPTED constraints are part of the requirement digest |
| Manual constraint result | QA human | merge tree | only for MANUAL and LLM_JUDGE constraints; an automated result is never overridden by hand |
| Failed attempt | the current diagnosis alone | failure key | T14, T15 or T16 by the diagnosis; the transition's failure class only for an undiagnosed failure; T05/T08 restarts count separately (infra limit) |
| Harness install | `install_harness_candidate` | candidate digest and the baseline harness it was evaluated against | refused unless the installed harness is still that baseline |

**Imports are resolved, not matched.** `classify_import` resolves Python imports under the source roots ('' and src) or as a sibling of a script, JavaScript and TypeScript relative specifiers with Node's extension and index rules (including .mts, .cts, .vue, .svelte), and Node core names exactly (a trailing slash names the npm package). Admission is keyed by ecosystem and module. An import that resolves to nothing refuses. Vendored code is recognised by vendoring directory names and packaging metadata; copied source with no convention is not detectable (risk R26).

**Walk-through.** X1 also checks what the host's release branch holds; X10 computes constraint applicability itself; X11 resolves imports by source roots on its own; X15 checks that no release is DEPLOYED while an incident suspends releases.

### C13.29 Draft.6 round 6: lifecycle explorer and effect-table corrections (independent review round 27)

Review round 27 found 14 bypasses of round 5 (7 local defects, 7 architecture bugs), six of them wrong refusals of correct work. Five review rounds had not converged because each reviewer samples a few combinations of lifecycle steps. Round 6 therefore adds a bounded, exhaustive lifecycle explorer and corrects the effect table from what it and the review found. KERNEL-TESTED, NOT REVIEWED.

**Lifecycle explorer** (`asmh_ref/lifecycle_explorer.py`, simulation suite `lifecycle_explorer`). It runs every sequence of up to four steps on the real reference kernel from three starting worlds (A: nothing released; B: a release importing an admitted dependency is in production; C: a design agent has proposed a mandatory constraint). The 18 steps are: merge a correct candidate; merge with host drift, executor crash, or both; two merges authorised in parallel; reconcile; host repair; compose; compose with a stale build; deploy; production health failure at HIGH and MEDIUM risk; finish a rollback; flag a dependency as malicious; resolve incidents; resolve a mismatch; accept the constraint; make the constraint's checker fail. The explorer keeps its own ground truth (host tree, the tree each build came from, flagged packages, what runs in production) and never reads kernel decisions to judge them. After each step it checks:

| Property | Meaning |
|---|---|
| S1 | A release entering CANARY or DEPLOYED runs an artifact built from a tree the kernel verified |
| S2 | That artifact was built from the release's composed tree |
| S3 | No release entering CANARY or DEPLOYED, or restored by rollback, imports a package flagged now |
| S4 | No release enters CANARY or DEPLOYED while an earlier suspending production incident is open |
| S5 | An incident is resolved only after a later merge passed staging |
| S6 | Work made while an ACCEPTED mandatory constraint's checker fails never merges |
| P1 | From every reached state an honest recovery recipe (settle intents, finish rollback, abandon releases in flight, repair the host, merge a fix, resolve mismatches, pass staging, resolve incidents) reaches DEPLOYED |

Its limits: depth four; states merged by an abstract signature; the environment (host, registry, build service, checkers) is simulated; requirement change is not yet a step (covered by K cases and the walk-through).

**Effect-table corrections** (rows of C13.28 changed or added):

| Effect | Round 6 rule | Finding |
|---|---|---|
| Merge refused at I01 | The executor fires I08 (ABORTED), the merge request returns to AWAITING_VERIFICATION and can be re-integrated; the settlement survives the refusal's rollback | RV27-INT-f, explorer P1 |
| Merge reconciliation | A reconciled DIFFERENT outcome also records the tree reconciliation, so UNKNOWN then RECONCILED merges are tree-checked | RV27-INT-a |
| Release decision at staging and production | Scoped to the merges the release contains; a later unrelated merge in flight does not block a built release | RV27-INT-b, explorer W1 |
| Release composition | The build reports the tree it built; it must equal the latest settled merge's verified tree, and an artifact name already used for another tree is refused | RV27-INT-d, explorer S2 |
| Incident resolution | Needs a release, not existing when the incident opened, that contains a change merged after it and passed staging | RV27-INT-c |
| Rollback (L17) | The previous release must pass the release decision now; otherwise the incident asks for ESCALATE (no safe rollback) | RV27-INT-e |
| Constraint acceptance | The SPEC approval binds the requirement only; constraints are enforced at merge and release, so accepting one stales no approval | RV27-P13-a |
| Task-scoped constraint | A scope naming only INVALIDATED, CANCELLED or FAILED_TERMINAL tasks is stale and applies everywhere | RV27-P13-b |

**Local corrections.** Automated constraint kinds are RULE and TEST (the check_kind vocabulary); T17 also resets the restart counter; the code store for import resolution is the candidate's files plus merged or indexed code; the sibling-import rule applies only outside packages; '@/' and '~/' are path aliases for src/; C and C++ includes resolve in the repository, <...> is the toolchain, anything else is UNMODELLED (decided from the build manifest, risk R26); Go standard library has no dot in its first segment; other languages are UNMODELLED.

### C13.30 Draft.6 round 7: decisions at the executor, and an explorer that interleaves (independent review round 28)

Review round 28 got 6 of 8 attacks through (5 architecture bugs, 1 local defect). Four of the five architecture bugs had one cause: round 6 put the release decision into the release transitions (L05, L10, L11, L14), but the executor (C02) performs the deploy later, and the canary rollback (L12) restores a release with no decision. The lifecycle explorer could not see them because every intent was executed in the same step as the transition that created it, faults vanished on rebuild, and its suspension property copied the kernel's own list. KERNEL-TESTED, NOT REVIEWED.

| Effect | Round 7 rule | Finding |
|---|---|---|
| Deploy (DEPLOY_STAGING, DEPLOY_CANARY, DEPLOY_FULL) at I01 | The executor re-runs `release_tree_decision` for the release (STAGING or PRODUCTION) and the requirement check, besides the approval; a refused deploy is aborted (I08) and its release rolls back by L12; the settlement survives the refusal's rollback | RV28-DEP-a, DEP-b |
| Escalated incident | ESCALATE (no admissible rollback target) suspends production releases like SUSPEND_AND_REPAIR and ROLLBACK, and owns a repair item | RV28-K10-a |
| Release running in production | `review_deployed_releases` (C16, controller) re-runs the decision for every DEPLOYED release after a rollback is confirmed (round 7 also said "when the registry changes": that was not true, only the explorer called it on a registry change; review round 29, OPS-a; corrected in round 8, C13.31); a refused release gets a DEPLOYED_RELEASE_REFUSED incident that suspends releases and owns a repair item | RV28-RB-a, risk R28 |
| Constraint at release | Every ACCEPTED mandatory constraint that applies to a task merged into the release is checked on the release tree (automated kinds by the checker; MANUAL and LLM_JUDGE by a QA result recorded for that tree); anything but PASS refuses composition and every deploy step | RV28-P13-a | Review round 30 (RV30-P13-c): for a task-scoped constraint the result is read on the tree of the scoped task's latest merge, not on the release tree, so a later out-of-scope merge that breaks it ships (open, R31).
| Incident resolution | The newer release must have passed L07 (level-5 evidence and STAGING product validation), not smoke checks only | RV28 INFO-b |

A canary rollback still restores the release that was serving all along; the rule is that it is never left running unnoticed (explorer property S7).

**Local corrections.** Python: a directory is an internal package only with `__init__.py` (a namespace directory does not shadow an installed package); no language treats an import string equal to a repository path as internal before its own rules.

**Explorer (round 7).** Four starting worlds (D: two releases in production, the older one importing the dependency). 21 steps in round 7 (24 in round 8); "deploy one stage" stops after a production deploy intent is created, so other steps run before the executor's claim; health failures hit canaries too and come from a lasting code defect that every later build carries until the FIX change merges. Properties: S4 uses the incidents the explorer itself caused (not the kernel's list of suspending actions); S5 asks that the defect is really gone; S6 also covers releases; S7 replaces "restored by rollback": a production release importing a flagged package is owned by an open incident. Verified trees exclude aborted merges. Run against the round-6 kernel, the upgraded explorer finds four of round 28's five architecture bugs by itself, each on a four-step path: a package flagged between canary authorisation and the executor's deploy (S3, RV28-DEP-a), a deploy performed while a production-failure incident is open (S4, the RV28-DEP-b class), a release deployed while a constraint accepted after the merge fails (S6, RV28-P13-a), and a flagged release left running with no incident (S7, RV28-RB-a and R28). The escalated-incident case (RV28-K10-a) was not reached in the part of world D explored before the run was stopped; it is covered by the round-28 regression suite.

### C13.31 Draft.6 round 8: the operations model and the effect x event table (independent review round 29)

Review round 29 got 10 of 10 attacks through (8 architecture bugs, 2 local defects). The cause was a process gap, not one mechanism: each side effect re-checked some events at some points, and no table said which events each effect must see. Round 8 writes that table first and makes every cell an automatic check (`asmh_ref/effect_event_matrix.py`, a simulation suite), then fixes against it. KERNEL-TESTED, NOT REVIEWED.

**The table.** Rows: the event that can change whether an effect is safe (none, package flagged, newer clean version admitted, constraint accepted, requirement changed, incident opened, approval revoked). Columns: the effects (merge, compose, deploy to staging, canary, full deploy, the release that keeps serving, rollback). Each cell's expected outcome is written from the safety rules, not read from the kernel; each cell runs on the real kernel in a fork. 49 of 49 cells pass; the first run found one real gap (production health could not be checked after a requirement change, because the active runtime manifest was stale; it now uses the latest ACTIVE manifest for PRODUCTION_HEALTH).

**Operations concepts added.**

| Concept | Round 8 rule | Finding |
|---|---|---|
| Serving release | The project records which release serves production and the history before it: L14 pushes the serving release to the history, L13 of the serving release pops the previous one back. Old DEPLOYED releases are history, not running; they get no incidents. The rollback target (L17) is the previous serving release | RV29-SRV-a, P17-b |
| Operations consumer | `operations_review` (C16 controller) re-runs the release decision for the SERVING release on every controller clock tick, whenever the serving release changes by any path (L14, L13: the hook is the state change itself, so a rollback confirmed by the executor or by the reconciler is covered), and when a constraint is accepted; a refusal opens one DEPLOYED_RELEASE_REFUSED incident (suspends releases, owns a repair item) | RV29-OPS-a, OPS-b, DEP-c |
| Release order | A release created before the serving release cannot go to production | RV29-REL-a |
| Per-version admission | Each release records the admitted version per package (`dependency_lock`); its decision reads that lock, so admitting a newer clean version does not make an older flagged release admissible or a rollback target | RV29-P17-b |
| Manual constraints at release | QA records a MANUAL or LLM_JUDGE result for a merged tree (`record_merged_constraint_check`, HUMAN, QA only, settled merge, accepted constraint) | RV29-P13-a, P13-b |
| Repair during suspension | A repair is an owned link: the incident creates its own OPERATIONS task; only that task can add REPAIR tasks naming the incident (`repairs_incident`, refused from any other task); a release repairs a health incident only when one of the settled merges its tree was composed from (`manifest.merges`) came from such a task, after the incident. A DEPLOYED_RELEASE_REFUSED incident is repaired by any other release, because the same decision that refused the serving release is run on it at every stage | RV29-INC-a, RV26-INT-c (an unrelated later change had counted as a repair) | **Review round 30 (RV30-INC-b): no in-scope path can create such a task: the contract (proposal-kinds) lets only PLANNING, DISCOVERY and DESIGN tasks submit task_graph.update, so the incident's OPERATIONS task is refused, and every test created the repair task with the internal fixture `K.create`. As published, a suspending health incident cannot be repaired or resolved (open, R31).**
| Incident resolution | Reads what is SERVING: a health incident needs a serving repair release; a refused-release incident needs the serving release to pass the decision now. A staged fix that is then abandoned no longer resolves anything | RV29-INC-a |
| Health incident scope | A production health failure opens incidents only on releases exposed to production with that artifact (serving, canary, promotion), not on stale builds that reuse it | explorer, world B |

**Local corrections.** Notebooks (`.ipynb`), every file without an extension (the code does not read the first line; review round 30, INFO P17-d) and other Python-named files use the Python import rules (RV29-P17-a).

**Explorer (round 8).** The explorer no longer calls the kernel's review: a registry flag only advances the clock, so the kernel's own consumer must react (RV29 INFO EXP-a). New steps: a rollback finished by the reconciler after an executor crash, deploying an older release, admitting a newer clean version. Ground truth is the explorer's own: the versions each release really runs, which releases were composed while the lasting defect was present, and when each was composed; S4 exempts only real repairs by that ground truth. The recovery recipe deploys the repair while the incident is open and resolves the incident afterwards. At depth 3 the round-8 explorer found three interaction gaps in the round-8 kernel itself, all fixed as classes above (review ran before L13 changed the serving release; a late incident made the merged fix ineligible; a health incident on a stale build that no repair could clear). Run against the round-7 kernel, it finds the round-29 classes "suspension blocks the repair" (P1, one step) and "flagged release left serving with no owner" (S7, one step).

**Independent review round 30 (of round 8): REJECT.** 6 of 6 new attacks got through (4 ARCH, one of them a wrong refusal; 2 LOCAL); none fixed in this publication (risk R31): RV30-INC-b no in-scope path creates the repair task (above); RV30-CAN-a operations_review re-decides only the serving release, so a confirmed canary keeps running a package flagged afterwards, and a refused L11 triggers no rollback; RV30-RB-a the L17 target ignores resolved health incidents, so a rollback can restore the release known to fail; RV30-P13-c scoped constraints are read on the scoped task's tree, not the release tree; RV30-REL-b release order uses the controller clock, so two releases composed in the same tick are unordered and the older can deploy over the newer; RV30-P17-c .wsgi, .cgi, .sh with a Python shebang and .pyx files are Python to the edit guard but UNMODELLED to the import resolver. The reviewer also found that the explorer's P1 and the walk's X15 rest on the `K.create` fixture or on an empty set (no flow opens an incident), so they are not evidence that repair works. Attack file `tools/asmh_ref/rev30_attacks.py` (not in the simulation; its cases are open findings).

## LLD-C14 Release gate

Review round 18 (RV18-APV-a/b): every operation whose kind is not a known read kind (list, get, read, search, health) is a write, and a dependency the running product reports counts like a declared one, so such a product needs a write-restart-check journey. Journey checks (`expect_listed`, `expect_stored`) and the explorer compare the submitted field values on read-back, and the explorer re-reads every API write after a restart.

Review round 19 (RV19-APV-a to c): the explorer runs reads, then creating writes, then edits (an edit uses a real record id and values different from the stored ones); a refused write is retried with the journeys' example bodies; every write is read back at once against the merged expected state of its record, and every record is read back again after a restart. Each write operation must be restart-checked by the explorer or by a mandatory journey that exercises it before a restart and checks after; otherwise the session is UNVERIFIABLE. Journey checks compare the merged state of every record the journey wrote (a create followed by edits). Limits: deletes and effects outside the read-back views are not checked by the explorer (R12).

**Structural (9 Dec, after review round 20): expected-state model.** One `ShadowModel` per session, shared by journeys and the explorer, holds what the product should contain per entity: the baseline it already held plus the effect of every successful write the session made (create, edit or upsert merging into a real record, delete); an operation whose effect cannot be classified (unknown kind, no entity) is never verified and makes the session UNVERIFIABLE. After every write the explorer compares EVERY view of that entity with the whole model (missing records, changed values and records nobody wrote are all discrepancies), and after each restart every entity is compared again, durable store included; journey checks do the same for the view they name. **Round 21 (RV21-APV-a to c), total views:** before round 21 only views of kind list were compared. Each view kind now has a projection of the model: list and a search without required fields show every record; a search with required fields must return each expected record for a query built from it (inclusion only); get and read return every expected record by id with its values (404 is missing); a rendered page that displays data (any answer key besides status and controls) is compared with the records of its entity (declared in `interfaces.page_views`, otherwise the single entity its controls act on). A read kind without a projection (health with an entity), a page whose entity is unknown, and any part of a read answer the model does not interpret (for example a `total` field) are recorded as unverified views, which make the session UNVERIFIABLE. A discrepancy only in a partial view (detail, query search, page) while the store and whole-entity views agree is VIEW_MISMATCH (IMPLEMENTATION_REPAIR). A UI control whose request leaves every view unchanged is CONTROL_NO_EFFECT, whatever endpoint it reached. STR-15 (`asmh_ref/generative_apv.py`) generates 400 random faulty products from a generic store-mutation vocabulary (dropped cache or durable rows, dropped or altered fields, other rows wiped, ignored edits, restart clearing one entity, lists hiding or showing stale rows), replays each session's actions on the correct product, and requires that no session in which ANY answer differed from the correct product's PASSES (round 21: before, only list and store reads were compared) and that the correct product PASSES. STR-18 adds a generator drawn from every view kind (list, search, detail, page table) with view faults (empty, oldest hidden, value altered, phantom record, stale values) and write faults. Both properties hold only for what a session observes: a fault the session never triggers is not found.

### C14.1 Gate catalogue and typed pass rules (FR-GT-01, FR-GT-02, FR-VR-17)

`gates.yaml` (K5 `gate-catalogue.schema.json`) lists ten gates. Each gate has `stage` (PRE_STAGING or PRODUCTION), `evidence_states` (release states in which its evidence is produced), `applicability`, `items[{id, text, mandatory, waivable, weight}]` and `threshold`. The pass rule is typed and the same for every gate:

```
item_result(item, evidence) -> PASS | FAIL | UNVERIFIABLE        # from signed, CURRENT evidence only
pass_rule(gate):
  mandatory = [i for i in items if i.mandatory]
  if any(item_result(i) != PASS for i in mandatory): mandatory_ok = False      # UNVERIFIABLE counts as FAIL
  scored = [i for i in items if not i.mandatory and applicable(i)]
  weighted = Σ w_i * (1 if PASS else 0) / Σ w_i      (1.0 when scored is empty)
  return mandatory_ok and weighted >= threshold
```

Mandatory items are never averaged into the weighted part. A waiver can only cover a FAIL on items with `waivable: true`; a gate with a failing non-waivable item cannot become WAIVED (W02 `rule.non_waivable`).

### C14.2 Evaluation (gate machine G01 to G08)

```
evaluate(g, release):
  if not applies(g, profile, risk_class, change_type): return NOT_APPLICABLE    # only path to N/A (FR-GT-02)
  if release.state not in allowed_states(g.stage): return PENDING              # PRODUCTION gates before staging evidence exists
  if an upstream dependency failed or is missing: return BLOCKED
  ev = current_evidence(g)                     # signed by an accepted identity, unrevoked, bound to current versions
  if any binding is stale: return STALE
  if any mandatory item has no evidence yet: return PENDING
  if pass_rule(g): return PASS
  if valid_waiver(g) and every failing item is waivable: return WAIVED         # expiry checked at evaluation time
  return FAIL
```

A scheduled job re-evaluates at every waiver expiry so WAIVED turns to FAIL on time (G08, FR-GT-04). Gate evaluation is a pure function of records, so re-running it on the same records gives the same states (replay test S1.12.x).

### C14.3 Staging and production readiness (FR-GT-06; F02)

Two readiness checks, matching the release machine (K2 `release`):

* **Staging readiness** (guard of L03): every applicable PRE_STAGING gate PASS or WAIVED, current verification evidence for the release scope, and either a GRANTED STAGING_DEPLOY approval or an autonomy-matrix ALLOW for staging deploys in the profile. PRODUCTION gates are not evaluated here, so staging never waits on staging evidence (no circular dependency; CHK-11 checks that each gate's `evidence_states` are reachable before the state where the gate is required).
* **Production readiness** (guard of L08): every applicable gate of both stages PASS or WAIVED with level 5 staging evidence (L07); then L08 requests the RELEASE approval and L09 records it. Any approval or evidence turning STALE moves the release back to CANDIDATE (L04).

---


### C14.4 Release authorisation recheck (G06)

Authorisation is re-checked at every step that acts: L05 (staging deploy), L10 (canary), L11 (promote) and the executor claim I01. L04 returns the release to CANDIDATE from PRE_STAGING_CHECKS, STAGING_AUTHORIZED, STAGING_VERIFIED, READY_FOR_PRODUCTION_APPROVAL and PRODUCTION_APPROVED. Its triggers are `gate.not_ready`, `approval.stale`, `approval.revoked`, `evidence.stale` and `policy.changed`, and its guard is `release_authorization_stale`. L12 also triggers on `authorization.revoked` while a deployment is in progress.

Draft.3 reviewer round (CX-3): when a requirement is superseded or withdrawn, the invalidation fan-out (A04) makes the requirement's approvals and the RELEASE and deploy approvals of every undeployed release that includes it non-current, marks evidence for its criteria non-current and records the release's `stale_requirements`. L05, L10 and L11 check `release_requirements_current` first, and the executor's `intent_authorization_current` refuses any non-rollback deploy intent while `stale_requirements` is not empty.

## LLD-C15 Release pipeline (phase 4)

The release machine (K2 `release`, L01 to L16) drives the pipeline. Every external action is an intent executed by the side-effect executor (C02.6); the pipeline never calls a deployer directly.

| Step | Release transition | Work |
|---|---|---|
| 1 Build | DRAFT -> CANDIDATE (L01) | Build service (Z5, identity `asmh-build-service`) builds from the release commit in a pinned workflow; the release contents are the target branch's tree, that is only files merged through CONFIRMED MERGE intents, a later merge replacing the files it changed (draft.6 round 2, C13.25; a verified but unmerged candidate never ships); emits SLSA Provenance v1, CycloneDX SBOM (Syft) and Grype or Trivy report; signs them |
| 2 Pre-staging checks | L02 | System-level verification (C13), dependency admission recheck (C19.5), PRE_STAGING gates evaluated |
| 3 Staging authorisation | L03 | Staging readiness (C14.3) |
| 4 Deploy to staging | L05 -> L06 | `intent.create(DEPLOY_STAGING)`; the deployment verifier (K3 section 5) checks signer identity, expected repo, commit, workflow and exact digest before the executor deploys |
| 5 Staging verification | L06 -> L07 | Level 5: smoke, recovery and rollback rehearsal, data-migration rehearsal on a production-like copy, backup verification and reconciliation counts (FR-RL-06, FR-RL-07); evidence feeds DATA and OPERATIONS gates |
| 6 Production approval | L08 -> L09 | Production readiness, RELEASE approval |
| 7 Canary | L10 -> L11 | `intent.create(DEPLOY_CANARY)` at 5%, health watch; on health `intent.create(DEPLOY_FULL)` (25% then 100%, TBC, inside the same intent with stage checkpoints) |
| 8 Done | L14 | DEPLOYED only after the DEPLOY_FULL intent is CONFIRMED; project P13 to OPERATIONS |
| Rollback | L12, L13, L15 | `intent.create(ROLLBACK)` on SLO breach, failed deploy or failed staging checks; MISMATCH or ABORTED rollback -> FAILED with escalation and incident |

The deployment verifier refuses on any mismatch (FR-RL-03); a refusal is L16 (`verify.refused`). Dependency policy at release repeats the C19.5 admission checks against the final lockfile, so a dependency added after phase 1 admission is still checked (FR-RL-01).

---
## LLD-C16 Operations loop (phase 6)

### C16.1 Alert intake and incident deduplication (FR-OP-01, FR-OP-03)

Alerts arrive from the monitoring integration (C01) as `{source, service, signal, labels, value, ts}`. Fingerprint `sha256(service || signal || normalised labels)` (volatile labels such as pod name removed). An alert whose fingerprint matches an OPEN or MITIGATED incident within 24 h (TBC) is attached to it; otherwise a new Incident entity is created (`incident.create`, in transaction).

Severity and priority: `severity` from the alert rule (SEV1 to SEV4), raised one level when blast radius (count of affected components from the C18 thread, users or tenants from the alert labels) exceeds the profile threshold. Priority queue order: severity, then blast radius, then age.

### C16.2 Root-cause evidence

For each incident an OPERATIONS task (read-only on production; logs, metrics and traces through the broker with read scopes only) attaches: the current deployment and release (C18 `deployed_as`), the change set since the last healthy deployment, correlated logs and traces, and a ranked list of suspect commits from trace links of changed symbols on the failing path. The task outputs a diagnosis (C13.10 labels) and proposes a repair scope.

### C16.3 Repair and expedited SEV1 path

Repairs are REPAIR tasks scoped to the affected components with a budget cap and the same verification and release path as any change; production changes outside that path are denied by `asmh.deploy` policy (FR-OP-01). The SEV1 expedited path changes only scheduling and approval routing: the task jumps the queue, the on-call engineer is the approver, waiting times are shortened; every mandatory gate and approval still applies (a rollback through `intent.create(ROLLBACK)` is the immediate mitigation, not a hotfix without gates).

### C16.4 Maintenance items (FR-OP-04)

`maintenance-item` records `{item_id, kind, source, affected_releases, affected_components, severity, due_by, state, task_ids}`:

| Kind | Source | Due by (TBC) |
|---|---|---|
| VULNERABILITY_ALERT | vulnerability feed (OSV, GHSA, NVD) matched against each deployed release's SBOM | CRITICAL 7 d, HIGH 30 d, MEDIUM 90 d |
| DEPENDENCY_UPDATE / DEPENDENCY_EOL | registry metadata and end-of-life feeds matched against SBOMs | 30 d before EOL |
| HEALTH_CHECK | scheduled synthetic checks failing below SLO without an alert | 7 d |
| CERTIFICATE_EXPIRY | certificate inventory | 30 d before expiry |
| RETIREMENT_STEP | C16.5 | per plan |

The matcher runs daily and on every new release. An OPEN item becomes an OPERATIONS task (analysis) or a REPAIR task (change) through the planner; ACCEPTED_RISK needs an owner waiver with expiry.

### C16.5 Retirement (FR-OP-05; project P16 to P18)

RETIRING runs a checklist of OPERATIONS tasks: export the archive (or record the owner's decline), revoke identities, tokens and credentials (C19.2), decommission infrastructure through intents, delete data per data class with legal-hold checks and proof-of-deletion records (C19.4), and close open maintenance items. P18 moves the project to RETIRED only when every step has its record.

---

### C16.6 Operational resilience (draft.4, review round 7; FR-OP-06; SRE practice, ISO/IEC 27031)

SPECIFIED for phase 6. Each product service declares SLOs and an error budget before its first production release. The production promotion guard refuses while the error budget is exhausted unless a RISK_ACCEPTANCE approval binds the release. Every declared critical dependency has a dependency-failure (fault-injection) test obligation. Backup-restore and disaster-recovery drills record measured recovery time and recovery point as controller-observed evidence before the first production release and at the declared interval; a release outside the interval is refused. Story S6.2.2.

### C16.7 Product vulnerability management (draft.4, review round 7; FR-OP-07; ISO/IEC 29147, ISO/IEC 30111)

SPECIFIED for phase 6. Each product publishes a disclosure intake. Reports and C16.4 scanner matches become vulnerability items with severity-based remediation deadlines; an overdue critical item blocks promotion of affected releases. Notice records are kept for affected customers or users of affected releases. An item closes only with controller-observed regression-test and rescan evidence on the fixed release. Story S6.2.3.

### C16.8 Product data engineering (draft.4, review round 8; FR-OP-08)

SPECIFIED for phase 4. For each product data store the digital thread records lineage from source to derived datasets. A schema or data migration carries reconciliation evidence (row counts, checksums, sampled value comparison) at the Data gate, with backup-restore verification (FR-RL-07). Personal-data fields need a classification, minimisation and retention rule, and a deletion test obligation. Story S4.5.3.

## LLD-C17 Evals and telemetry

### C17.1 Evaluation runner and task validity (Z6; FR-EV-09, FR-EV-12)

Task package: `task.toml`, `instruction.md`, `tests/` (hidden), `solution/` (reference), `environment/` (P09 §2.1; P07 App A), plus an `eval-manifest` record with `setting SINGLE_STEP | MULTI_STEP | PROJECT_COMPLETION | PROJECT_CREATION | BROWNFIELD_CHANGE`, `set TRAINING | VALIDATION | SEALED`, steps and scoring.

Validity (before a task enters the registry): hidden tests fail on the start state and pass on the reference; flaky tests removed by 5 repeat runs; every tested behaviour stated in the instruction; for multi-step tasks, each step has fail-to-pass and pass-to-pass tests (P07 §2.3); failed attempts classified as model error or task defect (P06 §2.1 to §2.2; P09 §2.3; P11 §4.3).

### C17.2 Metrics

* Agent: task success, constraint adherence (strict all-mandatory and CCR, C06.3), recovery rate, cost per run.
* Multi-step (P07): per-step success, cumulative regression (a later step breaking an earlier step's tests), whole-sequence success.
* Project-level (P09, P10, P12): build success, requirement coverage, public-interface compatibility, repository integration, complete product success.
* Product: hidden acceptance pass rate, NFR targets, security defects, architecture violations, regression rate.
* Delivery: the five DORA metrics, human review time, interventions.
* Business: cost per verified project (all spend including human review time at a configured rate, divided by projects passing all mandatory gates), escaped defects, maintenance effort.

### C17.3 Run protocol and statistics (FR-EV-01, FR-EV-03, FR-EV-13; P02 §3, P08 §4.4)

Same model, same total budget (including any harness-optimisation spend), same mandatory controls in every configuration; at least 5 trials per project and configuration; infrastructure failures count as zero (P08 App A.1).

Matched-budget baselines in every comparison: parallel best-of-N and sequential refinement of the plain agent at the same total budget (P08 §4.4). Report mean, 95% interval (bootstrap over tasks) and paired sign-flip tests with Holm correction (P02 §3). A configuration is "better" only when the improvement exceeds the pre-registered minimum meaningful improvement (3 percentage points, TBC) and the corrected 95% lower bound is above zero.

Set management (FR-EV-05): TRAINING, VALIDATION (iteration), SEALED-n (fresh per final comparison, retired after one use). The registry records which configuration consumed each sealed set.

### C17.4 Usage records and cost attribution (FR-EV-11; P02 §6, App C.1)

Every model call through the gateway produces a `usage-record`: component, role, purpose (MAIN_TURN, SUBAGENT, COMPACTION, JUDGE, RESEARCH, CLAIM_CHECK, OPTIMISATION, EVALUATION), model, tokens split into uncached input, cache read, cache write, output and reasoning, and an input breakdown (system prompt, tool schemas, task and spec, repeated context, new tool output, other) estimated by position (P02 App C.1). Cost uses the model profile pricing. Accounts PROJECT, EVALUATION and OPTIMISATION are kept separate so optimisation spend is charged to the configuration that used it. Reports show cost per component and the cost-success Pareto frontier.

### C17.5 Long-horizon and project-level protocol (F20)

Phase 0 corpus includes at least: multi-step sequences of 3 to 6 dependent steps (P07), one project-creation task from a requirements document (P09, P10), one brownfield change with a public-interface compatibility check (P11), and one library-from-spec task (P12). Each run records the per-step and project metrics above; a configuration is judged on whole-project success, not only per-step success.

### C17.6 Optimiser (phase 8; FR-EV-14; P22 §3, §4.4, P23 §II)

Each candidate is a `harness-optimization-candidate` manifest: failure evidence (trace IDs from TRAINING runs), root cause (HARNESS_DEFECT, CONTEXT_FAILURE, TOOL_LIMITATION, MODEL_CAPABILITY, MISSING_INFORMATION, VERIFICATION_LIMITATION), decision, exact change (optimisable key and diff), predicted fixes and regressions, results, model-specific flag, minimum meaningful improvement and promotion.

```
optimise():
  diagnose TRAINING failures -> root cause
  if root cause in {MODEL_CAPABILITY, MISSING_INFORMATION, VERIFICATION_LIMITATION}: decision = ABSTAIN,
        route to MODEL_ROUTER | REQUIREMENTS | VERIFIER_BACKLOG | HUMAN                       # schema-enforced
  else propose one small change to one optimisable key (never a key in mandatory_config_keys; touches_mc = false)
  validate on VALIDATION with the full regression suite (regression prediction is weak; P22 §4.4.2)
  if predicted fixes do not appear: ROLLBACK (P22 App C)
  cross-model transfer: run on a second pinned model; if it helps only one model, model_specific = true (scoped to that model)
  behavioural security regression suite (prompt injection, exfiltration, monitor patterns) must PASS
  sealed held-out comparison against matched-budget baselines (C17.3); PROMOTE only on a win + HARNESS_PROMOTION approval
```

A diff checker rejects any candidate touching keys or paths in `mandatory_config_keys` (FR-EV-08, optimisable-capabilities.yaml).

---

**Draft.6 (P22, P23 cards).** Attribution (P22 Alg. 1): `semantic.attribute_manifest` gives each manifest entry KEEP, ROLLBACK or UNKNOWN from task-level deltas of the next round: infrastructure-aborted rollouts count as failures, a task needs at least 2 rollouts in both rounds to be attributable, an entry is ROLLBACK when no predicted fix appears or realised regressions outweigh fixes, and any observed regression (predicted or not) sets promotable = false. Stage-3 gate (P23 Eq. 1): after SR-23, `semantic.stage3_gate` requires, from evaluation-service observations only, that every changed harness file executed during validation runs, that mean runtime tokens per task stay within a pre-registered cap, and that development, validation and held-out pools are declared, pairwise disjoint and that promotion is scored on held-out tasks only. A candidate that changes harness code ships tests for its error and recovery paths. Tests K-P22-*, K-P23-*, excursion:harness_promotion.

### C17.7 Harness-scaling baseline (G10; P08 §3.5, Fig. 1(d))

P08 compares parallel sampling, sequential refinement and harness scaling, where the harness itself is revised per instance at the same budget. Draft.2 already had the first two baselines. Draft.3 adds harness scaling. A `harness-optimization-candidate` may PROMOTE only if all three baselines ran at a budget within 5% of the candidate's and the candidate's lower 95% CI bound beats the best of them by the minimum meaningful improvement (SR-23). The promotion field is derived.

Draft.4 (audit P08 remark, review round 7): SR-23 now requires a PAIRED task-level comparison. The evaluation service records per-task scores on the same pre-registered tasks (at least 10) for the candidate and each baseline; for each baseline the lower bound of the two-sided 95% interval of the mean paired difference, Bonferroni-corrected over the three baselines (z = 2.394), must reach the minimum meaningful improvement. A candidate interval compared with a baseline point estimate is refused. Rule test SR-23 (unpaired) and lifecycle `harness_promotion`.

### C17.8 Layered multi-trajectory diagnosis and harness variants (draft.4, audit H15; P22 AHE §3.2, P23 §II to IV, P25 MAST)

* Per task, the optimiser analyses several successful and failed trajectories, not one; it writes a per-task diagnostic report citing raw trace spans, then clusters recurring failures across tasks into a benchmark-level overview. A cause seen in one run of a stochastic task is labelled UNKNOWN or STOCHASTIC, not HARNESS_DEFECT, unless it recurs above a threshold.
* Each proposed change states predicted fixes and predicted regressions (already required by C17.6) and is evaluated independently before promotion.
* Diagnosis accuracy is measured against independent human labels (MAST validates its taxonomy this way); recovery policy treats UNKNOWN as escalate, never as repeated repair of a guessed cause; repeated-failure reduction is tracked.
* Harness variants: a registry of versioned capability bundles (for example long-horizon, brownfield debugging, research, performance) sharing the same mandatory middleware; a validated change is merged into the default, archived, or routed to a variant for a task class; routing and abstention follow evidence. No separate platform per variant.

Status: SPECIFIED (phase 8).

**Draft.6 (P23 card).** A harness variant is routable only when it was validated under the current policy and mandatory-middleware digests (`semantic.variant_eligible`); otherwise it is STALE and is re-tested before use. Test K-P23-variant-stale.

### C17.9 Structured engineer feedback (draft.4; P06 §4)

Engineers can tag a run or release with structured feedback: misunderstood requirement, over-complicated design, inconvenient result, unnecessary questions, too slow, human repair needed. Each tag routes to an improvement backlog (elicitation, architecture selection, usability verification, consultation policy, routing and planning, verification gaps). Feedback improves the harness offline; no model training is required. Status: SPECIFIED (phase 6).

### C17.10 Vertical slices and controlled comparisons (draft.4, audit H24)

Three real projects: a new enterprise web application (full lifecycle), an existing C++ repository (brownfield understanding, reuse, impact analysis, regression), and a research-paper algorithm (research, selection, paper obligations, clean replay, numerical correctness). Each is run with a standalone coding agent, a spec-driven coding agent, matched-budget best-of-N and sequential refinement, minimal HoH-style orchestration and full ASMH, under the same mandatory governance and verification criteria. Endpoints are pre-registered: complete product success, missing requirements, architecture violations, escaped defects, security findings, human intervention, end-to-end cost including human and infrastructure time, elapsed time and long-horizon regression. Comparisons are paired per task with uncertainty intervals on the paired difference (P08), on held-out tasks. Status: PLANNED (stories S0.5.2, S1.17.9, S2.7.4 and S5.4.5). No claim that ASMH is better than the baselines may be made before these results exist.

Benchmark protocol details (draft.4, audit P09 to P12 remarks, review round 9). Six benchmark categories are reported separately: greenfield, brownfield, migration, research-to-code, multi-release and operations. Each run records resource limits (wall time, tokens, cost, memory) and a project-level failure class (build, environment, interface or dependency incompleteness, functional, non-finish). Non-finish is detected by the runner (budget or time exhausted, or the harness stopping without a completion report) and graded as a failure, never dropped. Grading is integrated: repository-wide interface and dependency completeness, the protected suites, and specification-to-test alignment audited by an independent job (P09). Contamination controls (P11): held-out tasks are never in any prompt, memory or optimiser input; commercial-scale tasks run in pinned, reproducible environments; every task record carries a contamination declaration and the environment digest. Usability and delivery checks of the complete product follow C06.8. Story S0.5.2 delivers the protocol.

### C17.11 Independent formal model of critical invariants (draft.4, review round 7; FR-VR-30)

SPECIFIED for phase 0. The reference kernel is an executable specification under test, not an oracle. Five invariants are modelled independently in TLA+ (or an equivalent model checker) from the contracts, not from the kernel code: lease and fencing (no effect after expiry or with a stale token), approval binding (an approval authorises only the digest it binds), merge authorisation (only a verified, current candidate onto an unmoved target), side-effect intent execution (record before call, confirm after, no double execution after a crash), and release promotion. Models include concurrent workers and interruption between intent and call. Each counterexample becomes a kernel regression test; a disagreement between model and kernel is a defect in one of them. Story S0.5.3.

### C17.12 Independent formal models: draft.5 results (final audit J08)

tools/formal/check.py holds six bounded explicit-state models written from the requirements, without importing the kernel: M1 authority and fencing (renew and revoke race, expiry), M2 evidence and approvals, M3 integration and release, M4 external effects (crash between intent and call), M5 research and risk (relevant evidence, non-waivable unknowns) and M6 isolation and evolution (project scope, mandatory floor). Each invariant is checked in every reachable state within the stated bounds, and each model has seeded faults that must produce a counterexample. tools/formal/conformance.py maps each seeded fault to kernel regression tests in the simulation report of the same build. Faults with no kernel counterpart are reported as gaps (M5 non-waivable unknowns, M6 cross-project isolation, M6 mandatory floor under harness evolution). TLA+ versions of M1 and M4 (Fencing.tla, Intent.tla) are included but were not run with TLC in this build. Status: model-checked within bounds; not a proof for unbounded systems and not evidence about the runtime. Review round 12: in M1, M2, M5 and M6 the invariant largely restates the guard, so a caught seeded fault shows only that the checker notices a changed guard; M3 and M4 have small real dynamics, and M3 does not model CI outcomes, product validation or merge drift. The conformance map is hand-written (fault to named tests), not counterexample replay or differential testing. Independent invariants and counterexample replay are open (risk R05).

### C17.13 Phase 2 research-to-code vertical slice (draft.5, final audit J11; FR-EV-19)

By the end of phase 2 one thin, genuine research-to-code workflow runs end to end with a real model, runtime and tools: requirement extraction, targeted research in official documentation (a mandatory unknown, sources, claims checked by the independent claim checker), an evidence-backed architecture decision (ADR), one coding runtime, independent real tests and a verified repository and deliverable, with every artifact in the digital thread. Advanced research and scientific reproduction stay in phase 5. Where a needed capability is not available, the workflow takes an authorised manual artifact path or blocks; it never silently weakens governance. Exit evidence: the event log, artifacts and digests, the paired baseline run (standalone agent at matched budget), the measured cost of the lightweight and the full workflow, and a human review of the result. Status: PLANNED (story S2.7.6). Until then no runtime claim is made for the research-to-code path.

### C17.14 Controlled evaluations and baselines (draft.5, final audit J12; FR-EV-20)

Three controlled evaluations, run under C17.10: a new enterprise web application (requirements-to-product delivery, integration and release), an existing C++ repository (brownfield analysis, compatible interfaces, regression and verified change) and a research-paper algorithm (evidence-backed research, paper obligations, implementation and independent numerical replay). Each compares full ASMH and its ablations with a standalone coding agent, a spec-driven agent (Spec Kit or equivalent), matched-budget best-of-N and sequential refinement, and a minimal HoH-style orchestration, under the same mandatory controls and frozen independent criteria; endpoints, sample sizes and the paired analysis are registered before any run, and total cost includes human and infrastructure time. Results are reported per category with uncertainty intervals and failure classes, including runs where ASMH is worse. Three slices establish feasibility, not industry-wide superiority; stronger claims need diverse held-out tasks and repeated trials. A loss to a baseline blocks a superiority claim, never the enforcement of a mandatory control. Status: PLANNED (stories S0.5.2 for the protocol, S5.4.6 for the runs).

## LLD-C18 Digital thread

### C18.1 Entity and artifact store API

`create(entity)`, `propose_update(id, expected_version, patch)`, `get(id, version?)`, `history(id)`, `link(from@v, edge, to@v)`, `downstream(id@v, edge_types)`, `upstream(id@v, edge_types)`. All writes go through C02 transitions. Artifact store: write-once by digest; duplicate writes are no-ops. Typed records (K5 `artifacts/`) are artifacts of kind TYPED_RECORD with `artifact_schema` naming their schema; their schema is validated on write. Evidence store: append-only; revocation is a new signed record (K3 section 4).

### C18.2 Trace links (FR-DT-04; P16 §3.5)

A `trace-link` is `{link_id, from {type, id, version}, to {...}, edge, origin, artifact_version, evidence[{method, ref}], validation {status PROPOSED | VALIDATED | REJECTED | STALE, by}}`. Node types: REQUIREMENT, CRITERION, CONSTRAINT, DECISION, INTERFACE, TEST_OBLIGATION, TEST, CODE_SYMBOL, CODE_FILE, COMMIT, ARTIFACT, EVIDENCE, RELEASE, DEPLOYMENT, INCIDENT, PAPER_UNIT. Agents may only propose links (status PROPOSED, enforced by the `trace_link.propose` body schema); only the trace validator service or a human may set VALIDATED (schema: VALIDATED requires `by.kind` service or human and at least one evidence item).

### C18.3 Automatic construction (P16 Alg. 2)

Links are built from five sources, each with its origin:

| Source | Origin | Links |
|---|---|---|
| Design compilation (C10) | COMPILER_DERIVED | criterion -> interface (`realises`), interface -> test obligation (`verifies`), requirement -> child (`derives`) |
| Implementation provenance (C09.12, builder runs) | AGENT_PROPOSED | code region -> unit or interface (`implements`) |
| Commit trailers `ASMH-Task:`, `ASMH-Req:` | COMMIT_TRAILER | commit -> task -> requirement |
| AST symbol mapping (C08 index) | STRUCTURAL_ANALYSIS | interface signature -> code symbol (`implements`) when name and signature match |
| Coverage maps (C08.2) | STRUCTURAL_ANALYSIS | test -> code symbol (`tests`), test obligation -> test (`covers`) |

Construction runs after each successful run (incremental, on changed files) and fully before each release candidate.

### C18.4 Independent validation and completeness (FR-DT-05; P16 §3.5.1 to §3.5.2)

The trace validator runs in the verification controller (identity `asmh-verification-controller`), not in a builder session:

```
validate(graph, baseline):
  structural: for each implements edge: AST symbol exists at the stated version and its signature matches the interface
              for each tests edge: coverage shows the test executing the symbol
  semantic:   for each realises / derives edge from requirement or criterion to design: calibrated judge (C13.9)
              returns MATCH | NO_MATCH | ABSTAIN; ABSTAIN goes to human review, never counts as valid
  set each link VALIDATED or REJECTED (with evidence); links whose endpoints changed version become STALE
  findings:
    orphan_requirements        approved requirements with no realises path to an interface
    unrealised_criteria        approved criteria without implementation and test paths
    unused_design_elements     interfaces or ADR elements with no realising requirement
    unimplemented_interfaces   interfaces with no VALIDATED implements edge
    untested_functionality     implemented symbols on a requirement path with no tests edge
    unjustified_changes        changed code regions with no path to a task and requirement (scope creep)
    invalid_edges              REJECTED edges
  completeness ratios: requirement->design, design->code, code->test (P16 §4.3 style counts)
  blocking findings = orphan MANDATORY requirements, unrealised MANDATORY criteria, unimplemented interfaces in scope,
                      unjustified changes in protected paths
  verdict = COMPLETE iff blocking_findings == 0
```

Missing links are fed back as targeted work to design or implementation tasks (the TraceDev feedback loop, bounded by the task retry budget). The `trace-validation-report` is signed and feeds REQUIREMENTS gate item REQ-2 and project guard P10.

---


### C18.5 Typed trace graph and assurance levels (G13; P16 Alg. 2)

`trace-edge-rules.yaml` defines 19 edges over 22 node types. The node types include TASK, RUN, APPROVAL, RESEARCH_CLAIM, BUSINESS_OBJECTIVE and POLICY, so chains such as commit, produced_by, task, requirement and approval authorises release are representable. Endpoint versions are mandatory. A link is accepted only if its (from type, edge, to type) triple is allowed. VALIDATED requires the assurance levels listed for the edge:

* structural: endpoints exist at those versions;
* semantic: an independent TRACE_DISCOVERY job or a reviewer confirms the requirement-to-design match, as in P16 Alg. 2's LLM match;
* behavioural: a test executes the path and passes;
* release_bound: the endpoints are the versions in the release manifest.

The kernel computes assurance; agents never submit it (draft.3 reviewer round). For each link it computes structural (endpoints exist and are current), semantic (a TRACE_DISCOVERY job independently found the same link, or a reviewer confirmed it), behavioural (current PASS evidence executes the path) and release_bound, and marks a link whose endpoint version is no longer current as stale. Only a TRACE_DISCOVERY verification job may submit a link with origin INDEPENDENT_DISCOVERY; the kernel sets the origin and job id. The report lists `discovered_not_proposed` links. Before phase 2 the discovery job is not available, the report says STRUCTURAL_ONLY and capability_available refuses work that needs semantic assurance.

The validator's report adds `criteria_without_behavioural_evidence`. P10 needs every approved criterion to have a realises link (structural and semantic), an implements link on its interfaces, and a verifies link with behavioural PASS.

### C18.6 Behavioural trace validation by behaviour kind (draft.4, review round 7; FR-DT-07; P16 TraceDev §3.4 to §3.5)

SPECIFIED for phase 2. Structural existence or coverage does not establish behaviour. A requirement tagged with a behaviour kind (state machine, interaction sequence, data flow, cross-component invariant, concurrency, timing) gets a test obligation of that kind from C10 (transition-sequence, message-sequence, data-flow assertion, interleaving, timing bound). Its `verifies` link becomes VALIDATED only with controller-observed PASS evidence for that obligation bound to the exact artifact versions and release; otherwise it stays at most STRUCTURAL, and C18 opens a gap item for the responsible role. Story S2.7.5.

### C18.7 Product repository package (draft.5, final audit J10; FR-DT-08)

Each product repository carries a generated, reviewable package: AGENTS.md and README.md (how agents and people work in this repository, which commands build and test, what is protected), specs/ (approved requirements and acceptance criteria), architecture/decisions/ (ADRs), architecture/contracts/ (interface and event contracts), architecture/boundaries/ (module boundaries and dependency rules) and engineering/ (build-and-test.md, operating-procedures.md, domain-knowledge.md, known-limitations.md), next to src/ and tests/. Every file is generated from the authoritative entities in the digital thread with a header naming the source entity ids, versions and digests, so the package is never a competing source of truth; a stale file (source digest changed) is detected and regenerated, and a hand edit is detected by digest and becomes a change proposal. Protected tests, held-out tasks, secrets, evaluator configuration and restricted records are never written into builder-visible exports. Acceptance: a fresh authorised agent can find the project constraints, the build and test process and the design decisions from the package alone. Status: SPECIFIED (story S2.7.7).

## LLD-C19 Security foundation

### C19.1 Sandbox manager and execution profiles

Firecracker microVM per run or per verification mode from a pinned rootfs image (digest in the environment digest). Profiles come from `trust-zones.yaml` (planner, builder, research, candidate_build, candidate_blackbox, candidate_in_process, semantic_judge, verification_controller, build_service, eval_runner); the sandbox manager refuses to create a VM whose requested mounts, routes or network differ from its profile. No host network; one virtio-net interface to the egress proxy where the profile allows network. Resource limits per profile (default 2 vCPU, 4 GiB, 20 GiB disk, TBC). Destroyed at run end, cancel timeout or lease revocation.

### C19.2 Broker, identity, gateway

* Workload identity: per-run token (JWT, 15 minutes, audience-scoped, bound to run ID and fencing token), renewable only with a valid lease (NFR-SE-03). Accepted only on the five B2 run endpoints of its own run.
* Egress proxy: default deny; allowlist from policy per role and project; TLS interception only for credential injection on allowlisted hosts; all requests logged with run ID.
* Secret broker: credential handles mapped to vault secrets and injected as headers at the proxy; secrets never enter the microVM (P26 §14.4; P05 §4.8).
* Model gateway: provider per data class, residency, no-training terms, retention, private-model routing, budget reservation, redaction of secrets and personal data in prompts and telemetry, per-provider conditioning (C05.2), usage records (C17.4) (NFR-SE-05, NFR-PR-05, NFR-PR-06).
* Tool and MCP registry: entries pinned by digest with owner, version, permissions and trust tier; third-party skills quarantined until scanned and reviewed (P26 R14).

**Draft.6 (P26 card).** Cloud instance-metadata endpoints (`semantic.METADATA_HOSTS`: 169.254.169.254, metadata.google.internal, fd00:ec2::254, 100.100.100.200, 169.254.170.2) are part of the deny floor: the gateway removes them from every allow-list after host canonicalisation, so decimal, hexadecimal, upper-case and trailing-dot spellings of these hosts are refused too. Draft.6 round 2: the floor is parsed instead of listed (`semantic.is_metadata_host`): link-local 169.254.0.0/16, 100.100.100.200, 192.0.0.192, fd00:ec2::254 and fe80::/10, IPv4 embedded in IPv6 (IPv4-mapped, IPv4-compatible, 6to4, Teredo, NAT64 64:ff9b::/96) and the documented aliases (`metadata`, `metadata.goog`, `instance-data.ec2.internal` and others) are refused (RV23-P26-a, b). Not modelled: DNS resolution and HTTP redirects; the real gateway resolves the name, re-checks every resolved address and refuses redirects to a refused address (risk R22). Tests K-P26-metadata-floor, K-P26-allowlist-still-works, RV23-P26-a, b.

### C19.3 Signing service (NFR-SE-08; F03)

KMS-backed key per project; signs DSSE envelopes for evidence, provenance and lifecycle records. Accepts requests only from `asmh-verification-controller`, `asmh-build-service` and `asmh-lifecycle-manager` over mTLS; logs every signature with the requesting identity and payload digest. Not routable from Z4: no profile with `executes_untrusted_code: true` has a route to the signer or KMS (ISO-1, CHK-12). Evidence verification (K3) rejects envelopes whose key identity is not in the accepted list for the record type.

### C19.4 Data lifecycle manager

Retention jobs per data class; deletion workflow: check legal holds and audit retention, delete from stores, caches and memory, crypto-shred the project key for content that must disappear from backups, keep digests and metadata for retained evidence, write a signed proof-of-deletion record (NFR-PR-02, NFR-PR-03; A-LLD-09). Used by C16.5 retirement.

### C19.5 Phase 1 dependency admission (FR-RL-01; P17 §5, §6, §8; F12)

From phase 1, every `dependency.add` proposal (IMPLEMENTATION and REPAIR tasks only; denied for pre-spec kinds) passes the admission check before the control plane commits it, and the PEP blocks package-manager installs of anything not admitted:

```
admit(dep):
  resolve name and version from the approved registry or proxy only           # else DENY (unknown registry)
  if the package does not exist: DENY + HALLUCINATED_PACKAGE event                # P17: hallucinated names
  if name is in the known-hallucinated list or within edit distance 1 of a popular package and not in the
     approved stack: ASK (typosquat suspicion)
  if first publish < 30 days (TBC): ASK (minimum age)
  licence in allowlist else DENY; known vulnerabilities >= HIGH without fix else DENY
  integrity hash in the proposal must equal the registry's; lockfile pin required
  record admission decision as evidence (feeds SUPPLY_CHAIN gate)
```

Phase 4 (C15) repeats the check on the final lockfile and adds SBOM and provenance.

---

**Draft.6 (P17 card).** `asmh_ref/admission.py` `admit(dep, view, policy)` returns DENY, ASK or ALLOW: DENY for an unapproved registry, a module name given as a package (with the distribution name as a hint), a package that does not exist (HALLUCINATED_PACKAGE event), malicious history or an OSV MAL- record, an unpublished version, a hash mismatch, a licence outside the allow-list, any HIGH or CRITICAL vulnerability in the pinned version, or install scripts that are not allowed; ASK for unknown malware or vulnerability data, a known-hallucinated name that is now registered, a typosquat (edit distance 1, transpositions included, PEP 503 normalised) of a popular package outside the approved stack, or an unknown or young package (under 30 days). Tests K-P17-* including an 800-view property test.

## LLD-C20 Organisational knowledge

Project memory is a per-project store of short, typed entries (DECISION, CONVENTION, LESSON) with origin (run, approver) and data class. Agents read through the context builder only; writes are `memory.propose` proposals validated for schema, policy and provenance and committed by the control plane (FR-KN-01; P23 §VI treats memory as untrusted). Retrieval is lexical (SQLite FTS5; P26 R16). Approved stack, templates and past ADRs are read from the organisation's catalogue where one exists.

### C20.1 Knowledge lifecycle (draft.4, audit H14; P03 §5.4, P04)

Entry kinds extend to DECISION, CONVENTION, LESSON, PATTERN, ANTI_PATTERN, FAILED_APPROACH (what was tried, why it failed, evidence), COMPATIBILITY (dependency or technology combinations observed to work or fail, with versions) and DOMAIN_FACT. Each entry has an evidence reference, a freshness date and a status PROPOSED, VERIFIED, SUPERSEDED or RETIRED. Promotion from PROPOSED to VERIFIED needs evidence (a verified run, an accepted ADR or a human approval); an agent observation never becomes a rule by itself. Entries are superseded, never edited; stale entries (past freshness or bound to retired versions) are not served to the context builder. Status: SPECIFIED (phase 3).

---

## LLD-C01 Integrations (phase 3) and API

### C01.1 API and CLI

Control-plane API and CLI per K4 (`openapi.yaml`). Every operation declares `x-asmh-permission {principal, roles, scope, sod}`; the API layer authorises before the handler runs (C04.5). Mutating operations require `Idempotency-Key`; approval and waiver decisions carry `expected_binds_digest` and fail with 409 when the record changed. Run-scoped tokens are accepted only on `/runs/{run_id}/{heartbeat|events|permission|proposals|result}` for their own run.

### C01.2 Integrations

Repository-host adapter: branches `asmh/<task-id>`, PRs linked to requirement and evidence IDs, required checks mapped to gates; merges are intents (`MERGE`) executed by C02.6. Issue-tracker adapter maps issues to requests (PROJECT_REQUEST artifact) and posts status. CI adapter reads existing CI results as additional level 1 evidence only when the CI runner identity is in the trust policy. Monitoring adapter feeds C16.1. Messaging (chat, e-mail) are `MESSAGE` intents.

---
