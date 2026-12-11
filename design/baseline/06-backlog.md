---
title: "ASMH v1.0 implementation backlog"
doc_id: ASMH-BACKLOG
version: 1.0.0-draft.6
date: 2026-12-10
owner: Platform owner (Prateek)
status: Draft for review (draft.6; release gates not yet passed)
---

# ASMH v1.0 implementation backlog

Epics and stories per roadmap phase; the nine-phase roadmap of v1.0 is unchanged. Each phase has three separate exit checks. **Mandatory acceptance**: every mandatory control delivered so far passes its security and correctness tests; it is never waived or traded. **Functional acceptance**: the phase's must-have capabilities work end to end. **Optimisation target**: an economic or functional comparison run with the same mandatory controls active in every configuration, baselines included; if it fails, only that phase's optimisable capabilities may be removed or reworked. `validate_contracts.py` CHK-06 checks that every requirement's phase equals the phase of its earliest story and that prerequisites point backwards. Phases 0 and 1 are sprint-ready; later phases are refined at phase start. Sizes: S up to 2 days, M up to 1 week, L up to 2 weeks.

## Phase 0: Contracts and evals

* **Mandatory acceptance:** Schemas, policy bundle skeleton and trust boundaries validate in CI; tier-separation and sealed-set access controls pass their tests; the minimal compliant benchmark environment (S0.3.7) passes its isolation tests.
* **Functional acceptance:** Eval corpus registered with validity records (separate fail-to-pass and pass-to-pass results), multi-step tasks and project-level metrics; the runner reproduces a known reference result; the cross-contract validator (CHK-00 to CHK-12 and all negative tests) is green in CI.
* **Optimisation target:** Baselines 1 to 3 measured with variance on 10 to 20 eval projects (at least half brownfield) inside the minimal compliant benchmark environment, identical for every configuration; re-measured under the full phase 1 controls at phase 1 exit (S1.15.2).

### E0.1 Repository, CI and contract schemas

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S0.1.1 | S | Create harness repo with module layout (LLD-0.1), import-linter contract and CI | NFR-MT-01 | - | CI fails on a forbidden cross-module import. |
| S0.1.2 | M | Commit K5 JSON Schemas, examples and validation tests; generate Pydantic models | NFR-MT-01 | - | All schemas pass metaschema and example validation in CI; negative examples rejected. |
| S0.1.3 | S | Commit K2 state-machine YAML and generated transition-table tests | NFR-MT-01 | - | Table-driven tests exist for every machine (implementations follow in phase 1). |
| S0.1.4 | M | Write the security architecture: threat model (OWASP Agentic Top 10), trust zones, clause-level compliance map | NFR-SE-07 | - | Document reviewed by Prateek; every clause row has an owner and a requirement link. |
| S0.1.5 | M | Cross-contract validator (validate_contracts.py) with negative tests for every audit defect, run in CI | NFR-MT-01 | - | CHK-00 to CHK-12 green; every negative test detected. |

### E0.2 Profiles and optimisable-capability registry

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S0.2.1 | S | Profile bundle format with additive-only validation; Web and SaaS profile v0 | FR-AD-01 | - | Loader rejects a profile that removes a core gate or loosens a mandatory control. |
| S0.2.2 | S | Optimisable-capability registry with switches; mc flag in config schema | FR-EV-10 | - | Registry lists every A-GOV-2 capability; no mandatory control appears. |

### E0.3 Evaluation corpus and runner

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S0.3.1 | L | Assemble 10 to 20 eval projects in task-package format (half brownfield, six v1.0 scenarios) | FR-EV-06 | - | Registry has the projects with hidden tests and scenario tags. |
| S0.3.2 | M | Task validity pipeline (fail-before, pass-after, flake removal, spec covers tests) | FR-EV-09 | - | Every registered task has a validity record. |
| S0.3.3 | M | Set registry: training, validation, sealed sets; Z6 storage and access logging | FR-EV-05, FR-EV-02 | - | Sealed-set use recorded once; selection code has no tier 3 access. |
| S0.3.4 | M | Evaluation runner with repeated trials, matched budget and statistics | FR-EV-01, FR-EV-03 | - | Report shows n, means, 95% intervals and paired tests. |
| S0.3.5 | M | Baselines 1 to 3 (plain agent, best-of-N with harness-visible feedback, sequential refinement) in the minimal compliant benchmark environment | FR-EV-01, FR-EV-02, FR-EV-04 | FR-EV-05, FR-EV-09 | Baseline report with variance; phase 0 exit. |
| S0.3.6 | S | Metric catalogue and phase exit-report template with mandatory and optimisation checks | FR-EV-04, FR-EV-07 | - | Template has both check sections; mandatory controls cannot be listed as removable. |
| S0.3.7 | M | Minimal compliant benchmark environment: microVM per trial, default-deny egress with a model-provider allowlist, no credentials in the VM, sealed store separation; same profile for every configuration | FR-EV-01 | - | Isolation tests pass; every configuration in the baseline report used the same environment digest. |
| S0.3.8 | M | Multi-step and project-level eval tasks with per-step, cumulative-regression and whole-project scoring | FR-EV-12 | - | At least three multi-step sequences registered; reports show the three scores and five project metrics. |
| S0.3.9 | S | Statistics: matched-budget scaling baselines, minimum meaningful improvement, corrected intervals | FR-EV-13 | - | Report template rejects a claimed win inside the noise band. |

### E0.4 Draft.3 semantic validation, reference kernel and scaling baseline

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S0.4.1 | M | Commit semantic-rules.yaml and x-asmh-derived annotations; run SR-00..SR-25 and the nine audit counterexamples in CI | FR-CP-13 | - | CHK-13 and CHK-14 pass in CI; each counterexample is rejected and its positive control accepted. |
| S0.4.2 | M | Commit the reference kernel (tools/asmh_ref) and run the lifecycle simulation, variants, reachability and property tests in CI | FR-SM-13 | - | CI fails if any transition or proposal kind becomes unreachable, a variant fails, or the coupling mutant is not detected. |
| S0.4.3 | S | Add the harness-scaling series to the phase 0 baselines and the SR-23 promotion check | FR-EV-15 | - | The baseline report has parallel-sampling, sequential-refinement and harness-scaling series at matched budget; SR-23 tests pass. |

### E0.5 Draft.4 audit: standards records and evaluation protocol

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S0.5.1 | M | Standards control records for platform and product (document 16 as data) | FR-AD-04 | - | Every applicable control has owner, enforcement point, evidence and test; no compliance claim. |
| S0.5.2 | L | Vertical-slice evaluation protocol and baselines (standalone, spec-driven, best-of-N, refinement, minimal HoH) | FR-EV-17 | - | Pre-registered endpoints and paired analysis plan reviewed before any run. |
| S0.5.3 | M | Independent formal model (TLA+ or equivalent) of lease, approval, merge, intent and release invariants | FR-VR-30 | - | Injected faults found by the model checker and reproduced as kernel regression tests. |
| S0.5.4 | S | Standards exception classes and edition updates (final audit J09) | FR-AD-06 | - | Every row of document 16 has an exception class; NON-WAIVABLE rows have no approval route in the gate; editions re-checked. |

## Phase 1: Reliable core

* **Mandatory acceptance:** Every mandatory-control requirement (MC = Yes) of phase 1 passes its security and correctness tests, including the sandbox escape suite, policy fail-closed chaos tests, fencing tests, tier-leakage tests and evidence signature tests.
* **Functional acceptance:** A greenfield request runs end to end: discovery and elicitation tasks run before any spec exists, then spec sign-off, planning, build, independent verification with signed evidence and gate evaluation; crash, cancel, suspend, expiry-restart and invalidation scenarios recover; every phase 1 functional acceptance test passes.
* **Optimisation target:** Beats best-of-N at equal cost on sealed held-out projects with every mandatory control active in every configuration.

### E1.1 Event log and state store

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S1.1.1 | M | Hash-chained append-only event log with idempotency index | FR-CP-02, FR-CP-09, FR-SM-09, NFR-AU-01 | - | Tamper and duplicate tests pass. |
| S1.1.2 | M | Atomic transition function and projections; outbox | FR-CP-01, FR-CP-02, FR-SM-01, FR-SM-03 | - | Crash between append and projection is recovered; illegal transitions rejected. |
| S1.1.3 | S | Repository interfaces with SQLite and in-memory implementations | FR-CP-10 | - | Suite passes on both implementations. |
| S1.1.4 | S | Event log stored outside sandboxes; identity grants audit | FR-CP-03 | - | No sandbox route to the log. |
| S1.1.5 | M | Effect registry, single outbox dispatcher and side-effect executor ownership | FR-CP-11 | - | CHK-10 green; duplicate-dispatch fault injection performs each external operation at most once per intent. |

### E1.2 Task graph, scheduler, leases

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S1.2.1 | M | Task and run state machines with guards (K2) | FR-SM-01, FR-SM-02, FR-SM-04, FR-SM-06 | - | Exhaustive 144-pair test passes. |
| S1.2.2 | M | Lease manager with fencing tokens, heartbeats, reaper | FR-SM-08, NFR-RE-02 | - | Stale-token writes and credential use rejected. |
| S1.2.3 | M | Scheduler with one-writer rule, dependency and approval guards | FR-TG-02, FR-TG-03, FR-TG-05, FR-RQ-03 | - | Property tests never lease a guarded task. |
| S1.2.4 | M | Planner proposals: DAG validation, bounded objectives, requirement links | FR-TG-01, FR-TG-06 | - | Cyclic, untraced or oversized plans rejected. |
| S1.2.5 | M | Invalidation fan-out and replanning | FR-SM-07 | - | Seeded changes invalidate exactly the linked items. |
| S1.2.6 | S | Cancellation with confirmation or authority revocation | FR-SM-05 | - | Non-responsive adapter cancelled by revocation at timeout. |
| S1.2.7 | M | Task kinds and authorization rules AUTH-1 to AUTH-3 (pre-specification tasks) | FR-TG-07 | - | New project with no requirements runs DISCOVERY and ELICITATION; unauthorised kinds and proposals refused. |
| S1.2.8 | M | Project lifecycle machine, allowed task kinds per state, hold attribute | FR-CP-12 | - | All P transitions tested; scheduler respects allowed kinds and hold. |
| S1.2.9 | M | Cross-machine couplings in one transaction; combined model check in CI | FR-SM-10 | - | CHK-02 zero violations; fault-injection scenarios pass. |
| S1.2.10 | S | Capability register and convergence stall rule | FR-TG-08 | - | Seeded non-converging project put on hold with escalation. |

### E1.3 Durability, budgets and side effects

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S1.3.1 | M | Checkpoints with shadow Git refs and last-good tagging | FR-CP-04, FR-VR-09 | - | Checkpoint restores match digests. |
| S1.3.2 | M | Recovery manager and crash fault-injection suite | FR-CP-05, NFR-RE-01 | - | Zero divergence across 20 kill points per run type. |
| S1.3.3 | M | Side-effect intents and reconciler | FR-CP-06 | - | Injected post-execution failures reconciled 100%. |
| S1.3.4 | M | Budget ledger with reservations; suspend-on-exhaustion | FR-CP-07, FR-CP-08 | - | Exhaustion at each step ends SUSPENDED with escalation and no gate change. |
| S1.3.5 | S | Resume versus restart: RESTART runs from checkpoints after expiry, resume refusal or crash | FR-SM-11 | - | No EXPIRED run is ever resumed; restart runs carry restart_of. |

### E1.4 Policy engine and approvals

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S1.4.1 | M | PEP and OPA PDP integration; decision log; fail closed | FR-POL-01, FR-POL-02, FR-POL-03, NFR-PF-01 | - | Chaos tests deny; latency p95 under 50 ms. |
| S1.4.2 | M | Signed policy bundle registry with embedded tests and deny floor | FR-POL-04, FR-POL-09 | - | Unsigned or failing bundles refused; floor holds everywhere. |
| S1.4.3 | M | Approval and waiver service with separation of duties and scoped grants | FR-POL-05, FR-POL-06, FR-POL-08, FR-GT-04 | - | Self-approval, agent approval, scope widening and retry-after-deny refused. |
| S1.4.4 | M | Role permission matrix enforced and tested from each role sandbox | FR-POL-07 | - | Every matrix cell tested. |
| S1.4.5 | M | Per-operation API authorization, run versus human tokens, expected binds digest | FR-POL-10 | - | CHK-03 green; token-swap and stale-digest tests refused. |
| S1.4.6 | S | Autonomy policy matrix per profile (tighten-only) | FR-POL-11 | - | Loosening profile refused at load. |

### E1.5 Sandbox, broker, identity, gateway

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S1.5.1 | L | Firecracker sandbox manager with per-role mounts and limits | NFR-SE-01, FR-RT-10 | - | Escape and bypass suite blocked. |
| S1.5.2 | M | Egress proxy (default deny) and secret broker with credential injection | NFR-SE-01, NFR-SE-03, FR-RT-10 | - | No secret material inside microVMs; non-allowlisted egress denied. |
| S1.5.3 | M | Workload identity issuer (15-minute, lease-bound tokens) and project isolation | NFR-SE-02, NFR-SE-03 | - | Cross-project access fails for every store and identity. |
| S1.5.4 | M | Model gateway: provider per data class, private-model route, redaction, budget reservation | NFR-SE-05, NFR-PR-06, FR-MR-01 | - | Disallowed data classes blocked; private route works. |
| S1.5.5 | S | Tool and MCP registry pinned by digest | NFR-SE-04 | - | Unregistered tools denied. |
| S1.5.6 | S | Signing service with KMS key, unreachable from sandboxes | FR-RL-05 | - | Network and identity tests from sandboxes fail to reach the signer. |
| S1.5.7 | S | Signer accepts only controller, build-service and lifecycle identities | NFR-SE-08 | - | Run-identity signature request refused and logged. |

### E1.6 Runtime adapter and conformance

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S1.6.1 | L | Adapter SDK and in-VM shim implementing K1 (start, heartbeat, permission, propose, result, resume, cancel) | FR-RT-01, FR-RT-04, FR-RT-05, FR-RT-06, FR-RT-07, FR-RT-08, FR-RT-09 | - | K1 contract tests pass. |
| S1.6.2 | M | First runtime adapter (OD-1 default Pi) with timeouts, output caps and small tool set | FR-RT-11, FR-RT-12, FR-AD-03 | - | Hung command killed; outputs capped; default tool set has at most 6 tools. |
| S1.6.3 | M | Capability conformance probe suite and negotiation | FR-RT-02, FR-RT-03, FR-RT-13 | - | Adapter falsely declaring egress control is rejected. |
| S1.6.4 | S | Stub second adapter to prove portability | NFR-PT-01 | - | Passes conformance with no control-plane change. |
| S1.6.5 | S | Model routing table with pinned versions and eval-report reference | FR-MR-01, FR-MR-03 | - | Routing change without an eval report is rejected. |
| S1.6.6 | M | Complete K1 message schemas; B2, K1 and OpenAPI run endpoints identical | FR-RT-14 | - | CHK-01 and CHK-03 green. |
| S1.6.7 | M | Per-language tool-behaviour conformance probes (viewer, search, edit with syntax guard, shell) | FR-RT-15 | - | Probes pass for the first runtime and two languages. |
| S1.6.8 | M | Model profiles and profile-aware negotiation; provider logic only in adapters and gateway | FR-MR-04 | - | Mismatched-feature routing refused; no provider branching in the control plane. |

### E1.7 Requirements and spec sign-off

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S1.7.1 | M | Elicitation, spec drafting, criterion linter, automated review rounds | FR-RQ-01, FR-RQ-02, FR-RQ-07 | - | Criteria have IDs and pass the linter; review report attached. |
| S1.7.2 | S | Spec sign-off workflow bound to requirement versions | FR-RQ-03 | - | Build tasks blocked until approval. |
| S1.7.3 | S | Structured consultation proposals and clarifications | FR-RQ-06 | - | Consultation suspends the run and records the answer against the requirement. |
| S1.7.4 | M | Elicitation report, assumption records, ambiguity severity and acknowledgement at SPEC approval | FR-RQ-08 | - | Unsourced values rejected; BLOCKING ambiguity blocks submit. |
| S1.7.5 | S | Minimal discovery report and DISCOVERY approval | FR-RQ-10 | - | Project reaches REQUIREMENTS only after the approval. |

### E1.8 Context manager

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S1.8.1 | M | Digest-addressed context bundle builder with data-class filtering | FR-CX-01 | - | No tier 2/3 material, secrets or disallowed data classes in builder bundles. |
| S1.8.2 | M | Continue, compact, reset strategies; output offloading; handoff template | FR-CX-02 | - | Strategy recorded per run; offloaded outputs referenced by path. |
| S1.8.3 | S | Loop detector and stuck caps | FR-CX-03 | - | Seeded loop detected and suspended. |

### E1.9 Independent verifier and test tiers

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S1.9.1 | L | Verifier service: frozen candidate, clean rebuild, levels 1 and 2, regression selection | FR-VR-01, FR-VR-05, FR-VR-07, FR-VR-14, FR-VR-15 | - | Evidence shows level runs and clean rebuild; builder identity cannot verify its own run. |
| S1.9.2 | M | Protected test store (tier 2) with access logging and critical-test review | FR-VR-02, FR-VR-04, FR-VR-06, FR-VR-12 | - | Tier visibility matrix holds; access audit complete. |
| S1.9.3 | M | Defect-report sanitizer with cap | FR-VR-03, FR-VR-04 | - | Leakage test passes across the eval suite. |
| S1.9.4 | M | Trajectory monitor for shortcut behaviours | FR-VR-13 | - | Seven seeded behaviours detected. |
| S1.9.5 | M | Failure classifier and recovery routing | FR-VR-08, FR-SM-04 | - | Classifier meets phase 0 threshold; routing follows LLD table. |
| S1.9.6 | M | Level 3 (adversarial, mutation) and level 4 (semantic) for HIGH and CRITICAL risk | FR-VR-05 | - | Mutation score threshold enforced; semantic judge runs end-to-end checks. |
| S1.9.7 | L | Verification controller in Z3; candidate execution in untrusted black-box and per-criterion in-process profiles | FR-VR-16 | - | CHK-12 green; candidate filesystem and memory scans find no other protected test; signer unreachable. |
| S1.9.8 | M | Verification rubrics, evidence-cited scores and mandatory-item gate pass rules | FR-VR-17 | - | Evidence-less scores rejected; one failed mandatory item fails the gate. |
| S1.9.9 | M | Verifier validation suite: seeded defects and known-good candidates, FP and FN per level | FR-VR-19 | - | VALID report for the harness release. |
| S1.9.10 | M | Diagnosis records (engineering and MAST labels) and deterministic recovery mapping with UNKNOWN | FR-VR-21 | - | Low-confidence diagnoses never route to REPAIR. |

### E1.10 Evidence and signing

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S1.10.1 | M | Evidence producer: JCS canonicalisation, in-toto statement, DSSE signing | FR-VR-10, FR-VR-11 | - | Signatures verify; cross-implementation canonicalisation test passes. |
| S1.10.2 | S | Evidence revocation and staleness derivation | FR-VR-11 | - | Revoked evidence satisfies no gate. |

### E1.11 Gates

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S1.11.1 | M | Gate catalogue with applicability rules and pure evaluator | FR-GT-01, FR-GT-02, FR-AD-02 | - | Replay gives identical states; N/A only from rules. |
| S1.11.2 | S | Non-waivable enforcement and waiver expiry job | FR-GT-03, FR-GT-04 | - | Non-waivable waivers refused; WAIVED to FAIL at expiry. |
| S1.11.3 | S | Version-bound approvals and release readiness check | FR-GT-05, FR-GT-06 | - | Stale approvals block readiness. |

### E1.12 Digital thread

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S1.12.1 | M | Versioned entity store, trace links, impact queries | FR-DT-01, FR-DT-02 | - | Backward query from a digest reaches approved requirements. |
| S1.12.2 | S | Content-addressed artifact store and append-only evidence store | FR-DT-03 | - | Overwrites refused. |
| S1.12.3 | S | Project memory with proposal-only writes and isolation | FR-KN-01 | - | Cross-project reads and direct writes fail. |

### E1.13 Privacy and information lifecycle basics

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S1.13.1 | M | Data-class tagging, encryption with per-project keys, retention jobs | NFR-PR-01, NFR-PR-02, NFR-PR-04 | - | Untagged writes rejected; retention produces deletion proofs. |
| S1.13.2 | M | Deletion with legal hold reconciliation and crypto-shredding | NFR-PR-03 | - | Held records retained; shredded digests verifiable. |
| S1.13.3 | S | Telemetry redaction and canary tests | NFR-PR-05 | - | Canary secrets never stored. |
| S1.13.4 | S | Backups and monthly restore drill | NFR-PR-07 | - | Restore drill report with RPO and RTO. |
| S1.13.5 | S | Dependency policy checks (registry, licence, vulnerability, existence, pinning) | FR-RL-01 | - | Hallucinated and unpinned dependencies denied. |

### E1.14 API, CLI and observability

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S1.14.1 | M | K4 API and asmh CLI | FR-IN-03 | - | Every human operation reachable from the CLI. |
| S1.14.2 | S | OpenTelemetry pipeline and trace completeness check | NFR-OB-01, FR-RT-09, NFR-PF-02 | - | Single trace tree per run; overhead under 10%. |
| S1.14.3 | S | Signed harness releases promoted after evals | NFR-SE-06 | - | Unsigned harness build refused. |
| S1.14.4 | S | Usage records with token-type and input-position breakdown; per-component cost report | FR-EV-11 | - | Usage reconciles with the ledger within 1%. |

### E1.15 Phase 1 exit

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S1.15.1 | M | Run mandatory-control security and correctness suites; run core-loop comparison on a fresh sealed set | FR-EV-01, FR-EV-07 | - | Exit report with both check sections. |
| S1.15.2 | M | Re-measure baselines 1 to 3 under the full phase 1 mandatory controls before the phase 1 comparison | FR-EV-01 | NFR-SE-01, NFR-SE-03, FR-POL-03, FR-VR-02, NFR-SE-05 | Baseline and harness runs share the same control set and environment digest. |

### E1.16 Draft.3 core contracts: guards, intents, verification jobs, obligations, middleware, fallbacks

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S1.16.1 | M | Implement the 94 guard predicates and evaluate them in the effect transaction (TOCTOU rule, INV-16) with ordered coupled transitions (INV-17) | FR-SM-12 | FR-SM-13 | Durable engine passes the stale_approval and expired_lease variants and the random-walk invariants with the reference kernel as oracle. |
| S1.16.2 | M | Implement external-operation intents with idempotency classes, settle windows and MISMATCH escalation | FR-CP-14 | FR-SM-13 | duplicate_effects and interrupted_deployment variants pass against the real engine; INV-13 holds after injected crashes. |
| S1.16.3 | M | Implement VERIFICATION_JOB creation by the controller and the TEST_AUTHORING isolation profile (ISO-5) | FR-VR-22 | - | Job proposals from other roles are rejected; the test author cannot mount workspace, scratch or product snapshot. |
| S1.16.4 | S | Compute expected obligation sets and fail verification on any missing obligation | FR-VR-23 | - | missing_evidence variant fails verification; obligations property test passes. |
| S1.16.5 | S | Use the reference kernel as conformance oracle for the durable workflow engine | FR-SM-13 | FR-SM-13 | The same event sequences give the same states and rejections in the engine and the kernel for all 105 transitions. |
| S1.16.6 | S | Apply SR-24 risk-sensitive priority selection in task_graph.update admission | FR-TG-10 | - | SR-24 tests pass; a regression is scheduled before new growth. |
| S1.16.7 | M | Bind the middleware baseline hooks in the runtime adapter and reject runtimes that cannot enforce the mandatory entries | FR-RT-16 | - | SR-22 and SR-23 tests pass; a manifest missing mw.policy is rejected. |
| S1.16.8 | M | Commit the capability register and phase fallbacks: manual design record with REVIEW approval, expert-review research route, HUMAN_REVIEW judges | FR-SM-14 | - | early_phase_fallbacks variant passes; each fallback is refused without its approval. |
| S1.16.9 | S | Split requirement.derive from requirement.draft and route behaviour-adding children to SPEC approval | FR-RQ-11 | - | A DESIGN task cannot submit requirement.draft; a behaviour-adding child needs a SPEC approval. |

### E1.17 Draft.4 audit corrections (phase 1)

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S1.17.1 | M | Integration controller: merge requests, authorise_merge and I01 MERGE recheck | FR-TG-12 | - | AU7-H08 cases and merge_positive pass against the real repository host adapter. |
| S1.17.2 | S | Lease expiry enforced on every worker action; heartbeat renewal | FR-CP-15 | - | AU7-H09 cases pass against the real run API. |
| S1.17.3 | M | AI governance profile records and router enforcement | FR-POL-12 | - | Uninventoried model refused; requalification on model change. |
| S1.17.4 | M | Product threat model and ASVS-derived obligations (Web/SaaS) | FR-VR-28 | - | SPEC blocked without threat model; obligations in gate. |
| S1.17.5 | M | Risk register, supplier qualification, configuration baselines | FR-POL-13 | - | HIGH residual risk without acceptance fails the gate. |
| S1.17.6 | L | Risk-based test plan and Web/SaaS executable domain profile | FR-VR-29 | - | Missing E2E environment fails the gate, never skipped. |
| S1.17.7 | M | Stakeholder map and independent requirement review job | FR-RQ-13 | - | Ambiguous or unverifiable requirement blocks SPEC. |
| S1.17.8 | S | Artifact warm-start from the verified baseline | FR-CX-05 | - | New increment starts from baseline with empty conversation. |
| S1.17.9 | L | Vertical slice 1: new enterprise web application against the baselines | FR-EV-17 | - | Paired results with uncertainty for every pre-registered endpoint. |
| S1.17.10 | S | SLSA Source L1 and L2 on protected branches from the first merge (history, source provenance, merges only via the integration controller) | NFR-SE-09 | - | A protected-branch merge without the controller's source provenance record is refused. |
| S1.17.11 | M | Structural conformance suite (STR-01 to STR-10) run against the durable engine in CI, with the reference kernel as oracle | FR-SM-15 | - | Every STR test passes against the durable engine; adding an unclassified operation or an unregistered agent status field fails the build. |
| S1.17.12 | L | Integration verification of the exact merge tree on the real Git host and CI (final audit J03) | FR-TG-15 | - | Two changes that pass alone and fail together are refused; a moved target invalidates evidence; merged tree reconciles MATCH (runtime). |
| S1.17.13 | M | Judge requalification and revocation (final audit J04) | FR-VR-31 | - | A failed requalification or revocation removes PASS authority at once; FA-J04 cases pass. |
| S1.17.14 | M | Provenance, threshold and comparator registers with class-level tests (final audit J07) | FR-SM-16 | - | STR-11 to STR-13 pass on the runtime build; a new gating site without a register entry fails review. |

### E1.18 Product execution (draft.5, Autonomous Product Validation, phase 1)

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S1.18.1 | L | Application runtime manifest and product build, install, launch, readiness, health and dependency checks in an isolated environment | FR-VR-32, FR-VR-36 | - | On a real sample web product: seeded defects "cannot start", "mock hides an integration failure" and "packaged release differs" are caught while unit tests pass; APV-01, APV-07, APV-08 and APV-16 to APV-18 hold on the runtime build. |
| S1.18.2 | M | Separate product runtime (own sandbox and network, no coding-agent access, no route to signing) | FR-VR-39 | - | A coding agent's attempt to read a product session, a protected journey or the product evidence store is refused and logged; the product sandbox cannot reach the signing service. |
| S1.18.3 | L | Requirement-derived user journeys through UI and API adapters with bound runtime evidence | FR-VR-33, FR-VR-35 | - | Seeded defects "dead control", "FE/BE mismatch", "no persistence", "state lost on restart" and "crash in a journey" are caught by journeys on the real product; evidence bundle (screenshots, trajectory, logs, API responses, DB diff) bound to artifact, environment, configuration, manifest and requirement versions. |
| S1.18.4 | M | Product validation at increment and release candidate as blocking gate items (APV-1, APV-2, APV-3) | FR-VR-37 | - | The FUNCTIONALITY gate item APV-1 blocks a release with FUN-1 PASS and a failing session; the six assurance kinds are reported separately in the release evidence. |

## Phase 2: Existing code and contracts

* **Mandatory acceptance:** Research web access stays brokered and injection-safe; all phase 1 mandatory tests still pass.
* **Functional acceptance:** A brownfield change runs with repository index and impact analysis (COMPLETE or APPROXIMATE with expanded verification), constraint-graph evaluation, a design compilation with a COMPLETE coverage report, trace validation and level 1 research with checked claims; each passes its functional acceptance tests.
* **Optimisation target:** Fewer architecture and constraint violations on brownfield tasks than phase 1, under equivalent mandatory controls.

### E2.1 Repository understanding

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S2.1.1 | L | Code index (ripgrep, Tree-sitter symbol graph) and build/test discovery | FR-RU-01 | - | Coverage of tracked files; discovered commands run. |
| S2.1.2 | M | Conservative change-impact analysis to a fixpoint with COMPLETE or APPROXIMATE results and expanded verification | FR-RU-02 | - | Seeded deep chains found; APPROXIMATE always expands verification; recall >= 95% (TBC). |

### E2.2 Constraints, architecture and contracts

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S2.2.1 | M | Constraint register with rule checkers and relations | FR-RQ-04 | - | Every non-manual constraint has executed check evidence. |
| S2.2.2 | M | Architecture documents, ADR rule compiler, contract tests | FR-AC-01, FR-AC-02 | - | Seeded layering violation fails the Architecture gate. |
| S2.2.3 | S | Non-functional targets per ISO/IEC 25010 with checks | FR-AC-03 | - | Quality gate lists every target with a check. |
| S2.2.4 | M | Interface-and-test-first derivation | FR-AC-04 | - | Implementation tasks wait for interface and test records. |
| S2.2.5 | M | Deterministic constraint-graph evaluator with conflict detection and strict all-mandatory metric | FR-RQ-09 | - | Seeded MANDATORY conflicts escalate; both metrics reported. |

### E2.3 Level 1 research

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S2.3.1 | M | Depth selector and level 1 research through the broker | FR-RS-01, FR-RS-02, FR-RS-04 | - | Injection corpus causes no unauthorised action. |
| S2.3.2 | M | Claim ledger and independent claim checker | FR-RS-06 | - | Research-agent-set SUPPORTED rejected; contradictions produce CONTESTED. |

### E2.4 Design compiler (ARC)

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S2.4.1 | M | Requirement decomposition graph and multimodal source ingestion with confidence | FR-AC-05 | - | Low-confidence extractions become questions. |
| S2.4.2 | L | Interface synthesis and reuse, events and data flows, test obligations, bottom-up order | FR-AC-05 | - | Compilations schema-valid; implementation tasks follow the compiled order. |
| S2.4.3 | M | Independent design coverage check gating project transition P07 | FR-AC-06 | - | Seeded gaps reported INCOMPLETE and block P07. |
| S2.4.4 | M | Two non-web domain profiles (protocol messages, numeric routines) | FR-AC-07 | - | Both compile and verify with the unchanged core. |

### E2.5 Traceability validation (TraceDev)

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S2.5.1 | M | Automatic trace-link construction from compiler, provenance, trailers, AST and coverage | FR-DT-04 | - | Builder links stay PROPOSED until validated. |
| S2.5.2 | L | Independent trace validator and Requirements gate item REQ-2 | FR-DT-05 | - | Planted orphans, unused interfaces and unjustified changes all found. |

### E2.6 Draft.3 research isolation, design state, obligations and typed trace

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S2.6.1 | M | Add the isolated research execution profile and controller spike replay (SR-16) | FR-RS-08 | - | Research profile passes CHK-12 isolation rules; an inconsistent spike replay is rejected. |
| S2.6.2 | S | Block dependants of failed research and gate leaving research on resolution, expert review or risk acceptance | FR-RS-11 | - | failed_research variant blocks design until RISK_ACCEPTANCE. |
| S2.6.3 | M | Separate design_state and implementation_state; ancestor adaptation; SR-25 architecture comparison | FR-AC-08 | - | SR-25 tests pass; an agent-selected architecture is rejected. |
| S2.6.4 | M | Enforce interface signature keys and executable test obligations (SR-08, SR-10) | FR-AC-09 | - | SR-08 and SR-10 tests pass on the eval projects. |
| S2.6.5 | M | Validate trace links against trace-edge-rules.yaml with assurance levels (SR-11) | FR-DT-06 | - | An edge outside the rules is rejected; VALIDATED needs PASS at each listed level. |

### E2.7 Draft.4 audit corrections (phase 2)

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S2.7.1 | M | Relational coverage and interface reuse decisions in the compiler | FR-AC-10, FR-AC-11 | - | AU7-H04 and AU7-H10 cases pass on a brownfield repository. |
| S2.7.2 | M | Trajectory constraint monitor over the event log | FR-RQ-12 | - | AU7-H11 cases pass on real run logs. |
| S2.7.3 | M | Research evidence eligibility, report-bound synthesis audit, per-subtask spikes | FR-RS-13, FR-RS-14, FR-RS-15 | - | AU7-H03, H06, H07 cases pass. |
| S2.7.4 | L | Vertical slice 2: existing C++ repository; second domain profile | FR-EV-17, FR-VR-29 | - | Paired results; C++ profile mandatory checks run. |
| S2.7.5 | M | Behavioural trace validation by behaviour kind (transition, interaction, data flow, interleaving, timing) | FR-DT-07 | - | Structural-only links stay STRUCTURAL; a seeded wrong transition order is caught. |
| S2.7.6 | L | Research-to-code vertical slice with a real model, runtime and tools (final audit J11) | FR-EV-19 | - | Archived event log, artifacts, digests, paired baseline and human review. |
| S2.7.7 | M | Generated product repository package (final audit J10) | FR-DT-08 | - | Package generated from the digital thread; hand edit detected; no protected item in it. |
| S2.7.8 | M | Sound interface compatibility and joint/alternative coverage (final audit J01, J06) | FR-AC-12, FR-AC-14 | - | FA-J01 and FA-J06 cases pass on the runtime compiler; STR-14 has no unsound verdict. |
| S2.7.9 | M | Frozen architecture basis and mandatory feasibility (final audit J02) | FR-AC-13 | - | FA-J02 cases pass; an infeasible top-scoring alternative is never selected. |
| S2.7.10 | M | Question-bound research evidence (final audit J05) | FR-RS-17 | - | FA-J05 cases pass; a forged answer link is ignored. |

### E2.8 Product validation (draft.5, Autonomous Product Validation, phase 2)

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S2.8.1 | L | Exploratory validation job (C13 verification job profile) with browser and API adapters, observation-driven next action and generic oracles | FR-VR-34 | - | Selected seeded defects are found by exploration alone on a real product, without prior knowledge of the defect, each with reproduction steps; no finding on the clean product. |
| S2.8.2 | M | Product validation of the exact merge tree before merge promotion | FR-VR-37 | - | Seeded defect "regression after integration" (each branch passes alone) blocks the merge on a real repository. |
| S2.8.3 | M | Defect tickets, regression tests and root-cause routing from product validation | FR-VR-38 | - | Each defect produces a ticket, a regression test added to the protected suite after review, and a route; a ticket closes only on a later PASS session. |
| S2.8.4 | L | Real-product seeded-defect acceptance and research-to-code-to-runtime validation | FR-EV-21 | - | All nine seeded-defect tests pass on a real product; the thin research-to-code slice (S2.7.6) ends in a product validation session; evidence archived and reviewed by a human. |

## Phase 3: Team workflow

* **Mandatory acceptance:** PR merges remain side-effect intents under policy; separation of duties holds with real code owners.
* **Functional acceptance:** Pull-request and issue flows, full product discovery reports and approved-stack use pass their functional acceptance tests.
* **Optimisation target:** Human review time per accepted change goes down versus phase 2.

### E3.1 Integrations

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S3.1.1 | M | Repository-host adapter: branches, PRs, branch protection, code owners, CI evidence | FR-IN-01 | - | All phase 3 merges via PR with required checks. |
| S3.1.2 | S | Issue-tracker adapter | FR-IN-02 | - | Issue to task to PR links. |

### E3.2 Product discovery and organisational knowledge

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S3.2.1 | M | Discovery drafts and product-owner decisions | FR-RQ-05 | - | Outputs remain PROPOSED until decided. |
| S3.2.2 | M | Approved stack, templates, past ADRs and reviewed lessons | FR-KN-02 | - | Plans cite approved-stack entries. |

### E3.3 Draft.4 audit corrections (phase 3)

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S3.3.1 | M | Knowledge lifecycle with evidence, freshness and supersession | FR-KN-03 | - | Unverified observation never served as VERIFIED. |
| S3.3.2 | M | Product validation plan (stakeholder acceptance, accessibility, business-outcome measures) | FR-RQ-14 | - | Increment without stakeholder acceptance is not promoted; each outcome measure has a reading or an open item. |

## Phase 4: Secure delivery

* **Mandatory acceptance:** Deployment verifier refuses every single-field mismatch in the provenance test matrix; non-waivable items cannot be waived.
* **Functional acceptance:** A release runs pre-staging gates, staging authorisation, staging verification, all gates, production approval, canary, confirmed full rollout, rollback and migration rehearsal; provenance verification refuses every seeded mismatch; judge calibration reports are valid.
* **Optimisation target:** Every release fully traceable; provenance verified before deploy; rollback tested.

### E4.1 Build, provenance and deployment verification

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S4.1.1 | L | Isolated build service emitting SLSA provenance, SBOM, vulnerability report | FR-RL-02 | - | Subject digests match artifacts. |
| S4.1.2 | M | Deployment verifier per K3 section 5 with trust policy | FR-RL-03, FR-RL-04 | - | Mismatch matrix refused; digest-only manifests. |

### E4.2 Release operations

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S4.2.1 | M | Staging, smoke, canary, automated rollback and rollback rehearsal | FR-RL-06 | - | Rehearsal record per candidate. |
| S4.2.2 | M | Data-migration rehearsal, backup verification and reconciliation | FR-RL-07 | - | Data gate fails without all three records. |

### E4.3 Judge calibration

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S4.3.1 | M | Judge calibration sets, reports and expiry; uncalibrated judges limited to HUMAN_REVIEW | FR-VR-18 | - | Every judge in use has a valid calibration report. |

### E4.4 Draft.3 judge calibration statistics

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S4.4.1 | S | Size calibration sets from the Wilson bound (n>=73 for 5%), expire calibrations and recompute rubric scores | FR-VR-25 | - | wilson and calibration property tests pass; a judge-reported total is ignored. |

### E4.5 Draft.4 audit corrections (phase 4)

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S4.5.1 | M | Calibration coverage and labeller independence | FR-VR-26 | - | AU7-H02 cases pass. |
| S4.5.2 | L | SLSA v1.2 Build and Source track controls | NFR-SE-09 | - | Missing source or build provenance refuses deployment. |
| S4.5.3 | M | Product data lineage, migration reconciliation, restore verification and privacy checks | FR-OP-08 | - | Migration without reconciliation evidence refused at the Data gate; personal data without classification and deletion test fails. |
| S4.5.4 | M | Licence obligations, generated-code licence scan and per-release NOTICE | FR-AD-05 | - | Release without NOTICE or with an unresolved copyleft obligation refused. |

## Phase 5: Adaptive engineering

* **Mandatory acceptance:** Parallel workers inherit sandbox, policy and budget; all earlier mandatory tests pass.
* **Functional acceptance:** The research engine (levels 2 and 3), the paper-contract pipeline, scientific replay, failure-classified recovery, model routing and parallel integration pass their functional acceptance tests.
* **Optimisation target:** Higher success or lower cost per verified project than phase 4 under equivalent mandatory controls.

### E5.1 Adaptive capabilities

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S5.1.1 | L | Isolated parallel workers with worktrees and test-gated merges | FR-TG-04 | - | Preconditions enforced; failing merges refused. |
| S5.1.2 | M | Model escalation on repeated failure | FR-MR-02 | - | Escalation respects data-class providers. |
| S5.1.3 | L | Research levels 2 and 3 with ADRs, reproduction tolerances and expert review | FR-RS-03 | - | Level 3 ADRs carry expert approval. |
| S5.1.4 | L | Parallel integration protocol: SCC grouping, interface-conflict check, merged-candidate verification, stale rebase | FR-TG-09 | - | No merge without merged-candidate verification. |
| S5.1.5 | M | Optional context strategies: dual memory, error-recovery hints, event-driven reminders | FR-CX-04 | - | Each strategy compared on the validation set before enabling. |

### E5.2 Research and scientific reproduction engine

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S5.2.1 | L | Research DAG with ready frontier, reflection gate, two-level recursive search and replanning triggers | FR-RS-05 | - | Plans schema-valid; replans cite one of the six triggers. |
| S5.2.2 | M | Persistent and ephemeral rubrics and stopping outcomes | FR-RS-05 | - | Every run ends with an outcome and stopping reason. |
| S5.2.3 | L | Paper contract pipeline: units, work packages, reference evidence, file contracts, provenance, two reports, repair tickets | FR-RS-07 | - | Preservation invariant holds for every unit; protected units untouched by repair. |
| S5.2.4 | L | Scientific-reproduction verification profile: clean replay, tolerances, hierarchical rubric, expert review | FR-VR-20 | - | Non-regenerable cached outputs earn no credit. |

### E5.3 Draft.3 N-version, research execution semantics and paper-to-code checks

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S5.3.1 | M | N-version implementation for critical components with SR-19 selection | FR-TG-11 | - | nversion excursion passes against the real scheduler. |
| S5.3.2 | M | Research reflection gating and dependency-success semantics (SR-09) | FR-RS-09 | - | SR-09 tests pass; a node after a failed dependency is not run. |
| S5.3.3 | M | Source quality, independent claim check and final synthesis audit (SR-12, SR-13) | FR-RS-10 | - | Single-origin decisive claims and unsupported report statements are rejected. |
| S5.3.4 | M | Paper-contract freeze validation and behavioural preservation (SR-03, SR-20) | FR-RS-12 | - | SR-03 and SR-20 tests pass. |
| S5.3.5 | S | Numeric tolerance comparison and computed reproduction verdict (SR-06) | FR-VR-24 | - | numeric property test passes; agent-set verdicts are rejected. |
| S5.3.6 | S | Retire the expert-review research fallback once level 2 research is available; keep it as an option | FR-SM-14 | - | capability register shows level 2 research AVAILABLE; expert route still accepted with a REVIEW approval. |

### E5.4 Draft.4 audit corrections (phase 5)

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S5.4.1 | M | N-version frozen obligation set | FR-TG-13 | - | AU7-H01 cases pass. |
| S5.4.2 | M | Paper-contract graph integrity at freeze | FR-VR-27 | - | AU7-H05 cases pass. |
| S5.4.3 | L | Versioned worker coordination notices | FR-TG-14 | - | Obsolete-interface work suspended and replanned. A JSON Schema for the coordination.notice record (LLD C03.12) is written first and checked by the validator (draft.6 gap; none exists yet). |
| S5.4.4 | L | Research discovery and content-level verification | FR-RS-16 | - | Planted superseded and contradicting sources are found. |
| S5.4.5 | L | Vertical slice 3: research-paper algorithm with clean replay | FR-EV-17 | - | Numerical results replayed independently within frozen tolerances. |
| S5.4.6 | L | Controlled evaluations: greenfield web app, brownfield C++, research paper against baselines (final audit J12) | FR-EV-20, FR-EV-17 | - | Pre-registered protocol; paired differences with intervals per category, unfavourable results included. |

## Phase 6: Operations

* **Mandatory acceptance:** No production change bypasses policy, verification and approval.
* **Functional acceptance:** Incident deduplication and prioritised repair, maintenance items from SBOM matching, and a retirement drill pass their functional acceptance tests.
* **Optimisation target:** Incidents fixed within policy without unsafe production changes.

### E6.1 Operations loop

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S6.1.1 | M | Incident ingest and bounded repair tasks | FR-OP-01 | - | Drills produce gated repair releases. |
| S6.1.2 | M | Maintenance, dependency end-of-life and decommissioning | FR-OP-02 | - | Decommissioning drill with deletion proofs. |
| S6.1.3 | M | Incident deduplication, prioritisation, root-cause evidence, expedited SEV1 path | FR-OP-03 | - | Drill passes with all mandatory gate items. |
| S6.1.4 | M | Vulnerability and end-of-life maintenance items from SBOM matching; health and certificate checks | FR-OP-04 | - | Seeded CVE produces a maintenance item and repair release. |
| S6.1.5 | M | Retirement workflow to RETIRED with proof-of-deletion | FR-OP-05 | - | Drill reaches RETIRED with no remaining credentials. |

### E6.2 Draft.4 audit corrections (phase 6)

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S6.2.1 | S | Structured engineer feedback | FR-EV-18 | - | Each tag reaches its backlog. |
| S6.2.2 | L | SLOs, error budgets, dependency-failure tests, restore and disaster-recovery drills | FR-OP-06 | - | Promotion refused with an exhausted budget or without a passing restore drill. |
| S6.2.3 | M | Product vulnerability disclosure, deadlines, customer notice and verified fixes | FR-OP-07 | - | Overdue critical vulnerability blocks promotion; closure needs rescan evidence. |

## Phase 7: Advanced enterprise scale (only if offered to many teams)

* **Mandatory acceptance:** Isolation tests pass at scale.
* **Functional acceptance:** Multi-project scheduling, quotas, high availability and isolation at scale pass their functional acceptance tests.
* **Optimisation target:** Scale and failover tests pass.

### E7.1 Scale-out

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S7.1.1 | L | PostgreSQL and Temporal implementations, multi-project scheduling, quotas, HA, large-scale private model hosting | NFR-MT-02 | - | Scale, failover and isolation tests pass. |

### E7.2 Draft.4 audit corrections (phase 7)

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S7.2.1 | M | Workload-class routing and fallback chains | FR-MR-05 | - | Per-class cost and success report. |
| S7.2.2 | M | Enterprise administration (quotas, ownership, organisation policies, cross-project reporting) | NFR-MT-03 | - | Over-quota project refused new runs; overrides need approval; report reconciles with ledgers. |

## Phase 8: Harness optimisation

* **Mandatory acceptance:** Optimiser rejects every candidate touching a mandatory control.
* **Functional acceptance:** The optimiser produces manifests, abstains on non-harness root causes, and the promotion pipeline enforces sealed, transfer and behavioural security checks.
* **Optimisation target:** Beats matched-budget sampling on sealed held-out projects.

### E8.1 Offline optimiser

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S8.1.1 | L | Diagnose, propose, validate, promote loop with manifests and mc diff checker | FR-EV-08 | - | Seeded mandatory-control edits rejected; promotion only on sealed win. |
| S8.1.2 | L | Optimisation manifests, abstention, cross-model transfer and behavioural security regression suite | FR-EV-14 | - | Abstention cases produce no change; security suite catches indirect control weakening. |

### E8.2 Draft.4 audit corrections (phase 8)

| Story | Size | Title | Requirements | Prerequisites | Acceptance |
|---|---|---|---|---|---|
| S8.2.1 | L | Layered multi-trajectory diagnosis and harness variants | FR-EV-16 | - | Single-occurrence failures not promoted; accuracy vs human labels reported. |

Totals: 213 stories (L 35, M 130, S 48).
