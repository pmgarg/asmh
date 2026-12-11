# Review 01, finding IR08 - research-mechanism traceability for S0.2.2, S0.3.4 and S0.3.9

Cards are from `implementation/baseline-inventory.json` (`research_cards`, by `inventory_id`). Status words:
IMPLEMENTED = the mechanism's phase 0 part exists in code with a builder test; FOUNDATION = phase 0 provides the
structure a later story completes; DEFERRED = nothing in phase 0, the owning later story is named. Nothing here is
accepted; all evidence is builder evidence.

## S0.2.2 - optimisable-capability registry and configuration model
| Card | Mechanism (verdict) | Phase 0 code | Evidence | Status / later dependency |
|---|---|---|---|---|
| P02#01 | Lean default runtime behind one adapter contract; runtime choice evaluated (PRESERVED) | `model_and_runtime_choice` is an optimisable key in the registry (`asmh/evals/capabilities.py`, `asmh/core/contracts/config.schema.json`) | `test_config_and_capabilities.py::test_model_mc_flags_match_registry_and_are_disjoint`, `test_registry_tune_own_keys_only` | FOUNDATION. Adapter contract K1 and default runtime: phase 1 (C11.2) |
| P02#02 | Minimal tool surface, output cap with offload, compaction evaluated before change (PRESERVED) | `tool_set`, `context_strategy` registered as optimisable, never mandatory | same tests; `test_model_refuses_mc_key_listed_as_optimisable` | FOUNDATION. Tool loading and offload: C11.6/C12.2, phase 1-2 |
| P02#05 | Subagents restricted, parallelism evaluated at matched budget (PRESERVED) | `parallelism` optimisable; runner refuses comparisons whose mandatory-control digest differs (`asmh/evals/runner.py::preflight`) | `test_eval_runner.py` refusal tests incl. identically disabled controls | FOUNDATION. Subagent restriction: C11.6 (phase 2+) |
| P04#05 | Staged compaction thresholds as context-strategy configuration (IMPROVED) | `context_strategy` value is free JSON until its owning story types it (CR-0003 note) | `test_registry_tune_own_keys_only` | DEFERRED typing to C12.2 story |
| P22#06 | Evolve agent writes only harness workspace; model choice separate from harness candidate (PRESERVED) | Registry keeps `model_and_runtime_choice` separate; deep-frozen config model (`asmh/core/frozen.py`, `ConfigModel`) so a candidate cannot edit metadata | `test_config_model_metadata_immutable`, `test_snapshot_is_deep_immutable_and_detached` | FOUNDATION. Workspace confinement: C17.6 (phase 5) |
| P22#07 | One optimisable key per candidate, minimal seed with mandatory controls present (ADAPTED) | Complete configurations must contain all 20 mandatory keys (`validate_config`); partial overlays separate (`validate_partial`) | `test_complete_config_rejects_missing_control`, `test_positive_controls_complete_and_partial` | IMPLEMENTED (phase 0 part). One-key-per-candidate check: C17.6 |
| P23#06 | No privilege escalation by self-edits; mandatory middleware unchangeable (PRESERVED) | `fixed_true` = const true; tighten-only overrides (`loosening`, `apply_overrides`) | `test_complete_config_rejects_disabled_control` (all 10 always-on keys), `test_mandatory_loosening_refused` | IMPLEMENTED (config part). SR-23 file-level refusal: C17.6 |

## S0.3.4 - evaluation runner
| Card | Mechanism (verdict) | Phase 0 code | Evidence | Status / later dependency |
|---|---|---|---|---|
| P01#09 | Pass-matched baseline, isolation of evaluator output (PRESERVED) | `preflight` (same model, budget, mandatory-control digest, >= 5 trials); evaluator results only in the report, never passed to executors | `test_eval_runner.py` refusals; reference-result test | IMPLEMENTED (runner). Isolation at runtime: S0.3.7 environment |
| P08#01 | Matched total budget counting optimisation spend (PRESERVED) | `EvalConfiguration.optimisation_spend_usd`, `trial_budget_usd`; settlement check marks overspend INVALID (IR03) | overspend 2.10 / 1.01 / 2.0, single oversized trial, optimisation-spend matching tests | IMPLEMENTED; hard pre-call cap needs the budget ledger (C02.5, phase 1) - the runner says "settlement-checked", not "hard cap" |
| P08#03 | Infrastructure failures counted as failures (PRESERVED) | `run_comparison`: `INFRA_FAILURE` scored 0 and counted in `infra_failures` | infra-failure test | IMPLEMENTED |
| P18#08 | Coordinated execution decided per project, measured (ADAPTED) | Runner compares any configuration at matched budget; `parallelism` optimisable | refusal and reference tests | FOUNDATION. Measurement: phase 5 (C03.7) |

## S0.3.9 - statistics
| Card | Mechanism (verdict) | Phase 0 code | Evidence | Status / later dependency |
|---|---|---|---|---|
| P02#04 | Paired sign-flip, paired bootstrap, Holm, equivalence margin (PRESERVED) | `asmh/evals/stats.py` (`sign_flip_p`, `bootstrap_mean_interval`, `holm`, `verdict`, `qualified_verdict`) | `test_eval_stats.py` known values, noise-band property; `test_exit_reports.py::test_claims_must_match_statistics` | IMPLEMENTED. IR05: claims need ACCEPTANCE qualification, >= 10 tasks and Holm agreement |
| P08#02 | Parallel-sampling, sequential-refinement and harness baselines (PRESERVED) | `REQUIRED_BASELINES = (BEST_OF_N, SEQUENTIAL_REFINEMENT)` in `preflight` | missing-baseline refusal tests | IMPLEMENTED (protocol). Real baseline executors: S0.3.5 (needs model access) |
| P23#08 | Compute-matched baselines, search and runtime cost reported separately (PRESERVED) | Report shows `optimisation_spend_usd` separately from trial `spend_usd` per configuration | report test | IMPLEMENTED (report). Stage-3 token cap: C17.7 (phase 5) |
