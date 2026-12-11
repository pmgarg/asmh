# Candidate handoff - corrections for independent review 01 (batches 1-3 at b3158a5)

* Baseline 1.0.0-draft.6 unchanged. Approved CRs: CR-0002, CR-0003 (+ Erratum 1, owner to confirm). Proposed:
  CR-0001, CR-0004. Branch `phase0/review-01-fixes` (from `b3158a5`). Affected stories stay **CANDIDATE_READY**:
  S0.2.1, S0.2.2, S0.3.4, S0.3.6, S0.3.9. No reviewer verdict or evidence file was changed; no protected acceptance
  test exists yet, none was touched. Architecture unchanged; no new component.
* CI evidence: see the ledger entries of the stories above (`candidate.ci_run`, `candidate.ci_sha`) and
  `candidates/review-01/`.

## Finding status
| Id | Status | Code | Regression tests (builder) |
|---|---|---|---|
| IR01 P0 | FIXED (floors for non-boolean keys: CR-0004 proposed) | `config.schema.json` `fixed_true.const = true` (CR-0003 Erratum 1); `asmh/core/config.py` `validate_config` (complete, every mandatory key) vs `validate_partial` (overlay); `apply_overrides` validates base as complete; `asmh/gates/profiles.py` bundles validated as partial, effective config as complete; runner `preflight` validates every configuration as complete before comparing | `test_config_and_capabilities.py`: `test_complete_config_rejects_disabled_control` and `_missing_control` (parametrised over all keys), `test_positive_controls_complete_and_partial`, `test_incomplete_base_refused`; `test_profiles.py` disabled-control bundle; `test_eval_runner.py::test_identically_disabled_controls_refused`, `test_identically_missing_control_refused` |
| IR02 P0 | FIXED | `tools/gen_exit_templates.py` derives `asmh/evals/contracts/phase-obligations.json` from the frozen inventory (sha recorded) and `obligation-decisions.json` (approved applicability decisions; empty); `exit_report.expected_obligations`, `check_exit_report` rejects missing, duplicate, unknown, misplaced ids, wrong phase or baseline version, PASS sections with non-PASS items | `test_exit_reports.py`: remove a mandatory item, remove all items, move mandatory to functional, duplicate + unknown, phase and baseline change, sync with inventory |
| IR03 P0 | FIXED (hard pre-call cap needs the budget ledger, C02.5 phase 1; not claimed) | `asmh/evals/runner.py`: money validation (finite, > 0, not bool), per-trial allocation = (total - optimisation spend) / (tasks x trials), no trial starts without its full allocation, settlement check: spend non-finite, negative, non-numeric or above allocation -> run stops, status INVALID, no comparisons, actual spend preserved; `budget_enforcement` says "settlement-checked" | `test_eval_runner.py`: exact allocation, overspend 2.10 / 1.01 / 2.0, single oversized trial, nan / inf / -1 / True / "1", invalid budgets, optimisation-spend matching, no reservation beyond budget |
| IR04 P1 | FIXED | `asmh/core/frozen.py` (`FrozenDict`, `freeze`, `thaw`); `ConfigModel`/`KeySpec` schemas, `ConfigSnapshot` (config bound to its digest), `ProfileBundle`, `EffectiveProfile`, gate catalogue, `EvalConfiguration`, `ComparisonSpec` deep-frozen and detached from the input | `test_snapshot_is_deep_immutable_and_detached`, `test_config_model_metadata_immutable`, profile immutability test, `test_spec_and_configs_immutable_and_detached` |
| IR05 P1 | FIXED | `asmh/evals/stats.py::qualified_verdict`, `compare_paired(qualification=)`; runner `ComparisonSpec.purpose`; ACCEPTANCE needs >= 10 paired tasks (FR-EV-06, SR-23) and Holm p < 0.05 agreeing with the FR-EV-13 interval rule, else INCONCLUSIVE; DESCRIPTIVE always NOT_QUALIFIED; SR-23 bound kept separate; exit-report claims rechecked | `test_eval_stats.py` (descriptive, one task), `test_eval_runner.py::test_one_task_comparison_is_not_qualified`, `test_descriptive_never_claims`, `test_exit_reports.py::test_claims_must_match_statistics` |
| IR06 P1 | FIXED (no trusted evidence store exists yet, so real decisions return UNVERIFIABLE) | `exit_report.EvidenceRecord`, `EvidenceResolver` protocol, `phase_exit_decision(report, candidate_digest, resolver)`: each PASS item needs resolved evidence bound to that obligation, that candidate digest, outcome PASS, a non-builder verifier, trusted provenance and age <= 14 days; result CRITERIA_MET / CRITERIA_NOT_MET / UNVERIFIABLE, explicitly "not an acceptance decision" | `test_exit_reports.py`: no resolver -> UNVERIFIABLE; wrong obligation, wrong digest, FAIL, builder verifier, stale, untrusted -> NOT_MET; unresolvable -> UNVERIFIABLE; positive control CRITERIA_MET |
| IR07 P1 | **BLOCKED (owner)** | `tools/check_repo_controls.py` reads the host's real state; result in `candidates/review-01/repo-controls.json`: GitHub refuses branch protection and rulesets for this private repository on the current plan ("Upgrade to GitHub Pro or make this repository public"), so every control is UNVERIFIABLE and reviewer separation is not enforced. CODEOWNERS, `ci.yml` and `check_protected_paths.py` comments no longer claim enforcement | `test_repo_controls.py` (full protection ENFORCED; empty, non-strict, missing check, admin bypass, force push NOT_ENFORCED) |
| IR08 P2 | FIXED | `governance/handoffs/review-01-research-cards.md`: 14 cards for S0.2.2, S0.3.4, S0.3.9 with code, evidence and later-phase dependencies | - |

## Notes on the candidate CI
* CI runs on every push of this branch, on the exact pushed commit. Required checks on the *integrated* candidate
  (PR merge commit, strict up-to-date) need branch protection, which is blocked (IR07).

## Owner actions
1. IR07: enable branch protection on `main` (GitHub Pro / Team, or a public repository), require code-owner review,
   all five CI jobs as strict required checks, include administrators; add a reviewer account distinct from the
   builder's. Then re-run `tools/check_repo_controls.py pmgarg/asmh`.
2. Confirm CR-0003 Erratum 1 (const true; the approved rule unchanged) and decide CR-0004.
