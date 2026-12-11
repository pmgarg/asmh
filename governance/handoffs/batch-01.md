# Candidate handoff - Phase 0 batch 1 (CANDIDATE_READY, not accepted)

* Baseline: 1.0.0-draft.6, tag `baseline/1.0.0-draft.6`, ZIP sha256 `ff62390861deff05d6035a7bb282e6d542f993fa3314a912534d87555db75f72`, tree `d55726797321e1021ebbdd6738b6302d270187d784fe7ba5ca7d52ad14496fd1`. Approved CRs: none (CR-0001 proposed, not used).
* Candidate: branch `phase0/batch-01`, commit `1e1689f1801de719aa105c6db29d492325196ee1`, tree `2b12586784f4fb52d5d400a010acbeca4f337002` (code). The evidence commit that adds this file and `candidates/batch-01/` follows it and changes no code.
* Follow-up commit on the same branch changes only `.github/workflows/ci.yml` (CI also runs on pushes to any branch, so GitHub CI runs on this candidate without a PR). Logs 00-07 were produced on `1e1689f`; GitHub Actions results for the branch head are the CI evidence for the workflow itself.
* Stories: S0.1.1, S0.1.2, S0.1.3, S0.1.5. Requirement: NFR-MT-01 (Must, not MC; LLD-C02/C04; K5). No research card links to NFR-MT-01. Open risks touching this batch: R19 (validator applies amendments; read the amended SRS), R11/R15/R16/R18/R20/R23 (attack and structural suites run by the full validator, nightly in CI).
* Environment: local container (see governance/environment.md); Python 3.12.13 via uv, `uv.lock`; Node 22 + ajv 8.17.1 (`package-lock.json`). **GitHub CI has not run** (no repository yet); every CI command was run locally on a clean clone of the exact commit.

## Requirement -> code -> test
| Story / acceptance | Code | Tests and commands |
|---|---|---|
| S0.1.1 "CI fails on a forbidden cross-module import" | `asmh/` LLD-0.1 layout (21 packages, `api.py` each; layout only, no component operations); `asmh_devtools/import_rules.py` (import-linter contract type `api_only`); `.importlinter`; `.github/workflows/ci.yml` | `lint-imports` (log 03); `tests/dev/test_import_contract.py`: 5 allowed imports pass, 5 forbidden imports and a core.interfaces leaf violation make the real `lint-imports` exit non-zero |
| S0.1.2 "schemas pass metaschema and example validation in CI; negative examples rejected" | `asmh/schemas/k5/` (128 schemas, byte-identical to baseline); `asmh/schemas/registry.py` (production validator: 2020-12, $ref resolution checked at load, `date-time`/`uri` format assertion, typed `ValidationError` 400 with issue list, never mutates input); `asmh/core/interfaces/` (LLD-0.2 ids/digests with RFC 8785, LLD-0.3 errors); `asmh/schemas/models/` (136 generated Pydantic v2 modules) + `models_index.py`; `tools/gen_k5_examples.py`, `tools/k5_conditional_cases.py` | `tests/dev/test_k5_schemas.py`, `test_k5_models.py`, `test_core_interfaces.py`. Examples: 256 positive, 547 generic/audit negatives (each must fail on the intended keyword; audit cases N01-N30 included), 206 conditional cases = positive + attributable negative for all 103 if/then rules (rejection must run through that rule's `then`). Independent second validator: ajv 2020-12 agrees on all 1009 examples (log 06) |
| S0.1.3 "table-driven tests exist for every machine" | `asmh/core/contracts/state-machines.yaml`, `guard-predicates.yaml` (verbatim); `asmh/core/statemachines.py` (typed K2 model, wildcard `*` sources, `is_enabled_from`/`require_enabled` -> Conflict 409); `tools/gen_k2_tables.py` -> `tests/dev/k2_tables/*.table.json` | `tests/dev/test_k2_tables.py`: 9 machines, 106 transition rows, 1134 enablement cells, well-formedness (reachability, no exits from terminal states, no dead states), state sets equal K5 enums, every `pre` predicate defined and used, every effect registered, couplings cross machines |
| S0.1.5 "CHK-00 to CHK-12 green; every negative test detected" | `tools/run_contract_validator.py` runs the baseline validator unmodified on a scratch copy after `tools/verify_baseline.py` | log 07: CHK-00..CHK-16 PASS, 110/110 negative tests detected (18 s). Full run (CHK-00..19, 157 negative tests): log 08 |
| Supporting controls | `tools/run_tests.py` (fails on any skip/xfail), `tools/check_protected_paths.py` + `.github/CODEOWNERS` (baseline, kit, acceptance, evidence, governance verdicts) | `tests/dev/test_protected_paths.py`; generated artifacts in sync (log 04) |

## Raw evidence (candidates/batch-01/, SHA-256 in SHA256SUMS)
00 uv sync, 01 baseline manifest, 02 ledger accounting lint, 03 lint-imports, 04 regenerate + `git diff --exit-code`, 05 pytest (2,583 passed, 0 skipped/xfail) + JUnit XML, 06 ajv differential, 07 validator CHK-00..16, 08 full validator. Logs 00-07 all exit 0. Log 08 (full run, ~1 h) is added by a follow-up evidence commit; the validator reads only the frozen baseline, so its result does not depend on the candidate code.

## Not done, limitations, defects
* Not run on GitHub: branch protection, CODEOWNERS enforcement, least-privilege roles and the CI workflow itself are written but **unverified** until a repository exists. Builder and reviewer currently share one human owner; role separation is not yet enforced by real credentials.
* NFR-MT-01 also covers Rego policies, profiles and gate definitions; those arrive with S0.2.1 (profiles) and E1.4 (policy bundle). The requirement stays IN_PROGRESS.
* `asmh/<module>/api.py` files are empty interfaces by design (layout story); they count toward nothing.
* Pydantic models drop zero milliseconds from timestamps on dump; records must be serialised from the validated dict (documented in `test_k5_models.py`).
* Example generation needed two hand-written rule starting points (`RULE_START`) and the baseline's FIXUPS; any rule without an attributable case would fail the build (0 uncovered).
* Import-rule interpretation recorded in `import_rules.py` docstring (core interfaces = `core.api` + `core.interfaces`; leaves may not import components) for reviewer confirmation.

## Next step proposed
Batch 2: S0.4.1, S0.4.2 (needs CR-0001 decision), S0.2.1, S0.2.2.

## Addendum 2026-12-11 04:55 UTC (defect found after handoff)
* The single-job full validator run on this branch (CI run 48701255594) was still going after 2 hours and was
  cancelled; the full validator now runs as 8 parallel shards (batch 2a).
* Defect in this candidate: `hypothesis` was pinned to 6.151.9 instead of the baseline's 6.170.33, which made NT-S09
  undetectable (OBS-0001). Fixed on `phase0/batch-02` (which contains this batch); review batch 1 at that branch head.
