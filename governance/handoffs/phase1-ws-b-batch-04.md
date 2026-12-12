# Phase 1, workstream B, batch 4: API authorization and the autonomy matrix (S1.4.5, S1.4.6)

Status: CANDIDATE_READY (builder handoff; no self-acceptance). Branch `phase1/ws-b-policy`, on top of batch 3
(`phase1-ws-b-batch-03.md`).

## Stories

| Story | Acceptance (backlog) | Delivered | Evidence |
|---|---|---|---|
| S1.4.5 Per-operation API authorization, run versus human tokens, expected binds digest (FR-POL-10) | CHK-03 green; token-swap and stale-digest tests refused. | `asmh/policy/authz.py` (`ApiAuthorizer`, `HumanToken`, `RunToken`, `operations`), packaged `asmh/policy/contracts/openapi.yaml` (byte-identical to the frozen K4 document) | `tests/dev/test_api_authz.py` (103 cases) |
| S1.4.6 Autonomy policy matrix per profile, tighten-only (FR-POL-11) | Loosening profile refused at load. | `asmh/policy/autonomy.py` (`load_matrix`, `check_rows`, `compile_into`), bundle registry re-checks the matrix on every load, `asmh/policy/profiles/web-saas.autonomy.yaml` | `tests/dev/test_autonomy.py` (15 cases) |

| AT | Test |
|---|---|
| AT-FR-POL-10 CHK-03 passes; run token refused on every human endpoint; human token refused on run endpoints; stale binds digest grant refused with 409 | `test_chk03_green_on_the_packaged_document_and_live` (the real validator's chk03 on the packaged document, plus a mutation it must catch), `test_at_fr_pol_10_run_token_refused_on_every_human_endpoint` (34 operations), `test_at_fr_pol_10_human_token_refused_on_run_endpoints` (5), `test_run_token_only_for_its_own_run_with_the_current_fencing_token` (5), `test_at_fr_pol_10_grant_with_a_stale_binds_digest_is_409` |
| AT-FR-POL-11 a profile that loosens a base rule is refused at load; decisions cite the matrix entry used | `test_at_fr_pol_11_loosening_or_malformed_rows_refused_at_load` (10), `test_a_signed_bundle_whose_data_loosens_is_refused_and_the_previous_stays_active`, `test_at_fr_pol_11_decisions_cite_the_matrix_entry`, `test_web_saas_matrix_compiles_into_a_loadable_bundle` |

## What the code does

* **Authorization (C04.5).** The operation table comes from the packaged OpenAPI document (39 operations, 5 of them
  run endpoints); nothing is hand-listed. Run operations: only a `RunToken`, only for the run named in the path, and
  only with the run's current fencing token (stale, future, boolean or ended run -> 409). Human operations: never a
  run token; the caller must hold one of the operation's roles in the project named by the path (org roles for
  `scope: org` and for operations without a project id; `org_admin` counts in every project);
  `role_from_record: required_role` takes the role from the approval record (unknown record -> 404). Mutating
  operations need `Idempotency-Key` (8+ characters) and a body valid against the declared K5 request schema, so a
  grant without `expected_binds_digest` is refused before the handler. A stale `expected_binds_digest` is the
  approval service's 409 (S1.4.3), tested end to end through the authorizer.
* **Tokens.** `HumanToken` and `RunToken` are verified claims; issuing and verifying OIDC and run JWTs is S1.5.2
  (workload identity). Separation of duties is marked on the result and enforced by the decision (approval guards).
* **Autonomy matrix (C04.4).** `autonomy.yaml` = `{profile, version, rows}`; each row `(task_kind, action_type,
  risk_class) -> ASK | DENY` with `*` wildcards, values checked against the K5/K6 enums; ASK rows name a role that may
  decide ASK approvals. `compile_into` writes the rows (with the matrix digest) into a bundle's `data.json` BEFORE
  signing, so the matrix is part of what the two humans sign. The registry re-checks the rows on every load, so even
  a validly signed bundle with a loosening row is refused and the previous bundle stays active. Decisions cite
  `autonomy_matrix:<row id>`.

## Decisions a reviewer should check

* **ALLOW rows are refused at load.** An ALLOW row cannot tighten anything; its one designed use (L03 staging-deploy
  readiness without a STAGING_DEPLOY approval) belongs to the release paths that stay disabled until phase 4 (R31).
  The LLD's typical default `* x deploy -> ASK (RELEASE)` is unnecessary while deploy is DENY in the base bundle.
  Row granularity is (task kind, action type, risk class); the LLD example "tool.call(shell write)" needs a
  parameter-level rule, which belongs in the base bundle's Rego, not the matrix.
* **Web/SaaS matrix** (4 rows) is a proposal for the owner, compiled only in tests; no owner-signed bundle exists yet
  (policy-signers register is empty until the key ceremony).

## Not in this batch

* S1.4.4 (role permission matrix tested from inside each role's sandbox) moves to the sandbox batch (E1.5), because
  its acceptance needs the real role sandboxes.
* Wiring `ApiAuthorizer` into the HTTP server is the API layer's job (S1.14.1, workstream C): call `authorize` before
  any handler and map `AsmhError.problem()` to the response.

## Checks run (local, 2026-12-12)

* `tests/dev/test_api_authz.py` 103 passed; `tests/dev/test_autonomy.py` 15 passed; approvals, engine and bundle
  tests 353 passed together.
* Full suite, pyflakes, lint-imports, check_phase_plan, check_inventory: see the batch commit message.
