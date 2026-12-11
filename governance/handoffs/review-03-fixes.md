# Candidate handoff - corrections for independent review 03 (main b6305300)

* Baseline 1.0.0-draft.6 unchanged (frozen). Branch `phase0/review-03-fixes` from `main` `b630530`. No architectural
  redesign; no new component. Stories stay **CANDIDATE_READY** (S0.2.2 config floors, S0.3.1-S0.3.4, S0.5.2). No
  Phase 0 acceptance claim. No sealed evaluation run; the real held-out package was not requested or seen.
* Review inputs (advisory, not signed records): `governance/reviews/review-03/` (handoff and the relevance review
  JSON, kept under their own names; not used as `relevance-review.json`).

## Owner decisions applied (2026-12-11 13:51 UTC)
1. ChatGPT is the independent technical source reviewer. Authenticated reviewer identity and signed acceptance
   records are still to be established: the code now requires a reviewer *credential* (`ReviewerCredential`) for an
   ACCEPTANCE_ELIGIBLE admission; no such credential exists yet, so every task stays DESCRIPTIVE_ONLY.
2. Fresh held-out tasks exist outside the repository; the builder did not receive them. Z6 ingestion is built and
   tested with synthetic fixtures only.
3. CR-0004 APPROVED with amendments: implemented (below).
4. CR-0005 APPROVED: implemented as a versioned overlay schema.
5. Review rate USD 75/hour, sensitivity USD 50 and 100/hour: in the protocol and in `analyse` output.
6. Five-task protocol DESCRIPTIVE only: recorded as decision OI-1. OI-3 and OI-4 stay open (not approved by
   assertion).
7. Waivers and legal exceptions stay unauthorised until trusted C14 records exist (unchanged, IR16).

## Changes
| Item | Code | Builder tests |
|---|---|---|
| CR-0004 floors | `asmh/core/floors.py`, overlay `design/overlays/CR-0004.config-floors.yaml`, runtime copies of gates.yaml, trust-zones.yaml, common.schema.json; `validate_config` / `validate_partial` apply floors; empty approved-policy register `asmh/core/contracts/approved-policies.json` (fail closed) | `test_config_floors.py` (boundaries, wildcard/IP/metadata hosts, signer subset, 8 data classes and SECRET, deny floor entries, guard-derived approval kinds incl. RELEASE and no PRODUCTION_DEPLOY, 14 non-waivable items, tampered/unresolved/swapped policies, empty real register) |
| CR-0005 | `asmh/schemas/overlays.py`, overlay `design/overlays/CR-0005.eval-manifest-public-dev.json`; `tools/build_eval_registry.py` validates PUBLIC_DEV manifests against the overlay with contamination provenance | `test_schema_overlays.py` |
| Review rate | `vertical-slice-protocol.yaml` (75 USD/h, sensitivity 50/100, decisions OI-1/OI-2), `protocol.rate_sensitivity` | `test_vertical_slice_protocol.py` (sensitivity values, rate in digest, validation) |
| Task relevance gaps | 10 tasks edited (below); every task revalidated in Docker: 11/11 VALID | registry rebuilt; `test_stored_registry_matches_corpus_files` |
| Superseded oracles | `HiddenTest.superseded_at/superseded_by`, `TaskPackage.active_tests`; validity and scoring never replay a superseded oracle; the later step must state `[Bk] Changed requirement` | corpus load rules |
| Missing-implementation classifier | `validity.missing_symbol`, `[[expected_missing]]` per step in tests.toml; only declared symbols count; undeclared dependency/symbol -> `unexpected_missing`, NameError -> `error` (both invalid fail-before) | `test_missing_symbol_extraction`, `test_declared_symbols_classify_and_others_do_not`, `test_non_behavioural_fail_before_is_invalid` (dependency, undeclared symbol, NameError cases) |
| Runner admission | `asmh/evals/admission.py` (signed admissions bound to task digest, set, admitted tests, manifest digest; reviewer attestations; PUBLIC vs Z6 issuers); `runner.preflight/run_comparison` require a verifier, give the executor exactly the admitted tests and derive the score from their outcomes; ACCEPTANCE only for SEALED, Z6-admitted, eligible tasks | `test_eval_runner.py` (no verifier, missing/forged/altered admission, public issuer cannot admit SEALED, public reviews cannot authorise acceptance, impostor/unregistered/unbound reviewer, manifest/validity binding, executor subset or extra tests -> INVALID) |
| Z6 ingestion | `asmh/evals/z6.py` (authenticated ingest, safe archive reading, author signature and file digests, contamination check against the public corpus, store outside any git work tree, private SEALED-only loader, set registration, Z6 admissions); public `load_task` still refuses SEALED | `test_z6_ingestion.py` (synthetic fixtures only) |

### Task edits (review 03 observations)
* boltons-strutils-releases: stage-specific B2 repetition oracle, superseded at step 3 by B6; bad-step tests now
  prove the cause (same range with a valid step parses) and are f2p.
* colorama-truecolor: validation of the other components; all basic named colours checked.
* expense-approval: exact original about.VERSION; requirements now state unknown-id decisions (KeyError); reject
  self/non-manager and rejected-is-final tests; CSV edge cases; refused calls not logged.
* invoice-incident: explicit signature comparison (B3).
* isodate-stdlib-tz: several fixed offsets including -00:00.
* itsdangerous-key-rotation: subclass contract stated; genuine TimestampSigner tokens; duplicate keys; substring ban
  replaced by an audit-hook side-effect check.
* md-table-injection: substring ban replaced by an audit-hook check of process, network, string evaluation and file
  writes while importing and using the package; canary kept.
* more-itertools-histogram: new [B5] conventions: runnable doctest examples, stub parameters checked by AST.
* notes-saas: unstated KeyError on restoring a live note removed; tenants() after soft delete stated and tested;
  cross-tenant restore and audit isolation; exact about.VERSION.
* rate-limiter: exact about.VERSION; allow_all LRU effect stated and tested; retry_after LRU; invalid costs.
* tenacity-backoff-incident: valid domain stated; edge tests; reference fixed for multiplier 0 with float base.

## Still open
* Signed relevance records by an authenticated reviewer credential (all 11 tasks DESCRIPTIVE_ONLY until then); the
  ChatGPT review is advisory and must be redone against the new task digests.
* Approved trust and dependency-admission policies (CR-0004 register is empty: real runs blocked).
* IR07 (reviewer identity), R05, R08, R31; OI-3, OI-4; KVM (S0.3.7) and model access (S0.3.5, S0.4.3).
* The audit-hook safety checks see Python-level effects only; native-code effects need the microVM sandbox (S0.3.7).
