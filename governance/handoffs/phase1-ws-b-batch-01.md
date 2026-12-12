# Phase 1, workstream B, batch 1: policy decision point and signed bundle registry (S1.4.1, S1.4.2)

Status: CANDIDATE_READY (builder handoff; no self-acceptance). Branch `phase1/ws-b-policy`, stacked on
`phase1/ws-a-core` at `ecdf9ab` (PR 18 chain). Phase 1 start authorised by the owner on 2026-12-12 07:58 UTC
("Start phase 1 now"); phase 0 is NOT accepted and this batch does not change that.

## Stories

| Story | Acceptance (backlog) | Delivered | Evidence |
|---|---|---|---|
| S1.4.1 PEP and OPA PDP integration; decision log; fail closed (FR-POL-01, FR-POL-02, FR-POL-03, NFR-PF-01) | Chaos tests deny; latency p95 under 50 ms. | `asmh/policy/engine.py`, `pep.py`, `pdp.py`, `floor.py`; base bundle `asmh/policy/bundles/base/` | `tests/dev/test_policy_engine.py` (35), `tests/dev/test_policy_floor.py` (66) |
| S1.4.2 Signed policy bundle registry with embedded tests and deny floor (FR-POL-04, FR-POL-09) | Unsigned or failing bundles refused; floor holds everywhere. | `asmh/policy/bundle.py`, `asmh/security/dsse.py`, `asmh/security/toolchain.py`, owner register `governance/policies/policy-signers.json` (empty) | `tests/dev/test_policy_bundles.py` (23), `tests/dev/test_policy_floor.py` |

Requirement to test map (acceptance catalogue):

| AT | Test |
|---|---|
| AT-FR-POL-01 every K6 action type has a decision-log entry before execution | `test_at_fr_pol_01_decision_logged_before_every_execution[*]` (14 action types; `test_k6_action_list_is_complete` ties the list to the K5 enum) |
| AT-FR-POL-02 every outcome logged with all fields; payload violations rejected by the K6 schema | `test_at_fr_pol_02_every_outcome_logged_with_all_fields`, `test_at_fr_pol_02_schema_rejects_payload_violations[*]` |
| AT-FR-POL-03 chaos: PDP down, slow, corrupt bundle -> deny with logged reason | `test_chaos_pdp_down`, `test_chaos_pdp_slow_error_corrupt[slow,error,corrupt,no-result]`, `test_chaos_corrupt_bundle_and_no_bundle` |
| AT-FR-POL-04 unsigned or unreviewed bundle fails; runs and evidence carry the bundle digest | `test_unsigned_refused`, `test_unreviewed_or_wrongly_reviewed_refused[*]`, `test_author_only_signature_is_unreviewed`, `test_unregistered_keys_refused`, `test_bundle_ref_is_what_runs_and_evidence_carry` |
| AT-FR-POL-09 load fails if an embedded example fails; floor denies under every configuration | `test_at_fr_pol_09_failing_embedded_test_refuses`, `test_at_fr_pol_09_failing_decision_example_refuses`, `test_floor_holds_under_every_configuration` (base bundle and an allow-everything bundle, with an "allow" risk hint) |
| AT-NFR-PF-01 PDP load test with the phase 1 bundle | `test_nfr_pf_01_latency_p95_under_50ms` |

## What the code does

* **Decision pipeline (LLD C04.1, K6).** Input validated against K5 `policy/decision-input` (agent subjects must carry
  run, task, task kind and fencing token) and `params_digest` recomputed from `params` (RFC 8785); any mismatch is DENY.
  `history.prior_denials_same_params` is set by the engine from its own log, never trusted from the caller. Then the
  deny floor, then OPA (`asmh/main/decision`, 250 ms deadline), then an optional risk hint that is counted only when
  stricter, `worst_of` (DENY > ASK > DEFER > MODIFY > ALLOW), the no-retry-after-deny rule, and the K5
  `policy/decision` schema (payload rule). A decision that fails its own schema becomes DENY `fail_closed`.
  MODIFY gets its own `params_digest`, computed by the engine; the PEP re-checks it before executing the modified action.
* **Fail closed (K6 section 4).** No verified bundle, OPA process dead, connection refused, timeout, HTTP error,
  non-JSON, missing result, malformed decision: DENY with reason `fail_closed` and a logged cause. The floor and
  input validation run before OPA, so they hold even when OPA is down.
* **Decision log (K6 section 5).** Each decision is a `policy.decided` event in workstream A's hash-chained event log
  (`StateStore`), written in its own transaction BEFORE `decide` returns. Payload: decision_id, input_digest, decision,
  reasons, bundle_digest and version, latency_ms, ts, action_type, params_digest, run_id, redacted input. If the write
  fails the PEP raises and nothing executes. The retry index is rebuilt from the log on start (tested across a SQLite
  restart).
* **Deny floor (FR-POL-09, A-P26-4).** Python, before OPA, independent of every bundle: destructive commands
  (rm of root/home/parents, mkfs, dd to devices, shred, fork bomb, force push), privilege escalation (sudo, su,
  nsenter, chown, setuid chmod, ...), remote content piped to a shell (found in ANY string parameter), writes outside
  the workspace or with no workspace root, any path reaching the signer, keys or the event log, metadata endpoints
  (canonical host; every IPv4 embedding in IPv6, link-local ranges, alias names; same algorithm as the reference
  kernel's `is_metadata_host`), and the K2 task-kind rules (pre-specification kinds and verification jobs never merge,
  deploy, add dependencies or write the workspace; non-humans never grant approvals or waivers or change policy).
  An unparseable command is a denial.
* **Base bundle** (`asmh/policy/bundles/base`, version 1.0.0-phase1.1, serial 1): the 11 packages of C04.2; 24 embedded
  Rego tests; 16 decision examples (every outcome and every K6 action type); `data.json` generated by
  `tools/gen_policy_data.py` (proposal-kinds triples come from the normative contract; drift test). Deploy is always
  DENY (risk R31: release paths disabled until phase 4). Waivers are DENY (owner decision 2026-12-11: unauthorised
  until C14). The autonomy package matches profile rows but the base bundle has none; an ALLOW row adds no verdict, so
  the matrix can only tighten (profile loading and its tighten-only check are S1.4.6, not claimed here).
* **Registry (C04.2, K6 section 6).** Load works on a private 0700 copy. Exactly the allowed files (no links, no extras);
  `.manifest` revision = version; packages in `policy/` = declared = the 11 required; mandatory packages may never be
  dropped by a later bundle; digest = RFC 8785 JSON of every file's SHA-256; DSSE in-toto statement must name that
  digest and version and be signed by the human AUTHOR and a DIFFERENT human holding `security_approver` (keys from the
  trust register); `opa check`, `opa test` (all pass, at least one), every decision example; serial must increase
  (same digest reloads idempotently). Any failure keeps the previous bundle active (tested).
* **Signing (DD-07).** DSSE PAE over the statement, ECDSA P-256 via the pinned cosign (`sign-blob` / `verify-blob`).
  OPA v1.4.2 and cosign v2.5.0 are pinned by SHA-256 (`asmh/security/toolchain.py`); `tools/fetch_policy_tools.py`
  fetches and checks them; a wrong or missing binary is `Unavailable`, i.e. deny / refuse.
* **For workstream A (S1.1.4).** `asmh/security/sandbox.py` `check_firecracker_config(cfg, state_dirs)` now refuses any
  drive or kernel path that is, contains or is inside a control-plane state directory (resolved with
  `asmh.core.api.is_under_any`; `ASMH_STATE_DIR` always included). Test: `tests/dev/test_sandbox_state_mounts.py`.

## Checks run (local, 2026-12-12)

* Policy tests: 124 passed (engine 35, floor 66, bundles 23) in about 20 s, real OPA and cosign, synthetic keys.
* Latency (NFR-PF-01), 420 decisions across all 14 action types, SQLite decision log on local disk: p50 3.0 ms,
  p95 4.3 ms, p99 5.5 ms (limit 50 / 250 ms). The CI number is printed by the test.
* Full suite before rebasing on `ecdf9ab`: 4,724 passed, 9 skipped (Docker grader tests, which CI runs with the image);
  rerun after the rebase on the branch CI. `lint-imports`: 1 kept, 0 broken. pyflakes clean on changed files.
* `tools/check_phase_plan.py`, `implementation/check_inventory.py`: PASS.

## Research fidelity

* P26 §10.1 to §10.3 (layered permission pipeline: static rules, classifier, human backstop; worst verdict wins; fail
  closed): floor -> OPA -> risk hint -> ASK to a human; `worst_of`; every failure DENY. PRESERVED.
* P05 §7 (an LLM classifier can only make a decision stricter): `risk_hint` counted only when stricter, its failure
  ignored (`test_risk_hint_only_tightens`). PRESERVED.
* P26 R11 (policy files carry tests evaluated at load): `opa test` plus decision examples at every load. PRESERVED.
* P26 §10.7 / A-P26-4 (metadata SSRF guard): floor recognises metadata by address and alias after canonicalisation.
  PRESERVED (same algorithm as reference kernel review rounds 23-24).
* P04 App K.2.3 (grants cover only their scope) and FR-POL-08 retry rule: decision valid only for its params digest; a
  denied (run, action, params digest) is never retried. The rejection limit that suspends a run is S1.4.3.

## Not in this batch / limits a reviewer should check

* **The real trust register is empty** and the shipped base bundle is unsigned, so no real bundle can be activated yet:
  owner action is a key ceremony (an author key and a separate security-approver key, both human, public keys into
  `governance/policies/policy-signers.json`) and signing the base bundle. The builder never holds these keys.
* Signing uses cosign key files without a transparency log; the KMS-backed signing service unreachable from sandboxes
  is S1.5.6/S1.5.7. Bundle signature verification spawns cosign (about 30 ms per signature, at load only).
* POLICY_CHANGE approval records (S1.4.3) are not yet required at load; today the review is the security approver's
  signature on the exact digest. When S1.4.3 lands, the registry should also require a GRANTED POLICY_CHANGE approval
  bound to the digest.
* Run and evidence stamping: `LoadedBundle.ref()` is the K5 `policyBundle` both records use; run creation (workstream A
  / C) and the evidence producer (S1.10.1, next batch) must stamp it. Tested only at the interface.
* Redaction in the decision log is key- and pattern-based; the full telemetry redaction pipeline is S1.13.3.
* The floor's command analysis is conservative text analysis, not a shell interpreter: it errs toward denial, and the
  sandbox (S1.5.1) and egress proxy (S1.5.2) remain the enforcement layers behind it.
* One OPA process per active bundle, local HTTP on 127.0.0.1. The no-retry index is per engine process (single node,
  DD-02).
* CI: the policy tests fetch the pinned binaries themselves (the workflow file is outside workstream B's lane). A
  workflow step that pre-fetches them would be cleaner; requested from the plan owner.
