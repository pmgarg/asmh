# Phase 1, workstream D, batch 1: gate catalogue, pure evaluator, waivers, version-bound approvals (S1.11.1, S1.11.2, S1.11.3)

Status: CANDIDATE_READY (builder handoff; no self-acceptance). Branch `phase1/ws-d-batch-01`, stacked on
`phase1/ws-a-core` (PR 18, head `ecdf9ab`). Phase 1 start authorised by the owner on 2026-12-12 07:58 UTC; phase 0 is
NOT accepted and this batch does not change that. Release, deploy and operations paths stay disabled (R31 OPEN):
nothing here performs a release action; the readiness checks are pure functions for phase 4 to call.

## Stories

| Story | Acceptance (backlog) | Delivered | Evidence |
|---|---|---|---|
| S1.11.1 Gate catalogue with applicability rules and pure evaluator (FR-GT-01, FR-GT-02, FR-AD-02) | Replay gives identical states; N/A only from rules. | `asmh/gates/applicability.py`, `asmh/gates/evaluator.py`, `tools/check_gate_state_writers.py` | `tests/dev/test_gate_evaluator.py` (37) |
| S1.11.2 Non-waivable enforcement and waiver expiry job (FR-GT-03, FR-GT-04) | Non-waivable waivers refused; WAIVED to FAIL at expiry. | `asmh/gates/waivers.py` | `tests/dev/test_gate_waivers.py` (28) |
| S1.11.3 Version-bound approvals and release readiness check (FR-GT-05, FR-GT-06) | Stale approvals block readiness. | `asmh/gates/approvals.py` | `tests/dev/test_gate_readiness.py` (53) |

Requirement to code to test: FR-GT-01 `evaluate_gate` / `evaluate_release` -> replay property (200 derandomised
examples, input order reversed, identical `GateEvaluation` and `inputs_digest`). FR-GT-02 `applies` + rule table
`gate-applicability/1` -> applicability table test, AST build rule test with a planted writer. FR-GT-03
`check_waiver_request`, `NON_WAIVABLE_CLASSES`, `check_catalogue_integrity` (SR-05) -> one test per non-waivable item
(14) and a forged ACTIVE waiver on SEC-1. FR-GT-04 evaluator expiry check + `due_expiries` / `next_expiry` ->
clock-advance test (WAIVED at expiry minus 1 s, W03 due and FAIL by G08 at expiry). FR-GT-05 `binds_digest`,
`binding_problems`, `stale_on_change` -> each bound kind (requirement, artifact, evidence, policy) marks GRANTED and
REQUESTED approvals (A04) and REQUESTED/ACTIVE waivers (W05). FR-GT-06 `staging_readiness`, `production_readiness`
-> every non-passing state of every always-applicable PRE_STAGING gate, nine authorisation failures, four
scope-evidence failures, five production failures are refused; only the all-good combinations are ready.

## What the code does (LLD C14.1 to C14.3, K2 gate/waiver/approval, K3 sections 3, 4, 6, 7)

* **Evaluator** follows C14.2 in order: NOT_APPLICABLE (rule only) > PENDING (release before the gate's
  `evidence_states`) > BLOCKED > STALE > PENDING (a mandatory item without usable evidence) > PASS > WAIVED > FAIL.
  Pass rule C14.1: every mandatory item PASS (UNVERIFIABLE, ERROR and REVOKED count as FAIL), weighted mean of
  non-mandatory items >= threshold (1.0 when none), mandatory items never averaged. An item is decided only by
  `ItemEvidence` that is CURRENT, signature-verified and signed by a trusted verifier (default
  `asmh-verification-controller`); anything else is ignored with a note, so a forged or agent-made record leaves the
  gate PENDING, never PASS. Several records: the worst outcome wins. Profile items (web-saas) join the pass rule.
* **Outputs**: state, K2 transition (`transition_for` gives G01-G08 paths that are legal K2 edges, e.g. G05+G06 into
  WAIVED, G08 on expiry or revocation), `guard_facts` for the gate guard predicates, release `gates[]` record, and
  `inputs_digest` over every input (replay check).
* **Applicability**: the four applicability texts of gates.yaml map to typed rules (always; compliance regime
  declared; schema/data/retention change type; deployed to a running environment). Unknown text, risk class or change
  type is refused, never guessed; a missing fact never makes a gate N/A. Rule id and version recorded (FR-AD-02).
* **Waivers**: request rule check (the W02 `rule.non_waivable` branch): non-waivable or foreign items, duplicates,
  blank fields, past expiry are refused. `tighten_waivability` applies configuration `gates.non_waivable_items`
  (tighten only). A waiver waives only if ACTIVE, unexpired at evaluation time, bound to the current digest, for this
  gate and naming only waivable items, and only if it covers every failing item.
* **Approvals and readiness**: canonical `binds_digest`; tampering with `binds` is detected. Staging needs every
  applicable PRE_STAGING gate PASS or WAIVED, CURRENT signed PASS evidence for every required scope criterion, and a
  current GRANTED STAGING_DEPLOY approval for this release or a K6 ALLOW whose `params_digest` matches. Production
  needs every applicable gate of both stages, level 5 staging evidence and a current GRANTED RELEASE approval.

## Checks run (local, 2026-12-12, on top of `ecdf9ab`)

* `pytest tests/dev/test_gate_evaluator.py tests/dev/test_gate_waivers.py tests/dev/test_gate_readiness.py`: 118 passed.
* `pytest tests/dev` (grader isolation deselected: needs Docker, runs in the CI eval-corpus job): 4,716 passed,
  5 skipped (the Docker-only tests CI runs), 0 failed. `lint-imports`: 1 kept, 0 broken. `pyflakes` clean.
  `tools/check_gate_state_writers.py`: PASS. `tools/check_phase_plan.py`: PASS.
* CI on the branch: see the PR.

## Builder interpretations (for the reviewer; none changes a contract)

1. **AT-FR-GT-02 build rule.** The acceptance text asks for an import-linter rule; import-linter checks imports, not
   values, and `.importlinter` / `asmh_devtools` are outside this workstream. The rule is an AST check
   (`tools/check_gate_state_writers.py`) run by the dev test suite in CI: the string constant `NOT_APPLICABLE` may
   appear only in `asmh/gates/applicability.py`, generated K5 models and one listed module where the word is an
   exit-report obligation action. If the reviewer wants it inside import-linter, that is a WS-A/devtools change.
2. **Change-type vocabulary.** K6 leaves `change_type` a free string; `CHANGE_TYPES` is a closed list versioned with
   `gate-applicability/1`.
3. **Evaluation window.** "allowed_states(stage)" in C14.2 is read as: from the first of the gate's `evidence_states`
   onwards in the release order, plus ROLLING_BACK, ROLLED_BACK and FAILED.
4. **GRANTED approvals and expiry.** K2 has no GRANTED -> EXPIRED edge, so a GRANTED approval past `expires_at` is
   still current unless STALE or REVOKED; only REQUESTED approvals expire (A03). Flag if the owner wants otherwise.

## Not in this batch (explicitly; tracked in the ledger notes)

* `gate.evaluate` outbox handler and the `gate.state_changed` write through the transition engine: needs the evidence
  store's resolved, signature-verified records (E1.10, workstream B). Until then `GateRecords` are built by callers.
* Scheduling the waiver expiry job at `next_expiry` (scheduler registration, workstream A) and calling
  `stale_on_change` inside the transaction that changes a version (transition engine, A04/W05; workstream A).
* Release L03/L08 guards calling the readiness checks: phase 4 (release paths disabled, R31).
* Approver authority and separation of duties for W01/A01 are policy predicates (C04, workstream B).

## Research fidelity

No adopted paper mechanism is implemented here: the gate machine, waivers and approval binding are ASMH contracts
(K2, K3), not paper contributions. The rubric and judge mechanisms that feed FUN-2 (P06, P21, P13; C13.7) are
S1.9.8, a later batch of this workstream.

## Limits a reviewer should check

* The evaluator trusts `ItemEvidence.signature_verified` and `status` as given by the evidence store; it re-checks the
  signer identity but cannot re-verify DSSE itself (no evidence store yet). Building `ItemEvidence` from anything other
  than verified records would defeat FR-GT-01; the wiring batch must keep that boundary.
* `CurrentVersions` and `VersionChange` are supplied by the caller (digital thread, C18, workstream B later).
