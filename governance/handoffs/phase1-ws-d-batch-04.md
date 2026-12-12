# Phase 1, workstream D, batch 4: protected test store, failure classifier and recovery routing (S1.9.2, S1.9.5)

Status: S1.9.2 CANDIDATE_READY; S1.9.5 IN_PROGRESS (one acceptance clause needs an owner threshold, see below).
Builder handoff; no self-acceptance. Branch `phase1/ws-d-batch-04`, stacked on `phase1/ws-d-batch-03` (PR 23) ->
PR 21 -> PR 19 -> PR 18.

Per review 2026-12-12 item 3, traceability is recorded here (requirement ids, acceptance tests, implementation refs,
candidate commit, execution evidence); the ledger is updated once workstream A publishes the ledger format.

## Stories

| Story | Requirements | Acceptance (backlog / AT) | Implementation | Tests (evidence) |
|---|---|---|---|---|
| S1.9.2 Protected test store (tier 2), access logging, critical-test review | FR-VR-02, FR-VR-04, FR-VR-06, FR-VR-12 | "Tier visibility matrix holds; access audit complete." AT-FR-VR-12: tamper attempts from builder and verifier sandboxes fail. | `asmh/verify/protected_store.py` | `tests/dev/test_verify_protected_store.py` (43): matrix for 5 agent roles, another service, an unapproved human, a forged controller kind; every allowed and refused access logged with principal, purpose, suite digest, time; hash-chained log detects removal and edits; SR-15 refusals; 600-case property `sr15_problems == asmh_ref.semantic.sr15_protected_test`; append-only; TEST_REVIEW for critical tests; STALE on a new requirement version until re-review; opaque, K5-valid manifest |
| S1.9.5 Failure classifier and recovery routing | FR-VR-08, FR-SM-04 | "Classifier meets phase 0 threshold; routing follows LLD table." AT-FR-SM-04: each failure class routed per the LLD table, attempt limit enforced. AT-FR-VR-08: accuracy on a labelled failure set reaches the phase 0 threshold (TBC); diagnosis on every failed evidence record; low confidence -> UNKNOWN. | `asmh/verify/recovery.py`; `asmh/verify/diagnosis.py` (calibration flag, repeated UNKNOWN) | `tests/dev/test_verify_recovery.py` (35): failure injection for all 7 controller failure classes -> class, action, transition; attempt limit; one transition per recovery action (A-R4-4); 800-case property equal to the reference kernel's `record_diagnosis` canonicalisation + `map_diagnosis`; 300-case property: guards equal `asmh_ref.predicates` recovery_allows_retry, replan_class, attempts_exhausted; forged RULE/HUMAN sources ignored; uncalibrated classifier labels recorded only; second UNKNOWN escalates; diagnosis bound to the failure key; repair needs a current REPAIR diagnosis; accuracy report |

## What the code does

* **Store (C13.3, K3 section 8).** Only the verification controller (`{"id": "asmh-verification-controller",
  "kind": "service"}`) admits tests, records reviews and marks STALE. Bodies are read by the controller and by humans
  whose reviewer role comes from trusted role records (`human_roles`, to be wired to WS-B's role store), never from
  the request. The in-process runner gets one criterion's IN_PROCESS files through the controller
  (`criterion_subset`), logged. Agents of every role, semantic judges included, and other services read nothing.
  Admission: SR-15 (same function as the reference kernel) + obligation id + body digest + criterion of the named
  requirement + K5 schema. Agents may set only PROPOSED. Non-critical tests become ACCEPTED; critical ones stay
  PROPOSED until a GRANTED TEST_REVIEW by a human for that handle (reference `commit_protected_test_submit`). The
  manifest carries opaque handles (`t_` + 12 hex) and file digests only.
* **Recovery (C13.10, C13.26-C13.28).** RULE labels only from failure classes the controller observed. Label source
  set from the submitter (agent -> LLM_CLASSIFIER, QA/architect human -> HUMAN, others refused). Classifier labels
  drive recovery only with a current `failure_diagnosis` calibration (caller passes the flag from the calibration
  record). Malformed or unknown labels -> UNKNOWN with no K5 record; a well-formed set gets a K5 `diagnosis` record
  that `check_diagnosis` recomputes exactly. Routing: RETRY/REPAIR/DIAGNOSE/SWITCH -> T14, REPLAN/RESEARCH/REDESIGN
  -> T16, ESCALATE/SUSPEND -> T15; the diagnosis alone decides; fallbacks by failure class only for undiagnosed
  failures.

## For workstream A

`asmh.verify.api.RECOVERY_GUARDS` gives pure guard functions for T14/T15/T16 (`recovery_allows_retry(d)`,
`replan_class(d, failure_class)`, `attempts_exhausted(d, attempts, max_attempts)`) over
`DiagnosisBook.current_for(FailureFacts(task, attempt, candidate, observed_failures))`. Lease-expiry restarts
(T05/T08, infra limit) stay A's.

## Open items (owner)

* **AT-FR-VR-08 threshold.** The acceptance test says "threshold set in phase 0 (TBC)"; phase 0 set none (no entry in
  the metric catalogue, the config or the exit templates). `classifier_accuracy` reports `DESCRIPTIVE_ONLY` until an
  owner-approved threshold is passed; the deterministic rule classifier scores 9/9 on the seeded set in the tests.
  Because of this, S1.9.5 stays IN_PROGRESS. Needed: an owner decision on the threshold (and on the labelled failure
  set, which should come from real phase 0/1 failures, not from the builder).
* The diagnosis classifier is uncalibrated (as every judge before phase 4), so only RULE and HUMAN labels drive
  recovery today.

## Limits a reviewer should check

* The store is in memory here; persistence in Z3 (SQLite via WS-A's StateStore) and the sandbox-side tamper tests of
  AT-FR-VR-12 (builder and verifier sandboxes) need S1.9.7 (controller in Z3, candidate profiles). This batch shows
  the API-level matrix only.
* The access log is hash-chained in process; anchoring it in WS-A's event log is part of the controller wiring.

## Checks run (local, 2026-12-12)

New tests 78 passed; `tests/dev` full suite 4,969 passed, 5 skipped (Docker-only grader tests, run in CI
eval-corpus), 6 deselected; pyflakes clean; lint-imports 1 kept; gate-state writers PASS; phase plan check PASS.
