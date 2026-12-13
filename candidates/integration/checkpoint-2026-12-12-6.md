# Integration checkpoint 6 (2026-12-12, ~22:15 UTC) - builder evidence, NOT acceptance

Composition: branch `phase1/ws-exit-integration`, base = main d34e727 (checkpoint 5, PR 40) plus the owners' tips.
No code conflicts; the ledger was merged mechanically; plan rule 7 holds (other owners' files are byte-identical to
their tips).

| Input | Commit |
|---|---|
| base main (checkpoint 5, PR 40) | d34e727 |
| governance/phase1-controls (TLA+ tools v1.7.4 pin test; CR-0009 implementation record + reference-suite diff) | 887615d |
| A phase1/ws-a-core (CR-0009 reference-kernel overlay `tools/asmh_ref_cr0009.py` + fixtures; ledger: 7 A stories CANDIDATE_READY on aa33369, push CI 49027716130 green) | c53a045 |
| B phase1/ws-b-policy (asmh.security.api exports the routed model gateway for the composition root) | 07b5dff |
| C phase1/ws-c-flow (batch 11: PiAdapter's only model path is the run's gateway via `model_gateway_for`; C flow stories CANDIDATE_READY on CI 49025574509; S1.6.2 composition item exercised by the test below) | 7c609bf |
| D phase1/ws-d-batch-18 (S1.17.4: record:threat_model validated against the packaged CR-0008 schema; K5 envelope, no self-review) | 6342a37 |

Result: full suite on the composed tree before the B/C ledger-and-export tips (`ASMH_REQUIRE_GRADER=1`, Docker
grader and Pi images, OpenSSH): **7,009 passed, 0 failed, 0 skipped** (15.7 min). After that run B 07b5dff (8 lines
of exports in asmh/security/api.py), C d9d5bf5/7c609bf and A c53a045 (ledger and handoff only) and the A composition change below were
merged; the integration flow, runflow and Pi adapter modules (105 passed) and every gateway/route/budget test (145
passed) were re-run. The PR's CI validates the exact merged tree. Import contract kept, phase plan check PASS,
protected paths unchanged.

## What this checkpoint adds

* **Budgeted model path on the composed plane (S1.6.2 + S1.5.4 + S1.3.4).** `ControlPlane.model_gateway_for(...)`
  is the port C's PiAdapter requires: each run's model.sock serves B's RoutedGateway with `run_budget` = this
  control plane's BudgetControl and the run id from the adapter's start request, over the owner's aggregate spend
  ledger. There is no other model path (C removed the old relay). Integrated test
  `tests/dev/test_integration_flow.py::test_model_calls_reserve_on_the_composed_budget_through_the_pi_model_port`
  (memory + SQLite): a call within the task budget is forwarded and settled; a call whose maximum exceeds the rest is
  refused with 429 before reaching the model; without a checkpoint the task stays RUNNING, with one T07 suspends it
  (R05 coupled). Dropping the budget from the factory makes the test fail.
* **CR-0009 (approved 19:52 UTC).** Overlay over the frozen reference kernel; 703 reference cases re-run with and
  without it: 0 attack verdicts changed; the stock lifecycle excursion now stops at R06 (its fixture runtime has no
  resume=session), and passes in full with a CR-conformant fixture. Record: governance/change-requests/CR-0009.md.
* **CR-0008 (approved 19:52 UTC).** D validates threat models against the approved schema text (byte-compared to the
  governance copy). Callers must send the K5 envelope; a submitter cannot include a review.

## Ledger on this tree (105 phase 1 stories)

CANDIDATE_READY 64, IMPLEMENTED 22, IN_PROGRESS 8, NOT_STARTED 11; none ACCEPTED (owner decision at the phase 1
exit). Rule 8 scope among CANDIDATE_READY: COMPONENT 44, INTEGRATED 6, UNSCOPED 14.

## Stand-ins the integrated flow still uses (test-only CheckpointControlPlane)

Unchanged from checkpoint 5 (12 guards): adrs_accepted, arch_checks_registered, architecture_selected,
design_coverage_complete, interface_reviews_resolved, new_version_approved, no_research_required, no_unresolved_gap,
proposals_settled, protected_suite_ready, run_result_valid, runtime_negotiable. C's test_runflow.py exercises the last
three with C's real implementations.

## Still open (owners)

| Item | Owner |
|---|---|
| S1.6.2's last integration_pending item: a Pi run whose run state comes from the composed ControlPlane (not the K1 double) | C |
| Kill drill against the full composed plane; S1.2.6, S1.2.9, S1.17.2, S1.17.11, S1.1.4 | A |
| Candidate commit and green push CI recorded for stories still IMPLEMENTED | each owner |
