# Integration checkpoint 2 (2026-12-12, ~11:50 UTC) - builder evidence, NOT acceptance

Composition (tools/integration_checkpoint.py compose, base origin/governance/phase1-controls, no merge conflicts):

| Input | Commit |
|---|---|
| base governance/phase1-controls | c654fed |
| A phase1/ws-a-core | 283a3cd |
| B phase1/ws-b-policy | 359a414 |
| C phase1/ws-c-api (contains C1-C6 + B) | b944ace |
| D phase1/ws-d-batch-07 | b818f6a |
| A/EXIT phase1/ws-exit-reviewer-ed25519 (main + IR21) | 5e994ca |

Result on the composed tree: full suite **6,157 passed, 0 failed, 0 skipped** (`ASMH_REQUIRE_GRADER=1 tools/run_tests.py`,
Docker grader + Pi image built locally), phase plan check PASS, lint-imports PASS.
Flow `tests/dev/test_integration_flow.py`: 23 tests over real A+B+C+D components (memory and SQLite stores).

## Findings this checkpoint (all routed and fixed by their owners before the passing run)

| # | Seam | Owner | Status |
|---|---|---|---|
| 1 | C's Q01 sent `payload.approval` with `binds_digest` and a versioned subject; B's approval.request refuses both (17/21 flow tests failed) | C | fixed 8970ddf: payload = kind, subject {type,id}, must_acknowledge; C exports `requirement_binds` provider + a test through B's real effects |
| 2 | `capability_available` was a stand-in; with C's CapabilityRegister P07 refuses without a reviewed manual design record (MANUAL_DESIGN_RECORD fallback before phase 2) | flow (A) | flow now writes `record:design_compilation` (A put_record), REVIEW approval (B), grant by a reviewer |
| 3 | No binds provider for subject `artifact` (design record), so B's grant failed closed | C | fixed b944ace: `asmh.arch.api.design_binds` |
| 4 | GET /v1/projects refused for project-role callers (K4 "any project role") | B | fixed 359a414 |

New flow test: a design edited after review does not compile until re-reviewed (P07). Mutation: C's guard replaced
by always-true makes 13 flow tests fail.

## Not yet in this composition (next checkpoint)
D batch-08 (b4ed996: APV journeys, merge_check), gov 4534547 (cryptography dependency), D IntegrationController
+ MergeAdapter in the flow, VerifierService path, B EvidenceProducer for APV/verifier evidence, C7 API composition root
(components engine/lifecycle/approvals/requirements/run_endpoints; may_hold = default or app.may_hold), SPEC
acknowledgements in the flow. Stand-ins left in the flow: see FLOW_STANDINS (capability_available removed).
