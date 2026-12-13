# Integration checkpoint 7 (2026-12-13, ~06:00 UTC): builder evidence, NOT acceptance

Composition: branch `phase1/ws-exit-integration`, base = main 25d8301 (checkpoint 6, PR 41), plus the owners' tips.
There were no code conflicts. The ledger was merged mechanically. Plan rule 7 holds: other owners' files are
byte-identical to their tips.

| Input | Commit |
|---|---|
| base main (checkpoint 6, PR 41) | 25d8301 |
| A phase1/ws-a-core (batches 17-23: S1.2.6 cancellation, S1.2.9 combined machines + engine partner fix, S1.1.4 event-log isolation, S1.17.2 checkpoint lease check, K5 recovery-class routing, S1.17.11 structural suite, composed kill drill) | 5dd5a07 |
| B phase1/ws-b-policy (owner signing CLI tools/policy_sign.py + guide; S1.4.4 in-VM cells; EngineRunLeases + api_token_verifier; in-VM state cells; KVM 49070003224 all 10 Z4 roles PASS) | 344337c |
| C phase1/ws-c-flow (batch 12: heartbeat renewal through A's LeaseManager; composed Pi run; S1.7.3 integrated) | 811e4b5 |
| D phase1/ws-d-batch-20 (S1.9.1 end to end; TestInterfaceGateway; K5 replan classes; record_review checks its binding) | 48b00ab |

## Result

* Full suite on 590d243 (A 956df11, B 344337c, C 811e4b5, D 0182807), with `ASMH_REQUIRE_GRADER=1`, Docker grader and Pi images, and OpenSSH: **7,377 passed, 0 failed, 0 skipped** (16.9 min).
* A 5dd5a07 and D 48b00ab were merged after that run. They add asmh/core/claims.py, two new test files and D's
  record_review binding check. The changed and affected modules were re-run: 401 passed, 10 xfailed. The 10 are
  the strict xfail that names C's float-token defect.
* Import contract kept, phase plan check PASS, accounting lint PASS, protected paths unchanged.
* The PR's CI validates the exact merged tree.

## What this checkpoint adds

* **Cancellation on the composed plane (S1.2.6, INTEGRATED).** `ControlPlane.cancellation(pid, sandbox=, verification=)`.
  * The R09 cancel goes to the adapter.
  * At the K1 deadline plus grace, a silent adapter's run is forced, in this order: lease revoked (B's run tokens over EngineRunLeases stop verifying), sandbox destroyed through C's SandboxPort, then R11 cancel.timeout couples T19.
  * A VERIFYING task first gets D's VerificationController.stop.
* **Lease expiry on every worker action (S1.17.2, INTEGRATED).** `ControlPlane.run_endpoints(...)` composes C's B2 endpoints:
  * EngineRunSink with `renew=cp.leases.renew`;
  * B's run tokens as the authenticator. An authentic token whose lease is no longer current names its run, so the endpoint answers the precise 409.
  * AU7-H09p/n/n2/n3/n4/p2 run against the composed run API.
  * Run checkpoints are refused at or after expiry, on a revoked lease, or with a stale token. The check is repeated inside the writing transaction.
* **Run API bearer.** `ControlPlane.api(run_identity=, human_tokens=)` uses B's api_token_verifier. The API refuses to start without a verifier.
* **Failed runs route again (A defect found by C).** T09/T10 accept the K5 recovery classes per LLD C03.5. BUDGET_EXHAUSTED and VERIFICATION_LIMITATION are left unrouted on purpose: C03.5 suspends them and K2 R13 couples no suspension. This is a CR candidate.
* **Structural conformance STR-01..10 against the durable plane (S1.17.11, IN_PROGRESS).** It found:
  * C: a float fencing token passes the B2 gate (strict xfail until fixed);
  * D: record_review did not compare its binding (D has fixed this; the register flips once it is on main);
  * one planner field, `risk_class`, that no phase-1 guard derives (registered OPEN).
* **Composed kill -9 drill (S1.3.2 item exercised).**
  * Setup: 20 seeded kills over 122 transaction points, from intake to VERIFYING through a real runtime process.
  * Results: the chain is intact, rebuild equals live, every acknowledged event is kept, there are no stuck tasks after one lease TTL, and the maximum RTO is 0.21 s.
  * Findings: four K2 outbox effects have no composed handler: sandbox.create, sandbox.destroy, credentials.revoke (B, C19) and verification.enqueue (D, C13). C's EngineRuns.fencing_token keeps returning an ended run's token.
* **S1.1.4 INTEGRATED** on B's KVM run 49070003224. The state cells pass in all 20 boots of the 10 Z4 roles.

## Ledger on this tree (105 phase 1 stories)

CANDIDATE_READY 77, IMPLEMENTED 15, IN_PROGRESS 6, NOT_STARTED 7. None is ACCEPTED; that is the owner's decision at
the phase 1 exit. Rule 8 scope among CANDIDATE_READY: COMPONENT 55, INTEGRATED 10, UNSCOPED 12.

Several A stories went back to IMPLEMENTED because their code changed after the recorded candidate: S1.2.1, S1.3.1,
S1.3.5, S1.2.6, S1.2.9, S1.1.4 and S1.17.2. They return to CANDIDATE_READY when green CI of ws-a-core 5dd5a07 is
recorded.

## Still open

| Item | Owner |
|---|---|
| Float fencing token accepted by RunEndpoints; EngineRuns.fencing_token for ended runs | C |
| Outbox handlers: credentials.revoke (B d7ab0e6, composable now), sandbox.create/destroy (B manager + C backend) | B, C, then A composes |
| verification.enqueue handler | D, then A composes |
| R13 for BUDGET_EXHAUSTED / VERIFICATION_LIMITATION (suspend): CR candidate | A (CR) |
| S1.14.2 Collector into the composed sink test, S1.17.8 start_increment, gate inputs provider (S1.11.2/3) | A |
| Owner signing ceremony: Prateek (author) and a second person (security_approver) send register entries | owner |
