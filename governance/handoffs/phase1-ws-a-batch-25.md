# WS-A batch 25: S1.17.11 complete in code; composed drill owns every effect where offered

Branch phase1/ws-a-core 7fdf186 (main 17a3cbb = checkpoint 7 merged in). CI run 49079708970: green, tools/run_tests.py
with 0 skipped or xfail.

* asmh/core/claims.py: D's protected_store.record_review compares its TEST_REVIEW binding (D 48b00ab, on main), so
  GRANTED_USES has it as AUTHORITY; no GRANTED reader and no agent claim field is OPEN any more.
* tests/dev/test_structural_conformance.py: STR-03 float-token cases run unmarked (C's same_token c1546d2 on main);
  STR-07 pins both OPEN lists empty.
* tests/dev/test_composed_crash_drill.py (c67ec13, 13b1b1a): where the control plane offers ControlPlane.credentials /
  .sandboxes (checkpoint 8) the drill composes B's broker, D's controller and B's SandboxManager; with them no outbox
  effect may stay unowned, every EXPIRED run has record:credential_revocation, a restarted broker refuses every revoked
  run, and no sandbox stays ACTIVE for an ended run (mutation-checked: dropping the broker restore or the sandbox
  destroy fails the drill). The control-plane state store sits in its own directory, apart from sandbox paths.

Ledger: S1.1.4, S1.2.1, S1.2.4, S1.2.6, S1.2.7, S1.2.9, S1.3.1, S1.3.5, S1.17.2, S1.17.11 CANDIDATE_READY at 7fdf186
with CI 49079708970 (their code is unchanged since then on this branch).
