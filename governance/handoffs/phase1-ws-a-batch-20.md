# Workstream A batch 20: S1.17.2 lease expiry on run checkpoints (builder handoff, not acceptance)

Branch phase1/ws-a-core. FR-CP-15, AT-FR-CP-15 (AU7-H09p, n, n2, n3, n4, p2).

* `asmh/core/checkpoints.py`: a RUN checkpoint is a worker action under the task's lease. `Checkpoints(clock=)`
  refuses it (Conflict, reason LEASE_REVOKED / LEASE_EXPIRED / STALE_FENCING_TOKEN) when the task has no lease, at
  or after `lease_expires` (the committed expiry itself, whether or not the reaper has run), or when the run's
  fencing token is not the lease's token. The check runs again inside the writing transaction, so expiry between
  the read check and the write is refused too (same step, FR-CP-15). Verification checkpoints (VERIFYING task, no
  worker lease) are unchanged. ControlPlane and the crash-recovery rig pass their clocks.
* Tests: tests/dev/test_checkpoints.py (exp-1 accepted, exp and exp+1 refused, revoked lease and stale token
  refused with nothing written, in-transaction re-check). Mutation: removing the in-transaction re-check fails 2.
* The other AU7-H09 paths are owned elsewhere and already enforce expiry: B2 endpoints (C, `_lease_problem`:
  proposal/result/heartbeat at and after expiry, AU7-H09n/n2), heartbeat renewal through A's LeaseManager.renew
  (C batch 12, AU7-H09p2), run tokens for the egress proxy/broker (B identity: verify_claims refuses an expired
  lease, AU7-H09n4).
* Integration (checkpoint 7): ControlPlane.run_endpoints composes C's EngineRunSink(renew=cp.leases.renew) with
  B's run identity as the B2 authenticator; the composed AU7-H09 test lives in tests/dev/test_integration_flow.py.
