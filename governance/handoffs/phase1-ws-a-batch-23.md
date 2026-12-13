# Workstream A batch 23: kill -9 drill against the composed control plane (builder handoff, not acceptance)

Branch phase1/ws-a-core. S1.3.2 integration item; FR-CP-04/05, LLD C02.7.

`tests/dev/test_composed_crash_drill.py`: the child process runs the composed plane with every owner's real guards
and effects (the integration Platform plus C's runtime path with a real runtime process) on SQLite, from intake to a
build task in VERIFYING through C's launcher, the outbox, the runtime and the B2 result endpoint (122 transaction
points). 20 seeded SIGKILLs (txn.begin / before_commit / after_commit); each child runs in its own process group so
its runtime processes die with it. A fresh process composes the plane on the same files and runs
ControlPlane.recovery(relaunch=C RunLauncher.relaunch_requested). Checked per drill: chain verifies, not read-only,
within the RTO (max 0.21 s); live projections == rebuilt; every acknowledged event present with the same seq and
hash (0 to 60 acknowledged per drill); one lease TTL later no task LEASED/RUNNING; no earlier run left live; no run
resumed; owned outbox rows drained; the scheduler makes progress.

Findings (reported to owners, pinned in the drill so they are visible and a new one fails):
* Unowned outbox effects in the composed plane, PENDING even without a crash: sandbox.create, sandbox.destroy,
  credentials.revoke (K2 owner C19, B) and verification.enqueue (K2 owner C13, D).
* C: EngineRuns.fencing_token returns an ended run's own token, so runtime.start rows of a run that expired while
  the row was in flight are retried (TypeError in build_request) instead of STALE_DROPped; 37 such rows over 20
  drills, counted separately, not failed on, until C's fix.
