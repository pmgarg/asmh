# Workstream A batch 19: S1.1.4 event log outside sandboxes (builder handoff, not acceptance)

Branch phase1/ws-a-core. FR-CP-03, AT-FR-CP-03.

* `tests/dev/test_event_log_isolation.py` (37 tests) over A's storage guard and B's sandbox/VM planning:
  identity grants from the packaged trust-zone register (no profile outside Z1 mounts event_log/state_store;
  Z4 profiles reach Z1 only through control_plane_run_api; run-workload is accepted only by broker, egress proxy
  and the run API, none tagged signing/protected; the run API is exactly the five B2 endpoints `/v1/runs/{runId}/...`),
  filesystem (for every Z4 role with mounts, `plan_vm` refuses a host path that is, contains, sits inside or links
  to the state directory), and the store audit / `require_safe_store` refusing a world-writable log or a store under
  a sandbox root.
* Existing: tests/dev/test_store_placement.py (A, owner-only store, every permission route reported),
  tests/dev/test_sandbox_state_mounts.py (B, Firecracker config re-check).
* In-VM: B 4f7a3e2 adds state:* cells to every Z4 role boot on KVM (no event_log/state_store in /proc/mounts,
  exactly root + job + profile store drives, blocked egress to a control-plane-store stand-in listener that must
  never accept). The KVM run id of 4f7a3e2 is recorded when green.
