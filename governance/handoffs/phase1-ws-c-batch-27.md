# Phase 1 workstream C, batch 27: CP17-03 item 3, the agent-run launch spec for the store-isolation probe

On batch 26 (`be1394c`, frozen `phase1/ws-c-cp15b`). For A's qualification producer (tools/qualify_slice.py, item
hidden-variants-frozen) and B's `asmh.security.api.probe_store_unreachable(runtime, image, flags, *, canary, timeout)`.
No story changes state.

## Change

* `ContainerAdapter.launch_spec(request, *, profile=None) -> (image, argv, flags)`: the one computation of what a run
  boots (CR-0014 workspace check, the run's workspace or its own read-only input store, `compat.sandbox_flags`, the
  C19 plan check, plus the subclass's `_run_mount_flags`). It has no side effect. `_launch` now calls it and then
  does the side effects (workspace dir, bundle file, input store, then `_prepare_run`) and boots exactly the returned
  image, argv and flags. PiAdapter's old `_run_flags` is split into `_run_mount_flags` (pure: src ro, run sock dir,
  config file) and `_prepare_run` (serves the sockets and writes config.json). With `profile=` (probes only: no
  committed run) the profile is the caller's and the C19 plan check, which has no plan for a probe, is skipped; the
  start path never passes it.
* `asmh.adapters.api.agent_run_launch(kind, *, adapter, workspace_ref="projects/qualification-probe",
  assurance_type=None, run_id=<fixed probe id>) -> (image, flags)`. The profile comes from `run_profile` (the same
  function the composition's profile_of uses), the workspace from `expected_workspace` (as k1_workspace_of), the flags
  from `adapter.launch_spec`. Kinds: `AGENT_RUN_KINDS` = DISCOVERY, ELICITATION, RESEARCH, DESIGN, PLANNING,
  IMPLEMENTATION, REPAIR, VERIFICATION_JOB. A VERIFICATION_JOB needs `assurance_type` (TEST_AUTHORING -> test_author,
  working in its read-only /assurance store), and no other kind takes one. Anything else: PolicyDenied.

## Tests

`tests/dev/test_agent_run_launch.py` (ContainerAdapter and PiAdapter, every kind plus TEST_AUTHORING and
TRACE_DISCOVERY): with a recording microvm launcher, the probe's (image, flags) equal what a real `_launch` of the
same start request passes the runtime, nothing is created before, and every mounted host path lies under the run's
own directories. Also run on A's realmodel b07be1e + this branch: pi_adapter, k1_conformance, cr0014, pi_composed,
pi_proposals_composed, runtime_boundary: 123 passed. test_trial_runtime fails there only on A's TRIAL_SCRIPT
(ELICITATION, fixed on A's side).
