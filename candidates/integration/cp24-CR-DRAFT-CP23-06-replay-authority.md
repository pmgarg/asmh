# CR draft (CP23-06): replay gate authority bound to attempt, reservation and current governance

Status: DRAFT for owner decision. Worker v4, branch cp24-v4. Answers checkpoint 23 finding CP23-06 (P2).

## What changes (code, already on cp24-v4; no protected file edited)
- Gate pass record `asmh-replay-gate-pass/1` becomes `/2`. It adds `authority`: commit, github_run,
  github_run_attempt, reservation {id, base, generation}, runner (run_archive.runner_binding), governance {register,
  checkpoints} (sha256 of the protected-ref copies named by $ASMH_REVIEWER_REGISTER / $ASMH_ARCHIVE_CHECKPOINTS),
  checks (check_implementation digest), archive {root, roots, head, key_id}, and checkpoint {id, generation, head}
  re-derived against the governance register. `require_gate_pass(repo, reservation=, archive_root=)` recomputes each
  field from its source and refuses on any difference or current problem. A `/1` record is refused, so the replay
  has to run again in the dispatch.
- Owner invalidation `asmh-replay-invalidation/2` becomes `/3`. The binding adds `check_implementation`, the digest
  of the analysing function's code and of its module source plus ANALYSIS_VERSION. A same-named but changed check
  never inherits an invalidation. The granularity is the module, so any change to asmh/verify/test_analysis.py voids
  earlier invalidations and the owner signs again (fail closed). No signed /2 record exists today:
  evals/replay/invalidated.json holds plain entries only.
- The reservation comes from the paid caller, else $ASMH_LEDGER_RUN, else the dispatch input `ledger_run` in
  $GITHUB_EVENT_PATH. Where two of these sources name a reservation, they must agree.
- The archive root is the paid step's $ASMH_RUN_ARCHIVE, else ~/asmh-run-archive. That is the same default as
  tools/replay_checks.py and the trial's write_archive.
- Second check at the trial's paid composition: tests/dev/test_integration_flow.PiRuntime(real_model=...).

## Protected change needed (owner applies)
`cp24-v4-CP23-06-paid-step-governance-env.patch` (in this directory) adds ASMH_ARCHIVE_CHECKPOINTS to every paid
step, and ASMH_REVIEWER_REGISTER where it was missing. The paid steps are: real-model-trial, pi-smoke, qualify-slice,
and kvm-bench-env trial and baseline. Until it is applied, every paid step refuses at the replay gate: "governance
checkpoint list: no owner archive chain checkpoints". This fails closed and spends nothing.

## Residuals (not corrected by this change)
- R1: a process holding the runner's seal key can still MAC a gate pass outright, for example claiming blocking 0. It
  can only claim the current authority, because the governance and the checkpoint are re-derived, but the replay
  result itself is protected only by the runner key.
- R2: the run attempt, run id and event payload are Actions-provided and writable by the runner account.
- R3: benchmark_gateway (tools/bench_env.py) and pi_smoke's PiPlatform are still gated only at their entry
  functions, in the same function just before composition. The composition functions themselves do not re-check.
  Gating them would mean changing the composition contract of B's gateway builders; that needs a CR.
- R4: single use of a reservation (one generation) stays with the registry, the trial identity record and the
  ledger. The gate pass binds the id and generation but does not read the registry.
