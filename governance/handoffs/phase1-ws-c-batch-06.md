# Phase 1, workstream C, batch 6: Pi adapter, harness tools, middleware manifest (S1.6.2, S1.6.7, S1.16.7)

Status: S1.6.2, S1.6.7 and S1.16.7 IMPLEMENTED (CANDIDATE_READY once the candidate commit and its CI run are recorded in
the ledger). Builder handoff, no self-acceptance. Branch `phase1/ws-c-pi`, stacked on `phase1/ws-c-requirements`, with
`governance/phase1-controls` (owner review 2026-12-12) merged in. Changes `asmh/adapters/`, one export in
`asmh/context/api.py`, new shared files `tests/dev/scripted_model.py`, `tests/dev/test_pi_adapter.py`,
`tools/build_pi_image.sh`, and the C entries of the ledger.

This batch also moves every C story to the per-story traceability format (requirements from the backlog,
`path::test` acceptance tests, code refs, candidate commit and CI run). Batches 1-5 cite the CI run of the pushed
branch head (contract-validator-full included), all green.

## Stories

| Story | Acceptance (backlog) | Delivered | Evidence (`tests/dev/test_pi_adapter.py`) |
|---|---|---|---|
| S1.6.2 Pi adapter (FR-RT-11, FR-RT-12, FR-AD-03) | Pi runs a task in the sandbox through K1; only harness tools; policy hook before every tool. | `asmh/adapters/pi/` (adapter, in-sandbox runtime, TypeScript extension, Unix socket channel, image), `tools/build_pi_image.sh` | `test_pi_run_end_to_end_with_harness_tools`, `test_hung_command_is_killed_and_output_capped_and_secrets_redacted`, `test_policy_denial_blocks_the_tool_before_it_runs`, `test_start_refused_without_a_bound_middleware_manifest` |
| S1.6.7 Harness tools and tool-behaviour probes (FR-RT-15) | Windowed view, capped search, guarded edit; the probes fail a runtime whose guard is off. | `asmh/adapters/tools.py`, `conformance.run_tool_probes` | `test_tool_behaviour_probes_pass_for_pi_in_python_and_shell`, `test_tool_probe_fails_a_runtime_whose_edit_guard_is_off`, `test_edit_guard_fails_closed_without_the_linter`, `test_language_detection_keeps_the_guard_on`, `test_e111_and_write_guard` |
| S1.16.7 Middleware manifest, SR-22/SR-23 (FR-RT-16) | Start refused without a valid bound manifest; mandatory entries cannot be optimised. | `asmh/adapters/middleware.py`, packaged `asmh/adapters/contracts/middleware-baseline.yaml` (byte copy of the frozen contract) | `test_packaged_baseline_is_the_frozen_contract`, `test_adapter_manifest_passes_sr22_and_matches_the_reference_kernel` (6 mutations, same verdict as the kernel), `test_sr23_rejects_changes_to_mandatory_implementation_paths`, `test_start_refused_without_a_bound_middleware_manifest` |

## Behaviour

* **Sandbox.** Pi 0.73.1 runs in `asmh-pi-runtime:dev` (pinned ubuntu digest, pinned node 22.24.0 sha-checked,
  `npm ci` from the lockfile, hash-pinned wheels) with `--network none`. The control plane is reached only through
  two bind-mounted Unix sockets: `control.sock` (B2 run endpoints, bearer run token and idempotency key per call)
  and `model.sock` (the model gateway; an in-sandbox TCP 127.0.0.1 forwarder is the only model route).
* **Tools.** Pi starts with `--no-builtin-tools`, no extensions, skills, context files, templates or sessions, and
  one extension that offers exactly `view`, `search`, `edit`, `write`, `shell`. Each call goes to the in-sandbox
  shim, which runs the loop detector, then `request_permission` (DENY stops the call), then the tool, then
  redaction of canaries and secret patterns. Shell goes through the K1 shim (idle and absolute timeouts, process
  group kill, output cap with offload, explicit empty-output message).
* **Edit guard.** The language is decided before the edit from extension, name and shebang (content sniffing keeps
  the guard on for extension-less Python). An edit that introduces a syntax error, a new F821/F822/F831 or an
  indentation error (E111) is refused and the file is unchanged; pre-existing findings do not block. With no
  linter the guard fails closed (`GUARD_UNAVAILABLE`), unlike the reference kernel's NO_LINTER pass that the
  round-30 bypasses used.
* **Manifest.** `start` resolves the bound middleware manifest, checks SR-22 (kernel rules plus version,
  duplicates, mandatory first per hook in baseline order) and the digest, and refuses with
  `MIDDLEWARE_MANIFEST_REJECTED` otherwise. SR-23 refuses any optimisation proposal that touches a mandatory
  implementation path.
* **Result.** COMPLETED carries a commit of the workspace (`.asmh/` excluded); a suspension maps to
  REPEATED_FAILURE, a timeout to INFRASTRUCTURE, a Pi failure to UNKNOWN, no commit to ENVIRONMENT.

## Test double, not evidence of model quality

`tests/dev/scripted_model.py` replays fixed Anthropic SSE turns on the model socket so the real Pi binary, real
extension, real shim and real control-plane endpoints run deterministically. It stands in for the model only; no
control is mocked. A run with a real model needs the self-hosted runner (the key is only there), a workflow change
(CI is workstream A's) and a `tools/model_budget.py check` against the USD 75 cap first. Not done in this batch.

## Open items

* CI: the Pi tests build the image on first use (`tools/build_pi_image.sh`, about 2 minutes, needs nodejs.org, npm
  and PyPI). Asked workstream A to add the build as an explicit CI step next to `build_runner_image.sh`.
* S1.6.3 stays IN_PROGRESS: no subagent probe (FR-RT-13) until a runtime offers subagents.
* Real-model smoke run on the runner (above).

## Checks (local, 2026-12-12)

* `pytest tests/dev/test_pi_adapter.py`: 15 passed (about 19 s with the image built). K1 and context suites after
  the container adapter change: 189 passed. Full regression `tools/run_tests.py` on the branch head (C stack + `governance/phase1-controls` + `phase1/ws-a-core` 3332230): 5,117 passed, 0 failed, 0 skipped (6 min 54 s). After checkpoint 1, the K1 wiring fixtures give the task the lease token and the run copies it (LLD C02.2).

## Candidate record

Candidate commit `786e71598863dbe520a0a14540b1f4a18a6d8870` (phase1/ws-c-pi); CI run
https://github.com/pmgarg/asmh/actions/runs/48965896914 all jobs green (python job builds the Pi image and runs the
Pi tests; contract-validator-full 8/8). S1.6.2, S1.6.7 and S1.16.7 are CANDIDATE_READY.
