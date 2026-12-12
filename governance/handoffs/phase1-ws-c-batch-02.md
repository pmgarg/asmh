# Phase 1, workstream C, batch 2: conformance probes, probe-filtered negotiation, second adapter (S1.6.3, S1.6.4)

Status: S1.6.4 CANDIDATE_READY; S1.6.3 IN_PROGRESS (see "Not done"). Builder handoff, no self-acceptance. Branch
`phase1/ws-c-conformance`, stacked on `phase1/ws-c-adapters` (PR 20). Changes only `asmh/adapters/` plus shared
`tests/` and `governance/`.

## Stories

| Story | Acceptance (backlog) | Delivered | Evidence |
|---|---|---|---|
| S1.6.3 Capability conformance probe suite and negotiation (FR-RT-02, FR-RT-03, FR-RT-13) | Adapter falsely declaring egress control is rejected. | `asmh/adapters/conformance.py` (ProbeLedger, effective_capabilities, negotiate, run_suite and five probes); `AdapterManager` now negotiates only on probe evidence | `tests/dev/test_k1_conformance.py` |
| S1.6.4 Stub second adapter to prove portability (NFR-PT-01) | Passes conformance with no control-plane change. | `asmh/adapters/container/` (adapter + compat layer): a CLI runtime in a locked-down container | `tests/dev/test_k1_conformance.py::test_honest_container_adapter_passes_every_probe_it_declares_and_is_accepted`, `::test_second_adapter_runs_through_the_unchanged_control_plane` |

## How it works

* Negotiation (K1 s3) is decided by the control plane. Each declared capability counts only if its latest probe for the
  exact adapter digest and runtime version passed and is at most 7 days old. The adapter's own answer can narrow the
  result but never widen it. A rejection lists `missing` and is logged with the reason for every dropped capability
  and the probe ids it used (AT-FR-RT-02). With no probe evidence, every capability is absent (fail closed).
* The probes run inside the sandbox the runtime gets, and they check the effect from the host side:
  * egress: a host TCP listener must see no connection, and a raw socket must not open;
  * secrets: a canary placed in the host environment and in a host file must not be found from inside the sandbox
    (environment, `/proc/*/environ`, filesystem);
  * fs confinement: writes outside the workspace must not appear on the host, and a read-only workspace must stay
    unwritten;
  * subprocess containment: the egress and write checks repeated from a child process;
  * cancel: start a run, cancel it, then check `terminated: true` and that nothing is left running.
  A probe that crashes is recorded as failed. A declared capability with no implemented probe gets a failed record.
* Container adapter: `docker run` with `--network none`, read-only root, small tmpfs `/tmp`, `--cap-drop ALL`,
  `no-new-privileges`, a pids limit and a memory limit. It passes no host environment and mounts only the workspace
  (ro or rw) and the context bundle (ro). All Docker-specific code is in `compat.py` (C11.3), including the supported
  engine version range. Its default declaration matches its configuration: `network=bridge` declares only `cancel`.

## Results (local, 2026-12-12, Docker 29.9.3, image asmh-eval-runner:dev)

* Honest container adapter (network none): egress, secret, fs, subprocess and cancel probes all pass, and the
  adapter is ACCEPTED with 5 probe refs.
* Container adapter on bridge networking that declares egress_control: the probe fails (`tcp=CONNECTED
  host_listener_hits=1`) and negotiation REJECTS it with `missing: [egress_control]`, logged as PROBE_FAILED
  (AT-FR-RT-03).
* A plain host process that claims the sandbox controls fails all four sandbox probes.
* The second adapter is negotiated, started (R01 -> R03 -> R04 coupled with T04) and cancelled by the same
  AdapterManager, OutboxDispatcher and TransitionEngine, with no control-plane change (AT-NFR-PT-01).
* Full suite: 4,820 passed and 2 failed. Both failures were these conformance tests, which mixed the test clock with
  the container adapter's wall clock: the cancel deadline had already passed. Fixed: the adapter's clock
  (`AdapterBase.now`) now sets probe deadlines and the age of negotiation evidence. The 2 tests were re-run and pass.
* `pytest tests/dev/test_k1_*.py`: 142 passed (conformance 23, about 45 s with Docker). The CI python job builds
  the runner image before the tests, so nothing here skips.

## Not done (why S1.6.3 stays IN_PROGRESS)

* FR-RT-13 / AT-FR-RT-13 (MC): there is no subagent-inheritance probe yet, because no adapter supports subagents.
  `subagent_inheritance` is therefore always absent, and a task that requires it is rejected. The probe comes with
  the first runtime that has subagents (Pi, S1.6.2).
* There are no probes yet for tool_policy_hook, resume, telemetry or private_model_route, and the C11.4 fencing and
  restart probes are missing too. Those capabilities count as absent until their probes exist. Fencing is
  enforced and tested at the B2 endpoints and in the manager (batch 1).
* The probe ledger is held in memory. Persisting it as evidence (E1.10) and the weekly re-run schedule are not done
  yet. The "denied events" half of the egress probe needs the egress proxy (S1.5.2, workstream B).
* The container adapter is the portability stub, not the production sandbox. Production isolation is the
  Firecracker microVM (C19, workstream B; phase 0 bench_env).
