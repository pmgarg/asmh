# Phase 2 groundwork, workstream B: research composition (answer to the P2-3 w3 ask)

Branch `phase2/ws-b-research`, based on `phase2/ws-w3-research` 2c118b3 with `phase1/ws-b-policy` e3a2437 merged in.
Phase 2 groundwork: no merge before phase 1 acceptance. It touches no phase1/ws-b-* branch, so no KVM run.

The w3 handoff (`phase2-w3-research.md`, batch 2) asked B for three things.

## 1. The broker transport is the research egress route

`asmh/security/research_route.py` `ResearchEgress(allow)` is `transport(url) -> (status, content_type, body)` for
`asmh.research.api.ResearchBroker`. It runs on the control-plane side; no agent sandbox reaches it.

* Only HTTPS on port 443, with a plain DNS host and no user info.
* The host must be on the allow-list (domain or subdomain, the broker's own rule) and must not be a metadata name.
  Allow-list entries must be plain public DNS names. IP literals, metadata names, `.internal`, single-label names
  and ports are refused at construction.
* Every resolved address must be public (`EgressPolicy.decide_resolved`). The route connects to the address it
  checked and verifies TLS for the name.
* A 3xx response is returned with an empty body and is never followed. The broker records it as SOURCE_UNAVAILABLE.
* No credential, cookie or caller header is sent. Reads are capped at `max_bytes + 1`. Every request is kept in
  `trail`.

Composition (A): `ResearchBroker(engine, ResearchEgress(catalog.domains() | set(extra_allow)), catalog,
extra_allow=...)`. Pass the same allow-list to both, so the broker and the route check the same hosts.

## 2. `check_experiment_plan` composed into the research_experiment VM plan

* `SandboxManager(..., profile_checks={profile: check(run_id, task_id, plan) -> problems})` runs the check on the
  exact `VmPlan` before the backend is asked to create it. Any problem refuses the sandbox.
* `CHECKED_PROFILES = {"research_experiment"}`: that profile is refused when no check is composed (fail closed).
* `experiment_plan_check(check_experiment_plan, ExperimentPlan, experiment_budget_of)` builds C09's
  `ExperimentPlan` from the plan's drives (store and ro/rw), network class, identity and routes. Lifetime is per_task:
  the manager creates one sandbox per run, and a run serves one task.
* The plan also needs the run's own experiment budget, `experiment_budget_of(run_id) -> (usd, shared)`. No answer, a
  non-positive amount or a shared product budget is refused (G03).

Composition (A): `SandboxManager(engine, backend, ..., profile_checks={RESEARCH_EXPERIMENT_PROFILE:
experiment_plan_check(research.check_experiment_plan, research.ExperimentPlan, <experiment budget reader>)})`.
The budget reader is A's (BudgetControl reservation at T03 for the experiment purpose).

## 3. Run to trust-zone profile port

`run_profile_of(engine)` returns `run_profile(run)`; it accepts a run object or a run id. The answer is the profile
of the run's ACTIVE `record:sandbox`, and only when that record was last written by `asmh-sandbox-manager`. It
returns None when there is no record, the sandbox was destroyed, or anyone else wrote the record. w3's spike committer
refuses None.

Composition (A): `ControlPlane(research_run_profile=run_profile_of(engine))`, as in the w3 sched-wiring patch.

## Tests

* `tests/dev/test_research_route.py` has 33 tests. They use the real engine, research broker, sandbox manager,
  `plan_vm` and C09 check. The network double is a local HTTP server behind the route's connect port, so the
  destination checks are the real ones.
* Also run: test_run_effects, test_agent_vm, test_research*, test_role*, test_observed_controls and
  test_benchmark_env (392 passed). lint-imports is kept, and `check_phase_plan` PASSES.

## Limitations

* No real web fetch was made; the route was exercised against a local server through its connect port.
* The route verifies TLS with the system trust store. A pinned CA set is not configured.
* Who edits the source catalog (a human) is still a composition item for A/B, as w3 notes.
