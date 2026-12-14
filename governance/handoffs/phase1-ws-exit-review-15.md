# Checkpoint 15 re-review: workstream A and EXIT corrections

Review: the owner's independent re-review of main 753c38b (2026-12-14 04:35 UTC). Verdict: CHANGES REQUIRED, 8.5/10.
Plan: `/mnt/project-files/sdlc-harness/impl/phase1-review/checkpoint-15-corrections-plan.md`.

Root causes (grouped, each fixed as a class; no redesign, the closed M01-M07 components are not rewritten):
- RC14: isolation was claimed for what was verified, not for what actually executed (CP15-01, CP15-08).
- RC15: verified authority objects were mutable and qualification evidence was caller-stated (CP15-02, CP15-03).
- RC16: the matched-budget rule was an allocation, not a spend (CP15-04).
- RC17: trial progress and completion were inferred, not committed (CP15-05, M08, A4/E09).
- RC18: operator reconciliation matched a kind of effect, not the exact pending act (CP15-06, N06).

Candidate: branch `phase1/ws-exit-integration`; commit, tree and exact-commit CI are in
`candidates/integration/checkpoint-2026-12-14-16.md`. Nothing here is self-accepted; every finding stays open until
the independent re-review closes it. Synthetic keys only (temporary directories). No owner, QA or policy key was used
or seen, and nothing was signed on the owner's behalf.

## CP15-01: isolation of every agent run and verification job (RC14)
- Normative: NFR-SE-01, S1.15.2, protocol v3 E11 (qualified isolation is a microVM).
- Fix (EXIT resolver):
  - `asmh/evals/results.py:592` `RUN_ISOLATION_RECORD`, `_run_isolation_records` (`:615`), `_agent_run_isolation`
    (`:631`): an agent run is MICROVM only from B's record:run_isolation (id = run id) written in EVERY version by
    `asmh-sandbox-manager` (service), status EXITED, class MICROVM, executor firecracker, firecracker and kernel sha256
    equal to the pins (`asmh.security.api` FIRECRACKER_SHA256 / KERNEL_SHA256; no pins = fail closed), and
    identity_digest recomputing over the booted artefacts. Anything else is `UNAUTHENTICATED:<why>` or its class.
  - `_verification_isolation`: a verification job's isolation is D's `isolation_of(engine, pid, environment_digest)`
    only after every observed evidence id is read through B's evidence store (signature verified) and binds the
    job's environment digest; the job's own `isolation` string is never evidence.
  - `trial_state` returns `isolation` (the set over all runs and jobs, plus NO_AGENT_RUN / NO_VERIFICATION_JOB) and
    `isolation_detail` per `run:<id>` / `verification:<task>`; `_cross_check` (`:564`) keeps a trial DESCRIPTIVE
    unless every one is the preregistered class.
- C (cp14q 199e11f): the adapter's sandbox launcher is a seam (container CLI or B's MicrovmRuntime); the isolation
  kind is in the adapter digest; `PiTrial(evaluation=True)` refuses a container runtime, ContainerSandboxBackend,
  `require_qualification=False` and a caller-supplied `protected_of`.
- B (a658bbd, composed through C's cp14r fa30f9c): `asmh/security/agent_vm.py` MicrovmRuntime boots each agent run in a
  Firecracker microVM and writes record:run_isolation (BOOTING before boot, EXITED after, TAMPERED if the rootfs or a
  read-only drive changed); MicrovmSandboxBackend on C's seam. Handoff `phase1-ws-b-review-15.md`.
- Composition (`asmh/sched/composition.py`): `sandboxes()` binds a microVM runtime's isolation recorder to this
  plane's engine (one bound to another plane is refused); `runtime_path(qualification_of=)` (C's C1 boundary at
  start/resume).
- KVM: `tests/dev/kvm_eval_trial.py` (run only by `.github/workflows/kvm-eval-trial.yml` on the owner's KVM runner):
  the composed trial with every agent run in B's microVM and every verification step on D's microVM executor; it
  passes only if the resolver reads MICROVM for every agent run and verification job. Run 49234820350 on a54352a
  (B cp31, C cp14t, D cp23b): trial DONE in VERIFICATION; 7 agent runs (planner x4, research, test_author, builder),
  each with record:run_isolation EXITED MICROVM by the sandbox manager; the verification job MICROVM through D's
  executor; `isolation == ["MICROVM"]`. Report kept at
  `/mnt/project-files/sdlc-harness/impl/phase1-review/kvm/kvm-eval-trial-49234820350.json` and in the run log.
  Earlier attempts on this branch failed and were fixed at their cause: a too-long AF_UNIX path for the VM sockets
  (now refused up front by B), the guest loopback down so Pi could not reach the model socket (B), no final
  isolation record when a VM was destroyed mid-harvest (B), and a RESTART start request without its K1 checkpoint
  (C cp14t).
- Tests: `tests/dev/test_trial_results.py::test_every_agent_run_is_isolated_by_its_own_authenticated_record`,
  `::test_a_verification_job_is_isolated_only_through_its_signed_evidence`,
  `::test_a_microvm_verification_never_qualifies_agent_runs_that_were_not` (3 cases),
  `tests/dev/test_trial_runtime.py` (real Pi runs: container agent runs are never MICROVM),
  `tests/dev/test_integration_flow.py::test_the_plane_records_what_every_microvm_agent_run_booted_in_its_own_engine`,
  C's `tests/dev/test_runtime_boundary.py`, B's `tests/dev/test_agent_vm.py`.

## CP15-08: exact microVM rootfs and artefact identity (RC14, D)
- D cp23 2973bda / cp23b 7d6bc56 (composed): the booted microVM artefacts are bound into the executor identity.
  Handoff: D's `governance/handoffs/phase1-ws-d-batch-40.md`, `-41.md`. KVM run 49213937830.

## CP15-02: immutable, digest-verified snapshots (RC15)
- Fix: `asmh/evals/protocol.py:253` `seal_snapshot` / `:265` `snapshot_intact`: every verified authority object
  (ProtocolReview, SliceQualification, Preregistration, AuditClearance) is a deep-frozen snapshot whose digest is
  recomputed over all public fields at every use; `verified` is False after any change, so it authorises nothing.
- Tests: `tests/dev/test_vertical_slice_protocol.py::test_verified_authority_objects_changed_after_verification_authorise_nothing`.

## CP15-03: trusted generation and resolution of qualification evidence (RC15)
- Fix:
  - `protocol.py:421` `qualification_evidence_from_run`: built from the run as `GET repos/{repo}/actions/runs/{id}`
    reports it: this repository, completed, `head_sha` = the harness candidate's commit, KVM_RUN only for a
    `.github/workflows/kvm-*` workflow, result PASS exactly when the conclusion is success. `:450`
    `..._from_report` for `asmh-qualification-report/1` reports.
  - `:492` `_resolves`: the signed record must name the item, slice, protocol digest, result, candidate
    {commit, tree} and environment digest, and its source must justify the result; returns the signer.
  - `:574` `authority_binding_problems` + `analyse(trust=)`: the protocol review and every slice qualification must
    be signed by keys current in the register now, for the batch's harness candidate and environment; else
    DESCRIPTIVE. Preregistration and every execution carry `harness_candidate`; `resolve_batch` refuses an execution
    of another candidate (`results.py:459`).
  - `tools/reviewer_cli.py qualification-evidence` (`:167`): the evaluation service generates the signed record from
    the observed run (`gh api`, its own login, no token on the command line) or report. EVALUATION_SERVICE key only;
    no verdict argument exists.
- Tests: `test_vertical_slice_protocol.py::test_qualification_evidence_is_generated_from_the_observed_run_for_the_exact_candidate`,
  `::test_slice_qualification_evidence_must_resolve_to_a_signed_record_for_that_item`,
  `tests/dev/test_owner_signing_cli.py::test_the_evaluation_service_generates_qualification_evidence_from_the_observed_run`
  (3), `::test_qualification_evidence_is_refused_for_anything_but_the_candidates_own_run` (5),
  `::test_qualification_evidence_reads_the_run_through_gh_api`.

## CP15-04: matched spend (RC16), owner decision 2026-12-14 04:41 UTC
- Decision (card): BEST_OF_N and REFINEMENT must SPEND within 5% of F's budget; every other arm is capped at it.
- Fix: protocol YAML `budget.matched_spend_kinds: [BEST_OF_N, REFINEMENT]`; `check_protocol` requires it
  (`protocol.py:88`); `_check_records` (`:704`) refuses a scaling arm whose spend is outside the tolerance.
  New protocol digest: `sha256:d525b5c817d36ce5e2762328f6aa4513f28ee4aa7c4123e7d395fb05e193f530` (needs the owner's
  approval after a passing re-review).
- Tests: `test_vertical_slice_protocol.py::test_matched_spend_applies_to_the_compute_scaling_arms_and_caps_the_others`
  and the matched-spend cases of the records check.

## CP15-05: committed commencement, conservative reconciliation, exact completion (RC17)
- Fix (`asmh/evals/conductor.py`): `round_open` is committed before a round's work (`:212`) and `wait_open_at`
  before a human wait (`:229`); a restart with either open charges the open round and the wait up to now on the
  plane's clock (the whole remaining wait budget without a clock) and counts `interrupted`. `completion_event()`
  reads the committed head before and after the completion facts; DONE stores that event and its time.
  `results._cross_check` refuses DONE without the exact committed completion event (`:581`) and any unreconciled
  open round or wait (`:584`).
- Tests: `tests/dev/test_integration_flow.py::test_round_and_wait_commencement_is_committed_before_the_work`,
  `tests/dev/test_trial_results.py::test_arm_f_results_agree_with_the_committed_state_of_their_project` (completion
  event and interrupted-work cases).

## CP15-06: exact pending-act reconciliation (RC18)
- Fix (`asmh/evals/operator.py`): SPEC_SUBMIT reconciles only against the operator's DRAFT -> submitted transition of
  the same requirement with the pending version and review binding digest (`_spec_submit_effects`, `:440`);
  REGISTER_MANIFEST only against an operator-registered manifest with the pending requirements digest and template
  digest (`:329`). The final record carries `reconciled_effect`.
- Tests: `test_integration_flow.py::test_a_pending_manifest_act_reconciles_only_against_its_exact_registration` (3),
  `::test_a_pending_spec_submit_reconciles_only_against_its_exact_submission` (2).

## Other obligations
- Runtime qualification at the production execution boundary (C cp14q): RuntimeCatalogue(qualification_of=) at
  T03/R01, AdapterManager(qualification_of=) at start/resume; composed through `runtime_path`.
- Protected-input inventory bound to the eval project (C cp14q + D cp23b): the conductor declares the slice's
  held-out QA reference and grader material (counts and digests only) before any work
  (`Conductor(protected_inputs=)`, `conductor.py:240`); an evaluation trial refuses a project without it.
  Test: `test_trial_results.py::test_the_conductor_declares_the_held_out_protected_inputs_before_any_work`.
- CP15-07 (B, `asmh/security/dep_controller.py`): composed as `ControlPlane.dependency_controller(project_id, *,
  registry, org, admission_policy, wheelhouse)`: B's PEP on the plane's policy engine and approval service, K6 input
  from committed state. Test: `tests/dev/test_dependency_composed.py` (ALLOW to installed files; ASK -> one
  security_approver review bound to the exact view). Signer/KMS deployment demonstration: B's handoff.
- Still open, not claimed: held-out qualification under owner authority (S1.9.9), S1.9.5, S1.9.6, S1.15.1, S1.15.2,
  S1.17.9; owner steps after a passing re-review (OWNER_APPROVER and QA keys, preregistration, audit completion,
  protocol and bundle signatures).
