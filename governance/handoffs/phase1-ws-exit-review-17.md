# Handoff: A / EXIT corrections for the checkpoint 17 re-review (main f1704c8, CHANGES REQUIRED 8.8/10)

Builder evidence, not acceptance. Nothing here closes a finding; the reviewer does. No story changes to ACCEPTED.

## CP17-01 real-model run must reach a real verified increment (A, P0)

Not closed. Evidence classes are kept apart in the real-model report (`tests/dev/kvm_real_model_trial.py`):
PROVIDER_CONNECTIVITY, DIAGNOSTIC, FUNCTIONAL_SDLC (a verified baseline with sequence >= 1 and the conductor's
outcome DONE) and QUALIFIED (never, in a development run: no preregistration, authorization or held-out grading).

Root causes found and fixed, run by run (Haiku, provider-backed, budgeted gateway, every agent run in a microVM):

| Run | Stop | Root cause | Fix |
|---|---|---|---|
| 1 49356314941 | discovery, 10 calls | no accepted request in the trial project; discovery could not bind one | trial project records an accepted request (TRIAL_REQUEST); C binds request_ref (cp14w) |
| 2 49362802931 | non-build task settled with no deliverable | completion gate absent | C cp15a: COMPLETED needs an ACCEPTED deliverable, N=2 refusals then FAILED OUTPUT_INVALID (CR-0016 part 1, owner card) |
| 3 49366634106 | report refused as brownfield | project had no kind | trial project GREENFIELD |
| 4 49375561250 | DESIGN review, 31 denials | a DENIED design was re-requested without new work; the agent never saw the findings | ws-a-cp18 (no re-request), ws-a-cp18b + C cp15b (one rework task with the findings, MAX_REWORK 2, then ESCALATED; CR-0016 part 2, owner card) |
| 5 49390736470 | ROUND_LIMIT in the DESIGN rework, $0.057, 44 calls | DISCOVERY, ELICITATION, SPEC (granted), RESEARCH and DESIGN all completed; the design review denied (coverage incomplete) and the rework task was running when the conductor's 400 rounds (0.5 s polls) ran out | real-model runs poll every 5 s under a 90 min wall limit and 1500 rounds (a3e995b) |
| 6 49398642340 | see the checkpoint report | | |

Also found by run 5 and sent to C: the RESEARCH instruction names `research_evidence.add`, which has no committer in
phase 1 (fail closed), so the agent did not submit its report.

The development QA stand-in (owner card, recommended option): a request-derived manifest attested and registered by
the synthetic human QA identity through D's human-QA path, every check naming every criterion. It never counts as
qualified evidence.

## CP17-02 an ABORTED attempt with an UNDECLARED executor counted as MICROVM (EXIT)

`asmh/evals/results.py` `_attempt_isolation`: an attempt's isolation is only the registered executor of committed
evidence bound to the candidate, environment and project; an undeclared executor or an aborted attempt without such
evidence is UNAUTHENTICATED. Limitation: D's evidence carries no obligation_id (asked of D).

## CP17-03 qualification of actual configured and observed properties (EXIT, P0)

1. Bound to the authenticated preregistration and the exact runtime configuration: `tools/qualify_slice.py
   --preregistration` (verified against the reviewer register; harness candidate = this checkout); every report and
   evidence body carries `preregistration_digest` and `configuration_digest` (digest of exactly the slice's arm
   configurations, `protocol.slice_configuration_digest`); SliceQualification binds it; a trial is eligible only
   when its batch's configuration digest equals the qualification's (`authority_binding_problems`, "(CP17-03)").
2. Missing configuration is refused (an arm without a complete configuration raises; no defaults; `--configurations`
   removed).
3. Protected-store isolation by actual access and mount enforcement: the producer plants a canary in the evaluator
   store and boots, for every agent run kind (`protocol.builder_run_cells`: C's AGENT_RUN_KINDS, a VERIFICATION_JOB per
   assurance type), one Firecracker microVM with exactly the image and flags the evaluation adapter boots (C's
   `agent_run_launch` on `PiTrial(evaluation=True)` over B's MicrovmRuntime), searching the whole guest
   (B's `probe_store_unreachable`); a control boot with the store mounted must find it. `hidden-variants-frozen`
   requires every cell unreachable and unmounted and a sensitive control. KVM evidence on every ws-exit push:
   `kvm_eval_trial.py::test_the_hidden_variant_store_is_unreachable_from_every_agent_run_kind` (synthetic store).
4. Pre-execution eligibility (`authorize_qualified_trial`, `execution_eligibility_problems`) is separate from
   post-execution compliance (`execution_compliance_problems`).
5. Reconciliation of the actual execution: compliance with the preregistered configuration, candidate and
   environment; every agent run's isolation record must list its exposed host paths (else not MICROVM), and the
   production runner signs no execution whose runs exposed a protected root.
6. Producer run, artifact and report binding: the report is read only from the producer run's artifact
   (`report_from_archive`); the run must be a successful workflow_dispatch of the registered workflow and job with the
   report's run attempt; the artifact name must be `qualification-report-<slice>-<item>` and unexpired.

## CP17-05 declaration bound to the TrialAuthorization (C + EXIT)

The conductor passes its own verified authorization to C's declaration (format /3); the resolver checks the format.

## CP17-06 production runner path (EXIT, P1)

- The authority recheck is derived from the verified authorization: `Conductor(protocol_of, trust_of, execution_of)`
  computes `authorization.recheck(protocol, key register)` plus `execution_eligibility_problems` (running candidate,
  recomputed environment, composed arm configuration, a currently qualified microVM evaluation runtime, a project
  budget cap within the authorised budget). A supplied callback may add problems, never replace them. Checked before
  anything is declared, committed or spent, and at every round and DONE.
- A registered trial without protected-input sources never starts.
- `asmh/evals/production.py` `QualifiedTrialRunner`: authorize_qualified_trial -> eligibility (before the register start
  line, so an ineligible trial occupies no slot) -> TrialRegister.start -> trial project -> Conductor on the evaluation
  runtime -> committed state (trial_state) -> the authorised frozen grader (its result must name that grader, suite,
  task and the verified product) -> execution_body signed through the EVALUATION_SERVICE signer port ->
  TrialRegister.finish; `seal` signs the register head. Owner audit and analysis use the existing signed completion,
  `resolve_batch` and `analyse`. Tests: `tests/dev/test_production_runner.py`.
- Limitation: the runner is composed and tested with stand-ins for the conductor's rounds; it has not run a
  qualified trial (none may run before the re-review).

## Traceability register (section 10)

`tools/traceability_register.py` writes `candidates/integration/phase1-traceability-register.{md,json}` from the frozen
backlog, RTM and the ledger: 105 stories with requirements, design components, contracts, implementation, recorded
production path, tests and evidence, classed CANDIDATE_READY 84, UNVERIFIED 15 (IMPLEMENTED, no CI recorded),
INCOMPLETE 3, BLOCKED_ON_OWNER 3. No story is ACCEPTED.
