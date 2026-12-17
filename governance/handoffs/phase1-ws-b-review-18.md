# Workstream B handoff: checkpoint 18 re-review (bundle signing obligations, CP18-03 observed controls, CP18-08)

Base: main 869f81d (PR 55). Branch phase1/ws-b-policy. CP17-04 is CLOSED and its mechanism and tests are kept unchanged.
Bundle 1.0.0-phase1.3 (sha256:e0d2f4645ce794b8880c3dd4069ad5ee39208b7b09f786479ce1253892c0f115) stays NOT FIT TO SIGN
until the composed dependency-mediation workflow below has run and the reviewer's separate signing review passes.
Nothing here signs, approves or accepts anything.

## Rows of the checkpoint 18 closure matrix that are B's

| Row | Required | State after this batch |
|---|---|---|
| 3.3 | Observed mandatory-control enforcement recorded (CP18-03) | B part DONE: committed enforcement records and the reader `observed_controls`. A composes it in the production runner (OPEN until then). |
| 8.1 | Per-story evidence review (CP18-08) | DONE for B's 27 stories: production-path tests from a call trace, open integration items listed in the ledger. |
| 9.1 | Dependency mediation end to end in the composed workflow | B part DONE: the agent's `dependency.add` committer. The composed KVM scenario is OPEN (A, B, D; proposal below). |
| 9.2 | Independently reproducible bundle digest | B part DONE: recorded digest and a Python-free check. The CI step is A's (.github), OPEN until added. |
| 9.3 | Signer deployment entry point in the composed workflow | OPEN: part of the 9.1 scenario (A and D compose `evidence_path_from_client`). |

## CP18-03 (P0 before qualification): observed mandatory-control enforcement

| Field | Content |
|---|---|
| Root cause | The production runner signed `controls=list(conf["controls"])`: the registered configuration, not what executed. The policy decision log did not say which mandatory step decided, so a reader could not tell a floor-checked ALLOW from any other ALLOW. |
| Normative reference | SR-23 / protocol `same_mandatory_controls` and `ablation-control-equivalence`; K6 section 5 decision log; FR-POL-01/02/09; asmh/evals/results.py MANDATORY_CONTROLS (policy_floor, protected_tests, sandbox, secret_isolation). |
| Implementation | asmh/policy/engine.py: every `policy.decided` event carries `enforcement` {stage, deny_floor passed/denied/not_reached, pdp}. The "no verified bundle" and "decision point error" outcomes now have their own stages (`no_bundle`, `pdp_error`) instead of `pdp`. asmh/security/observed_controls.py `observed_controls(engine, run_ids, *, protected_roots, secret_paths)` derives the four controls per run from committed records only. policy_floor needs at least one decision for the run; every decision that let an action through must show deny_floor passed and a decision-point answer, from a bundle activated over the durable high water. sandbox comes from the run's `record:run_isolation`: every version must be written by asmh-sandbox-manager, EXITED, with the pinned Firecracker and kernel, an identity digest that recomputes and no network device. secret_isolation and protected_tests come from that record's `vm.exposed_host_paths` checked against the trusted secret-location and protected-root inventories. Both inventories are required: an empty one means the control is not observed. A control counts only if it is observed for every run. |
| Production call path | A's production runner (CP18-03 row 3.3): `controls = observed_controls(plane.engine, agent_run_ids, protected_roots=<CP18-05 inventory>, secret_paths=<deployment secret inventory>)["controls"]`, then results.verify requires MANDATORY_CONTROLS. Exported from asmh.security.api. |
| Positive tests | test_observed_controls.py: test_every_logged_decision_records_which_mandatory_step_decided, test_controls_are_derived_from_the_committed_records_of_the_runs (real OPA, signed test bundle over the durable high water, sandbox-manager records). |
| Negative tests | test_a_run_without_any_decision_shows_no_policy_enforcement, test_a_decision_without_the_enforcement_block_or_from_an_unactivated_bundle_is_not_enforcement, test_a_let_through_decision_that_skipped_the_floor_is_refused, test_exposure_of_a_protected_root_or_a_secret_location_loses_that_control (inside, parent and `/` exposures), test_missing_inventories_mean_not_observed, test_isolation_record_not_written_by_the_sandbox_manager_or_not_microvm_loses_isolation_controls, test_a_run_with_no_isolation_record_has_no_isolation_controls. |
| Before/after | On 869f81d no committed record shows which step decided a policy decision (no `enforcement` field), so the four controls could only be copied from configuration. |
| Limitations | Reconciling the number of decisions with the number of tool calls a run made is A's and C's (the runtime's own count). Decisions logged before this change have no `enforcement` block, so they count as not observed. |

## CP18 section 10: bundle signing obligations

### 9.2 Independently reproducible canonical digest

* Recorded digest: asmh/policy/bundles/base.digest (one line). It changes in the same commit as any bundle change.
* tools/check_bundle_digest.sh (POSIX sh, no ASMH code, no Python) recomputes the digest with tools/bundle_digest.sh
  and fails on any difference. **CI step for A** (.github/workflows/ci.yml, any job, before `uv sync`):
  `PATH=/usr/bin:/bin sh tools/check_bundle_digest.sh asmh/policy/bundles/base`.
* Tests: test_bundle_digest_reproduction.py::test_recorded_digest_is_what_the_tree_holds_by_both_computations (shell script ==
  loader == recorded) and ::test_check_fails_on_any_drift_from_the_recorded_digest (drift exits 1, a malformed or
  missing record exits 2).

### 9.1 Agent dependency proposal (B part of the end-to-end path)

| Field | Content |
|---|---|
| Root cause | The K5 `dependency.add` proposal had no committer, so no agent could reach the dependency controller through a production path. The controller's request path was only reachable from tests. |
| Normative reference | K5 proposals/dependency-add ("Policy decision dep.add, then lockfile change in the task branch"); FR-RL-01; LLD C19.5; base bundle proposal kinds (`dependency.add`: builder on IMPLEMENTATION, REPAIR, OPERATIONS). |
| Implementation | asmh/security/dep_proposals.py `dependency_committers(controller_of)`. A transitive member (`direct: false`) becomes a lock entry of the proposing run (`record:dependency_proposal`, PROPOSED), which authorises nothing. The direct dependency triggers `DependencyController.request(lock = the run's members + root, subject = the proposing run's K6 subject, scope product, expected_sha256 = the proposal's hashes)`. The controller checks the proposal hashes against the approved registry's published sha256 and never uses them. ADMITTED: the ack's committed reference is `record:dependency_admission`, which the agent declares in asmh.deps.json. APPROVAL_REQUIRED: REJECTED with the pending security_approver approval id (ApprovalRequired). A retry with the same idempotency key returns the same admission. A project without a controller fails closed. |
| Production call path | Agent run -> C's run sink -> A's ProposalPipeline (envelope, schema, role and task kind, K6 proposal.commit) -> B's committer -> `ControlPlane.dependency_controller(pid)` -> approved registry facts, closure, PEP dep.add, admission record -> D's verifier `install_declared` -> `install(purpose="product")` -> integration controller `merge_check`. **A composes** `dependency_committers(self._dependencies.get)` as owner B in `proposal_pipeline`. |
| Positive tests | test_dep_proposals.py::test_the_agents_proposal_is_admitted_by_the_controller_and_installs (real registry over HTTP behind the guarded fetcher, real PEP and OPA, install and import). |
| Negative tests | test_a_proposed_hash_that_is_not_the_registrys_is_refused_before_any_decision (no policy decision logged), test_a_closure_missing_a_member_is_refused, test_another_runs_members_are_not_part_of_this_runs_lock, test_an_ask_closure_is_rejected_with_the_pending_security_review, test_without_a_controller_or_from_another_source_the_proposal_fails_closed. |
| Limitations | One registry ecosystem (PyPI) in phase 1; other ecosystems are refused. The agent must propose transitive members before the direct dependency. The controller checks the closure and does not resolve it. |

### 9.1 / 9.3 Proposed composed KVM scenario (the smallest one that shows every bullet)

One composed test, `tests/dev/kvm_dep_mediation.py`, run on the KVM runner by the kvm-eval-trial workflow (A). It uses the
same composition as tests/dev/kvm_eval_trial.py and has no model spend: C's ScriptedAgent in B's microVM.

1. The plane has a dependency controller on real pypi.org (`PypiRegistry(PYPI_ORG)` with the guarded fetcher), the
   ACTIVE dependency admission policy v4 and an OrgContext for that registry. It also has B's committer in the pipeline,
   and an evidence path from the deployed signer (`signer_deploy serve` started by the test,
   `evidence_path_from_client`) (9.3).
2. The scripted builder, in its microVM, first tries `pip install` and `python -m pip download` (expected: no
   network; the run's permission decider logs DENY unadmitted_package_install:pip_install). It then proposes `dependency.add`
   for a small pure-Python closure with PEP 740 provenance on pypi.org (sampleproject 4.0.0 and its locked
   dependencies; checked first with `tools/dep_registry_probe.py name==version ...`): transitive members first, then
   the direct one. It writes asmh.deps.json with the admission
   id, plus product code and a test that imports the package.
3. D's verifier installs the admitted closure (`install(purpose="product")`, hash-pinned, no index) in its microVM
   build step. The product test passes. Evidence is signed through the deployed signer.
4. The integration controller's `merge_check` on the exact merge tree passes (current admission).
5. Negative cells after the merge: a revoked admission (install refused, merge refused); a tampered sha256 in
   asmh.deps.json (refused); a requirements.txt in the tree (refused); a scratch-scope admission used for a product
   install (refused).
6. Report: `observed_controls` of the builder runs (all four), the decisions, the admission record, the install
   report, the verifier evidence id and the merge decision.

Needed from A: compose the committer (above); add the CI digest step; add the KVM workflow step for the new test; let the
trial plane take a dependency controller on the runner's network (the controller host, never the VM); add a hook
for the scripted builder's script.
Needed from D: the verifier composed with the plane's controller `install` (already in asmh/verify/product_deps.py);
`merge_check` with the real controller (today test_merge_dependency_admission.py uses a stand-in); and signed
evidence through `evidence_path_from_client`.
B writes the test and its negative cells once the hooks exist.

## CP18-08 (P1): evidence per story

The production-path tests were found by tracing calls. Every test of the 12 composed (ControlPlane) test files was run
with a profiler that recorded which workstream B functions each test called (363 tests passed). A test is listed for a
story only if it called that story's core functions. Examples: `PolicyEngine.decide` + `deny_floor` +
`RunPermissionDecider.decide` for S1.4.1, and `EvidenceProducer.produce` + `EvidenceVerifier.verify_evidence` for
S1.10.1. The ledger records them under `integrated_tests`, the open items under `integration_pending`, and sets
`evidence_scope` INTEGRATED only where there are integrated tests and no open item.

| Story | Evidence class | Production-path tests (ledger) | Open integration items |
|---|---|---|---|
| S1.4.1 | composed + actual (real-model runs log decisions) | scripted builder on the real decider; Pi qualification | CP18-03 runner composition of observed_controls (A) |
| S1.4.2 | composed (bundle load) | same | CI digest step (A) |
| S1.4.3 | composed | 5 (approval expiry, binds, gates) | none |
| S1.4.4 | composed + actual (KVM role sandbox) | API bearer; scripted builder | probe API without composed run handlers |
| S1.4.5 | composed | API bearer; API on the same composition | none |
| S1.4.6 | composed (load-time row check) | scripted builder on the signed base bundle | none |
| S1.5.1 | composed + actual (KVM agent VMs, kvm-eval-trial) | scripted builder; Pi to VERIFYING; Pi qualification | none |
| S1.5.2 | composed broker + actual proxy (KVM role sandbox only) | credentials revoked through the outbox; kill -9 drill | egress proxy not composed |
| S1.5.3 | composed | API bearer; scripted builder | none |
| S1.5.4 | composed + actual (real-model runs) | 2 | none |
| S1.5.5 | component | none | runtime tool registry not composed |
| S1.5.6 | actual (KVM signer exercise), not composed | none | 9.3 deployed signer in the composed workflow |
| S1.5.7 | composed | gates on the composed plane | none |
| S1.10.1 | composed | 2 | none |
| S1.10.2 | composed | 3 | none |
| S1.12.1 | composed | P10 trace report; whole loop to a verified increment | none |
| S1.12.2 | composed | 4 | none |
| S1.12.3 | composed (propose only) | discovery/elicitation proposals | memory retrieval into context not composed |
| S1.13.1 | component | none | ProtectedStore not composed |
| S1.13.2 | component | none | holds and deletion proofs not composed |
| S1.13.3 | composed | broker revocation on cancel; scripted builder | none |
| S1.13.4 | component | none | restore_drill maintenance job not registered |
| S1.13.5 | component + actual (KVM deps cells, pypi.org probe) | none yet | committer composition; composed KVM scenario; real merge check |
| S1.14.3 | component | none | release disabled until phase 4 |
| S1.17.3 | composed routing | model calls on the composed budget | ModelInventory not composed |
| S1.17.5 | component | none | risk, supplier and baseline registers not composed |
| S1.17.10 | composed | whole loop; merge crash reconciliation | none |

Status changes: S1.4.1, S1.4.2 and S1.13.5 are IMPLEMENTED (code changed in this batch) until the exact-commit CI is
green. Nothing is ACCEPTED.

## Remaining limitations (explicit)

* The bundle is not fit to sign until the 9.1 scenario has run on KVM, the reviewer's signing review has passed, and
  the owner's ceremony has taken place (Prateek as author, Neha as security_approver).
* observed_controls is not yet composed in the production runner (A).
* The components listed above are still not composed in the plane.

## Candidate (recorded 2026-12-15)

* f09a7f530bcc0665a43a83825d7c2b5cec6cd834: push CI https://github.com/pmgarg/asmh/actions/runs/49444243332 (every
  job green, 4 python shards included) and kvm-role-sandbox https://github.com/pmgarg/asmh/actions/runs/49444243324
  (green). S1.4.1, S1.4.2 and S1.13.5 are CANDIDATE_READY there; none ACCEPTED. A composed f09a7f5 into
  phase1/ws-exit-realmodel 6fe0988 (dependency_committers in proposal_pipeline; CI digest step on gov 68b15c0).
* Consolidated finding register entries for B's 18 earlier findings: candidates/integration/findings/ws-b.json
  (A's tools/finding_register.py format).

## Addendum (2026-12-16): per-suite environment in force (A's ask for CR-0018 CLI-only criteria)

`CurrentVersions.suite_environments {suite_id: environment digest}` (additive). For a suite with an entry, `stale_reasons` compares the record's `environment_digest` with that suite's environment; every other suite still uses `environment_digest` (the verifier executor). Reading: K3 section 3 makes a record CURRENT when "every bound version (... suite, environment ...) is the current one"; the contract defines the environment as the microVM image, lockfile and configuration the record was produced in and names no single global environment, and the product-validation suite is produced in the product sandbox. Nothing is relaxed: a listed suite is CURRENT only in its own environment (the default no longer counts for it), another suite never borrows it, a suite not in force stays STALE(test_suite), and no environment in force stays STALE(environment). The K3 section 5 release check (`== release environment`) is phase 4 and unchanged. Tests: tests/dev/test_evidence.py::test_a_suite_with_its_own_environment_is_current_only_there; trace maintainer cases for per-criterion records and a tier 1 CLI-only record in tests/dev/test_trace_maintainer.py.

## Addendum (2026-12-16): CR-0020 B part, launch configuration in evidence currency

Field names agreed with D: the observation and the signed CRITERION record carry `launch_configuration_digest` = `launch_configuration_digest(settings)` = record_digest of the applied settings (`DEFAULT_LAUNCH` = digest of {}); an obligation (design `test_obligations[]` and obligation-set `expected[]`) names `launch_settings` [names] and may pin one exact configuration (`launch_configuration_digest` or `launch.settings`). One rule, `asmh.thread.evidence.obligation_launch_problem(record, obligation, observation)`, used by the T12 guard `evidence_current_signed` (per observation, against its expected[] entry) and by the trace maintainer (verifies and implements links only from records that pass it); `gate_use_problems`/`satisfies_gate` take `launch_configuration=` (default: the default launch). Rules: an unconfigured obligation accepts only the default launch (a pre-CR-0020 record without the field counts as default); a configured one needs the observation to name the configuration its test required and the signed record to bind exactly that digest (either missing = not current); a pinned obligation accepts no other configuration; unreadable settings fail closed. Tests: tests/dev/test_launch_configuration_binding.py (the guard runs over a read-only store stand-in until D's K5 overlay admits the field in signed records), tests/dev/test_trace_maintainer.py. D: once the overlay is in, add the signed-store variant of the guard test.

Revision (same day, D batch 66 convention): `launch_configuration_digest` is present on observation and record only for a non-default launch (absent = the default launch). The rule is now: the observation names the configuration the test required (absent = default); the signed record must bind exactly that (absent = default); an obligation without `launch_settings` accepts only the default; a configured obligation also accepts its default case; a pinned one only its pin. A test that required a configuration is never met by a record without the digest. The producer and the store re-read validate with the CR-0020 overlay (`validate_evidence_record`: frozen K5 schema for everything else, plus the optional field matching ^sha256:[0-9a-f]{64}$), so signed records carry the field; the signed-store tests are in tests/dev/test_launch_configuration_binding.py.

No vacuous pass (A's rule, same day): `launch_coverage_problem(obligation, pairs)`. A configured obligation (non-empty `launch_settings`, or a pinned launch) is never current on default-launch evidence alone. One of its current (record, observation) pairs must bind a non-default digest, and the observation must state the applied settings (`launch_settings` {name: value}). Those settings must recompute to exactly the signed digest and must set every listed name. Default-case records then count as additional evidence. This is enforced in the T12 guard (per obligation with current observations) and in the trace maintainer (no verifies/implements link from that obligation's records until it is covered). D: observations of a non-default launch must carry the applied `launch_settings` mapping beside the digest.

## Addendum (2026-12-16): CR-0021 B part (owner-approved 16:17 UTC, gov 9c2ea63)

Names agreed with C: subject ("request_resolution", <record:request_resolution id>), kind ASK, required_role owner (the ASK default), binds from C's `request_resolution_binds` = {artifact_digests: [resolution record digest, request digest, part digest]} or None when stale.

* `asmh/policy/approvals.py` adds OWNER_RESOLUTION_SUBJECTS, OWNER_RESOLUTION_KIND and OWNER_RESOLUTION_ROLE, plus `ApprovalGuards.owner_resolution_refusal`. It runs in approver_authorised and separation_of_duties, so a decision (grant or deny) on such a record is refused unless the decider is a human holding `owner`. That refuses the evaluation operator (CR-0012 amendment 4 covers assumptions only), agents and services even holding `owner`, the security approver, the product owner and every other role. SoD still refuses the requester.
* `ApprovalService.request` refuses another kind or role for that subject, fewer than two bound artifact digests, and any required acknowledgement.
* `ApprovalGuards.owner_resolution_current(view, project_id, resolution_id)` is the reader for C's coverage check. It needs a GRANTED, unexpired owner ASK whose approver is a human owner and whose binds digest equals the provider's current binds.
* SPEC binds (condition 9): C adds record_digest(coverage report) to `requirement_binds` artifact_digests. The approval service needs nothing more: the binds digest changes, so the grant is refused and approval_current(SPEC) turns false. The test shows both, and also the provider returning None.

Tests: tests/dev/test_request_resolution_owner_only.py (43). The approval, eval-operator, requirement and policy suites pass (866).

Revision (same day, C's provider in ws-c-cp17f 21b5e43): `request_resolution_binds` returns `{"artifact_digests": [<one digest over the resolution record>]}`; the record itself holds the request and part digests. `request()` now requires a non-empty `artifact_digests` (was: at least two). 52d0aae, frozen as phase1/ws-b-cp40; CI https://github.com/pmgarg/asmh/actions/runs/49853082867 green (second attempt; the first failed in the runner-image apt step only). Ledger 7bf5a98: S1.4.3, S1.5.4, S1.10.2, S1.12.1, S1.12.2 CANDIDATE_READY at 52d0aae; none ACCEPTED.

## Addendum (2026-12-17): CR-0022 B part, disk expectation and disk observation in evidence currency

Owner-approved 02:17 UTC (gov ec8e3b1). Field names from D (phase1/ws-d-batch-75): a protected BLACK_BOX test may carry `disk` {scope, start, created/changed/removed [glob], allow_other}; `disk_expectation_digest` = record_digest(disk); the controller's observation adds `disk_observation` {created, changed, removed: [{path, type, size, sha256}]} and `disk_observation_digest` = record_digest(disk_observation); the signed CRITERION record binds both digests.

* `validate_evidence_record` (overlay) accepts the two optional digests (^sha256:[0-9a-f]{64}$); nothing else, so the diff itself never enters the signed record.
* `obligation_disk_problem(record, observation)`: record and observation bind the same two digests (both absent = no disk check), never one without the other, and the observation's `disk_observation` recomputes to the digest (unreadable = not current).
* `disk_coverage_problem(obligation, pairs)`: an obligation that declares side effects (`contract.expected.side_effects` in the design, or `side_effects` on its obligation-set expected[] entry) is never current without one pair whose test had a disk expectation and whose observation passes the rule above. Records of its other tests then count as additional evidence.
* Applied in the T12 guard `evidence_current_signed` (per observation, then per obligation), in the trace maintainer (verifies/implements links), and in `gate_use_problems(disk_expectation=)` (a gate naming an expectation needs that digest and a disk observation).
* Exports in asmh.thread.api: DISK_EXPECTATION_FIELD, DISK_OBSERVATION_FIELD, disk_observation_digest, obligation_disk_problem, disk_coverage_problem, side_effect_obligation.

Tests: tests/dev/test_disk_observation_binding.py (15, signed store included) and tests/dev/test_trace_maintainer.py::test_a_side_effect_obligation_links_only_through_a_controller_disk_record. D: if the T12 expected[] entries do not carry the obligation's side effects, copy `side_effects` from the design contract onto them (as with `launch_settings`); otherwise the guard cannot know an obligation is side-effecting and only the trace maintainer (which reads the design) enforces coverage.

Revision (same day, owner conditions 7 and 8, D's names from phase1/ws-d-batch-75 37c7ffb, asmh/verify/disk.py): `disk_observation` is D's per-obligation object {evidence_id, candidate, obligation_id, disk_expectation_digest, complete, tests: [{observes, source, test_digest, start_digest, end_digest, created, changed, removed, complete, problems}]}. The signed record also binds `disk_snapshots` [{test_digest, start_digest, end_digest}]. Signing accepts the shape, including an empty list, so an incomplete observation still gives a signed FAIL/UNVERIFIABLE record. `obligation_disk_problem` now also refuses, so the evidence is never current, when:
  * the observation's evidence_id is not the record's id (another verification attempt);
  * its obligation_id is not the observation's;
  * its candidate is not the record's source_commit;
  * its expectation digest differs;
  * `complete` is not true, or any test is not complete;
  * any test's source is not one of the two trusted listers (docker_maintenance_container, microvm_guest_agent);
  * any test's `observes` is not final_state;
  * any test lacks a test, start or end digest;
  * the record's disk_snapshots are empty, malformed or not exactly the observed (test, start, end) digests;
  * the record has disk_snapshots but there is no disk observation.
Secondary `<ob>#<crit>` records have no observation of their own. Like CR-0020 launch records, they link nothing on their own when they bind disk fields. Tests: tests/dev/test_disk_observation_binding.py (32: per-condition negatives, cross-attempt and cross-candidate substitution, snapshot mismatch, incomplete and untrusted observations, signed store); trace maintainer case updated.

## Addendum (2026-12-17): CR-0024 B part (owner-approved 02:37 UTC, gov cb497b6)

* `ApprovalGuards.test_review_semantic(approval)`: AUTOMATED_RULE when the CR-0012 evaluation operator decided the TEST_REVIEW (or the record says `semantic_review: AUTOMATED_RULE`), HUMAN when a registered human holding a TEST_REVIEW role decided it, None otherwise (no label is claimed for an unknown decider). For A's report labels (C1).
* `ApprovalGuards.qualifying_test_review(view, project_id, handle, *, evidence_ids)` -> (ok, reason): the reader for qualification and acceptance (C2, C8). It accepts only a GRANTED, unexpired TEST_REVIEW of ("protected_test", handle) in this project, with these conditions:
  * the review is HUMAN;
  * its binds digest equals the test's CURRENT binds (body digest, requirement version, and the candidate evidence the reviewer was shown);
  * its bound `evidence_ids` include every candidate evidence id the qualification uses;
  * none of those ids is revoked.
  It fails closed when no evidence is named, the test is unknown, or there is no binds provider. Operator reviews stay valid for development runs and are never upgraded.
* Constants in asmh.policy.api: TEST_REVIEW_SUBJECT ("protected_test"), TEST_REVIEW_HUMAN, TEST_REVIEW_AUTOMATED.
* For the qualification packet, D's protected_test binds provider (or a qualification variant A composes) must add `evidence_ids` (the candidate evidence shown) beside the body digest and requirement version, so a human review binds them. A development-time human review without evidence does not qualify.

Tests: tests/dev/test_test_review_qualification.py (15). STR-08 needs A's GRANTED_USES entry for asmh/policy/approvals.py::qualifying_test_review.

Revision (same day, C8 binds with A): the qualification review gets its own subject, ("protected_test_qualification", handle). Development TEST_REVIEW binds of ("protected_test", handle) are unchanged, so existing development approvals never go stale when a packet is recorded. `qualifying_test_review` reads only qualification-subject approvals. `request()` refuses that subject unless the kind is TEST_REVIEW and the binds carry the test body digest (artifact_digests) and the candidate evidence shown (evidence_ids). The subject's binds provider is A's or D's: D's review_binds_now plus `evidence_ids` from the packet's record (qualification_evidence(handle)), or None without a packet. The binds digest is compared with that provider's current value, so a changed body, requirement version, launch or evidence set makes the grant stale. Constant: asmh.policy.api.TEST_REVIEW_QUALIFICATION_SUBJECT.
