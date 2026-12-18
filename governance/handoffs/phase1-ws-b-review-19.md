# Workstream B handoff: checkpoint 19 and 20 reviews (section 9 dependency scenario, CP19-07, CP20-01/06)

Base: main 7425f45 (checkpoint 19, PR 57), with A's checkpoint 20 integration (ws-exit-integration 29f0e14), C cp17s/t
and D cp74 merged. Branch phase1/ws-b-policy. Bundle 1.0.0-phase1.3 stays NOT FIT TO SIGN until the KVM run of the
scenario below is green and the reviewer's focused signing review passes. Nothing here signs, approves or accepts
anything; no model was called.

## Checkpoint 19 section 9: scripted-agent KVM dependency scenario

`tests/dev/kvm_dep_mediation.py` (B) on A's composed trial (`trial(dependencies=, evidence=ProjectEvidencePath(...),
pi=True, merges=True, microvm=...)`, hooks H1 to H6) with C's ScriptedAgent behind the budgeted gateway (no model spend).
Workflow: A's `.github/workflows/kvm-dep-mediation.yml` (90b1435), on the owner's KVM runner.

| Review item | Where it happens | Assertion |
|---|---|---|
| Actual agent dependency.add proposal | The IMPLEMENTATION run proposes asmhdep 2.0.0 (transitive) then asmhdemo 1.0.0 (direct) on its B2 proposals endpoint; ControlPlane.proposal_pipeline decides K6 proposal.commit; B's committer calls the project's DependencyController. | proposal.commit ALLOW; proposals PROPOSED/ADMITTED; one product admission whose requester is the run, artifacts {asmhdemo, asmhdep}. |
| Approved registry facts | Local test registry on 127.0.0.1 behind the guarded fetcher (approved endpoint, redirects and addresses checked); closure checked against the wheels' Requires-Dist. | dep.add ALLOW for the run. |
| Scoped current admission | Admission scope product; `current()` re-fetches facts, re-decides and re-enforces dep.add for the recorded requester. | Verifier installs: caller asmh-verification-controller, purpose product, the admitted id, files installed; at least 1 + installs dep.add ALLOW decisions for the requester. |
| Hash-pinned installation | D's verifier and product validation install through `install(purpose="product")` (pip --require-hashes from the wheelhouse; a symlink in the installed tree is refused). | As above. |
| Dependency-bearing product build | server.py starts with `import asmhdemo`; the root `asmh.deps.json` lists the whole closure with `{{ack:committed.id}}`. | Task DONE after VERIFICATION. |
| Independent verification | D's verifier on the trial plane; on KVM every verification step on D's microVM executor. | isolation == ["MICROVM"] (KVM only). |
| Actual deployed project-specific signer | `python -m asmh.security.signer_deploy serve` with an mTLS client for the trial project; `evidence_path_from_client`. | Every EVIDENCE row verifies with an independent EvidenceVerifier over the live key register: signer asmh-verification-controller, key_project == the trial project. |
| Exact merge-tree admission recheck | D's integration controller calls `ControlPlane.dependency_check_of(pid)` on the exported merge tree, at merge request and again in the I01 MERGE guard. | Every merge check returns no problems. |
| Negative unmediated installation attempt | The run's shell tool runs `pip install asmhdemo`. | K1 permission DENY [deny_floor, unadmitted_package_install:pip] for the run. |

Verdict string: `KVM_DEP_MEDIATION_OK` only under MICROVM isolation; a container run reports
`CONTAINER_RUN_OK (not a KVM verdict)`.

### Defects found by running it (all fixed before the KVM run)

| Defect | Owner | Fix |
|---|---|---|
| The merge boundary refused every tree with dependencies: `merge_check` re-enforced dep.add through the PEP, which writes a decision log; the I01 MERGE guard runs the check inside its committing transaction and the store refused the nested transaction (fail closed, never mergeable). | B | df75917d: `DependencyController.current(logged=False)` for the merge boundary re-decides with `PolicyEngine.recheck` (same pipeline, no write; the MERGE transition records the outcome). ALLOW passes; MODIFY only to the same action; ASK only with an approval already GRANTED for the exact scope and binds, never requesting one; DENY/DEFER refuse. install() still re-enforces through the PEP and logs. Tests: test_dep_sources.py::test_the_merge_boundary_recheck_runs_inside_a_committing_transaction_and_writes_nothing, ::test_the_merge_boundary_recheck_needs_a_granted_ask_and_never_requests_one; the requester test now also checks the merge path. |
| `asmh.deps.json` must list the admission's whole closure | scenario | The build plan lists both members. |
| The worker's undeclared-dependency check flagged the root `asmh.deps.json` | D | D f93be381 (cp74): left to the composed dependency controller. |
| Product validation started the product without its admitted dependencies | D | D e914ce12 (cp74). |

Equivalent-defect search (every logging decision call in asmh/: `PolicyEnforcementPoint.enforce`, `PolicyEngine.decide`):
run_permissions (the B2 permission endpoint), the proposal pipeline's proposal.commit decision, and the dependency
controller's `request` (B's dependency.add committer) and `install` (D's verifier) all run outside any store
transaction (composed tests and this scenario pass through them). The K2 guards that re-decide policy use `recheck`
(approvals.policy_allow_current, intent_authorization_current). The merge boundary was the only logging call reached
from inside a guard.

Runs:

* kvm-dep-mediation https://github.com/pmgarg/asmh/actions/runs/50086037471 on 3fa0e5a6: `KVM_DEP_MEDIATION_OK`.
  Every agent run, attempt and verification step MICROVM; the builder run's `pip install` DENY
  [deny_floor, unadmitted_package_install:pip]; admission dep_01MA2B3RFK078AADAZDYV7Q8WG installed by
  asmh-verification-controller (purpose product) for each verification; 2 merge checks with no problems; 14 EVIDENCE
  rows signed by asmh-verification-controller with key_project = the trial project. Report archived at
  /mnt/project-files/sdlc-harness/impl/phase1-ws-b/kvm-dep-mediation-50086037471.json.
* Frozen candidate phase1/ws-b-cp43 = 5e876dd8 (3fa0e5a6 + A's c13ece86 CI fixes + A's reviewed redaction patch; the
  scenario and dependency code are unchanged from 3fa0e5a6). CI https://github.com/pmgarg/asmh/actions/runs/50092546168
  and kvm-role-sandbox https://github.com/pmgarg/asmh/actions/runs/50092546550 green on 5e876dd8.

## Also on cp43

* CP20-06 (73da5296): RoutedGateway re-reads the model-spend ledger before every paid call (`reservation_cover`).
  Finding entry for the register: /mnt/project-files/sdlc-harness/impl/phase1-ws-b/ws-b-cp20-06-finding.json (added
  to ws-b.json once reviews.json carries checkpoint 20).
* Comparison arms (3fa0e5a6, owner decision 14:13 UTC, shared run controls): asmh/security/arm_sessions.py, entry
  point `ArmSessionPolicy.permission(token, request)`; tests/dev/test_arm_sessions_composed.py.
* Gateway redaction (A's cp21 scale preflight patch, reviewed): RFC 2606/6761 reserved addresses kept; re-serialised
  body UTF-8 and compact.

## FR-GT-05 (S1.2.5, CP19-07): stale spec approvals

* asmh/policy/approvals.py `dependency_new_version`: a subject that can no longer be bound (C's requirement_binds
  returns None for SUPERSEDED/WITHDRAWN) makes the approval STALE; an unknown subject type stays "unknown subject".
* Composed: tests/dev/test_spec_approval_stale_composed.py: v1's SPEC approval goes STALE in Q04's own transaction;
  v2's SPEC approval and the DISCOVERY/REVIEW approvals stay GRANTED (C cp17t coverage fix).

## CP19-07 reconciliation

Per-story classification: candidates/integration/ws-b-cp19-reconciliation.md. New composed tests and components are
listed there (BackupSchedule, LifecycleJob, ToolRegistry export, dependency proposal, restore drill, data lifecycle,
tool registry, project memory). The ledger records integrated_tests and narrows integration_pending to A's and C's
remaining composition.

## CP20-01 and CP20-06 (sent to A)

* CP20-01: B's `qualifying_test_review` already refuses a foreign project, a non-HUMAN or expired review, missing or
  revoked evidence ids and any binds digest other than the subject's current binds. A adds the packet digest and
  generation to `approval_binds` and D's qualification binds provider returns the same keys; then a decision from another
  packet or generation is refused by B without a B change. A handle outside the packet is refused in A's decide().
* CP20-06: the gateway reads the per-run limit in `aggregate_cover` (model_routes.py), `GatewayConfig.budget_usd`
  (per-call worst case) and `run_budget` (BudgetControl reservation per call). B offered to make `aggregate_cover` the
  exclusive reservation check (identity, status, purpose, single use, continuation) once A names the ledger fields.

## Limitations

* The scenario's registry is a local test registry on 127.0.0.1 (real HTTP behind the production guarded fetcher), not
  pypi.org; tools/dep_registry_probe.py covers the real registry.
* CP18-03 arms: waiting for the owner's choice.
