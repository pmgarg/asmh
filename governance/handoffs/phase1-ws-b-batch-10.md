# Workstream B handoff, batch 10 (base: main 25d8301, checkpoint 6)

Candidate: phase1/ws-b-policy 4f7a3e2bec96eef35347daa813a523bb5489c7c1. CI: https://github.com/pmgarg/asmh/actions/runs/49070003225 (python, formal, eval-corpus all green). KVM role-sandbox: https://github.com/pmgarg/asmh/actions/runs/49070003224 (all 10 Z4 roles PASS, 0 failed cells).

## S1.4.4 (FR-POL-07, AT-FR-POL-07): every role-matrix cell is checked from inside each role's sandbox

The two items the role-sandbox report used to list as not exercised are now exercised in the VM.

**run_api cells.** These run in every boot where the role reaches control_plane_run_api (7 roles × 11 cells). The host serves the real K4 API: `asmh.api` build_api, B's ApiAuthorizer, and api_token_verifier over a WorkloadIdentityIssuer whose LeaseView is EngineRunLeases on the API's own engine. Results:

- the role's own run is admitted, then answered 503 by the fail-closed handler stage (run endpoint handlers are not composed into the probe; the report records this as the only not-exercised item);
- another run, a human endpoint, or a human token on a run endpoint: 403;
- a missing, wrong-audience, tampered or foreign-issuer token: 401;
- a stale fencing token: 409;
- the human reads its own project (200) and is refused another project (403).

**Test interface (network class test_interface_only).**

- Each candidate VM gets one Firecracker vsock device (guest CID 3). roles.py and check_role_vm_config refuse vsock for any other network class.
- candidate_blackbox runs the sample web product from its read-only frozen_candidate store. The verification controller drives the product from the host through the vsock Unix socket (interface:* cells): health, list, invalid create refused, dependency DOWN, create refused without the ledger dependency, and an unknown route returning 404.
- A vsock connection that the guest opens to the host is blocked.
- semantic_judge reaches a second candidate VM (slot + 1) only through the controller's relay.
- Workstream D's TestInterfaceGateway (ws-d-batch-19) will replace the raw relay once it is in main.

## S1.1.4 cell for workstream A (FR-CP-03)

Every Z4 boot now carries four state:* cells:

- state:no_state_mount: no mount names event_log or state_store;
- state:block_devices: exactly the root, job and profile store drives;
- state:event_log_absent and state:state_store_absent.

Every networked boot also has a blocked egress cell to a stand-in for the control-plane store (host port 18090), cross-checked on the host.

## API composition helpers

`asmh.security.api` now provides:

- EngineRunLeases: the LeaseView over the task's current lease;
- api_token_verifier(issuer, human): run token → RunToken, stale lease → Conflict (409), otherwise the human verifier, otherwise None.

Workstream A composes both as the API's verify_token at checkpoint 7.

## S1.4.2: owner-side signing ceremony

`tools/policy_sign.py` provides register-entry, sign (author), cosign-review (the security approver co-signs on a second machine) and verify. The guide is `tools/policy_sign.md`. The key password comes only from a getpass prompt. The tests use synthetic keys (`tests/dev/test_policy_sign_cli.py`).

New library functions:

- `asmh.policy.api`: author_sign, review_sign, signed_statement, check_bundle_signature;
- `asmh.security.api`: add_signature.

## Integrated evidence (owner review: separate component evidence from integrated evidence)

These stories are now exercised on the composed ControlPlane (tests/dev/test_integration_flow.py):

- S1.5.4: RoutedGateway on A's budget, through C's Pi model port;
- S1.10.1 and S1.10.2: signed evidence produced by SigningService and verified on every read; unsigned and STALE records refused at T12;
- S1.12.2: evidence_guards at T12, the fail-closed path without a store, and mark_stale in the same transaction as T20.

## Batch 10b (base: main 3f78622, checkpoint 8): candidate eb6e8dd4ae7ce522e66e9df746599d8a5099afcb

CI: https://github.com/pmgarg/asmh/actions/runs/49082553161. KVM: https://github.com/pmgarg/asmh/actions/runs/49082553179 (10/10 roles PASS, 0 failed cells).

**S1.4.4: the judge path goes through workstream D's TestInterfaceGateway** (ws-d-batch-19, now in main). The path is:

judge → gateway on the judge's tap (the sample product manifest's declared routes) → controller forwarder → the candidate VM's vsock interface.

- The guest runs D's interface_cells: 9 test_interface:* cells, all as expected.
- On the host, cell_problems(cells, results, gateway audit) is empty, and 3 connections were forwarded.
- The raw relay and the judge's vsock device are removed.
- This exercises D's S1.18.2 integration item.

**S1.5.1 / S1.5.2: run-lifecycle outbox effects** (asmh/security/run_effects.py).

SandboxManager serves sandbox.create and sandbox.destroy (owner C19.sandbox_manager):
- plan_vm runs per run;
- each run gets a record:sandbox, read through sandbox_plan;
- it also acts as C's SandboxPort.

RunCredentials serves credentials.revoke (owner C19.broker):
- it refuses with Conflict while the run's lease is still live;
- it calls broker.revoke_run;
- it writes record:credential_revocation;
- restore() re-applies recorded revocations after a restart.

Workstream A composes both in ControlPlane (checkpoint 8).

## Batch 10c (6abf355, CI https://github.com/pmgarg/asmh/actions/runs/49090344702 green; frozen ref phase1/ws-b-cp10)

- S1.12.1: `asmh/thread/trace_report.py` — SR-11 trace validation report over the trace graph. `trace_guards(current_of)`
  gives the P10 `trace_report_complete` guard: COMPLETE only when every APPROVED, non-stale requirement criterion is
  realised, implemented and backed by current behavioural evidence; stale endpoints never count; semantic assurance
  starts at phase 2. Fails closed without a version resolver or without approved criteria. Not composed yet: WS-A
  composes it once S1.16.1 part 2 provides node-version resolution. Tests: `tests/dev/test_trace_report.py`.
- S1.4.3: `escalation.create` on a `side_effect_intent` subject (I06/I09) needs only `subject_binds["side_effect_intent"]`
  returning BIND_KEYS (WS-A `intent_binds`, ws-a-core 3926868). Test:
  `tests/dev/test_approvals.py::test_escalation_on_an_indeterminate_side_effect_intent`.

## Batch 10d (proposal committers for WS-A's C02.9 pipeline)

- `asmh.thread.api.proposal_committers(engine, *, current_of, clock)` -> {"memory.propose", "trace_link.propose"}.
  Committer contract (WS-A asmh/sched/proposals.py): `committer(ctx) -> {"entity", "id", "version"}`; ctx has `.run`
  (RunView), `.task` (data + "id"), `.body`, `.idempotency_key`; any AsmhError = REJECTED ack.
- memory.propose: ProjectMemory.propose with the run identity; entry id derived from (run, idempotency key) so a retry
  returns the same record (a screened refusal stays refused, recorded with reason only). `ProjectMemory.propose` gained
  an optional `entry_id`.
- trace_link.propose: PROPOSED only, origin AGENT_PROPOSED, produced_by = {principal {id: run_id, kind: agent_role},
  run_id, task_id of the proposing task}, the run's project; endpoints resolved through `current_of(view, project_id)`
  (WS-A trace_node_versions); retry replays, another proposal reusing a link id is refused (Conflict).
- Tests: tests/dev/test_thread_proposals.py. S1.12.1 and S1.12.3 IMPLEMENTED until CI on this commit is recorded.

## Batch 10e (CR-0012 evaluation operator guards, owner-approved 2026-12-13 10:21 UTC + owner conditions 10:22 UTC)

- `ApprovalGuards(operator_rule_current=)` port (WS-A/EXIT, asmh.evals.api): `(project_data) -> (ok, reason)`; None
  refuses. approver_authorised and separation_of_duties accept `asmh-eval-operator` (directory kind
  `evaluation_operator`, authenticated actor `{id: asmh-eval-operator, kind: service}`, never is_human) only when:
  approval machine (never waivers); kind/role in EVAL_OPERATOR_GRANTS = DISCOVERY/owner, SPEC/owner, REVIEW/reviewer;
  REVIEW only of subject ("artifact", id) that is a record:research_plan or record:design_compilation of the same
  project; the project data holds `evaluation {protocol_digest, trial_id, arm}` (C1: the engine's
  evaluation_refusal, WS-A, guarantees only the trial runner sets it at creation and it never changes); the port
  accepts the protocol; the operator is not requester or author.
- K5: operator-decided records are validated against the CR-0012 overlay, packaged byte copy
  `asmh/policy/contracts/approval.cr-0012.schema.json` of governance/change-requests/CR-0012.approval-operator.schema.json
  (sha256 cb1f83b3..., test compares bytes wherever governance is present); every other record against the frozen
  schema. ApprovalService validates the decided record BEFORE the transition commits (grant/deny are two
  transactions), so a decision K5 refuses never takes effect.
- Tests: tests/dev/test_eval_operator.py (C6 negatives). S1.4.3 IMPLEMENTED until CI on this commit.
- Amendment 2 (owner card 2026-12-13 10:53 UTC): the operator may also decide TEST_REVIEW as reviewer on evaluation
  projects (same project and rule-port checks). Packaged overlay re-copied (sha256 9413ea68..., governance 2924faa).
  Production-project TEST_REVIEW and TEST_REVIEW/owner by the operator stay refused (tests).

## Batch 10f (trace maintenance for P10)

- `asmh.thread.api.TraceMaintainer(engine, *, current_of, evidence_store_of, current_versions, design_of, clock)`;
  `.step(project_id) -> [actions]`, one call per conductor round, idempotent. realises from the current design record
  (`interfaces[].realises`, origin COMPILER_DERIVED); verifies EVIDENCE -> CRITERION per signed CURRENT PASS evidence
  record naming `subject.requirement.criterion_id` (behavioural PASS, TEST_RESULT ref); implements COMMIT -> INTERFACE
  for the interfaces of the evidence's `obligation_id` when a verified baseline names the commit; builder-proposed
  implements links validated structurally. Proposer `asmh-trace-deriver`, validator `asmh-verification-controller`.
- `evidence_node_versions(store, current_versions)` is the `extra` resolver for EVIDENCE nodes (record digest while
  CURRENT and PASS, else None). Compose the SAME `current_of` for the P10 guard, the committers and the maintainer.
- TraceGraph(phase=): before phase 2 (STRUCTURAL_ONLY fallback) a `realises` link validates without semantic
  assurance; an explicitly assessed FAIL/ABSTAIN still decides. `EvidenceStore.all_evidence()`.
- Fix: proposal committers pass a ReadView (not the raw unit of work) to `current_of`.
- Tests: tests/dev/test_trace_maintainer.py, test_trace_graph phase test. S1.12.1 IMPLEMENTED until CI.
- 10f fix: evidence records do not name their obligation (D's records have no obligation_id); implements now takes the
  evidence -> obligation mapping from the controller's committed observation (`observed_obligations(view, pid)`:
  task.data.obligation_set with by == asmh-verification-controller, CONTROLLER_OBSERVED entries whose candidate is
  the evidence's source_commit).

## Batch 10g (CR-0014, owner-approved 2026-12-13 11:56 UTC with conditions: sandbox enforces independently)

- `SandboxManager(..., workspace_of=run_id -> K1 workspace {ref, mode} | None, candidate_roots=(...))`.
  `workspace_problems(role, ws)`: a profile with a `workspace` mount needs ref = a plain relative name (no absolute
  path, no '..', no empty part) at the profile's workspace mode; research / semantic_judge must name `context_bundle`,
  test_author / trace_discovery `assurance_inputs`, always `ro`; every other profile has no K1 workspace (refused if
  one is given). Without `workspace_of` composed, research / test_author / trace_discovery / semantic_judge runs are
  refused (fail closed). `host_path_problems`: every host path absolute, no '..', no symlinked component; for
  test_author, research, semantic_judge (and trace_discovery's assurance_inputs) no host path may be, contain or sit
  inside a candidate root (frozen candidates, increment workspaces, protected suites; SR-15). The record:sandbox
  carries the checked workspace. Trust-zone mounts and modes are unchanged (plan_vm).
- Tests: tests/dev/test_run_effects.py (CR-0014 section). S1.5.1 IMPLEMENTED until CI.

## Batch 10h (K1 permission path on the real policy engine)

- `asmh.policy.api.run_permission_decider(engine, *, context_of, approvals=None, rejection_limit=3)` is C's
  PermissionDecider. K1 permission request -> K6 `tool.call` input (target = tool, params, params_digest; subject =
  the run as agent_role with role / task_kind from `context_of(run)`, run_id, task_id, fencing_token); decided and
  logged by `PolicyEngine.decide`. `context_of(run)` -> {role, task_kind, project {id, profile, risk_class,
  lifecycle_state}, data_classes, context {time}, budget? {remaining_usd}}. Another run / lease / fencing token /
  project or a params digest mismatch is refused before deciding. ASK follows the PEP: request once per scope (ASK
  returned), GRANTED -> ALLOW (reason ask_approval_granted), DENIED/EXPIRED -> DENY; DENY at the rejection limit
  carries `rejection_limit_reached`. No verified bundle: DENY.
- Tests: tests/dev/test_run_permissions.py (real OPA, signed test bundles incl. an ASK bundle). S1.4.1 IMPLEMENTED.

## 10i. Per-platform pins for the owner's key ceremony on macOS (S1.4.2)

Problem: `tools/fetch_policy_tools.py` always fetched `cosign-linux-amd64`, so `generate-key-pair` failed with
"exec format error" on the owner's Mac.

- `asmh/security/toolchain.py`: `PLATFORM_PINS` for linux-amd64, darwin-arm64 and darwin-amd64; `host_platform()`
  picks the table from `platform.system()`/`machine()`. Every other platform (Windows, Linux arm64, ...) raises
  `Unavailable`, so the callers fail closed. `tool_path` and `cached_path` work per platform. The cache name is now
  `<tool>-<version>-<platform>`, so a Linux binary left at the old path is never used on a Mac.
- These are the **same releases the owner already approved** (OPA v1.4.2, cosign v2.5.0), only built for each
  platform. No version changed and no new tool was added. The digests come from the projects' published checksums
  (`cosign_checksums.txt` v2.5.0, `opa_*.sha256` v1.4.2). Each binary was downloaded and re-hashed, and the hashes
  match. The cosign darwin digests equal the ones WS-A gave the owner.
- `tools/fetch_policy_tools.py`: fetches this platform's pins and refuses unknown platforms (exit 2). A download
  with the wrong digest is deleted and refused. New option `--path NAME` prints the verified path.
- `tools/policy_sign.md`: setup uses `COSIGN=$(python3 tools/fetch_policy_tools.py --path cosign)` and lists the
  supported machines.
- Tests: `tests/dev/test_policy_toolchain_platforms.py` (17) covers platform selection, refusal of unknown
  platforms (pins, tool_path, fetch), pins equal to the published digests, and refusal of a wrong digest both at
  download (file deleted) and at use (a Linux binary where the Mac one should be). The policy, signing and approval
  suites pass (546) with the real linux binaries under the new cache name.
- S1.4.2 is back to IMPLEMENTED until CI on this commit is green.

## 10j. Register refuses one key for two signers (S1.4.2)

`PolicyTrust.from_records` used to keep the last record when the same keyid appeared twice. A key pair shared by
the author and the security approver was silently collapsed instead of refused. The register now raises
`ValidationError` ("already registered for <principal>; every signer needs their own key pair"). Test:
`test_policy_bundles.py::test_one_key_registered_for_two_principals_is_refused`. This came up during the owner's
first register records (the same key was submitted for two people; WS-A refused them by hand).

## 10k. Real signer register check that survives the owner's keys (S1.4.2)

The owner's two keys (prateek policy_author, neha security_approver) are arriving through WS-A's governance
change. `test_real_signer_register_is_owner_provisioned_and_empty` is replaced by
`test_real_signer_register_is_owner_provisioned_and_well_formed`, which pins no key. The register must parse through
`PolicyTrust.from_file`: keyids are checked against the PEMs and duplicates are refused. If it holds any entry, then
every entry is human, no entry has role owner (waivers stay off until C14), and there is at least one policy_author
and one security_approver held by different principals. An empty register is still allowed, because ws-b does not
carry the keys yet. `test_register_well_formedness_check_catches_bad_registers` exercises the check on synthetic
registers: a service signer, an owner role, a missing approver, and one principal holding both roles. I checked it
locally against a register with two distinct human keys (passes, together with test_approvals' waiver tests). The
base bundle stays unsigned.

## 10l. Deny floor on real runs (S1.4.1; CR-0014): trusted roots, compound commands, run outputs

Integration (WS-A, 2026-12-13 ~14:00 UTC) found three floor rules that blocked real Pi runs on the signed base bundle.

- **(a) Trusted write roots.** `asmh.policy.api.Confinement(workspace_root, outputs_root)` holds the run's trusted
  write roots. They come from control-plane data (the run's sandbox plan, as the runtime sees the paths) and never
  from tool params. `PolicyEngine.decide/recheck(inp, confinement=)` hand them to `deny_floor(inp, confinement)`
  beside the K6 input. The frozen K5 decision-input `context` is closed (additionalProperties false), so they cannot
  go there without a CR. The `policy.decided` event records them (`payload.confinement`), which keeps the decision
  auditable. `run_permission_decider` reads them from `context_of(run)["confinement"]`; A composes that key in
  `ControlPlane._run_permission_context`. A `workspace_root` in the tool params is now DENY
  `untrusted_workspace_root` for any tool call, and params stay on the registry's input_schema. Without a
  confinement, every write is DENY `write_outside_workspace`. A root must be absolute and normalised, and `/` is
  refused.
- **(b) Quote-aware compounds.** `_segments` tokenises with `shlex` punctuation_chars. `;`, `&&`, `||`, `|`, `&`,
  newlines and parentheses separate commands only outside quotes. Redirection operators are dropped; their targets
  stay as words. Leading shell keywords (if/then/do/...) are stripped, so a loop or if body is checked. A compound is
  allowed only if every simple command is. Bodies of `$(..)`, backticks, `<(..)` and `>(..)` are taken from the raw
  text regardless of quoting and checked as commands; this is conservative, because a substitution inside double
  quotes still runs. `sh -c PAYLOAD` is followed recursively up to depth 8, and anything deeper is DENY. Unbalanced
  quotes or substitutions stay DENY `unparseable_command`.
- **(c) Run outputs for no-effect kinds.** For DISCOVERY, ELICITATION, RESEARCH, PLANNING and VERIFICATION_JOB,
  only `write_file` (not append) of a relative `outputs/<name>` is allowed, resolved under the trusted
  `outputs_root`. Absolute paths, `..`, `.`, empty components, backslashes and NUL are refused, and so is a missing
  outputs root (`no_trusted_outputs_root`). edit/delete/move/apply_patch stay DENY `task_kind_forbids:<kind>:workspace_write`.
  For other kinds, `outputs/x` is just a workspace path. The floor is lexical and cannot see the runtime's file
  system. Symlink escapes are refused where the files live: the sandbox and adapter (CR-0014 `host_path_problems`,
  read-only stores).
- Tests: `tests/dev/test_policy_floor_runs.py` (37: allowed and denied compounds, trusted roots, outputs-only
  writes, and the real decider on the base bundle for builder and test_author with the logged confinement).
  `test_policy_floor.py` now passes the confinement instead of params. I ran C's
  `tests/dev/test_pi_tool_permissions.py` (cp14f 97bf806) against this floor: 18 pass, and the one real-decider test
  fails only because C still puts `workspace_root` in the write params. With that key dropped and the confinement in
  the context, every Pi mapping (view/write/edit/search/shell) is ALLOW.
