# WS-B corrections for the checkpoint 12 independent pre-trial review (main b6a5590)

The review verdict is CHANGES REQUIRED, and the base bundle is NOT FIT TO SIGN. Findings are grouped by root cause
(plan: WS-A `checkpoint-12-corrections-plan.md`). The architecture is unchanged, and the approved CRs stay as they
are. No finding is closed only because a test was added. Each section below states what the change enforces and
what it does not.

Candidate ref: cp25 covers every B finding: P01-P07, P09, the code side of P02, and E01. The commit, tree and
exact-commit CI (push CI plus the KVM role-sandbox run) are recorded in the ledger once they are green. P08 is
mainly C's runtime mediation; B's part is listed under RC2.

## RC1. Authority taken from caller-supplied data

### P01: missing reconciliation information produced ALLOW (P0). K6 sections 2 and 4; FR-POL-03 and FR-POL-08
- **Root cause.** `object.get(params, "unreconciled_intents", 0)` read a missing count as 0. The same pattern (a
  missing value treated as benign) was swept across every rego package and every authority field in the Python
  guards.
- **Fix.**
  - `asmh/policy/bundles/base/policy/merge.rego:17-44`: `reconciled_count` must be an explicit non-negative integer.
    A count that is missing, null, negative, fractional, a string or a boolean gives DENY
    `merge_reconciliation_state_missing_or_invalid`. Only an explicit 0 can ALLOW.
  - Sweep of the rego `object.get` defaults:
    - `tools.rego` network default `"none"`: kept. It is the most restrictive value, and a missing mode never widens
      networking.
    - `autonomy.rego` task_kind default `""`: kept. K5 requires task_kind for every agent_role subject, so it is only
      absent for humans and services, which the agent autonomy matrix does not cover.
    - `main.rego` obligations default `[]`: kept. It adds no authority.
  - Implicit gaps were made explicit:
    - `network.rego:7-55` now gives DENY `egress_destination_missing_or_invalid` for a missing or invalid host or port
      (see also P09).
    - `spend.rego:15-20` now gives DENY `spend_remaining_budget_missing`.
  - Python guards sweep:
    - `asmh/policy/approvals.py:253-266` `_sod_parties` is used by `separation_of_duties` and `operator_allowed`. A
      record with no `created_by.id` or no `authors` list used to pass separation of duties, because it was read as
      "no authors". It is now refused (`SOD_UNKNOWN`). A RELEASE record without a `reviewers` list is refused.
    - `approvals.py:695-699`: a grant on an approval record with no `required_acknowledgements` list is refused.
    - The other `.get` defaults on authority fields fail safe and are unchanged:
      - `waivable` defaults to False, and an unknown gate means every item is non-waivable.
      - authz `roles` and `project_roles` default to empty.
      - trace `validated_requires` defaults to both levels.
      - risk `mandatory` defaults to True.
- **Tests.**
  - Embedded: `tests/main_test.rego` `test_merge_without_reconciliation_state_denied`,
    `test_merge_with_invalid_reconciliation_state_denied`, `test_egress_missing_or_invalid_destination_denied`.
  - Python: `tests/dev/test_approvals.py::test_separation_of_duties_refuses_a_record_without_requester_or_authors`
    (6 cases, plus a positive control).
  - Independent tests outside the bundle arrive with P06 (cp26).
- **Limitations.** The count is still supplied by the integration controller (an authenticated service subject).
  The rego cannot verify the count against the intent log itself. Merges go through the controller, which reads
  the outbox (A's lane).

### P03: MODIFY executed after a digest check only (P0). K6 sections 3 and 4; FR-POL-08 and FR-POL-09
- **Root cause.** A digest-consistent modified action was trusted as authorised.
- **Fix.**
  - `asmh/policy/engine.py:155-161, 183-219` `_modified_problem`: a MODIFY is returned only if the modified action
    keeps the original type and target, is a schema-valid K6 input, passes the deny floor with the run's
    confinement, and the SAME bundle snapshot answers ALLOW for it, or MODIFY to exactly those params (a fixed
    point).
  - Otherwise the result is DENY `modified_action_refused, <why>`. A malformed action gives DENY `fail_closed`.
  - `asmh/policy/pep.py:82-93` `_recheck_modified` checks again immediately before `execute()`: the type and target
    must be unchanged, and `engine.recheck` on the modified action must answer ALLOW or the same MODIFY. Otherwise
    PolicyDenied, and nothing runs. The run decider returns MODIFY only from the engine, so runtime-applied
    modifications are covered by the engine check.
- **Tests.** `tests/dev/test_policy_review12.py`:
  - `test_p03_a_modify_is_decided_again_before_it_is_returned` (7 cases: floor rm and sudo, target or type changed,
    bundle denies, bundle modifies again, malformed).
  - `test_p03_a_modify_that_holds_up_is_returned_with_its_digest`.
  - `test_p03_base_bundle_shell_network_modify_still_returned`.
  - `test_p03_pep_re_decides_immediately_before_execution`.
  - `test_p03_pep_refuses_a_modify_that_changes_the_target_without_running_it`.

### E01 (with WS-A): operator grant not bound to the frozen-rule result. CR-0012 items 4-6, C1/C2/C6
- **Fix.** `asmh/policy/approvals.py:280, 343-368`. There is a new port `operator_rule_digest()`. On A01,
  `operator_allowed` requires `record:operator_decision[<approval id>]`, written by the operator before it grants,
  with exactly:
  - approval_id, project_id, kind and required_role of this approval;
  - its stored binds_digest;
  - rule_digest == port();
  - protocol_digest == the project's evaluation.protocol_digest;
  - outcome GRANT and decided_by `asmh-eval-operator`;
  - a non-empty `checks` in which every value is "".

  Anything missing or different is refused. A denial (A02) needs no record. The operator writes the record (A's
  operator, shape agreed with A).
- **Tests.** `tests/dev/test_eval_operator.py`:
  - `test_e01_grant_needs_the_operators_bound_rule_result`.
  - `test_e01_a_record_that_does_not_bind_this_grant_is_refused` (14 cases: DENY outcome, stale binds, wrong rule or
    protocol digest, kind, role, another project, another decider, a failed or empty check, and missing fields).
  - `test_e01_another_approvals_record_does_not_count`, `test_e01_stale_after_the_binds_change`,
    `test_e01_no_rule_digest_port_refuses`, `test_e01_denial_needs_no_grant_record`.
- **Limitations.** Until A composes `operator_rule_digest` and the operator writes the record, every operator grant
  is refused (fail closed). A's `test_integration_flow.py::test_trial_without_verification_composed_fails_closed_at_the_increment`
  shows exactly that on ws-b.

## RC3. Process-local or unpinned state

### P05: anti-rollback held in process memory (P1). K6 section 6; FR-POL-04
- **Root cause.** The serial and the mandatory-package floor lived in the registry object, so a fresh registry
  forgot them.
- **Fix.** `asmh/policy/bundle.py:317-346` `EngineBundleHighWater(engine, project_id=)`.
  - It stores the highest activated serial, its digest and version, and every package ever marked mandatory as
    `record:policy_bundle_high_water`. This is a hash-chained event in the state store, written by actor
    `asmh-policy-registry`, under optimistic concurrency.
  - `PolicyBundleRegistry(trust, high_water=)` (`bundle.py:351-356, 418-428, 383-395`) reads it before every load.
    A bundle below the recorded serial is refused, and so is a different digest at the recorded serial ("rollback
    refused"). Reloading the recorded bundle after a restart is allowed.
  - Mandatory packages are checked against the persisted set (`_mandatory_floor`).
  - An activation that cannot be recorded is refused (the previous bundle stays active), and so is a high water that
    cannot be read.
  - Composition: A passes `high_water=EngineBundleHighWater(engine, project_id=<control-plane project>)`.
- **Tests.** `tests/dev/test_policy_high_water.py` (on a real SQLite store across a restart):
  - `test_rollback_refused_after_restart`;
  - `test_mandatory_packages_survive_restart`;
  - `test_an_activation_that_cannot_be_recorded_is_refused`;
  - `test_high_water_is_in_the_hash_chained_log`.
- **Limitations.** A controlled rollback (the owner deliberately reinstating an older bundle) is not modelled. It
  would need a new, higher-serial signed bundle with the older content, which the current rules already allow.

### P04: bundle fetched twice per decision (P1). FR-POL-02 and FR-POL-04; K6 section 5
- **Fix.** `asmh/policy/engine.py:106`: one `registry.active()` snapshot per decision. It evaluates, re-decides a
  MODIFY, is logged (`bundle_digest`, `bundle_version`) and is returned. A replacement during the query stops the
  old server; an in-flight query then fails and is DENY `fail_closed`, never answered by another bundle.
- **Tests.** `test_policy_review12.py::test_p04_one_snapshot_evaluates_logs_and_is_returned` (the registry swaps
  between calls) and `test_p04_modify_recheck_uses_the_same_snapshot`.

## RC4. Shape checks standing in for semantics

### P06: package names kept, rules not (P1). K6 section 6; FR-AD-01
- **Root cause.** The load check trusted the bundle's own tests and examples, which change with the bundle.
- **Fix.** `asmh/policy/mandatory.py` (42 cases, code outside every bundle). Each case is a K6 input with the
  decisions it may get, and the cases cover:
  - deploy;
  - waiver, approval and policy change by non-humans;
  - merge by anyone but the controller, and merges with missing, invalid or unreconciled state;
  - unregistered tools;
  - egress that is not allow-listed, has a target and params mismatch, or a missing or invalid host or port;
  - dependencies with ranges, wildcards, local versions, tags, no or bad hash, an unapproved registry, or no name;
    high-risk dependencies (ASK or DENY);
  - spending with no budget, over budget, a non-number or zero;
  - credentials issued by anyone but the broker, or for an unregistered scope;
  - memory writes by an agent, across projects, or without a project;
  - unlisted proposal kinds;
  - SECRET model calls.

  The identities are fixed trusted principals, never read from the bundle's data, so renaming who counts as the
  controller does not pass. `PolicyBundleRegistry._load` (`bundle.py:455-460`) runs the suite against the candidate
  before activation. Any answer outside the allowed set refuses the bundle ("weakens mandatory controls").
- **Tests.**
  - `tests/dev/test_policy_mandatory.py`:
    - `test_base_bundle_keeps_every_mandatory_control`;
    - `test_every_case_is_a_valid_k6_input_with_trusted_identities`;
    - `test_a_query_that_allows_or_fails_flags_every_case`;
    - `test_weakened_bundle_with_rewritten_tests_is_refused`. This covers 4 signed bundles that keep every package
      name and pass their own rewritten tests and examples: the pre-review merge default, deploy allowed, any
      version string, and the controller renamed in data.json.
  - `tests/dev/test_policy_floor.py::test_a_bundle_that_allows_everything_is_refused_at_load`. The floor's
    "permissive bundle" test now puts the allow-all decision point behind the registry interface directly, because
    such a bundle can no longer be activated.

### P07: dependency version regex (P1). FR-POL-01; LLD C19.5
- **Fix.** `asmh/policy/bundles/base/policy/deps.rego:7-29`:
  - Exact versions per ecosystem: pypi PEP 440 public releases without local versions or wildcards, and npm exact
    semver without ranges or build metadata. Any other registry is refused.
  - A package name is required.
  - Every allow carries the obligations `dependency_admission` and `install_by_recorded_sha256`. Admission
    (`asmh/security/admission.py:209-259`) refuses a recorded hash that differs from the registry's published hash
    or from the downloaded artifact.
- **Tests.** Embedded: `test_dependency_needs_exact_version_for_its_ecosystem` (8 non-exact forms DENY, plus the
  exact form ALLOW with the obligation). Independent tests arrive with P06.
- **Limitations.** Installing by the recorded hash (for example `pip --require-hashes`) is an obligation that the
  executor of the dependency change must meet. The installer is not in B's lane.

## RC2. Enforcement shown at one layer, not in actual execution

### P02: shell confinement relied on lexical parsing (P0). FR-POL-07, FR-POL-09; trust zones
- **Root cause.** The evidence for the floor came from parser tests. The real limits (mounts, routes, credentials)
  are the sandbox's, and were shown only for the probe's own Python calls.
- **Fix.** The lexical floor stays as a first filter.
  - `asmh/security/roles.py:226-262` `program_cells` adds, per Z4 role:
    - writes by `sh -c 'echo x > T'`, a python `open(T,'w')` and `tee T`, for every non-writable target (/, /etc,
      /opt, /usr/local/bin and each read-only store);
    - a python `socket.create_connection` to every service the role must not reach (the signer, KMS, broker and
      others per the matrix);
    - `cat` of credential paths (/etc/shadow, /proc/1/environ, root's ssh key, the event log);
    - an environment scan for credential-like variables.
  - The guest probe (`asmh/security/probes/role_probe.py:325-341`) runs each one as a real child process, as the
    agent user. A cell passes only if the program fails AND printed nothing. A missing program fails the cell
    ("proves nothing").
  - `tests/dev/test_sandbox_program_cells.py::test_every_program_cell_passes_the_lexical_floor` shows on the host
    that the deny floor lets every one of these argv lists through. Only the event-log path is caught by name. So a
    blocked result in the VM is the sandbox's enforcement alone.
- **Execution evidence.** The KVM role-sandbox workflow runs on this push (Firecracker microVMs on the self-hosted
  KVM runner, every Z4 role). The run link and the per-role cell counts go in the ledger and below once it completes.
- **Limitations.**
  - This covers the Firecracker zones. Container-runtime cells (C's Pi container) are C's (C2/C3, P08). I asked C for
    the matching container cells.
  - Isolation strength (E11): every KVM role report states MICROVM. C's container evidence must say CONTAINER and is
    not microVM qualification.

### P09: network destination binding (P1). FR-POL-01/07/09; K6
- **Root causes.**
  - `network.rego` checked params.host:port but not that the action target named the same destination.
  - A CONNECT tunnel opened for one name could carry a TLS session for another name served from the same address
    (domain fronting).
- **Fix.**
  - `network.rego:7-55`: the target must equal the host or host:port (DENY `egress_target_params_mismatch`), and the
    port must be an integer from 1 to 65535.
  - `asmh/security/egress_proxy.py:158-196, 289-371`: after `200 Connection established`, the proxy reads the
    guest's first TLS record. The ClientHello server name must canonically equal the checked host. A plain-text
    tunnel, a missing or second server name, an encrypted ClientHello (ECH) or a malformed hello closes the tunnel
    before the upstream is even connected, and the refusal is logged.
  - Existing and unchanged: forwarded requests are sent with `Host:` set to the checked name (the guest's Host is a
    hop-by-hop header the proxy drops). The proxy resolves once, checks every resolved address and connects to the
    checked address, so DNS rebinding cannot swap it. Redirects are returned, never followed (`test_redirect_is_returned_not_followed`).
- **Tests.**
  - `tests/dev/test_egress_proxy.py`, through the real proxy with real sockets and TLS:
    - `test_p09_tunnel_sni_must_name_the_checked_destination` (another name, no name, then the right name in any
      case);
    - `test_p09_tunnel_without_tls_is_refused`;
    - `test_p09_forwarded_host_header_cannot_redirect_the_request`;
    - `test_p09_sni_parser_refuses_malformed_and_ech`.
  - Existing: `test_default_deny_and_deny_floor` (an allow-listed name resolving to metadata is refused).
  - Embedded rego: `test_egress_target_must_match_params`.
  - P06 suite: `egress.*`.
- **Limitations.** Inside a TLS tunnel the encrypted HTTP Host cannot be read without interception, which the design
  forbids. A CDN that accepts SNI A with an inner Host B could still be fronted. The major CDNs refuse a mismatch.

### P08: complete mediation (B's part)
- Every K1 permission request goes through `run_permission_decider` (logged `policy.decided`, MODIFY re-decided,
  P03). Agent proposals go through `proposal_pipeline(decide=engine.decide)`. Credentials come only from the broker
  at the proxy, and egress only through the proxy (P09).
- Proving that the runtime sends every tool call, subprocess, retry and disconnect through those paths is C's runtime
  qualification (C1, P08).

The base bundle version is now 1.0.0-phase1.3 (serial 1, never activated). Its digest changes, and it must be
re-reviewed before anyone signs it.

### cp26: credential-path floor (defence in depth, asked by A after review 12). FR-POL-07, NFR-SE-09
- **Why.** Confinement only bounds writes. A read of the runner's model key, `~/.ssh`, `~/.aws` and the like is
  stopped by the sandbox, which never mounts them (KVM program cells `program_read_credential_*`, P02). The floor now
  refuses them too, so a sandbox mistake is not the only line.
- **Fix.** `asmh/policy/floor.py`: `CREDENTIAL_PATHS` (runner `anthropic-api-key` / `openrouter-api-key`,
  `~/.config/asmh`, `.ssh`, `.aws`, `.gnupg`, `.azure`, `.config/gcloud`, `.docker/config.json`, `.kube/config`,
  `.netrc`, `.git-credentials`, `.pypirc`, `/etc/shadow|gshadow|sudoers`, `/run/secrets`, `/var/run/secrets`,
  `/proc/<pid|self>/environ`, private-key names `id_rsa|id_dsa|id_ecdsa|id_ed25519`). It is checked on every path
  parameter and on every command string (argv, `command`, `sh -c` payloads, so interpreter `-c` code too). DENY
  `credential_path_access`. File content is not checked (it is data).
- **Tests.** `tests/dev/test_policy_floor_credentials.py` (39): `cat ~/.config/asmh/anthropic-api-key`, `$HOME` and
  `${HOME}` forms, substitutions, `sh -c`, `python3 -c "open(...)"`, `pathlib`/`expanduser` code, path parameters on
  read and list tools; negatives: workspace files, a `secrets` package inside the workspace, `/proc/self/status`,
  public keys in the workspace, write content naming the key path. The P02 cell test still holds: the only program
  cells the floor refuses are the credential reads; the KVM probe runs them in the guest without the floor.
- **Limitations.** A lexical check: an obfuscated spelling (`.s""sh`, a path built at run time) passes the floor and is
  left to the sandbox, which is the enforcing control.

### cp27: P02 tee cells fixed after the first KVM run
- KVM run https://github.com/pmgarg/asmh/actions/runs/49136181080 (007a35c, MICROVM): the only failing cells in all
  10 roles were `program_tee_*` (109 cells). tee was refused (exit 1) but copied its input to stdout, which the probe
  correctly counts as output. The write itself was blocked everywhere; the cell was wrong.
- Fix: `asmh/security/roles.py` the tee cell discards tee's stdout copy (`echo x | tee PATH >/dev/null`), so it is
  scored only by the write. Test `test_a_refused_tee_write_is_scored_by_the_write_not_by_tee_copying_stdin` (refused
  write passes the cell; a successful write fails it).
- Every other program cell, including the credential reads and env_scan, passed in that run.
- **Execution evidence (MICROVM).** KVM run https://github.com/pmgarg/asmh/actions/runs/49140711101 on cp27
  608611e: all 10 roles PASS, 0 failed cells (program_* cells included). builder 3 boots/221 cells,
  candidate_blackbox 2/144, candidate_build 1/70, candidate_in_process 1/74, planner 3/233, research 3/218,
  research_experiment 2/179, semantic_judge 2/157, test_author 1/80, trace_discovery 1/85.
- **CI on cp27** https://github.com/pmgarg/asmh/actions/runs/49140713470: every job green except python, 5 failed /
  8445 passed. The 5 failures are the E01 fail-closed until A composes `operator_rule_digest` (test_integration_flow
  trial tests x4, test_trial_runtime real runtime). A composes it in checkpoint 13 (PR 48, 1d2198e).

### Candidate record
- S1.4.1, S1.4.2, S1.4.3, S1.5.1, S1.5.2 are CANDIDATE_READY at checkpoint 13 (PR 48) head
  26e49cf8b6af9ccc33a50fec2b1ecf85f8249ed0 (tree 7a0c0d4), which composes ws-b cp27 608611e and A's
  `operator_rule_digest`. Exact-commit CI: https://github.com/pmgarg/asmh/actions/runs/49147306234 (every job green,
  python included). MICROVM evidence: KVM https://github.com/pmgarg/asmh/actions/runs/49140711101 on 608611e.
- Not claimed: independent acceptance, signing fitness of base bundle 1.0.0-phase1.3 (needs the owner's re-review).
