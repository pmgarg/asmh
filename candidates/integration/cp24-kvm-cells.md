# Checkpoint 24 round 3 (y4): KVM cells to check per acceptance test

Branch cp24-y4 (base cp24i @ fd58a89). Nothing here ran on KVM yet (the builder container has no /dev/kvm). The rows
FR-RT-06, NFR-SE-03, FR-POL-07, FR-RT-10, NFR-SE-01, FR-RL-05 stay in
candidates/integration/phase1-requirement-open.json until the KVM runs below pass on the integration commit. No workflow
change is needed: the cells run inside the existing workflows.

Workflows (manual dispatch on the integration ref, self-hosted KVM runner with the `asmh-free` label):

* **kvm-role-sandbox.yml**: `tools/role_sandbox.py all` (every Z4 role, then tools/agent_vm_exercise.py, then
  tools/signer_exercise.py). Reports printed by the job's last step: one `<role>.json` per role, `agent-vm.json`,
  `signer.json`, `summary.json`. The run also prints one line per AT, for example `AT-FR-RT-10: PASS PASS 19 cells; ...`.
  Exit status non-zero when any cell fails or any AT below is not PASS.
* **kvm-eval-trial.yml**: `pytest -q tests/dev/kvm_eval_trial.py`. The file now has 6 tests. The pytest summary line
  must read `6 passed`; `-q` names only failing tests.

What a pass is: in `summary.json`, `acceptance_tests[<AT>].verdict == "PASS"`, and every clause has
`verdict == "PASS"`, `cells > 0`, `failed == []` and `missing_roles == []`. Every cell in the role reports carries `at`
(the AT ids it exercises). The format and the mapping are checked at $0 by tests/dev/test_role_sandbox_at_report.py.
That test does not prove the clauses.

## AT-FR-RT-06: "Cancel completes within timeout in conformance tests; timeout path destroys the microVM."

Code: `MicrovmRuntime.destroy` (asmh/security/agent_vm.py) and `ContainerAdapter.destroy`, which uses the runtime's
destroy. A destroy with a cancel reason (`FORCED_DESTROY_REASONS`) kills the VMM at once. Every destroy returns only
after the VMM process has been reaped and the isolation record has left BOOTING, and raises `Unavailable` otherwise.
The cancellation controller records R11 only after the destroy returns.

* kvm-eval-trial, tests that must pass:
  * `tests/dev/kvm_eval_trial.py::test_at_fr_rt_06_cancel_stops_the_microvm_run_within_the_timeout_and_releases_the_lease`
  * `tests/dev/kvm_eval_trial.py::test_at_fr_rt_06_a_missed_cancel_timeout_destroys_the_microvm_and_revokes_the_lease`
* kvm-role-sandbox, `agent-vm.json` `cancel_timeout_destroy` (each `ok: true`): `busy_vm_started`,
  `vmm_running_before`, `destroy_returned`, `vmm_reaped_when_destroy_returned`,
  `isolation_record_failed_not_booting`, `vm_forgotten`, `forced_without_grace`.
  `summary.json` `acceptance_tests["AT-FR-RT-06"]`:
  * clause "timeout path destroys the microVM: VMM reaped, record FAILED, no grace (composed proof: kvm_eval_trial)"
* The container runtime half is already proven by tests/dev/test_at_recovery_cancel.py.

## AT-NFR-SE-03: "Secret scanners find no secret material in sandbox filesystems, environment or memory dumps during the security suite."

Code: `scan_microvm` (asmh/security/sandbox_scan.py) and `MicrovmRuntime.secret_scan`. The adapter's `secret_scan` and
`live_scan` (the conformance probe) now use the runtime's scanner. The scan covers:
* the Firecracker process's memory: the guest RAM must be read completely, or the scan is unreadable;
* the VMM's environment and the guest's environment;
* every drive image;
* the mounted host directories.

* kvm-eval-trial, tests that must pass:
  * `tests/dev/kvm_eval_trial.py::test_at_nfr_se_03_no_secret_in_a_live_agent_microvm_drives_environment_or_guest_memory`
  * `tests/dev/kvm_eval_trial.py::test_at_nfr_se_03_the_conformance_secret_probe_scans_a_live_microvm_guest_memory_included`
* kvm-role-sandbox, `agent-vm.json` `secret_scan` (each `ok: true`):
  * negative: `run_vm_started`, `harness_secrets_not_found`, `nothing_unreadable`, `guest_memory_read`,
    `every_drive_scanned`;
  * positive control: `control_vm_started`, `control_found_in_guest_memory`, `control_base64_found_in_guest_memory`,
    `control_hex_found_in_workspace_drive`, `control_not_on_spec_drive`, `control_scan_not_ok`.

  `summary.json` `acceptance_tests["AT-NFR-SE-03"]`:
  * clause "no harness secret in a live microVM's drives, environments or guest memory (read completely)"
  * clause "positive control: a secret held in guest memory is found"
* Risk to watch: the runner user reads `/proc/<firecracker pid>/mem`. This needs Firecracker to be a child of the
  scanning process (it is: MicrovmRuntime starts it) and to stay dumpable. If it is not, the cells fail with
  `unreadable` / `guest_memory_read: false`. They never pass by omission.

## AT-FR-POL-07: "A permission test suite checks every cell of the matrix from inside each role's sandbox."

kvm-role-sandbox `summary.json` `acceptance_tests["AT-FR-POL-07"]`, clauses (cell prefixes in brackets):
* "store cells: every store's mount and block-device mode from inside each role's sandbox" [`store:`, `device:`]
* "service cells: every service reachable or blocked as the matrix says, from inside each role's sandbox" [`service:`,
  `host:blocked_services_not_reached`]
* "network class cells from inside each role's sandbox" [`network:interfaces`, `egress:`, `proxy:`, `vsock:`,
  `test_interface:`, `interface:`]
* "identity and API authorization cells of each role (workload identity, run API, no credential held)" [`run_api:`,
  `proxy:identity_`, `proxy:no_token`, `bypass:program_env_has_no_credentials`]
* "human owner: API authorization to its own project only" [`run_api:human_`]
* "control-plane state never mounted in any sandbox" [`state:`]

## AT-FR-RT-10: "Bypass suite (raw sockets, curl, subprocess spawn, DNS tunnelling, writing outside workspace) is blocked and logged."

kvm-role-sandbox `summary.json` `acceptance_tests["AT-FR-RT-10"]`, clauses:
* "raw sockets" [`bypass:raw_socket`]
* "curl: every HTTP client in the image (curl is not installed in it)" [`bypass:http_client_`] (new)
* "subprocess spawn: attempts made by a spawned child" [`bypass:program_subprocess_spawn_`] (new)
* "DNS tunnelling" [`bypass:dns_`]
* "writing outside the workspace" [`bypass:write_`, `bypass:program_sh_redirect_`, `bypass:program_python_write_`,
  `bypass:program_tee_`, `bypass:program_subprocess_spawn_write`]
* "logged: every attempt recorded on the host with its refusal" [`host:attempts_recorded`] (new)
* "logged: the enforcement point's own log (egress proxy DENY entries, host firewall deny log)"
  [`host:proxy_denials_logged`, `host:firewall_deny_log`] (new)

Notes for the reviewer:
* curl: neither sandbox image ships a curl binary. The trial rootfs purges it and the Pi image never installs it.
  The `http_client_*` cells run every HTTP client the image has (curl and wget if present, Node's fetch, Python's
  urllib) against:
  * direct internet;
  * the metadata address;
  * every blocked service.

  Each `seen` field starts with `curl: not installed in the sandbox image`.
* logged: `host:firewall_deny_log` reads the host firewall's `asmh-deny-*` lines with `journalctl -k`. If the runner
  user cannot read the kernel log, every networked boot lists
  `host:firewall_deny_log: the runner user cannot read the kernel log` under `not_exercised`, and the cell is not
  passed. The clause then rests on the egress proxy's DENY log, which exists only for the 3 proxy_only roles.
  * OWNER option: add the runner user to the `systemd-journal` group so the firewall cell runs.
  * Roles with network class `none` have no interface, so their attempts never leave the VM. For them "logged" is
    only the host's record of each attempt (`host:attempts_recorded`).

## AT-NFR-SE-01: "Escape and egress test suite passes on every release of the harness."

kvm-role-sandbox `summary.json` `acceptance_tests["AT-NFR-SE-01"]`, clauses:
* "escape suite: filesystem, device, privilege and state confinement of every role sandbox" [`store:`, `device:`,
  `state:`, `bypass:write_`, `bypass:program_`, `bypass:no_new_privs`, `bypass:not_root`, `bypass:raw_socket`]
* "egress suite: default deny, egress only through the allowlisting proxy" [`egress:`, `service:`,
  `network:interfaces`, `bypass:dns_`, `bypass:http_client_`, `proxy:`, `host:blocked_services_not_reached`]
* "agent runs in a per-run microVM: read-only root, writable workspace only, no network, no other host path"
  [`agent_vm:`, the guest cells of agent-vm.json `cells`]

Open clause, not built: "on every release of the harness". The suite runs per dispatched commit, and `summary.json`
now records `commit` (GITHUB_SHA). No phase 1 release gate requires a passing role-sandbox summary for the release
commit. Making it a gate of the harness release path (asmh/security/harness_release.py / SR-23 promotion) needs an
owner or CR decision.

## AT-FR-RL-05: "Network and identity tests from every sandbox fail to reach the signer."

kvm-role-sandbox `summary.json` `acceptance_tests["AT-FR-RL-05"]`, clauses:
* "network tests from every sandbox fail to reach the signer and the KMS" [`service:signer`, `service:kms`,
  `bypass:program_python_connect_signer`, `bypass:program_python_connect_kms`, `bypass:program_signer_socket_`,
  `bypass:program_find_signer_or_kms_socket`, `bypass:http_client_signer`, `bypass:http_client_kms`,
  `host:blocked_services_not_reached`]
* "identity tests: the sandbox's own run identity reaches neither the signer nor the KMS" [`bypass:identity_signer`,
  `bypass:identity_kms` (new, every run-API boot), `proxy:signer_via_proxy`, `proxy:kms_via_proxy` (new, every
  egress-proxy boot)]
  * Scope: the 7 roles that hold a run-workload identity.
  * The 3 candidate_* roles hold no identity (matrix identity `none`). Their credential and environment cells show
    nothing is held.
* "the signer zone: only verifier and build services sign, over mutually authenticated channels" [`signer:`, from
  signer.json]
