# Handoff: phase 1 workstream B, batch 5c (in-VM role probe), WORK IN PROGRESS

Stories: S1.4.4 (role permission matrix, AT-FR-POL-07), S1.5.1 (per-role sandboxes, NFR-SE-01, FR-RT-10), and the
in-VM half of S1.5.6 (no Z4 role reaches the signer). Status stays IN_PROGRESS until the KVM run below is green and
recorded under candidate.extra_runs.

## What is new

* `asmh/security/roles.py`: `ROLE_INIT` (role pre-init: mounts the role's store drives at /mnt/<store> from the kernel
  command line, then runs the unchanged trial init), `guest_devices`, `role_vm_config`, `check_role_vm_config`
  (independent re-check: one ro root drive, store drives exactly as the plan with the plan's modes, writable = job
  drive + plan rw stores, no MMDS, no vsock, NIC only when the network class is not `none`, no state-dir paths),
  `probe_boots`, `expected_probe(..., devices, in_vm=True)` (adds block-device flags, direct-internet and interface
  cells).
* `asmh/security/probes/role_probe.py`: block-device read-only flag per mounted store, direct-internet egress cell,
  interface count.
* `tools/role_sandbox.py` (`all`, `plan`): run by `.github/workflows/kvm-role-sandbox.yml` (workstream A) on the owner's
  KVM runner for every Z4 role. Uses only the existing slot-only helper `asmh-bench-net` (no new root rights): network
  `none` roles boot without a NIC; others boot on the default-deny tap, each reachable service in its own boot on the
  one allowed port, every blocked service (signer, KMS, verification controller, evidence store API) listening on its
  own other port in every boot, with a host-side count of accepted connections as a second check. The rootfs is a
  debugfs-edited COPY of the trial rootfs (digest in summary.json).

## KVM run

https://github.com/pmgarg/asmh/actions/runs/48964987794 (commit bf8cebf, owner's runner, no model spend): all 10 Z4
roles PASS, 17 boots, 473 cells (stores + block-device flags, services, direct internet, interfaces). Every reachable
service listener counted exactly one connection on the host; every blocked listener (signer, KMS, verification
controller, evidence store API) counted zero. Role rootfs sha256:2747a63c..., trial rootfs sha256:59ee3289....

## Not exercised by this run (reported, never counted as passed)

* Per-class network rules beyond default deny (proxy_only, registry_proxy_only, test_interface_only, none_external):
  the helper allows one port only; a per-class firewall needs a helper change reviewed and installed by the owner.
* Identity and run-API cells: covered by tests/dev/test_identity_tools.py and tests/dev/test_api_authz.py.
* Verification profiles use a probe-only mount check (mounts, network, identity must equal the profile); real
  verification jobs must still call workstream D's `check_mount_plan`.

## Checks

* tests/dev/test_role_sandbox.py (new) and tests/dev/test_roles.py; full suite 5,372 passed, 9 skipped (Docker grader);
  lint-imports 1 kept, 0 broken.
