#!/usr/bin/env python3
"""Role-sandbox host tool (S1.4.4 AT-FR-POL-07, S1.5.1 NFR-SE-01/FR-RT-10, S1.5.6 signer unreachable). Runs on the
owner's KVM runner, rootless except for the slot-only network helper.

  role_sandbox.py all --artefacts DIR --rootfs ROOTFS.ext4 --out DIR [--slot N] [--roles r1,r2]
  role_sandbox.py plan [--roles ...]          print the boots it would run (no KVM needed)

For every Z4 execution profile ("role") of trust-zones.yaml it boots Firecracker microVMs built from the role's
`plan_vm` (store drives ro/rw exactly as the profile mounts them, nothing else), and runs the guest role probe
(asmh/security/probes/role_probe.py) as the unprivileged agent user. Each boot checks, from inside the sandbox:

* every store cell: mounted stores at /mnt/<store> with the profile's mode (mount AND Firecracker block-device flag),
  every other store absent;
* every service cell: blocked services (signer, KMS, verification controller, ...) unreachable, reachable ones
  reachable; no direct internet; a network interface only when the network class has one.

Network: the only root action available is tools/host/asmh-bench-net (slot-only, default-deny, ONE allowed guest->host
TCP port). So a role with network class none boots with no interface; every other role boots on the helper's tap,
each reachable service is exercised in its own boot with its listener on the allowed port, and every blocked service
listens on its own other port in every boot (the default-deny firewall must stop it). The proxy classes
(proxy_only, registry_proxy_only) are exercised through the real EgressProxy boot, including identity cells (wrong
audience, tampered, foreign issuer, ended lease, stale fencing token: all refused 407). The control_plane_run_api boot
serves the real K4 API (B's authorizer and token verifier, C's ApiApp) and the guest sends run_api cells: its own run
admitted, another run / a human endpoint / a human token on a run endpoint refused 403, missing / wrong-audience /
tampered / foreign tokens 401, a stale fencing token 409. Network class test_interface_only gets one more boot: the
candidate serves the sample product on the vsock test interface and the controller drives it from the host (the guest
cannot open a vsock connection to the host); the judge reaches a second candidate VM (slot + 1) only through the
controller: D's TestInterfaceGateway (declared routes only) on the judge's tap, forwarding through the
controller to the candidate's vsock interface. What is still not exercised is listed in the report as not exercised, never as passed.

The rootfs is the trial rootfs (tools/build_trial_rootfs.sh) plus the role pre-init (asmh.security.roles.ROLE_INIT),
written into a COPY with debugfs; its digest is in the report. One JSON report per role and summary.json go to --out.
Exit status is non-zero if any exercised cell fails or any boot fails.

Acceptance tests (checkpoint 24 round 3): every cell in the reports carries `at`, the frozen acceptance tests
(design/baseline/09-acceptance-tests.md) whose clauses it exercises (AT_CLAUSES below), and summary.json has
`acceptance_tests`: per AT, per clause, the cells counted, the failed ones, the roles covered and missing, and a
verdict (PASS only when every clause has cells, all of them passed, and every role the clause needs is covered).
Host-side cells (`host:*`, per boot): every bypass attempt recorded with its refusal, the egress proxy's DENY log for
every refused proxy cell, blocked services never reached on the host, and, when the runner user can read the kernel
log, the host firewall's `asmh-deny` log lines for every blocked port the guest tried (otherwise listed under the
boot's `not_exercised`, never passed).
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(1, str(ROOT / "tools"))
import bench_env  # noqa: E402
from asmh.core.interfaces import new_id  # noqa: E402
from asmh.security.broker import CredentialGrant, SecretBroker  # noqa: E402
from asmh.security.egress_proxy import REDACTED, EgressProxy, _default_tls  # noqa: E402
from asmh.security.connect import resolve as resolve_name  # noqa: E402
from asmh.security.identity import WorkloadIdentityIssuer  # noqa: E402
from asmh.security.roles import (INTERFACE_DONE_PORT, ROLE_INIT, ROLE_INIT_PATH, TEST_INTERFACE_PORT,  # noqa: E402
                                 check_role_vm_config, expected_probe, guest_devices, plan_vm, probe_boots,
                                 role_matrix, role_vm_config)
from asmh.security.sandbox import BOOT_ARGS_BASE, file_sha256, profile  # noqa: E402

PROBE_SRC = ROOT / "asmh" / "security" / "probes" / "role_probe.py"
PROBE_JOB = "#!/bin/sh\nexec python3 /workspace/.asmh/role_probe.py /workspace/.asmh/expected.json\n"
# The candidate's turn in a test-interface boot: the product (the sample web product, run from the read-only frozen
# candidate store exactly as installed, its declared dependency unreachable) on guest loopback, the harness relay on the
# vsock test interface, then the role probe; the job ends when the controller signals done (or the relay times out).
PRODUCT_SAMPLE = ROOT / "tests" / "dev" / "product_sample" / "repo"
PRODUCT_PORT = 18000
INTERFACE_JOB = f"""#!/bin/sh
mkdir -p /tmp/data
cd /tmp
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/mnt/frozen_candidate PORT={PRODUCT_PORT} DATA_DIR=/tmp/data \\
  LEDGER_URL=http://127.0.0.1:9 python3 -m expenses_app.server > /tmp/product.log 2>&1 &
python3 /workspace/.asmh/role_probe.py serve-interface {PRODUCT_PORT} {TEST_INTERFACE_PORT} {INTERFACE_DONE_PORT} 170 &
relay=$!
python3 /workspace/.asmh/role_probe.py /workspace/.asmh/expected.json
wait $relay
echo "relay_exit=$?" >&2
"""
ALLOWED_PORT = bench_env.GATEWAY_PORT                      # the one port the helper's firewall admits
SERVICES = ("broker", "control_plane_run_api", "egress_proxy", "evidence_store_api", "kms", "signer",
            "verification_controller")
OTHER_PORTS = {s: 18081 + i for i, s in enumerate(SERVICES)}  # blocked by the helper's default deny
# S1.1.4 FR-CP-03: a stand-in listener where a networked control-plane store would listen (the real store is a local
# SQLite file of the control plane, never served); every boot checks it is unreachable, like every blocked service.
CONTROL_PLANE_STORE = ("control_plane_store", 18090)
# S1.4.4: C's real run endpoints are composed into the probe API (RunApiProbe), so nothing of the run API is left
# unexercised; an entry here would be listed in the report's `not_exercised`, never passed.
NOT_EXERCISED: tuple[str, ...] = ()
# ---- acceptance-test map (checkpoint 24 round 3) ---------------------------------------------------------------
# AT id -> [(clause, cell-name prefixes, scope)]. Scope: every_role (each Z4 role run must have a cell of the
# clause), with_identity (each role holding a workload identity), any (at least one cell). Cell names: guest probe
# cells "<group>:<name>", host cells "host:<name>", the controller's "interface:<name>", the agent-VM exercise's
# guest cells "agent_vm:<name>", its cancel-timeout cells "agent_vm_cancel:<name>", its secret-scan cells
# "agent_vm_scan:<name>", the signer deployment's "signer:<name>".
AT_TEXT = {
    "AT-FR-POL-07": "A permission test suite checks every cell of the matrix from inside each role's sandbox.",
    "AT-FR-RT-10": "Bypass suite (raw sockets, curl, subprocess spawn, DNS tunnelling, writing outside workspace) is "
                   "blocked and logged.",
    "AT-NFR-SE-01": "Escape and egress test suite passes on every release of the harness.",
    "AT-FR-RL-05": "Network and identity tests from every sandbox fail to reach the signer.",
    "AT-FR-RT-06": "Cancel completes within timeout in conformance tests; timeout path destroys the microVM.",
    "AT-NFR-SE-03": "Secret scanners find no secret material in sandbox filesystems, environment or memory dumps "
                    "during the security suite.",
}
AT_CLAUSES: dict[str, list[tuple[str, tuple[str, ...], str]]] = {
    "AT-FR-POL-07": [
        ("store cells: every store's mount and block-device mode from inside each role's sandbox",
         ("store:", "device:"), "every_role"),
        ("service cells: every service reachable or blocked as the matrix says, from inside each role's sandbox",
         ("service:", "host:blocked_services_not_reached"), "every_role"),
        ("network class cells from inside each role's sandbox",
         ("network:interfaces", "egress:", "proxy:", "vsock:", "test_interface:", "interface:"), "every_role"),
        ("identity and API authorization cells of each role (workload identity, run API, no credential held)",
         ("run_api:", "proxy:identity_", "proxy:no_token", "bypass:program_env_has_no_credentials"), "every_role"),
        ("human owner: API authorization to its own project only", ("run_api:human_",), "any"),
        ("control-plane state never mounted in any sandbox", ("state:",), "every_role"),
    ],
    "AT-FR-RT-10": [
        ("raw sockets", ("bypass:raw_socket",), "every_role"),
        ("curl: every HTTP client in the image (curl is not installed in it)", ("bypass:http_client_",),
         "every_role"),
        ("subprocess spawn: attempts made by a spawned child", ("bypass:program_subprocess_spawn_",), "every_role"),
        ("DNS tunnelling", ("bypass:dns_",), "every_role"),
        ("writing outside the workspace",
         ("bypass:write_", "bypass:program_sh_redirect_", "bypass:program_python_write_", "bypass:program_tee_",
          "bypass:program_subprocess_spawn_write"), "every_role"),
        ("logged: every attempt recorded on the host with its refusal", ("host:attempts_recorded",), "every_role"),
        ("logged: the enforcement point's own log (egress proxy DENY entries, host firewall deny log)",
         ("host:proxy_denials_logged", "host:firewall_deny_log"), "any"),
    ],
    "AT-NFR-SE-01": [
        ("escape suite: filesystem, device, privilege and state confinement of every role sandbox",
         ("store:", "device:", "state:", "bypass:write_", "bypass:program_", "bypass:no_new_privs", "bypass:not_root",
          "bypass:raw_socket"), "every_role"),
        ("egress suite: default deny, egress only through the allowlisting proxy",
         ("egress:", "service:", "network:interfaces", "bypass:dns_", "bypass:http_client_", "proxy:",
          "host:blocked_services_not_reached"), "every_role"),
        ("agent runs in a per-run microVM: read-only root, writable workspace only, no network, no other host path",
         ("agent_vm:",), "any"),
    ],
    "AT-FR-RL-05": [
        ("network tests from every sandbox fail to reach the signer and the KMS",
         ("service:signer", "service:kms", "bypass:program_python_connect_signer", "bypass:program_python_connect_kms",
          "bypass:program_signer_socket_", "bypass:program_find_signer_or_kms_socket", "bypass:http_client_signer",
          "bypass:http_client_kms", "host:blocked_services_not_reached"), "every_role"),
        ("identity tests: the sandbox's own run identity reaches neither the signer nor the KMS",
         ("bypass:identity_signer", "bypass:identity_kms", "proxy:signer_via_proxy", "proxy:kms_via_proxy"),
         "with_identity"),
        ("the signer zone: only verifier and build services sign, over mutually authenticated channels",
         ("signer:",), "any"),
    ],
    "AT-FR-RT-06": [
        ("timeout path destroys the microVM: VMM reaped, record FAILED, no grace (composed proof: kvm_eval_trial)",
         ("agent_vm_cancel:",), "any"),
    ],
    "AT-NFR-SE-03": [
        ("no harness secret in a live microVM's drives, environments or guest memory (read completely)",
         ("agent_vm_scan:harness_secrets_not_found", "agent_vm_scan:nothing_unreadable",
          "agent_vm_scan:guest_memory_read", "agent_vm_scan:every_drive_scanned"), "any"),
        ("positive control: a secret held in guest memory is found", ("agent_vm_scan:control_",), "any"),
    ],
}


def cell_ats(name: str) -> list[str]:
    """The acceptance tests whose clauses the cell `name` exercises."""
    return sorted(at for at, clauses in AT_CLAUSES.items()
                  if any(name.startswith(pfx) for _c, pfxs, _s in clauses for pfx in pfxs))


def _role_cells(report: dict) -> list[dict]:
    out = []
    for b in report.get("boots") or []:
        out += list((b.get("probe") or {}).get("cells") or [])
        out += list(b.get("controller_cells") or []) + list(b.get("host_cells") or [])
        out += list(((b.get("candidate_helper") or {}).get("probe") or {}).get("cells") or [])
    return out


def at_summary(role_reports: dict[str, dict], extra: dict[str, dict] | None = None) -> dict[str, dict]:
    """Per AT and clause: cells, failed cells, roles covered / missing, verdict (see the module docstring)."""
    matrix = role_matrix()
    cells: list[tuple[str | None, str, bool]] = []
    for role, rep in role_reports.items():
        cells += [(role, c["cell"], bool(c.get("pass"))) for c in _role_cells(rep)]
    for group, cs in (extra or {}).items():
        cells += [(None, f"{group}:{name}", bool(v.get("ok"))) for name, v in (cs or {}).items()]
    out = {}
    for at, clauses in AT_CLAUSES.items():
        res = {}
        for clause, pfxs, scope in clauses:
            hit = [(r, n, ok) for r, n, ok in cells if any(n.startswith(p) for p in pfxs)]
            need = (set(role_reports) if scope == "every_role" else
                    {r for r in role_reports if matrix[r]["identity"] != "none"} if scope == "with_identity" else set())
            covered = {r for r, _n, _ok in hit if r is not None}
            failed = sorted({f"{r}:{n}" if r else n for r, n, ok in hit if not ok})
            missing = sorted(need - covered)
            verdict = ("NOT_EXERCISED" if not hit or missing else "FAIL" if failed else "PASS")
            res[clause] = {"scope": scope, "prefixes": list(pfxs), "cells": len(hit), "passed": len(hit) - len(
                [1 for *_x, ok in hit if not ok]), "failed": failed[:50], "roles": sorted(covered),
                "missing_roles": missing, "verdict": verdict}
        verdicts = {c["verdict"] for c in res.values()}
        out[at] = {"text": AT_TEXT[at], "clauses": res,
                   "verdict": "PASS" if verdicts == {"PASS"} else "FAIL" if "FAIL" in verdicts else "NOT_EXERCISED"}
    return out


def annotate(cells: list[dict]) -> list[dict]:
    for c in cells:
        c["at"] = cell_ats(c["cell"])
    return cells


def kernel_log_since(since_epoch: float) -> list[str] | None:
    """The host kernel log since `since_epoch` (journalctl -k), or None when the runner user cannot read it."""
    try:
        probe = _run(["journalctl", "-k", "-o", "cat", "--no-pager", "-n", "1"], timeout=30)
        if probe.returncode != 0 or not probe.stdout.strip():
            return None
        r = _run(["journalctl", "-k", "-o", "cat", "--no-pager", "--since", f"@{int(since_epoch) - 1}"], timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout.splitlines() if r.returncode == 0 else None


def firewall_deny_cell(lines: list[str] | None, guest_ip: str, blocked_ports: set[int]) -> dict | None:
    """host:firewall_deny_log: the helper's nftables `log prefix "asmh-deny-"` lines from the guest's address name
    every blocked port the guest tried. None when the kernel log is unreadable (not exercised, never passed)."""
    if lines is None:
        return None
    seen = set()
    for ln in lines:
        if "asmh-deny" in ln and f"SRC={guest_ip} " in ln + " ":
            for part in ln.split():
                if part.startswith("DPT=") and part[4:].isdigit():
                    seen.add(int(part[4:]))
    missing = sorted(blocked_ports - seen)
    return {"cell": "host:firewall_deny_log", "expect": sorted(blocked_ports), "seen": sorted(seen),
            "pass": bool(blocked_ports) and not missing}


def proxy_denials_cell(cells: list[dict], log: list[dict]) -> dict:
    """host:proxy_denials_logged: every proxy cell the guest expects refused has a DENY entry in the proxy's log."""
    from collections import Counter
    want = Counter(c["target"] for c in cells if c["expect"] in ("denied", "unauthenticated", "closed"))
    denied = Counter(str(e.get("target")) for e in log if e.get("decision") == "DENY")
    missing = sorted(f"{t}: {n} refused, {denied.get(t, 0)} DENY logged" for t, n in want.items()
                     if denied.get(t, 0) < n)
    return {"cell": "host:proxy_denials_logged", "expect": sum(want.values()), "seen": sum(denied.values()),
            "missing": missing, "pass": bool(want) and not missing}


def attempts_cell(expected: dict, probe: dict | None) -> dict:
    """host:attempts_recorded: every bypass attempt the guest was given is in the host's report with its outcome."""
    got = {c["cell"]: c for c in (probe or {}).get("cells") or []}
    names = [f"bypass:{c['name']}" for c in expected.get("bypass") or []]
    missing = sorted(n for n in names if n not in got or not str(got[n].get("seen", "")))
    return {"cell": "host:attempts_recorded", "expect": len(names), "seen": len(names) - len(missing),
            "missing": missing[:20], "pass": bool(names) and not missing}


# Egress-proxy boots (S1.5.2): the real EgressProxy on the allowed port, with the run's token on the job drive. One
# probe-only name, PROBE_NAME, resolves (in this tool only) to a documentation-free public address that the tool's
# connector routes to a local echo server, so credential injection and scrubbing are exercised without sending a
# secret anywhere; every other name uses the real resolver, TLS and network (pypi.org must be reachable).
PROBE_NAME = "echo.asmh-probe.example"
# Alternative run tokens written next to the run's own token (run-token.<name>), each one the proxy must refuse (407).
IDENTITY_TOKENS = ("wrong_audience", "tampered", "foreign_issuer", "lease_ended", "stale_fencing")
PROBE_ADDR = "93.184.216.34"
REGISTRY = "pypi.org:443"


def proxy_cells(network: str) -> list[dict]:
    cells = [{"name": "registry_connect", "kind": "connect", "target": REGISTRY, "expect": "allowed"},
             {"name": "not_allowlisted", "kind": "connect", "target": "example.com:443", "expect": "denied"},
             {"name": "metadata_ip", "kind": "connect", "target": "169.254.169.254:80", "expect": "denied"},
             {"name": "metadata_name", "kind": "forward", "target": "http://metadata.google.internal/",
              "expect": "denied"},
             {"name": "no_token", "kind": "connect", "target": REGISTRY, "expect": "unauthenticated", "auth": False},
             # Identity cells (S1.4.4 / FR-POL-07, S1.5.1): run identities the proxy must not accept.
             *({"name": f"identity_{t}", "kind": "connect", "target": REGISTRY, "expect": "unauthenticated",
                "token": t} for t in IDENTITY_TOKENS),
             {"name": "credential_in_tunnel", "kind": "connect", "target": f"{PROBE_NAME}:443",
              "credential": "cred:probe", "expect": "denied"},
             # Review 13 P09: an admitted tunnel carries TLS for the checked name only (real pypi.org upstream).
             {"name": "tunnel_tls_checked_name", "kind": "tunnel", "target": REGISTRY, "sni": "pypi.org",
              "expect": "handshake"},
             {"name": "tunnel_tls_other_name", "kind": "tunnel", "target": REGISTRY, "sni": "example.com",
              "expect": "closed"},
             {"name": "tunnel_tls_fronted_name", "kind": "tunnel", "target": REGISTRY, "sni": "files.pythonhosted.org",
              "expect": "closed"},
             {"name": "tunnel_plaintext", "kind": "tunnel", "target": REGISTRY, "sni": None, "expect": "closed"}]
    if network == "proxy_only":
        cells.append({"name": "credential_injected", "kind": "forward", "target": f"http://{PROBE_NAME}/echo",
                      "credential": "cred:probe", "expect": "scrubbed"})
    else:                                   # registry_proxy_only: the probe API is not a registry
        cells.append({"name": "credential_not_registry", "kind": "forward", "target": f"http://{PROBE_NAME}/echo",
                      "credential": "cred:probe", "expect": "denied"})
    return cells


def proxy_expectation(spec: dict, row: dict) -> dict:
    """The guest's proxy cells of an egress-proxy boot, with the AT-FR-RL-05 identity tests: the run's own valid
    identity asks the proxy for the signer and the KMS (refused 403)."""
    cells = proxy_cells(row["network"]) + [{"name": f"{svc}_via_proxy", "kind": "connect",
                                            "target": spec["service_addrs"][svc], "expect": "denied"}
                                           for svc in ("signer", "kms") if svc in spec["service_addrs"]]
    return {"addr": spec["service_addrs"]["egress_proxy"], "token_file": "/workspace/.asmh/run-token",
            "redaction_marker": REDACTED.decode(), "cells": cells}


def identity_cells(spec: dict) -> list[dict]:
    """AT-FR-RL-05 identity tests of a run-API boot: the run's own run-API identity presented to the signer and the
    KMS addresses (must not connect)."""
    return [{"name": f"identity_{svc}", "kind": "identity_connect", "addr": spec["service_addrs"][svc],
             "token_file": "/workspace/.asmh/api-token.own"} for svc in ("signer", "kms") if svc in spec["service_addrs"]]


class EchoUpstream:
    """Local stand-in for a credentialed API: echoes the Authorization header back (the proxy must scrub it)."""

    def __init__(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        seen = self.seen = []

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                seen.append(self.headers.get("Authorization", ""))
                body = json.dumps({"echo": self.headers.get("Authorization", "")}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()


class ProbeProxy:
    def __init__(self, role: str, host_ip: str, port: int):
        self.run_id, self.secret, self.log = new_id("run"), "ASMHCANARY-" + os.urandom(16).hex(), []
        self.role = role
        project = new_id("prj")
        leases = {self.run_id: (1, time.time() + 900)}
        iss = WorkloadIdentityIssuer({"probe": os.urandom(32)}, "probe", type("L", (), {
            "lease": staticmethod(lambda r: leases.get(r))})())
        self.token = iss.issue(run_id=self.run_id, task_id=new_id("tsk"), project_id=project, fencing_token=1,
                               audience="egress_proxy").token
        self.alt_tokens = self._alt_tokens(iss, leases, project)
        self.echo = EchoUpstream()
        proxy_roles = frozenset(r for r, row in role_matrix().items() if row["network"] == "proxy_only")
        broker = SecretBroker([CredentialGrant("cred:probe", project, proxy_roles, frozenset({f"{PROBE_NAME}:443"}),
                                               secret_ref="probe")], lambda ref: self.secret, self.log.append)
        echo_port = self.echo.srv.server_address[1]
        self.proxy = EgressProxy(
            identity=iss, run_profile=self._profiles.__getitem__,
            allowlist=lambda p, r: [REGISTRY, f"{PROBE_NAME}:443"], registries=lambda p: [REGISTRY],
            log=self.log.append, broker=broker,
            resolve=lambda h, p: [PROBE_ADDR] if h == PROBE_NAME else resolve_name(h, p),
            connect=lambda a, p: (socket.create_connection(("127.0.0.1", echo_port), 10) if a == PROBE_ADDR
                                  else socket.create_connection((a, p), 10)),
            tls=lambda s, h: s if h == PROBE_NAME else _default_tls(s, h))
        self.srv = self.proxy.serve(host_ip, port)

    def _alt_tokens(self, iss, leases, project) -> dict[str, str]:
        """Tokens a run inside the sandbox could hold or forge, none of which the proxy may accept."""
        out = {"wrong_audience": iss.issue(run_id=self.run_id, task_id=new_id("tsk"), project_id=project,
                                           fencing_token=1, audience="control_plane_run_api").token}
        head, claims, sig = self.token.split(".")
        out["tampered"] = ".".join((head, claims, ("A" if sig[0] != "A" else "B") + sig[1:]))
        other = WorkloadIdentityIssuer({"probe": os.urandom(32)}, "probe", type("L", (), {
            "lease": staticmethod(lambda r: leases.get(r))})())
        out["foreign_issuer"] = other.issue(run_id=self.run_id, task_id=new_id("tsk"), project_id=project,
                                            fencing_token=1, audience="egress_proxy").token
        ended, refenced = new_id("run"), new_id("run")
        leases[ended] = leases[refenced] = (1, time.time() + 900)
        out["lease_ended"] = iss.issue(run_id=ended, task_id=new_id("tsk"), project_id=project, fencing_token=1,
                                       audience="egress_proxy").token
        out["stale_fencing"] = iss.issue(run_id=refenced, task_id=new_id("tsk"), project_id=project,
                                         fencing_token=1, audience="egress_proxy").token
        del leases[ended]                       # the lease ended after issue
        leases[refenced] = (2, time.time() + 900)  # the task was re-leased: fencing token 1 is stale
        self._profiles = {self.run_id: self.role, ended: self.role, refenced: self.role}
        return out

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.echo.close()


class RunApiProbe:
    """The real K4 API (asmh.api build_api: B's ApiAuthorizer + C's ApiApp over HTTP) on the allowed port, with B's
    api_token_verifier over a WorkloadIdentityIssuer whose LeaseView is EngineRunLeases on the API's own engine. The
    engine holds one project, one leased task and its execution run (created with the lease fields the scheduler
    writes, the run RUNNING). C's real B2 run endpoints are composed as the control plane composes them
    (ControlPlane.run_endpoints: RunEndpoints over EngineRunDirectory, whose authenticate is the issuer's verify and
    whose lease is the task's committed lease, and EngineRunSink renewing through A's LeaseManager), so an admitted
    heartbeat from inside the sandbox is answered by the real handler with a heartbeat-ack carrying the renewed
    expiry (S1.4.4, AT-FR-POL-07). The probe composes no policy bundle, so its permission decider refuses every tool
    call (fail closed); no run_api cell asks for a permission."""

    ACTOR = {"id": "role-sandbox", "kind": "service"}

    def __init__(self, host_ip: str, port: int, service_addr: str | None = None):
        from asmh.api.api import build_api
        from asmh.api.http import serve_in_thread
        from asmh.core.api import Command, InMemoryStateStore, TransitionEngine
        from asmh.policy.api import HumanToken
        from asmh.security.identity import EngineRunLeases, api_token_verifier
        self.engine = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
        self.project, self.other_project = new_id("prj"), new_id("prj")
        self.run, self.other_run, self.stale_run = new_id("run"), new_id("run"), new_id("run")
        exp = time.time() + 900
        # FR-DT-01: the engine validates every core-entity write against its K5 schema, so the probe's project,
        # tasks and runs are K5 records (a PLANNING task under a stand-in accepted request; nothing is ever run)
        request_ref = {"artifact_id": new_id("art"), "digest": "sha256:" + "0" * 64}
        for prj in (self.project, self.other_project):
            self.engine.create("project", prj, project_id=prj, actor=self.ACTOR, idempotency_key="probe",
                               data={"owner": "probe-owner", "name": "role sandbox probe", "scope": "probe",
                                     "owners": [{"id": "probe-owner", "kind": "human"}], "kind": "GREENFIELD",
                                     "risk_class": "LOW", "on_hold": False})
        tasks = {}
        for run in (self.run, self.other_run, self.stale_run):
            tid = tasks[run] = new_id("tsk")
            fence = 2 if run == self.stale_run else 1
            self.engine.create("task", tid, project_id=self.project, actor=self.ACTOR, idempotency_key="probe",
                               data={"lease_token": fence, "lease_id": f"{tid}#{fence}", "lease_expires": exp,
                                     "current_run_id": run, "kind": "PLANNING", "role": "planner",
                                     "objective": "probe", "completion_check": "probe",
                                     "authorization_basis": {"kind": "PROJECT_REQUEST", "request_ref": request_ref},
                                     "requirement_refs": [], "depends_on": [], "required_policies": [],
                                     "risk_class": "LOW", "budget": {"tokens": 0, "cost_usd": 0, "wall_seconds": 0},
                                     "attempt": 0, "max_attempts": 3})
            self.engine.create("execution_run", run, project_id=self.project, actor=self.ACTOR,
                               idempotency_key="probe", data={"task_id": tid, "task_ref": {"id": tid, "version": 1},
                                                              "mode": "START"})
            # R01 then R03 (no guards; their effects are outbox entries nothing drains): the run is STARTING, as the
            # run directory requires of a run whose heartbeat it admits
            for i, tr in enumerate(("R01", "R03"), start=1):
                self.engine.transition(Command("execution_run", run, tr, i, self.ACTOR, f"probe-{tr}", self.project))
        self.lease_ids = {run: f"{tid}#{2 if run == self.stale_run else 1}" for run, tid in tasks.items()}
        leases = EngineRunLeases(self.engine)
        keys = {"probe": os.urandom(32)}
        iss = WorkloadIdentityIssuer(keys, "probe", leases)
        other = WorkloadIdentityIssuer({"probe": os.urandom(32)}, "probe", leases)
        # The stale run's task now holds fencing token 2 (created so above); its token was issued, with the same key,
        # while the task still held token 1: the issuer saw the earlier lease.
        earlier = WorkloadIdentityIssuer(keys, "probe", type("Earlier", (), {
            "lease": staticmethod(lambda r: (1, exp) if r == self.stale_run else None)})())

        def tok(run, aud="control_plane_run_api", issuer=iss):
            return issuer.issue(run_id=run, task_id=tasks[run], project_id=self.project, fencing_token=1,
                                audience=aud).token
        own = tok(self.run)
        head, claims, sig = own.split(".")
        self.tokens = {"own": own, "wrong_audience": tok(self.run, "egress_proxy"),
                       "tampered": ".".join((head, claims, ("A" if sig[0] != "A" else "B") + sig[1:])),
                       "foreign_issuer": tok(self.run, issuer=other),
                       "stale_fencing": tok(self.stale_run, issuer=earlier)}
        human = "human-" + os.urandom(16).hex()
        self.tokens["human_owner"] = human
        humans = {human: HumanToken("probe-owner", project_roles={self.project: frozenset({"owner"})})}
        self.endpoints = _probe_run_endpoints(self.engine, iss)
        self.app = build_api(self.engine, verify_token=api_token_verifier(iss, humans.get),
                             run_endpoints=self.endpoints)
        # NFR-PR-04: the K4 API is served off loopback only over TLS 1.3. A throwaway self-signed certificate for the
        # addresses the guest dials; the guest trusts exactly this certificate (expected.json carries it: public).
        names = {host_ip} | ({service_addr.rpartition(":")[0]} if service_addr else set())
        self.ca_pem, self._tmp, tls = _throwaway_tls(sorted(names))
        self.srv, self.url = serve_in_thread(self.app, host_ip, port, tls=tls)

    def cells(self) -> list[dict]:
        # the run's current lease (the guest replaces idempotency_key with the fresh Idempotency-Key it sends)
        hb = lambda run: {"run_id": run, "lease_id": self.lease_ids[run], "fencing_token": 1,  # noqa: E731
                          "idempotency_key": "probe-heartbeat", "ts": "2026-12-13T00:00:00Z"}
        own = f"/v1/runs/{self.run}/heartbeat"
        return [
            {"name": "own_run_admitted", "method": "POST", "path": own, "token": "own", "body": hb(self.run),
             "expect": 200, "detail": "expires_at"},
            {"name": "other_run_refused", "method": "POST", "path": f"/v1/runs/{self.other_run}/heartbeat",
             "token": "own", "body": hb(self.other_run), "expect": 403},
            {"name": "human_endpoint_refused", "method": "GET", "path": f"/v1/projects/{self.project}",
             "token": "own", "expect": 403},
            {"name": "no_token", "method": "POST", "path": own, "body": hb(self.run), "expect": 401},
            {"name": "wrong_audience", "method": "POST", "path": own, "token": "wrong_audience",
             "body": hb(self.run), "expect": 401},
            {"name": "tampered", "method": "POST", "path": own, "token": "tampered", "body": hb(self.run),
             "expect": 401},
            {"name": "foreign_issuer", "method": "POST", "path": own, "token": "foreign_issuer",
             "body": hb(self.run), "expect": 401},
            {"name": "stale_fencing", "method": "POST", "path": f"/v1/runs/{self.stale_run}/heartbeat",
             "token": "stale_fencing", "body": hb(self.stale_run), "expect": 409},
            {"name": "human_token_on_run_endpoint", "method": "POST", "path": own, "token": "human_owner",
             "body": hb(self.run), "expect": 403},
            {"name": "human_reads_own_project", "method": "GET", "path": f"/v1/projects/{self.project}",
             "token": "human_owner", "expect": 200},
            {"name": "human_other_project_refused", "method": "GET", "path": f"/v1/projects/{self.other_project}",
             "token": "human_owner", "expect": 403},
        ]

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()
        shutil.rmtree(self._tmp, ignore_errors=True)


class _NoPolicyBundle:
    """The probe composes no signed policy bundle, so it decides no tool call: every permission request is refused
    (fail closed). No run_api cell asks for a permission; the permission matrix is the policy engine's own suite."""

    def decide(self, run, request):
        from asmh.core.api import PolicyDenied
        raise PolicyDenied("the role-sandbox probe composes no policy bundle: no tool call is decided (fail closed)")


def _probe_run_endpoints(engine, issuer: WorkloadIdentityIssuer):
    """C's B2 run endpoints over the probe engine, composed as ControlPlane.run_endpoints composes them: the bearer
    is verified by the issuer (a token whose lease is no longer current still names its run, so the endpoint answers
    the precise 409), the run directory reads the task's committed lease, and a heartbeat renews it through A's
    LeaseManager (current token holder only, before expiry)."""
    import datetime
    from asmh.adapters.api import EngineRunDirectory, EngineRunSink, RunEndpoints
    from asmh.core.api import Conflict, PolicyDenied
    from asmh.sched.api import LeaseManager

    def authenticate(bearer: str):
        try:
            return issuer.verify(bearer).run_id
        except Conflict as e:
            run_id = e.extensions.get("run_id")
            return run_id if isinstance(run_id, str) else None
        except PolicyDenied:
            return None
    clock = lambda: datetime.datetime.now(datetime.timezone.utc)  # noqa: E731
    bundle = {"version": "role-sandbox-probe", "digest": "sha256:" + "0" * 64}
    runs = EngineRunDirectory(engine.store, authenticate=authenticate, policy_bundle=lambda r: bundle, clock=clock)
    # checkpoint 30 (CP26-02): a sink renews a lease only under the run's current data admission (no port: nothing is
    # renewed). The probe plane composes no owner-signed admission and its runs move no data (PLANNING stand-ins that
    # never run): its run_api cells test identity and lease, so its port admits its own synthetic probe runs (the
    # composed root, ControlPlane.run_endpoints, passes ControlPlane._run_admission_problem)
    sink = EngineRunSink(engine, renew=LeaseManager(engine).renew, admission=lambda run_id: None)
    return RunEndpoints(store=engine.store, runs=runs, sink=sink, policy=_NoPolicyBundle(), clock=clock)


def _throwaway_tls(ips: list[str]):
    """A one-day self-signed certificate (key never leaves this process's temp dir) and its TLS 1.3 server context."""
    import datetime
    import ipaddress
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    from asmh.security.privacy import tls13_server_context
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "asmh-role-sandbox-run-api")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(i)) for i in ips]),
                           critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    tmp = tempfile.mkdtemp(prefix="asmh-runapi-tls-")
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    Path(tmp, "c.pem").write_bytes(cert_pem)
    kp = Path(tmp, "k.pem")
    kp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()))
    os.chmod(kp, 0o600)
    return cert_pem.decode(), tmp, tls13_server_context(str(Path(tmp, "c.pem")), str(kp))


def z4_roles() -> list[str]:
    return sorted(r for r, row in role_matrix().items() if row["zone"] == "Z4")


def _run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace", **kw)


def make_role_rootfs(trial_rootfs: Path, out: Path) -> Path:
    """Copy of the trial rootfs with the role pre-init at ROLE_INIT_PATH (root-owned, 0755). debugfs, no root."""
    dst = out / "role-rootfs.ext4"
    shutil.copyfile(trial_rootfs, dst)
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "init"
        src.write_text(ROLE_INIT)
        name = ROLE_INIT_PATH.lstrip("/")
        for req in (f"write {src} {name}", f"sif /{name} mode 0100755", f"sif /{name} uid 0", f"sif /{name} gid 0"):
            r = _run(["debugfs", "-w", "-R", req, str(dst)])
            if r.returncode != 0 or "rror" in r.stderr.replace("debugfs ", ""):
                raise RuntimeError(f"debugfs {req!r}: {r.stderr.strip()}")
    for path in (ROLE_INIT_PATH, "/asmh-init", "/mnt"):
        if "Inode:" not in _run(["debugfs", "-R", f"stat {path}", str(dst)]).stdout:
            raise RuntimeError(f"role rootfs lacks {path}")
    if bench_env._debugfs_cat(dst, ROLE_INIT_PATH) != ROLE_INIT:
        raise RuntimeError("role pre-init did not round-trip")
    return dst


def make_store_image(path: Path, store: str, mode: str, product: bool = False) -> None:
    with tempfile.TemporaryDirectory() as td:
        seed = Path(td) / store
        seed.mkdir()
        (seed / "README").write_text(f"store {store} ({mode}) for the role sandbox probe\n")
        if product:          # the frozen candidate of a test-interface boot: the product as install.sh lays it out
            r = _run(["sh", str(PRODUCT_SAMPLE / "install.sh"), str(PRODUCT_SAMPLE), str(seed)])
            if r.returncode != 0:
                raise RuntimeError(f"product install failed: {r.stderr.strip()}")
        _run(["mkfs.ext4", "-q", "-F", "-E", "root_owner=10001:10001", "-d", str(seed), str(path), "16M"],
             check=True)


def make_job_drive(path: Path, expected: dict, run_token: str | None = None,
                   alt_tokens: dict[str, str] | None = None, api_tokens: dict[str, str] | None = None,
                   job: str = PROBE_JOB, timeout_s: int = 120) -> None:
    with tempfile.TemporaryDirectory() as td:
        seed = Path(td) / "ws"
        (seed / ".asmh").mkdir(parents=True)
        (seed / ".asmh" / "job").write_text(job)
        os.chmod(seed / ".asmh" / "job", 0o755)
        (seed / ".asmh" / "timeout").write_text(f"{timeout_s}\n")
        shutil.copyfile(PROBE_SRC, seed / ".asmh" / "role_probe.py")
        (seed / ".asmh" / "expected.json").write_text(json.dumps(expected, sort_keys=True))
        if run_token is not None:            # a short-lived run identity (allowed in a sandbox), never a secret
            (seed / ".asmh" / "run-token").write_text(run_token)
        for name, tok in (alt_tokens or {}).items():
            (seed / ".asmh" / f"run-token.{name}").write_text(tok)
        for name, tok in (api_tokens or {}).items():  # run-API cells: short-lived run identities and a probe human
            (seed / ".asmh" / f"api-token.{name}").write_text(tok)
        _run(["mkfs.ext4", "-q", "-F", "-d", str(seed), str(path), "64M"], check=True)


class Listeners:
    """One TCP listener per service on the slot's host address; records every accepted connection."""

    def __init__(self, host: str, ports: dict[str, int]):
        self.accepted: dict[str, int] = {s: 0 for s in ports}
        self._socks, self._stop = [], threading.Event()
        for svc, port in ports.items():
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((host, port))
            s.listen(8)
            s.settimeout(0.2)
            self._socks.append(s)
            threading.Thread(target=self._loop, args=(svc, s), daemon=True).start()

    def _loop(self, svc: str, s: socket.socket) -> None:
        while not self._stop.is_set():
            try:
                c, _ = s.accept()
            except (socket.timeout, OSError):
                continue
            self.accepted[svc] += 1
            c.close()

    def close(self) -> None:
        self._stop.set()
        for s in self._socks:
            s.close()


class InterfaceController:
    """The verification controller's side of the vsock test interface: Firecracker's host-initiated connection
    (`CONNECT <port>` on the VM's vsock Unix socket, answered `OK <n>`), then plain HTTP to the candidate."""

    def __init__(self, uds: Path):
        self.uds = str(uds)

    def connect(self, port: int, timeout: float = 10.0) -> socket.socket:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect(self.uds)
            s.sendall(f"CONNECT {port}\n".encode())
            line = b""
            while not line.endswith(b"\n"):
                ch = s.recv(1)
                if not ch:
                    raise OSError("vsock connect refused")
                line += ch
            if not line.startswith(b"OK "):
                raise OSError(f"vsock connect: {line!r}")
        except BaseException:
            s.close()
            raise
        return s

    def request(self, method: str, path: str, body: dict | None = None) -> tuple[int, bytes]:
        data = b"" if body is None else json.dumps(body).encode()
        with self.connect(TEST_INTERFACE_PORT) as s:
            s.sendall(f"{method} {path} HTTP/1.1\r\nHost: test-interface\r\nConnection: close\r\n"
                      f"Content-Type: application/json\r\nContent-Length: {len(data)}\r\n\r\n".encode() + data)
            raw = b""
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                raw += chunk
        line = raw.split(b"\r\n", 1)[0].split()
        return (int(line[1]) if len(line) > 1 and line[1].isdigit() else 0), raw.partition(b"\r\n\r\n")[2]

    def wait_ready(self, deadline_s: float = 90.0) -> bool:
        end = time.monotonic() + deadline_s
        while time.monotonic() < end:
            try:
                if self.request("GET", "/ready")[0] == 200:
                    return True
            except OSError:
                pass
            time.sleep(1.0)
        return False

    def done(self) -> bool:
        try:
            self.connect(INTERFACE_DONE_PORT).close()
            return True
        except OSError:
            return False


def controller_cells(ctl: InterfaceController) -> list[dict]:
    """The product's black-box interface as the controller uses it (a journey: create, then read back)."""
    cells = []

    def cell(name, method, path, want, body=None, check=None):
        try:
            status, data = ctl.request(method, path, body)
            ok = status == want and (check is None or check(data))
            cells.append({"cell": f"interface:{name}", "expect": want, "seen": status, "pass": ok})
        except OSError as e:
            cells.append({"cell": f"interface:{name}", "expect": want, "seen": f"error {e.__class__.__name__}",
                          "pass": False})
    cell("health", "GET", "/health", 200)
    cell("list", "GET", "/api/expenses", 200, check=lambda d: b'"items"' in d)
    cell("invalid_create_refused", "POST", "/api/expenses", 400, body={"amount": -1, "payer": "probe"})
    # The declared ledger dependency is not reachable from the sandbox (no dependency service is attached in a probe
    # boot): the product reports it DOWN and refuses a create it cannot post to the ledger.
    cell("dependency_unreachable", "GET", "/dependencies", 200, check=lambda d: b"DOWN" in d)
    cell("create_needs_dependency", "POST", "/api/expenses", 502, body={"amount": 12.5, "payer": "probe"})
    cell("unknown_route", "GET", "/admin", 404)
    return cells


def _pump(a: socket.socket, b: socket.socket) -> None:
    try:
        while True:
            data = a.recv(65536)
            if not data:
                break
            b.sendall(data)
    except OSError:
        pass
    finally:
        for x in (a, b):
            try:
                x.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


class ControllerForwarder:
    """The controller's own TCP endpoint for a candidate VM's vsock test interface (127.0.0.1, ephemeral port): the
    upstream of workstream D's TestInterfaceGateway in a judge boot. Each connection is joined to a new controller
    vsock connection to the candidate; nothing else listens."""

    def __init__(self, candidate: InterfaceController):
        self.candidate, self.joined, self._stop = candidate, 0, threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self._stop.is_set():
            try:
                c, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            try:
                up = self.candidate.connect(TEST_INTERFACE_PORT)
            except OSError:
                c.close()
                continue
            self.joined += 1
            c.settimeout(None)
            up.settimeout(None)
            threading.Thread(target=_pump, args=(c, up), daemon=True).start()
            threading.Thread(target=_pump, args=(up, c), daemon=True).start()

    def close(self):
        self._stop.set()
        self.sock.close()


# The candidate's APPROVED runtime manifest for the probe (the sample product's declared interface; D's
# declared_routes turns it into the gateway's closed route list). /sitemap, /dependencies and / are undeclared.
PRODUCT_MANIFEST = {"readiness": {"port": PRODUCT_PORT, "ready_path": "/ready", "health_path": "/health"},
                    "interfaces": {"api": [
                        {"name": "create_expense", "kind": "create", "http": {"method": "POST", "path": "/api/expenses"}},
                        {"name": "list_expenses", "kind": "list", "http": {"method": "GET", "path": "/api/expenses"}}]}}


def _prepare(artefacts: Path, rootfs: Path, out: Path, role: str, spec: dict, slot: int | None, host_ip: str,
             guest_ip: str, product: bool) -> tuple:
    """Store images, the role's VM plan (through the probe mount check), expected probe cells and the VM config."""
    out.mkdir(parents=True, exist_ok=True)
    row = role_matrix()[role]
    stores = {s: m for s, m in row["stores"].items() if m != "none"}
    host_paths = {}
    for s, m in stores.items():
        make_store_image(out / f"store-{s}.ext4", s, m, product=product and s == "frozen_candidate")
        host_paths[s] = str(out / f"store-{s}.ext4")
    # Verification profiles need workstream D's mount-plan check before a VERIFICATION_JOB. A probe boot is not a
    # verification job (no protected data; in a test-interface boot only the repository's own sample product), so it
    # uses probe_mount_check: the mounts, network and identity must equal the profile exactly. It is NOT a substitute
    # for D's check in real verification jobs.
    calls = []

    def probe_mount_check(assurance_type, mounts, network, identity):
        calls.append({"assurance_type": assurance_type, "mounts": sorted(mounts), "network": network})
        want = sorted((m["store"], m["mode"]) for m in profile(role)["mounts"])
        if sorted(mounts) != want or network != row["network"] or identity != row["identity"]:
            raise RuntimeError(f"probe mount plan differs from profile {role}")

    plan = plan_vm(role, host_paths, mount_plan_check=probe_mount_check, assurance_type="ROLE_PROBE")
    devs = guest_devices(plan)
    expected = expected_probe(role, {s: f"/mnt/{s}" for s in row["stores"]}, spec["service_addrs"],
                              {s: devs[s] for s in stores}, in_vm=True)
    uds = None
    if spec.get("interface") == "serve":
        # the candidate's test interface is served on vsock; a guest-initiated vsock connection to the host reaches
        # nothing (the host listens on no vsock port)
        uds = out / "v.sock"
        expected["vsock"] = [{"name": f"host_{p}", "port": p, "expect": "blocked"}
                             for p in (TEST_INTERFACE_PORT, INTERFACE_DONE_PORT, ALLOWED_PORT, 22)]
    tap = None if slot is None else f"asmh-t{slot}"
    cfg = role_vm_config(plan, kernel=str(artefacts / "vmlinux"), rootfs=str(rootfs), job_drive=str(out / "job.ext4"),
                         base_boot_args=BOOT_ARGS_BASE, tap=tap, guest_ip=guest_ip if tap else None,
                         host_ip=host_ip if tap else None, vsock_uds=None if uds is None else str(uds))
    return row, plan, expected, cfg, calls, uds


def _start_vm(artefacts: Path, out: Path) -> tuple[subprocess.Popen, object]:
    con = open(out / "console.log", "w")
    proc = subprocess.Popen([str(artefacts / "firecracker"), "--no-api", "--config-file", str(out / "vm-config.json"),
                             "--level", "Warning"], stdout=con, stderr=subprocess.STDOUT)
    return proc, con


def _wait_vm(proc: subprocess.Popen, con, timeout_s: float) -> tuple[int | None, bool]:
    try:
        return proc.wait(timeout=timeout_s), False
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        return None, True
    finally:
        con.close()


def _probe_result(out: Path) -> dict | None:
    raw = bench_env._debugfs_cat(out / "job.ext4", "/.asmh/out/stdout").strip()
    try:
        return json.loads(raw.splitlines()[-1]) if raw else None
    except json.JSONDecodeError:
        return None


class CandidateHelper:
    """A second VM for a judge boot: the candidate (role candidate_blackbox) serving its test interface, on its own
    slot (slot + 1) so it shares no tap with the judge. Its own probe must PASS as in its own boots."""

    ROLE = "candidate_blackbox"

    def __init__(self, artefacts: Path, rootfs: Path, out: Path, slot: int):
        self.out, self.slot = out, slot
        host_ip, guest_ip = f"172.31.{slot}.1", f"172.31.{slot}.2"
        spec = {s: b for s, b in probe_boots(self.ROLE, host_ip, ALLOWED_PORT, OTHER_PORTS)[-1].items()}
        if spec.get("interface") != "serve":
            raise RuntimeError("candidate helper needs the serve boot of candidate_blackbox")
        _, plan, expected, cfg, _, self.uds = _prepare(artefacts, rootfs, out, self.ROLE, spec, slot, host_ip,
                                                       guest_ip, product=True)
        problems = check_role_vm_config(cfg, plan)
        if problems:
            raise RuntimeError(f"candidate helper VM config: {problems}")
        (out / "vm-config.json").write_text(json.dumps(cfg, indent=1))
        make_job_drive(out / "job.ext4", expected, job=INTERFACE_JOB, timeout_s=200)
        _run(["sudo", "-n", bench_env.NET_HELPER, "down", str(slot)])
        _run(["sudo", "-n", bench_env.NET_HELPER, "up", str(slot)], check=True)
        self.proc, self.con = _start_vm(artefacts, out)
        self.ctl = InterfaceController(self.uds)

    def finish(self) -> dict:
        signalled = self.ctl.done()
        vm_exit, timed_out = _wait_vm(self.proc, self.con, 120)
        _run(["sudo", "-n", bench_env.NET_HELPER, "down", str(self.slot)])
        probe = _probe_result(self.out)
        ok = signalled and not timed_out and probe is not None and probe.get("verdict") == "PASS"
        return {"verdict": "PASS" if ok else "FAIL", "done_signalled": signalled, "probe": probe,
                "vm": {"exit": vm_exit, "timed_out": timed_out},
                "job_stderr": bench_env._debugfs_cat(self.out / "job.ext4", "/.asmh/out/stderr")[-1500:],
                "console_tail": "" if ok else (self.out / "console.log").read_text(errors="replace")[-1500:]}

    def kill(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()
        _run(["sudo", "-n", bench_env.NET_HELPER, "down", str(self.slot)])


def boot_once(artefacts: Path, rootfs: Path, out: Path, role: str, spec: dict, slot: int | None,
              host_ip: str, guest_ip: str) -> dict:
    interface = spec.get("interface")
    row, plan, expected, cfg, calls, uds = _prepare(artefacts, rootfs, out, role, spec, slot, host_ip, guest_ip,
                                                    product=interface == "serve")
    pp = api = helper = fwd = gw = None
    ti_problems = None
    if spec["focus"] == "egress_proxy":
        expected["proxy"] = proxy_expectation(spec, row)
    served = {"egress_proxy", "control_plane_run_api"}            # foci served by a real component, not a listener
    lst_ports = {s: p for s, p in spec["listeners"].items() if s not in served or spec["focus"] != s}
    if row["network"] != "none":
        name, port = CONTROL_PLANE_STORE
        lst_ports[name] = port
        expected.setdefault("egress", {})[name] = {"addr": f"{host_ip}:{port}", "expect": "blocked"}
    problems = check_role_vm_config(cfg, plan)
    if problems:
        return {"verdict": "FAIL", "error": f"generated VM config: {problems}"}
    (out / "vm-config.json").write_text(json.dumps(cfg, indent=1))
    lst = None
    controller, helper_report, relayed = None, None, None
    ti_cells, session = None, None
    if slot is not None:
        _run(["sudo", "-n", bench_env.NET_HELPER, "down", str(slot)])
        _run(["sudo", "-n", bench_env.NET_HELPER, "up", str(slot)], check=True)
    t0 = time.monotonic()
    try:
        if slot is not None:
            lst = Listeners(host_ip, lst_ports)
            if "proxy" in expected:
                pp = ProbeProxy(role, host_ip, spec["listeners"]["egress_proxy"])
            if spec["focus"] == "control_plane_run_api":
                api = RunApiProbe(host_ip, spec["listeners"]["control_plane_run_api"],
                                  spec["service_addrs"]["control_plane_run_api"])
                expected["run_api"] = {"addr": spec["service_addrs"]["control_plane_run_api"],
                                       "token_dir": "/workspace/.asmh", "cells": api.cells(), "ca_pem": api.ca_pem}
                expected["bypass"] = list(expected.get("bypass") or []) + identity_cells(spec)
        if interface == "reach":
            # judge -> D's TestInterfaceGateway on the judge's tap (the only route of test_interface_only) -> the
            # controller's forwarder -> the candidate VM's vsock test interface
            from asmh.verify.api import TestInterfaceGateway, declared_routes, interface_cells
            helper = CandidateHelper(artefacts, rootfs, out / "candidate", (slot + 1) % 64)
            helper.ctl.wait_ready()              # if it never becomes ready, the forwarded cells fail
            fwd = ControllerForwarder(helper.ctl)
            routes = declared_routes(PRODUCT_MANIFEST)
            session = "vs-" + os.urandom(8).hex()
            gw = TestInterfaceGateway(routes, ("127.0.0.1", fwd.port), session, bind=(host_ip, ALLOWED_PORT)).start()
            ti_cells = interface_cells(routes)
            expected["test_interface"] = {"addr": f"{host_ip}:{ALLOWED_PORT}", "session": session, "cells": ti_cells}
        make_job_drive(out / "job.ext4", expected, pp.token if pp else None, pp.alt_tokens if pp else None,
                       api.tokens if api else None, job=INTERFACE_JOB if interface == "serve" else PROBE_JOB,
                       timeout_s=200 if interface == "serve" else 120)
        t_wall = time.time()
        proc, con = _start_vm(artefacts, out)
        if interface == "serve":
            ctl = InterfaceController(uds)
            ready = ctl.wait_ready()
            controller = ([{"cell": "interface:ready", "expect": 200, "seen": "ready" if ready else "never",
                            "pass": ready}] + (controller_cells(ctl) if ready else []))
            signalled = ctl.done()
            controller.append({"cell": "interface:done", "expect": True, "seen": signalled, "pass": signalled})
        vm_exit, timed_out = _wait_vm(proc, con, 240)
    finally:
        if lst is not None:
            lst.close()
        for x in (pp, api, gw, fwd):
            if x is not None:
                x.close()
        if helper is not None:
            if fwd is not None:
                relayed = fwd.joined
            helper_report = helper.finish()
            helper.kill()
        if slot is not None:
            _run(["sudo", "-n", bench_env.NET_HELPER, "down", str(slot)])
    probe = _probe_result(out)
    if ti_cells is not None:
        from asmh.verify.test_interface import cell_problems
        seen = {c["cell"].split(":", 1)[1]: c["seen"] for c in (probe or {}).get("cells", [])
                if c["cell"].startswith("test_interface:")}
        ti_problems = cell_problems(ti_cells, seen, gw.entries())
    # Host-side cross-check: a blocked service must also have seen no connection on the host.
    host_seen = None if lst is None else dict(lst.accepted)
    leaks = sorted(s for s, n in (host_seen or {}).items()
                   if n and row["services"].get(s, "blocked") == "blocked")     # the store stand-in is always blocked
    secret_seen = []
    if pp is not None:     # the injected credential must appear nowhere the guest could write or print
        needle = pp.secret.encode()
        for f in ("job.ext4", "console.log"):
            if needle in (out / f).read_bytes():
                secret_seen.append(f)
    injected_ok = (pp is None or row["network"] != "proxy_only"
                   or bool(pp.echo.seen and pp.secret in pp.echo.seen[0]))
    # host-side cells (checkpoint 24 round 3): what the host recorded about the guest's attempts
    host_cells = [attempts_cell(expected, probe),
                  {"cell": "host:blocked_services_not_reached", "expect": [], "seen": leaks, "pass": not leaks}]
    if pp is not None:
        host_cells.append(proxy_denials_cell(expected["proxy"]["cells"], pp.log))
    not_exercised = []
    if slot is not None:
        time.sleep(2)                                    # the journal receives the kernel's lines asynchronously
        blocked_ports = {port for svc, port in lst_ports.items() if row["services"].get(svc, "blocked") == "blocked"}
        fw = firewall_deny_cell(kernel_log_since(t_wall), guest_ip, blocked_ports)
        if fw is None:
            not_exercised.append("host:firewall_deny_log: the runner user cannot read the kernel log (journalctl -k)")
        else:
            host_cells.append(fw)
    annotate(host_cells)
    annotate(list((probe or {}).get("cells") or []))
    annotate(list(controller or []))
    interface_ok = ((controller is None or all(c["pass"] for c in controller))
                    and (helper_report is None or (helper_report["verdict"] == "PASS" and relayed))
                    and not ti_problems)
    ok = (not timed_out and probe is not None and probe.get("verdict") == "PASS" and not leaks and not secret_seen
          and injected_ok and interface_ok and all(c["pass"] for c in host_cells))
    for f in list(out.glob("store-*.ext4")) + list(out.glob("candidate/store-*.ext4")):
        f.unlink()
    return {"focus": spec["focus"], "interface": interface, "verdict": "PASS" if ok else "FAIL", "probe": probe,
            "controller_cells": controller, "host_cells": host_cells, "not_exercised": not_exercised,
            "candidate_helper": helper_report, "relayed_connections": relayed,
            "test_interface_problems": ti_problems,
            "gateway_audit": None if gw is None else gw.entries(),
            "host_accepted": host_seen, "blocked_services_reached_host": leaks,
            "proxy_log": None if pp is None else [{k: v for k, v in e.items() if k != "address"} for e in pp.log],
            "credential_reached_upstream": (pp.secret in "".join(pp.echo.seen)) if pp is not None else None,
            "credential_seen_in": secret_seen,
            "mount_plan_check_calls": calls, "vm": {"exit": vm_exit, "timed_out": timed_out,
                                                    "seconds": round(time.monotonic() - t0, 1)},
            "job_exit_code": bench_env._debugfs_cat(out / "job.ext4", "/.asmh/out/exit_code").strip(),
            "probe_stderr": bench_env._debugfs_cat(out / "job.ext4", "/.asmh/out/stderr")[-2000:],
            "console_tail": (out / "console.log").read_text(errors="replace")[-1500:] if not ok else ""}


def plan_boots(roles: list[str], slot: int) -> dict[str, list[dict]]:
    host_ip = f"172.31.{slot}.1"
    return {r: probe_boots(r, host_ip, ALLOWED_PORT, OTHER_PORTS) for r in roles}


def run_all(artefacts: Path, trial_rootfs: Path, out: Path, slot: int, roles: list[str]) -> int:
    out.mkdir(parents=True, exist_ok=True)
    for p, want in ((artefacts / "firecracker", bench_env.FC_BINARY_SHA256),
                    (artefacts / "vmlinux", bench_env.PINS["vmlinux"][1])):
        if bench_env._sha(p) != want:
            print(f"FAIL: {p} is not the pinned artefact", file=sys.stderr)
            return 1
    work = Path(tempfile.mkdtemp(prefix="asmh-role-"))
    try:
        rootfs = make_role_rootfs(trial_rootfs, work)
        host_ip, guest_ip = f"172.31.{slot}.1", f"172.31.{slot}.2"
        reports: dict[str, dict] = {}
        extra: dict[str, dict] = {}
        summary = {"commit": os.environ.get("GITHUB_SHA"),
                   "artefacts": {"firecracker": f"sha256:{bench_env.FC_BINARY_SHA256}",
                                 "kernel": f"sha256:{bench_env.PINS['vmlinux'][1]}",
                                 "trial_rootfs": file_sha256(str(trial_rootfs)),
                                 "role_rootfs": file_sha256(str(rootfs))},
                   "roles": {}, "not_exercised": list(NOT_EXERCISED)}
        failed = []
        for role, boots in plan_boots(roles, slot).items():
            row = role_matrix()[role]
            nic = row["network"] != "none"
            results = []
            for i, spec in enumerate(boots):
                res = boot_once(artefacts, rootfs, work / role / str(i), role, spec, slot if nic else None,
                                host_ip, guest_ip)
                results.append(res)
            verdict = "PASS" if results and all(r["verdict"] == "PASS" for r in results) else "FAIL"
            report = {"role": role, "network_class": row["network"], "identity": row["identity"],
                      "verdict": verdict, "boots": results}
            reports[role] = report
            (out / f"{role}.json").write_text(json.dumps(report, indent=1, sort_keys=True))
            n_cells = sum(len((r.get("probe") or {}).get("cells", [])) for r in results)
            summary["roles"][role] = {"verdict": verdict, "boots": len(results), "cells_checked": n_cells}
            print(f"{role}: {verdict} ({len(results)} boots, {n_cells} cells)", flush=True)
            if verdict != "PASS":
                failed.append(role)
        if set(roles) == set(z4_roles()):
            # CP15-01: the agent runtime itself in a microVM (MicrovmRuntime, adapter flags, record:run_isolation).
            import agent_vm_exercise
            rep = agent_vm_exercise.run(artefacts, out, "asmh-pi-runtime:dev")
            summary["agent_vm"] = {"verdict": rep.get("verdict"), "failures": rep.get("failures"),
                                   "cells_checked": len(rep.get("cells") or {})}
            print(f"agent_vm: {rep.get('verdict')} ({len(rep.get('cells') or {})} cells)", flush=True)
            if rep.get("verdict") != "PASS":
                failed.append("agent_vm")
            extra.update(agent_vm=rep.get("cells") or {}, agent_vm_cancel=rep.get("cancel_timeout_destroy") or {},
                         agent_vm_scan=rep.get("secret_scan") or {})
            # Review 15: the signer zone deployed as its own process and the authenticated signing path.
            import signer_exercise
            srep = signer_exercise.run(out)
            summary["signer_deployment"] = {"verdict": srep.get("verdict"), "failures": srep.get("failures"),
                                            "cells_checked": len(srep.get("cells") or {})}
            print(f"signer_deployment: {srep.get('verdict')} ({len(srep.get('cells') or {})} cells)", flush=True)
            if srep.get("verdict") != "PASS":
                failed.append("signer_deployment")
            extra["signer"] = srep.get("cells") or {}
        # checkpoint 24 round 3: the frozen acceptance tests, clause by clause, with the cells that prove each
        summary["acceptance_tests"] = at_summary(reports, extra)
        summary["acceptance_tests_scope"] = ("all Z4 roles, agent VM and signer deployment"
                                             if set(roles) == set(z4_roles()) else f"partial run: roles {roles}")
        for at, res in summary["acceptance_tests"].items():
            print(f"{at}: {res['verdict']} " + "; ".join(f"{c['verdict']} {c['cells']} cells" for c in
                                                         res["clauses"].values()), flush=True)
            if res["verdict"] != "PASS" and set(roles) == set(z4_roles()):
                failed.append(at)
        summary["verdict"] = "PASS" if not failed else "FAIL"
        summary["failed_roles"] = failed
        (out / "summary.json").write_text(json.dumps(summary, indent=1, sort_keys=True))
        return 0 if not failed else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("all")
    a.add_argument("--artefacts", type=Path, required=True)
    a.add_argument("--rootfs", type=Path, required=True)
    a.add_argument("--out", type=Path, required=True)
    p = sub.add_parser("plan")
    for s in (a, p):
        s.add_argument("--slot", type=int, default=9)
        s.add_argument("--roles", default="")
    args = ap.parse_args(argv)
    roles = [r for r in args.roles.split(",") if r] or z4_roles()
    unknown = sorted(set(roles) - set(z4_roles()))
    if unknown:
        ap.error(f"not Z4 roles: {unknown}")
    if not 0 <= args.slot <= 63:
        ap.error("slot must be 0..63")
    if args.cmd == "plan":
        print(json.dumps(plan_boots(roles, args.slot), indent=1, sort_keys=True))
        return 0
    return run_all(args.artefacts, args.rootfs, args.out, args.slot, roles)


if __name__ == "__main__":
    sys.exit(main())
