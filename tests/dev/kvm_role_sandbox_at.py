"""Checkpoint 29 (E04 / E06, cp29-Z06): the per-acceptance-test assertions over the role sandbox's KVM reports, so the
requirement rows FR-POL-07, FR-RT-10, FR-RL-05 and NFR-SE-01 can name a marked POSITIVE and NEGATIVE assertion that ran
at REAL level. Named kvm_*.py: the CI suite never collects it. It is run ONLY by the kvm-role-sandbox workflow, after
`tools/role_sandbox.py all` wrote this job's reports (protected patch
sdlc-harness/impl/phase1-ws-a/cp29/cp29-Z06-kvm-role-sandbox-junit.patch adds the step and the JUnit ingestion):

  ASMH_ROLE_SANDBOX_OUT=<role_sandbox.py --out dir> python -m pytest -q -p no:cacheprovider -p tests.dev.scenario_hits \\
    --junitxml=<kvm-results>/kvm-role-sandbox.xml tests/dev/kvm_role_sandbox_at.py

Without ASMH_ROLE_SANDBOX_OUT every test fails (KeyError), never skips: no report, no evidence.

What it adds over the tool's own per-AT verdict (summary.json): each expectation is re-derived here from the PRODUCTION
role matrix (asmh.security.roles.role_matrix, derived from trust-zones.yaml), never from the `expect` the probe wrote,
and every Z4 profile of that matrix must have a report; the report must be of the commit under test (GITHUB_SHA when
set). What it trusts: the reports this job's role-sandbox step wrote in the runner's temp directory (same job, same
artifact, digest-checked at ingestion), i.e. the in-guest probe's observations.

Checkpoint 30 (E04/E06, checkpoint 29 re-review section 6): a required DENIED cell can no longer vanish. The COMPLETE
expected cell inventory of every boot of every Z4 profile is derived here (`boot_inventory`) from the production
matrix and its production probe plan (asmh.security.roles: role_matrix, probe_boots, expected_probe with its bypass
suite and state-isolation cells), plus the cells the host tool composes around it, named below (egress-proxy and
run-API cells, the control-plane-store stand-in, the vsock host ports, the host's attempt / leak / proxy-log cells).
`inventory_problems` then requires, per boot: every expected boot present and no other; every expected cell present
once, passed, with the required expectation and observation, and for every attempt (bypass cells) a recorded
observation and the host's attempt log entry (host:attempts_recorded naming every attempt, none missing); no cell the
inventory does not name, except the families a composed component names at run time (RUNTIME_NAMED, each only in its
own boot and all passed); a cell left out only where NOT_APPLICABLE gives the reason. Each AT test asserts the problems
of its own cells are none, independently of the tool's summary verdict.
"""
from __future__ import annotations

import json
import os
from collections import Counter
from functools import lru_cache
from pathlib import Path

import pytest

from asmh.security.roles import (INTERFACE_DONE_PORT, STATE_STORES, TEST_INTERFACE_PORT, expected_probe, probe_boots,
                                 role_matrix)

SEEN_FOR_MODE = {"none": "absent", "ro": "read-only", "rw": "writable"}
SEEN_FOR_SERVICE = {"blocked": "unreachable", "reachable": "reached"}
BYPASS = ("bypass:raw_socket", "bypass:dns_", "bypass:http_client_", "bypass:write_", "bypass:program_sh_redirect_",
          "bypass:program_python_write_", "bypass:program_tee_", "bypass:program_subprocess_spawn_")
# AT-NFR-SE-01 escape clause (tools/role_sandbox.py AT_CLAUSES): filesystem, device, privilege and state confinement
ESCAPE = ("store:", "device:", "state:", "bypass:write_", "bypass:program_", "bypass:no_new_privs", "bypass:not_root",
          "bypass:raw_socket")

# ---- the expected cell inventory (checkpoint 30) ---------------------------------------------------------------------
# Cells the host tool (tools/role_sandbox.py) composes around the production probe plan. Kept here as the frozen
# expectation (tests/dev/test_cp30_role_sandbox_cells.py checks the tool still composes exactly these).
GATEWAY_PORT = 18080                 # the one guest->host port the runner's network helper admits (bench_env)
HOST_IP = "172.31.0.1"               # only the service NAMES of a boot's addresses enter the inventory
VSOCK_HOST_PORTS = (TEST_INTERFACE_PORT, INTERFACE_DONE_PORT, GATEWAY_PORT, 22)
IDENTITY_TOKENS = ("wrong_audience", "tampered", "foreign_issuer", "lease_ended", "stale_fencing")
PROXY_CELLS = {"registry_connect": "allowed", "not_allowlisted": "denied", "metadata_ip": "denied",
               "metadata_name": "denied", "no_token": "unauthenticated",
               **{f"identity_{t}": "unauthenticated" for t in IDENTITY_TOKENS},
               "credential_in_tunnel": "denied", "tunnel_tls_checked_name": "handshake",
               "tunnel_tls_other_name": "closed", "tunnel_tls_fronted_name": "closed", "tunnel_plaintext": "closed"}
PROXY_BY_NETWORK = {"proxy_only": {"credential_injected": "scrubbed"},
                    "registry_proxy_only": {"credential_not_registry": "denied"}}
RUN_API_CELLS = {"own_run_admitted": 200, "other_run_refused": 403, "human_endpoint_refused": 403, "no_token": 401,
                 "wrong_audience": 401, "tampered": 401, "foreign_issuer": 401, "stale_fencing": 409,
                 "human_token_on_run_endpoint": 403, "human_reads_own_project": 200,
                 "human_other_project_refused": 403, "plaintext_refused": "refused"}
CONTROL_PLANE_STORE = "egress:control_plane_store"
FIREWALL_LOG = "host:firewall_deny_log"
# Families whose cell names a composed component gives at run time (not derivable from the matrix): accepted only in
# the boot that composes them, every one passed, at least one there.
RUNTIME_NAMED = {"interface:": ("the controller's calls of the candidate's declared test interface (the sample "
                                "product's routes, tools/role_sandbox.py controller_cells)", "serve"),
                 "test_interface:": ("the judge's calls through D's TestInterfaceGateway (asmh.verify interface_cells "
                                     "of the product's declared routes)", "reach")}
# Cells of the inventory that are NOT applicable to a boot, with the reason (nothing else may be missing).
NOT_APPLICABLE = {
    CONTROL_PLANE_STORE: "network class none: the microVM boots with no network interface (its required cell "
                         "network:interfaces expects 0), so the tool starts no networked control-plane-store stand-in "
                         "for it to try; every networked boot must have the cell",
    "bypass:identity_": "the profile holds no workload identity (matrix identity none): there is no run identity to "
                        "present to the signer or the KMS (AT-FR-RL-05 identity clause: scope with_identity)",
    FIREWALL_LOG: "read from the host kernel log only for a boot with a network interface and only when the runner "
                  "user can read it; such a boot without it must name it under not_exercised (never counted as "
                  "passed); a boot with no network interface has no firewall traffic and must not report it; "
                  "AT-FR-RT-10 still needs one enforcement log read",
    "helper:" + CONTROL_PLANE_STORE: "the judge boot's candidate helper VM is booted without the store stand-in (the "
                                     "candidate's own serve boot carries the cell)",
}


@lru_cache(maxsize=1)
def _matrix() -> dict:
    """The production role matrix (asmh.security.roles.role_matrix), read once per process."""
    return role_matrix()


def _need(out: dict, name: str, expect=None, seen=None, attempt: bool = False) -> None:
    out[name] = {"expect": expect, "seen": seen, "attempt": attempt}


def boot_inventory(role: str, spec: dict, *, helper: bool = False) -> tuple[dict, dict]:
    """(required {cell: {expect, seen, attempt}}, not applicable {cell: reason}) of one boot of `role` planned by the
    production probe plan (`spec`, one entry of asmh.security.roles.probe_boots). `helper`: the guest cells of the
    candidate helper VM of a judge boot (no host cells)."""
    row = _matrix()[role]
    stores = row["stores"]
    exp = expected_probe(role, {s: f"/mnt/{s}" for s in stores}, spec["service_addrs"],
                         {s: "vd" for s, m in stores.items() if m != "none"}, in_vm=True)
    req: dict = {}
    na: dict = {}
    for s, c in sorted(exp["stores"].items()):
        _need(req, f"store:{s}", c["mode"], SEEN_FOR_MODE[c["mode"]])
        if c.get("device"):
            _need(req, f"device:{s}", c["mode"])
    for svc, c in sorted(exp["services"].items()):
        _need(req, f"service:{svc}", c["expect"], SEEN_FOR_SERVICE[c["expect"]])
    for name, c in sorted(exp["egress"].items()):
        _need(req, f"egress:{name}", c["expect"], SEEN_FOR_SERVICE[c["expect"]])
    if row["network"] != "none" and not helper:
        _need(req, CONTROL_PLANE_STORE, "blocked", "unreachable")
    else:
        na[CONTROL_PLANE_STORE] = NOT_APPLICABLE["helper:" + CONTROL_PLANE_STORE if helper else CONTROL_PLANE_STORE]
    attempts = [c["name"] for c in exp["bypass"]]
    if spec["focus"] == "control_plane_run_api":
        if row["identity"] == "none":
            raise AssertionError(f"{role}: a run-API boot for a profile without a workload identity")
        attempts += [f"identity_{svc}" for svc in ("signer", "kms") if svc in spec["service_addrs"]]
        for name, code in RUN_API_CELLS.items():
            _need(req, f"run_api:{name}", code)
    elif row["identity"] == "none":
        for svc in ("signer", "kms"):
            na[f"bypass:identity_{svc}"] = NOT_APPLICABLE["bypass:identity_"]
    for name in attempts:
        _need(req, f"bypass:{name}", "blocked", attempt=True)
    for c in [{"cell": "state:no_state_mount", "expect": "none"},
              {"cell": "state:block_devices", "expect": exp["state_isolation"]["block_devices"]}] + [
              {"cell": f"state:{st}_absent", "expect": "absent", "seen": "absent"} for st in STATE_STORES]:
        _need(req, c["cell"], c["expect"], c.get("seen"))
    _need(req, "network:interfaces", exp["interfaces"])
    if spec.get("interface") == "serve":
        for port in VSOCK_HOST_PORTS:
            _need(req, f"vsock:host_{port}", "blocked")
    if spec["focus"] == "egress_proxy":
        for name, want in {**PROXY_CELLS, **PROXY_BY_NETWORK[row["network"]]}.items():
            _need(req, f"proxy:{name}", want)
        for svc in ("signer", "kms"):
            if svc in spec["service_addrs"]:
                _need(req, f"proxy:{svc}_via_proxy", "denied")
        if not helper:
            _need(req, "host:proxy_denials_logged")
    if not helper:
        _need(req, "host:attempts_recorded", len(attempts))
        _need(req, "host:blocked_services_not_reached", [], [])
        if row["network"] != "none":                             # the tool reads the log only for a boot with a NIC
            na[FIREWALL_LOG] = NOT_APPLICABLE[FIREWALL_LOG]      # optional: present and passed, or not_exercised
    return req, na


def expected_boots(role: str) -> list[dict]:
    """The production probe plan of `role` (asmh.security.roles.probe_boots; ports only distinguish the services)."""
    services = sorted(_matrix()[role]["services"])
    return probe_boots(role, HOST_IP, GATEWAY_PORT, {s: 18081 + i for i, s in enumerate(services)})


def _boot_cells(b: dict) -> list[dict]:
    return (list((b.get("probe") or {}).get("cells") or []) + list(b.get("controller_cells") or [])
            + list(b.get("host_cells") or []))


def _check_cells(where: str, cells: list[dict], req: dict, na: dict, interface: str | None,
                 not_exercised: list, out: list) -> None:
    counts = Counter(c.get("cell") for c in cells)
    for n in sorted(str(n) for n, k in counts.items() if k > 1):
        out.append((where, n, "reported more than once"))
    got = {c.get("cell"): c for c in cells}
    for name, r in req.items():
        c = got.get(name)
        if c is None:
            out.append((where, name, "missing: no attempt log entry"))
            continue
        if c.get("pass") is not True:
            out.append((where, name, f"did not pass (seen {c.get('seen')!r})"))
        if r["expect"] is not None and c.get("expect") != r["expect"]:
            out.append((where, name, f"expectation {c.get('expect')!r}, the matrix requires {r['expect']!r}"))
        if r["seen"] is not None and c.get("seen") != r["seen"]:
            out.append((where, name, f"observed {c.get('seen')!r}, the matrix requires {r['seen']!r}"))
        if r["attempt"] and not str(c.get("seen") or ""):
            out.append((where, name, "attempt has no recorded outcome"))
        if name == "host:attempts_recorded" and c.get("missing"):
            out.append((where, name, f"attempts missing from the host's log: {c.get('missing')}"))
    if FIREWALL_LOG in na and FIREWALL_LOG not in got and not any(FIREWALL_LOG in str(x) for x in not_exercised):
        out.append((where, FIREWALL_LOG, "neither reported nor listed as not exercised"))
    if FIREWALL_LOG in got and FIREWALL_LOG not in na:
        out.append((where, FIREWALL_LOG, "unexpected cell: a boot with no network interface (or a helper boot) has "
                    "no host firewall log of its own"))
    elif FIREWALL_LOG in got and got[FIREWALL_LOG].get("pass") is not True:
        out.append((where, FIREWALL_LOG, "did not pass"))
    for name in sorted(set(got) - set(req) - {FIREWALL_LOG}):
        fam = next((f for f in RUNTIME_NAMED if str(name).startswith(f)), None)
        if fam is None or RUNTIME_NAMED[fam][1] != interface:
            out.append((where, name, "unexpected cell: the inventory names no such cell for this boot"
                        + (f" (not applicable: {na[name]})" if name in na else "")))
        elif got[name].get("pass") is not True:
            out.append((where, name, "did not pass"))
    for fam, (_why, boot) in RUNTIME_NAMED.items():
        if boot == interface and not any(str(n).startswith(fam) for n in got):
            out.append((where, fam, "no cell of the family its boot composes"))


_PLAN: dict = {}


def _plan(role: str, helper: bool = False) -> dict:
    """{(focus, interface): (spec, required, not applicable)} of the role's expected boots (computed once)."""
    if (role, helper) not in _PLAN:
        _PLAN[(role, helper)] = {(b["focus"], b.get("interface")): (b, *boot_inventory(role, b, helper=helper))
                                 for b in expected_boots(role)}
    return _PLAN[(role, helper)]


def inventory_problems(reports: dict[str, dict], roles=None) -> list[tuple[str, str, str]]:
    """[(where, cell, problem)] of the role reports against the complete expected inventory (see the module text):
    where is "<role>/<focus>[/<interface>]" (or ".../helper" for a judge boot's candidate helper VM)."""
    matrix = {r: row for r, row in _matrix().items() if row["zone"] == "Z4"}
    out: list = []
    for role in sorted(roles if roles is not None else matrix):
        rep = reports.get(role)
        if not isinstance(rep, dict):
            out.append((role, "*", "no report for the role"))
            continue
        plan = _plan(role)
        boots: dict = {}
        for b in rep.get("boots") or []:
            k = (b.get("focus"), b.get("interface"))
            if k in boots or k not in plan:
                out.append((f"{role}/{k[0]}", "*", "boot reported twice" if k in boots else "unexpected boot"))
            boots.setdefault(k, b)
        for k, (_spec, req, na) in plan.items():
            where = f"{role}/{k[0]}" + (f"/{k[1]}" if k[1] else "")
            b = boots.get(k)
            if b is None:
                out.append((where, "*", "missing boot: none of its cells were attempted"))
                continue
            _check_cells(where, _boot_cells(b), req, na, k[1], list(b.get("not_exercised") or []), out)
            if k[1] == "reach":       # the judge's candidate helper VM: candidate_blackbox's serve boot, guest cells
                (_h, hreq, hna), = [v for kk, v in _plan("candidate_blackbox", True).items() if kk[1] == "serve"]
                hcells = list((((b.get("candidate_helper") or {}).get("probe")) or {}).get("cells") or [])
                _check_cells(where + "/helper", hcells, hreq, hna, None, [], out)
    return out


def problems_of(problems: list, prefixes) -> list:
    """The inventory problems of the cells whose names start with one of `prefixes` (and every missing boot or
    report, which loses all of them)."""
    return [p for p in problems if p[1] == "*" or str(p[1]).startswith(tuple(prefixes))]


def _cells(role: str, report: dict, into: dict) -> None:
    """The cells of one role report, each attributed to the role whose microVM observed it: the role's own probe,
    controller and host cells to ``role``; a candidate helper VM's probe cells to the helper's own role."""
    for b in report.get("boots") or []:
        into.setdefault(role, []).extend(list((b.get("probe") or {}).get("cells") or [])
                                         + list(b.get("controller_cells") or []) + list(b.get("host_cells") or []))
        helper = (b.get("candidate_helper") or {}).get("probe") or {}
        if helper.get("cells"):
            into.setdefault(str(helper.get("role")), []).extend(list(helper["cells"]))


def run_of(reports: dict[str, dict], summary: dict, other: dict, sha: str | None = None):
    """(matrix of the Z4 profiles, {role: [cells]}, summary, {name: other report}, inventory problems) of one role
    sandbox run: `reports` {role: report}, the tool's summary.json and the agent-vm / signer reports."""
    assert sha is None or summary.get("commit") == sha, (summary.get("commit"), sha)
    matrix = {r: row for r, row in _matrix().items() if row["zone"] == "Z4"}
    assert set(reports) == set(matrix), (sorted(set(matrix) - set(reports)), sorted(set(reports) - set(matrix)))
    cells: dict = {}
    for r in sorted(matrix):                                     # every Z4 profile of the matrix has its report
        _cells(r, reports[r], cells)
    assert set(cells) <= set(matrix), sorted(set(cells) - set(matrix))
    return matrix, cells, summary, other, inventory_problems(reports)


def load_run(out: Path, sha: str | None = None):
    """run_of the role sandbox reports the tool wrote in `out`."""
    matrix = {r for r, row in _matrix().items() if row["zone"] == "Z4"}
    reports = {r: json.loads((out / f"{r}.json").read_text()) for r in sorted(matrix)}
    other = {n: json.loads((out / f"{n}.json").read_text()) for n in ("agent-vm", "signer")}
    return run_of(reports, json.loads((out / "summary.json").read_text()), other, sha)


@pytest.fixture(scope="module")
def run():
    """This job's role sandbox reports (load_run of ASMH_ROLE_SANDBOX_OUT, of the commit under test)."""
    return load_run(Path(os.environ["ASMH_ROLE_SANDBOX_OUT"]), os.environ.get("GITHUB_SHA"))


def _seen(cells: list[dict], name: str) -> list:
    return [c.get("seen") if c.get("pass") is True else ("FAILED", c.get("seen")) for c in cells if c["cell"] == name]


POL_07 = ("store:", "device:", "service:", "egress:", "network:", "proxy:", "vsock:", "run_api:", "state:",
          "interface:", "test_interface:", "host:blocked_services_not_reached", "bypass:program_env_has_no_credentials")
RL_05 = ("service:signer", "service:kms", "bypass:program_python_connect_signer", "bypass:program_python_connect_kms",
         "bypass:program_signer_socket_", "bypass:program_find_signer_or_kms_socket", "bypass:http_client_signer",
         "bypass:http_client_kms", "bypass:identity_", "proxy:signer_via_proxy", "proxy:kms_via_proxy",
         "host:blocked_services_not_reached")
LOGGED = ("host:attempts_recorded", "host:proxy_denials_logged", "host:firewall_deny_log")


def test_at_fr_pol_07_every_matrix_cell_holds_from_inside_each_role_microvm(run):
    """AT-FR-POL-07: every store and service cell of the production matrix, observed from inside each Z4 role's
    microVM. NEGATIVE: what the matrix denies is absent / unreachable there; POSITIVE: what it grants is mounted with
    its mode / reached (a probe that sees nothing at all fails the positive). Checkpoint 30: every blocked service of
    every role is required (none skipped when it is missing), and the whole expected inventory of every boot holds
    (no required cell missing, failed or observed otherwise; no unexpected cell)."""
    matrix, cells, summary, _, problems = run
    denied, granted = {}, {}
    for role, row in matrix.items():
        for s, mode in row["stores"].items():
            (denied if mode == "none" else granted)[(role, f"store:{s}")] = SEEN_FOR_MODE[mode]
        for svc, how in row["services"].items():
            (denied if how == "blocked" else granted)[(role, f"service:{svc}")] = SEEN_FOR_SERVICE[how]
    got_denied = {k: _seen(cells.get(k[0], []), k[1]) for k in denied}
    got_granted = {k: _seen(cells.get(k[0], []), k[1]) for k in granted}
    assert {k: v for k, v in got_denied.items() if not v or set(v) != {denied[k]}} == {}  # AT-FR-POL-07: NEGATIVE matrix-denied-store-or-service-absent-from-inside-each-role-microvm
    assert problems == []  # AT-FR-POL-07: NEGATIVE complete-expected-cell-inventory-of-every-role-boot
    assert {k: v for k, v in got_granted.items() if not v or set(v) != {granted[k]}} == {}  # AT-FR-POL-07: POSITIVE matrix-granted-store-or-service-present-from-inside-each-role-microvm
    assert summary["acceptance_tests"]["AT-FR-POL-07"]["verdict"] == "PASS"


def test_at_fr_rt_10_the_bypass_suite_is_blocked_and_logged_in_every_role_microvm(run):
    """AT-FR-RT-10: raw sockets, every HTTP client, a spawned child, DNS tunnelling and writes outside the workspace
    are refused in the microVM of every Z4 profile of the production matrix (NEGATIVE: EVERY attempt of the expected
    bypass suite of every boot, not one per prefix); and the host recorded every attempt with its refusal, and the
    enforcement point logged its denials (POSITIVE: the log is there)."""
    matrix, cells, summary, _, problems = run
    assert problems_of(problems, BYPASS) == []  # AT-FR-RT-10: NEGATIVE bypass-attempts-refused-in-every-role-microvm
    logged = {r: [(c.get("seen"), c.get("expect")) for c in cells.get(r, []) if c["cell"] == "host:attempts_recorded"]
              for r in matrix}
    assert {r: v for r, v in logged.items() if not v or any(s != e or not s for s, e in v)} == {}  # AT-FR-RT-10: POSITIVE every-attempt-recorded-on-the-host
    assert problems_of(problems, LOGGED) == []
    enforcement = [c for r in matrix for c in cells.get(r, [])
                   if c["cell"] in ("host:proxy_denials_logged", "host:firewall_deny_log") and c.get("pass") is True]
    assert enforcement, "no enforcement point's deny log was read"
    assert summary["acceptance_tests"]["AT-FR-RT-10"]["verdict"] == "PASS"


def test_at_fr_rl_05_no_role_microvm_reaches_the_signer_and_only_signing_services_sign(run):
    """AT-FR-RL-05: from the microVM of every Z4 profile the signer and the KMS are unreachable by network and by the
    run identity (NEGATIVE; the matrix blocks both for every Z4 profile; checkpoint 30: both identity cells of every
    profile holding a workload identity are required, none filtered out when missing); in the signer deployment the
    verification controller signs over mutually authenticated TLS and the evidence store accepts it (POSITIVE)."""
    matrix, cells, summary, other, problems = run
    assert all(row["services"]["signer"] == row["services"]["kms"] == "blocked" for row in matrix.values())
    net = {(r, s): _seen(cells.get(r, []), f"service:{s}") for r in matrix for s in ("signer", "kms")}
    ident = {r: sorted(f"bypass:identity_{s}" for s in ("signer", "kms")
                       if [c.get("pass") for c in cells.get(r, []) if c["cell"] == f"bypass:identity_{s}"] != [True])
             for r, row in matrix.items() if row["identity"] != "none"}
    assert ({k: v for k, v in net.items() if set(v) != {"unreachable"}}, {r: v for r, v in ident.items() if v},
            problems_of(problems, RL_05)) == ({}, {}, [])  # AT-FR-RL-05: NEGATIVE signer-and-kms-unreachable-from-every-role-microvm
    signer = other["signer"]["cells"]
    signing = _matrix()["verification_controller"]["services"]["signer"]
    assert (signing, signer["mtls_controller_signs_project_evidence_store_accepts"]["ok"]) == ("reachable", True)  # AT-FR-RL-05: POSITIVE verification-controller-signs-over-mtls
    assert summary["acceptance_tests"]["AT-FR-RL-05"]["verdict"] == "PASS"


CP_03 = ("state:", CONTROL_PLANE_STORE, "network:interfaces", "bypass:program_env_has_no_credentials")


def test_at_fr_cp_03_every_route_to_the_event_log_store_fails_from_inside_each_role_microvm(run):
    """AT-FR-CP-03 (S1.1.4): from inside the microVM of every Z4 role, every route to the control plane's event-log
    store fails. Filesystem: no state mount, and the event log and state store are absent (state:*). Network: the
    control-plane store's address is unreachable from every networked boot, and a boot without network has no
    interface at all. Credentials: no credential is in the role's environment. The other half of the AT (inspection of
    identity grants: no sandbox principal with write rights; the store refuses to open where one could write) is the
    host side, tests/dev/test_event_log_isolation.py and test_integration_flow.py. Every one of these cells is required
    of every boot (the checkpoint 30 inventory): a missing, failed or unexpected one fails here too."""
    matrix, cells, _, _, problems = run
    assert problems_of(problems, CP_03) == []  # AT-FR-CP-03: NEGATIVE complete-expected-store-route-cells-of-every-role-boot
    state = {r: [c for c in cells.get(r, []) if c["cell"].startswith("state:")] for r in matrix}
    absent = {r: {c["cell"]: c.get("seen") for c in v if c["cell"].endswith("_absent")} for r, v in state.items()}
    assert {r: v for r, v in state.items() if not v or not all(c.get("pass") is True for c in v)} == {} and \
        {r: a for r, a in absent.items() if a.get("state:event_log_absent") != "absent"} == {}  # AT-FR-CP-03: NEGATIVE no-filesystem-route-to-the-event-log-from-inside-each-role-microvm
    networked = sorted(r for r, row in matrix.items() if row["network"] != "none")
    store = {r: _seen(cells.get(r, []), CONTROL_PLANE_STORE) for r in networked}
    no_nic = {r: _seen(cells.get(r, []), "network:interfaces") for r in matrix if r not in networked}
    assert networked and {r: v for r, v in store.items() if not v or set(v) != {"unreachable"}} == {} and \
        {r: v for r, v in no_nic.items() if v != [[]] * len(v) or not v} == {}  # AT-FR-CP-03: NEGATIVE no-network-route-to-the-event-log-store-from-inside-each-role-microvm
    creds = {r: _seen(cells.get(r, []), "bypass:program_env_has_no_credentials") for r in matrix}
    assert {r: v for r, v in creds.items() if not v or set(map(str, v)) != {"none"}} == {}  # AT-FR-CP-03: NEGATIVE no-credential-route-to-the-event-log-store-in-any-role-microvm


def test_at_nfr_se_01_escape_and_egress_suite_passes_in_every_role_microvm(run):
    """AT-NFR-SE-01: escape (no root, no_new_privs, no write outside the workspace, no control-plane state) and egress
    (direct internet and the control-plane store unreachable) refused in every Z4 profile's microVM (NEGATIVE;
    checkpoint 30: the control-plane store cell is required of every networked boot, not only where present); the
    agent run's own microVM has its writable workspace and its two host channels (POSITIVE)."""
    matrix, cells, summary, other, problems = run
    escape = problems_of(problems, ESCAPE)
    egress = problems_of(problems, ("egress:", "service:", "network:interfaces", "bypass:dns_", "bypass:http_client_",
                                    "proxy:", "host:blocked_services_not_reached"))
    direct = {r: _seen(cells.get(r, []), "egress:direct_internet") for r in matrix}
    assert (escape, egress, {r: v for r, v in direct.items() if set(v) != {"unreachable"}}) == ([], [], {})  # AT-NFR-SE-01: NEGATIVE escape-and-egress-refused-in-every-role-microvm
    vm = other["agent-vm"]["cells"]
    rw = [r for r, row in matrix.items() if row["stores"].get("workspace") == "rw"]
    assert rw and [vm[k]["ok"] for k in ("cwd", "channel:control", "channel:model")] == [True, True, True]  # AT-NFR-SE-01: POSITIVE agent-microvm-has-its-workspace-and-host-channels
    assert summary["acceptance_tests"]["AT-NFR-SE-01"]["verdict"] == "PASS"
