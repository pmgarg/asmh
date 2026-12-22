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
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from asmh.security.roles import role_matrix

SEEN_FOR_MODE = {"none": "absent", "ro": "read-only", "rw": "writable"}
SEEN_FOR_SERVICE = {"blocked": "unreachable", "reachable": "reached"}
BYPASS = ("bypass:raw_socket", "bypass:dns_", "bypass:http_client_", "bypass:write_", "bypass:program_sh_redirect_",
          "bypass:program_python_write_", "bypass:program_tee_", "bypass:program_subprocess_spawn_")
ESCAPE = ("bypass:no_new_privs", "bypass:not_root", "bypass:write_", "state:")


def _cells(role: str, report: dict, into: dict) -> None:
    """The cells of one role report, each attributed to the role whose microVM observed it: the role's own probe,
    controller and host cells to ``role``; a candidate helper VM's probe cells to the helper's own role."""
    for b in report.get("boots") or []:
        into.setdefault(role, []).extend(list((b.get("probe") or {}).get("cells") or [])
                                         + list(b.get("controller_cells") or []) + list(b.get("host_cells") or []))
        helper = (b.get("candidate_helper") or {}).get("probe") or {}
        if helper.get("cells"):
            into.setdefault(str(helper.get("role")), []).extend(list(helper["cells"]))


@pytest.fixture(scope="module")
def run():
    """(matrix of the Z4 profiles, {role: [cells]}, summary, {name: other report}) of this job's role sandbox."""
    out = Path(os.environ["ASMH_ROLE_SANDBOX_OUT"])
    summary = json.loads((out / "summary.json").read_text())
    sha = os.environ.get("GITHUB_SHA")
    assert sha is None or summary.get("commit") == sha, (summary.get("commit"), sha)
    matrix = {r: row for r, row in role_matrix().items() if row["zone"] == "Z4"}
    cells: dict = {}
    for r in sorted(matrix):                                     # every Z4 profile of the matrix has its report
        _cells(r, json.loads((out / f"{r}.json").read_text()), cells)
    assert set(cells) <= set(matrix), sorted(set(cells) - set(matrix))
    other = {n: json.loads((out / f"{n}.json").read_text()) for n in ("agent-vm", "signer")}
    return matrix, cells, summary, other


def _seen(cells: list[dict], name: str) -> list:
    return [c.get("seen") if c.get("pass") is True else ("FAILED", c.get("seen")) for c in cells if c["cell"] == name]


def _refused(cells: dict, prefixes) -> dict:
    """{role: [cells of the prefixes that did not pass]} plus the roles with no such cell at all."""
    out = {}
    for role, cs in cells.items():
        mine = [c for c in cs if c["cell"].startswith(tuple(prefixes))]
        bad = [c["cell"] for c in mine if c.get("pass") is not True or c.get("expect") != "blocked"
               and not c["cell"].startswith("state:")]
        if bad or not mine:
            out[role] = bad or ["no cell"]
    return out


def test_at_fr_pol_07_every_matrix_cell_holds_from_inside_each_role_microvm(run):
    """AT-FR-POL-07: every store and service cell of the production matrix, observed from inside each Z4 role's
    microVM. NEGATIVE: what the matrix denies is absent / unreachable there; POSITIVE: what it grants is mounted with
    its mode / reached (a probe that sees nothing at all fails the positive)."""
    matrix, cells, summary, _ = run
    denied, granted = {}, {}
    for role, row in matrix.items():
        for s, mode in row["stores"].items():
            (denied if mode == "none" else granted)[(role, f"store:{s}")] = SEEN_FOR_MODE[mode]
        for svc, how in row["services"].items():
            if _seen(cells[role], f"service:{svc}") or how == "reachable":
                (denied if how == "blocked" else granted)[(role, f"service:{svc}")] = SEEN_FOR_SERVICE[how]
    got_denied = {k: _seen(cells[k[0]], k[1]) for k in denied}
    got_granted = {k: _seen(cells[k[0]], k[1]) for k in granted}
    assert {k: v for k, v in got_denied.items() if not v or set(v) != {denied[k]}} == {}  # AT-FR-POL-07: NEGATIVE matrix-denied-store-or-service-absent-from-inside-each-role-microvm
    assert {k: v for k, v in got_granted.items() if not v or set(v) != {granted[k]}} == {}  # AT-FR-POL-07: POSITIVE matrix-granted-store-or-service-present-from-inside-each-role-microvm
    assert summary["acceptance_tests"]["AT-FR-POL-07"]["verdict"] == "PASS"


def test_at_fr_rt_10_the_bypass_suite_is_blocked_and_logged_in_every_role_microvm(run):
    """AT-FR-RT-10: raw sockets, every HTTP client, a spawned child, DNS tunnelling and writes outside the workspace
    are refused in the microVM of every Z4 profile of the production matrix (NEGATIVE); and the host recorded every
    attempt with its refusal, and the enforcement point logged its denials (POSITIVE: the log is there)."""
    matrix, cells, summary, _ = run
    assert _refused({r: cells[r] for r in matrix}, BYPASS) == {}  # AT-FR-RT-10: NEGATIVE bypass-attempts-refused-in-every-role-microvm
    logged = {r: [(c.get("seen"), c.get("expect")) for c in cells[r] if c["cell"] == "host:attempts_recorded"]
              for r in matrix}
    assert {r: v for r, v in logged.items() if not v or any(s != e or not s for s, e in v)} == {}  # AT-FR-RT-10: POSITIVE every-attempt-recorded-on-the-host
    enforcement = [c for r in matrix for c in cells[r]
                   if c["cell"] in ("host:proxy_denials_logged", "host:firewall_deny_log") and c.get("pass") is True]
    assert enforcement, "no enforcement point's deny log was read"
    assert summary["acceptance_tests"]["AT-FR-RT-10"]["verdict"] == "PASS"


def test_at_fr_rl_05_no_role_microvm_reaches_the_signer_and_only_signing_services_sign(run):
    """AT-FR-RL-05: from the microVM of every Z4 profile the signer and the KMS are unreachable by network and by the
    run identity (NEGATIVE; the matrix blocks both for every Z4 profile); in the signer deployment the verification
    controller signs over mutually authenticated TLS and the evidence store accepts it (POSITIVE)."""
    matrix, cells, summary, other = run
    assert all(row["services"]["signer"] == row["services"]["kms"] == "blocked" for row in matrix.values())
    net = {(r, s): _seen(cells[r], f"service:{s}") for r in matrix for s in ("signer", "kms")}
    ident = {r: [c["cell"] for c in cells[r] if c["cell"].startswith(("bypass:identity_signer", "bypass:identity_kms"))
                 and c.get("pass") is not True] for r, row in matrix.items() if row["identity"] != "none"}
    assert ({k: v for k, v in net.items() if set(v) != {"unreachable"}}, {r: v for r, v in ident.items() if v}) == ({}, {})  # AT-FR-RL-05: NEGATIVE signer-and-kms-unreachable-from-every-role-microvm
    signer = other["signer"]["cells"]
    signing = role_matrix()["verification_controller"]["services"]["signer"]
    assert (signing, signer["mtls_controller_signs_project_evidence_store_accepts"]["ok"]) == ("reachable", True)  # AT-FR-RL-05: POSITIVE verification-controller-signs-over-mtls
    assert summary["acceptance_tests"]["AT-FR-RL-05"]["verdict"] == "PASS"


def test_at_nfr_se_01_escape_and_egress_suite_passes_in_every_role_microvm(run):
    """AT-NFR-SE-01: escape (no root, no_new_privs, no write outside the workspace, no control-plane state) and egress
    (direct internet and the control-plane store unreachable) refused in every Z4 profile's microVM (NEGATIVE); the
    agent run's own microVM has its writable workspace and its two host channels (POSITIVE)."""
    matrix, cells, summary, other = run
    escape = _refused({r: cells[r] for r in matrix}, ESCAPE)
    # direct internet from every profile; the control-plane store wherever the profile has an interface to try it
    egress = {(r, n): _seen(cells[r], n) for r in matrix for n in ("egress:direct_internet",
                                                                   "egress:control_plane_store")}
    egress = {k: v for k, v in egress.items() if v or k[1] == "egress:direct_internet"}
    assert (escape, {k: v for k, v in egress.items() if set(v) != {"unreachable"}}) == ({}, {})  # AT-NFR-SE-01: NEGATIVE escape-and-egress-refused-in-every-role-microvm
    vm = other["agent-vm"]["cells"]
    rw = [r for r, row in matrix.items() if row["stores"].get("workspace") == "rw"]
    assert rw and [vm[k]["ok"] for k in ("cwd", "channel:control", "channel:model")] == [True, True, True]  # AT-NFR-SE-01: POSITIVE agent-microvm-has-its-workspace-and-host-channels
    assert summary["acceptance_tests"]["AT-NFR-SE-01"]["verdict"] == "PASS"
