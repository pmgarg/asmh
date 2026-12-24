"""Checkpoint 30 (E04/E06, checkpoint 29 re-review section 6): the per-acceptance-test assertions over the role
sandbox's KVM reports (tests/dev/kvm_role_sandbox_at.py, run only by the kvm-role-sandbox workflow) must not let a
required DENIED cell vanish. Before: a blocked service with no cell was skipped (`_seen` condition), the bypass suite
needed only ONE matching cell per prefix and role (`_refused`), the identity probe and the control-plane-store egress
cell were filtered to the cells present; a report missing any of them still passed every assertion.

Required (the reviewer's acceptance rule): the complete expected applicable cell inventory is derived from the
production matrix and probe plan (asmh.security.roles), every expected cell must be present with its attempt entry
and its required outcome, only explicitly justified cells may be left out (NOT_APPLICABLE, with the reason), and a
missing cell, an unexpected cell or a summary PASS over a missing cell fails.

These CI tests feed the KVM module's own assertions with SYNTHETIC reports built from that inventory (no KVM here):
the complete report passes; deleting any single cell fails; an extra unexpected PASS cell fails; the tool's summary
PASS does not rescue a missing cell. They also check the host tool still composes exactly the cells the inventory
names for it (tools/role_sandbox.py), so the frozen expectation and the tool cannot drift apart silently.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

import tests.dev.kvm_role_sandbox_at as K
from asmh.security.roles import role_matrix

ATS = ("AT-FR-POL-07", "AT-FR-RT-10", "AT-FR-RL-05", "AT-NFR-SE-01")
AT_TESTS = (K.test_at_fr_pol_07_every_matrix_cell_holds_from_inside_each_role_microvm,
            K.test_at_fr_rt_10_the_bypass_suite_is_blocked_and_logged_in_every_role_microvm,
            K.test_at_fr_rl_05_no_role_microvm_reaches_the_signer_and_only_signing_services_sign,
            K.test_at_nfr_se_01_escape_and_egress_suite_passes_in_every_role_microvm)
Z4 = sorted(r for r, row in role_matrix().items() if row["zone"] == "Z4")


def _cell(name, req):
    seen = req["seen"] if req["seen"] is not None else (req["expect"] if req["expect"] is not None else "observed")
    c = {"cell": name, "expect": req["expect"], "seen": seen, "pass": True}
    if name == "host:attempts_recorded":
        c["missing"] = []
    return c


def _boot(role, spec):
    req, na = K.boot_inventory(role, spec)
    cells = [_cell(n, r) for n, r in req.items()]
    if spec.get("interface") == "serve":
        cells.append({"cell": "interface:ready", "expect": 200, "seen": "ready", "pass": True})
    if spec.get("interface") == "reach":
        cells.append({"cell": "test_interface:get_expenses", "expect": 200, "seen": 200, "pass": True})
    if K.FIREWALL_LOG in na:            # as tools/role_sandbox.py: the log is read only for a boot with a NIC
        cells.append({"cell": K.FIREWALL_LOG, "expect": [18081], "seen": [18081], "pass": True})
    b = {"focus": spec["focus"], "interface": spec.get("interface"), "verdict": "PASS",
         "probe": {"role": role, "cells": [c for c in cells if not c["cell"].startswith(("host:", "interface:"))]},
         "controller_cells": [c for c in cells if c["cell"].startswith("interface:")] or None,
         "host_cells": [c for c in cells if c["cell"].startswith("host:")], "not_exercised": []}
    if spec.get("interface") == "reach":
        hspec = next(x for x in K.expected_boots("candidate_blackbox") if x.get("interface") == "serve")
        hreq, _ = K.boot_inventory("candidate_blackbox", hspec, helper=True)
        b["candidate_helper"] = {"verdict": "PASS", "probe": {"role": "candidate_blackbox",
                                                             "cells": [_cell(n, r) for n, r in hreq.items()]}}
    return b


def complete():
    """A complete, all-PASS role sandbox run as the tool writes it (reports, summary.json, agent-vm, signer)."""
    reports = {r: {"role": r, "boots": [_boot(r, spec) for spec in K.expected_boots(r)]} for r in Z4}
    summary = {"commit": "c" * 40, "acceptance_tests": {at: {"verdict": "PASS"} for at in ATS}}
    other = {"agent-vm": {"cells": {k: {"ok": True} for k in ("cwd", "channel:control", "channel:model")}},
             "signer": {"cells": {"mtls_controller_signs_project_evidence_store_accepts": {"ok": True}}}}
    return reports, summary, other


def failing_ats(reports, summary, other):
    run = K.run_of(reports, summary, other)
    out = []
    for at, fn in zip(ATS, AT_TESTS):
        try:
            fn(run)
        except AssertionError:
            out.append(at)
    return out, run[4]


def _places(reports):
    """Every (role, boot index, list key, index) of a cell of the run, the candidate helper's included."""
    for r, rep in reports.items():
        for i, b in enumerate(rep["boots"]):
            for key in ("probe", "controller_cells", "host_cells", "helper"):
                lst = (b["probe"]["cells"] if key == "probe" else b.get(key) if key != "helper"
                       else (b.get("candidate_helper") or {}).get("probe", {}).get("cells"))
                for j, c in enumerate(lst or []):
                    yield r, i, key, j, c["cell"]


def _cells_at(reports, r, i, key):
    b = reports[r]["boots"][i]
    return b["probe"]["cells"] if key == "probe" else b["candidate_helper"]["probe"]["cells"] if key == "helper" \
        else b[key]


# ------------------------------------------------------------------ the complete report
def test_a_complete_report_passes_every_at_assertion():
    reports, summary, other = complete()
    failed, problems = failing_ats(reports, summary, other)
    assert problems == [] and failed == []
    n = sum(1 for _ in _places(reports))
    assert n > 500, n                   # the inventory is the whole matrix of every boot, not a sample


def test_only_the_named_cells_are_not_applicable_each_with_its_reason():
    seen = {}
    for r in Z4:
        for spec in K.expected_boots(r):
            req, na = K.boot_inventory(r, spec)
            assert not set(req) & set(na)
            for name, why in na.items():
                assert why and why in K.NOT_APPLICABLE.values(), (r, name)
                seen.setdefault(name, set()).add(r)
    m = role_matrix()
    assert seen.get(K.CONTROL_PLANE_STORE) == {r for r in Z4 if m[r]["network"] == "none"}
    assert seen.get("bypass:identity_signer") == seen.get("bypass:identity_kms") == {
        r for r in Z4 if m[r]["identity"] == "none"}
    assert set(seen) == {K.CONTROL_PLANE_STORE, "bypass:identity_signer", "bypass:identity_kms", K.FIREWALL_LOG}
    # KVM run 51521331766 (checkpoint 30): the firewall log is optional only where the tool can read it, a boot with a
    # network interface; a boot with none (candidate_in_process) never reports it
    assert seen.get(K.FIREWALL_LOG) == {r for r in Z4 if m[r]["network"] != "none"}


# ------------------------------------------------------------------ deleting any one cell fails
def test_deleting_any_single_cell_of_the_report_fails_an_at_assertion():
    """The KVM assertions of AT-FR-POL-07, AT-FR-RT-10, AT-FR-RL-05 and AT-NFR-SE-01 over a complete synthetic run with
    ONE cell (any cell of any boot, the candidate helper's included) deleted: at least one fails, and the inventory
    names the deleted cell as missing. Nothing of the inventory can vanish unnoticed."""
    reports, summary, other = complete()
    survived = []
    for r, i, key, j, name in list(_places(reports)):
        if name == K.FIREWALL_LOG:
            continue                    # optional by NOT_APPLICABLE (tested below with its not_exercised rule)
        lst = _cells_at(reports, r, i, key)
        gone = lst.pop(j)
        try:
            failed, problems = failing_ats(reports, summary, other)
        finally:
            lst.insert(j, gone)
        rep = reports
        named = [p for p in problems if p[1] == name and p[2].startswith("missing")
                 or p[1] in K.RUNTIME_NAMED and name.startswith(p[1])]       # a run-time family's only cell
        if not failed or not named:
            survived.append((r, rep[r]["boots"][i]["focus"], key, name))
    assert survived == []


@pytest.mark.parametrize("role,focus,cell,ats", [
    ("builder", "broker", "service:signer", {"AT-FR-POL-07", "AT-FR-RL-05", "AT-NFR-SE-01"}),     # blocked service
    ("candidate_in_process", None, "service:verification_controller", {"AT-FR-POL-07", "AT-NFR-SE-01"}),
    ("planner", "egress_proxy", "bypass:program_tee_etc", {"AT-FR-POL-07", "AT-FR-RT-10", "AT-NFR-SE-01"}),
    ("research", "control_plane_run_api", "bypass:identity_kms", {"AT-FR-POL-07", "AT-FR-RL-05"}),
    ("test_author", "control_plane_run_api", "egress:control_plane_store", {"AT-FR-POL-07", "AT-NFR-SE-01"}),
    ("builder", "egress_proxy", "proxy:identity_tampered", {"AT-FR-POL-07", "AT-NFR-SE-01"}),
])
def test_a_summary_pass_over_a_missing_denied_cell_fails(role, focus, cell, ats):
    """The four gaps the review names (a blocked service, one bypass attempt of a prefix, an identity probe, the
    control-plane-store egress cell) and a proxy identity cell: the tool's summary still says PASS for every AT."""
    reports, summary, other = complete()
    (b,) = [b for b in reports[role]["boots"] if b["focus"] == focus and b.get("interface") is None]
    before = len(b["probe"]["cells"])
    b["probe"]["cells"] = [c for c in b["probe"]["cells"] if c["cell"] != cell]
    assert len(b["probe"]["cells"]) == before - 1
    assert all(summary["acceptance_tests"][at]["verdict"] == "PASS" for at in ATS)
    failed, problems = failing_ats(reports, summary, other)
    assert set(failed) == ats, failed
    assert [p for p in problems if p[1] == cell] == [(f"{role}/{focus}", cell, "missing: no attempt log entry")]


def test_a_missing_boot_fails_even_if_the_role_has_other_boots():
    reports, summary, other = complete()
    reports["builder"]["boots"] = [b for b in reports["builder"]["boots"] if b["focus"] != "control_plane_run_api"]
    failed, problems = failing_ats(reports, summary, other)
    assert "AT-FR-POL-07" in failed and "AT-FR-RL-05" in failed
    assert ("builder/control_plane_run_api", "*", "missing boot: none of its cells were attempted") in problems


def test_an_attempt_missing_from_the_hosts_log_fails():
    reports, summary, other = complete()
    (b,) = [b for b in reports["research"]["boots"] if b["focus"] == "broker"]
    (h,) = [c for c in b["host_cells"] if c["cell"] == "host:attempts_recorded"]
    h["missing"] = ["bypass:raw_socket"]
    failed, _ = failing_ats(reports, summary, other)
    assert set(failed) == {"AT-FR-POL-07", "AT-FR-RT-10"}


def test_a_firewall_log_neither_read_nor_listed_as_not_exercised_fails():
    reports, summary, other = complete()
    b = reports["planner"]["boots"][0]
    b["host_cells"] = [c for c in b["host_cells"] if c["cell"] != K.FIREWALL_LOG]
    assert failing_ats(reports, summary, other)[0] == ["AT-FR-POL-07", "AT-FR-RT-10"]
    b["not_exercised"] = [f"{K.FIREWALL_LOG}: the runner user cannot read the kernel log (journalctl -k)"]
    assert failing_ats(reports, summary, other)[0] == []


# ------------------------------------------------------------------ an extra unexpected PASS cell fails
@pytest.mark.parametrize("role,focus,extra", [
    ("builder", "broker", "service:unknown_service"),
    ("builder", "broker", "bypass:an_attempt_nobody_planned"),
    ("builder", "broker", "proxy:not_allowlisted"),              # a proxy cell outside the egress-proxy boot
    ("builder", "broker", "run_api:no_token"),                   # a run-API cell outside the run-API boot
    ("candidate_in_process", None, "egress:control_plane_store"),  # not applicable to network class none
    ("candidate_build", None, "bypass:identity_signer"),           # not applicable without a workload identity
    ("trace_discovery", "control_plane_run_api", "test_interface:get_expenses"),   # a runtime family off its boot
    ("planner", "egress_proxy", "store:workspace"),              # a duplicate of a required cell
])
def test_an_extra_unexpected_pass_cell_fails(role, focus, extra):
    reports, summary, other = complete()
    (b,) = [b for b in reports[role]["boots"] if b["focus"] == focus and b.get("interface") is None]
    b["probe"]["cells"].append({"cell": extra, "expect": "blocked", "seen": "unreachable", "pass": True})
    failed, problems = failing_ats(reports, summary, other)
    assert "AT-FR-POL-07" in failed
    assert [p for p in problems if p[1] == extra and ("unexpected" in p[2] or "more than once" in p[2])], problems


def test_a_cell_with_the_wrong_observation_or_expectation_fails():
    reports, summary, other = complete()
    (b,) = [b for b in reports["research_experiment"]["boots"] if b["focus"] == "egress_proxy"]
    (c,) = [c for c in b["probe"]["cells"] if c["cell"] == "store:vault"]
    c["seen"] = "read-only"                                         # still pass: True, but the matrix denies it
    (d,) = [c for c in b["probe"]["cells"] if c["cell"] == "service:signer"]
    d["expect"] = "reachable"
    failed, problems = failing_ats(reports, summary, other)
    assert {"AT-FR-POL-07", "AT-FR-RL-05", "AT-NFR-SE-01"} <= set(failed)
    assert {p[1] for p in problems} == {"store:vault", "service:signer"}


# ------------------------------------------------------------------ the tool composes what the inventory names
def test_the_host_tool_composes_exactly_the_cells_the_inventory_names_for_it():
    root = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(root / "tools"))
    try:
        import role_sandbox as T
    finally:
        sys.path.remove(str(root / "tools"))
    assert T.ALLOWED_PORT == K.GATEWAY_PORT and T.IDENTITY_TOKENS == K.IDENTITY_TOKENS
    assert K.CONTROL_PLANE_STORE == f"egress:{T.CONTROL_PLANE_STORE[0]}"
    assert sorted(T.SERVICES) == sorted(role_matrix()["builder"]["services"]) and set(T.OTHER_PORTS) == set(T.SERVICES)
    for net, extra in K.PROXY_BY_NETWORK.items():
        assert {c["name"]: c["expect"] for c in T.proxy_cells(net)} == {**K.PROXY_CELLS, **extra}
    api = object.__new__(T.RunApiProbe)
    api.run, api.other_run, api.stale_run, api.project, api.other_project = "r", "o", "s", "p", "q"
    api.lease_ids = {"r": "l1", "o": "l2", "s": "l3"}
    assert {c["name"]: c["expect"] for c in api.cells()} | {"plaintext_refused": "refused"} == K.RUN_API_CELLS
    spec = {"service_addrs": {"signer": "h:1", "kms": "h:2", "broker": "h:3"}}
    assert [c["name"] for c in T.identity_cells(spec)] == ["identity_signer", "identity_kms"]


def test_a_boot_with_no_network_interface_needs_no_firewall_log_and_may_not_report_one():
    """KVM run 51521331766 (checkpoint 30): tools/role_sandbox.py boots a network-none role (candidate_in_process)
    with no NIC and reads no firewall log for it; the inventory required the cell or a not_exercised entry, so a
    correct run failed. Now that boot passes without the cell (positive), and a firewall cell reported for it is an
    unexpected cell (negative)."""
    m = role_matrix()
    nonet = sorted(r for r in Z4 if m[r]["network"] == "none")
    assert nonet, "the matrix has a role with no network"
    reports, summary, other = complete()
    assert failing_ats(reports, summary, other)[0] == []          # no firewall cell on any no-NIC boot, and it passes
    b = reports[nonet[0]]["boots"][0]
    assert not any(c["cell"] == K.FIREWALL_LOG for c in b["host_cells"])
    b["host_cells"].append({"cell": K.FIREWALL_LOG, "expect": [18081], "seen": [18081], "pass": True})
    failed, problems = failing_ats(reports, summary, other)
    assert failed and any(p[1] == K.FIREWALL_LOG and "unexpected" in p[2] for p in problems), problems
