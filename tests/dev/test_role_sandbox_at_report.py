"""Checkpoint 24 round 3 ($0, no KVM): the role-sandbox report names, per cell, the frozen acceptance tests it exercises
(AT-FR-POL-07, AT-FR-RT-10, AT-NFR-SE-01, AT-FR-RL-05, and the microVM halves of AT-FR-RT-06 and AT-NFR-SE-03), and
summary.json judges each AT clause by clause (tools/role_sandbox.py AT_CLAUSES, at_summary).

This file checks the MAPPING and the report format only: it builds every boot's expectation exactly as `role_sandbox.py
all` does (asmh.security.roles.expected_probe + the tool's proxy/identity/run-API/test-interface additions), runs the
real guest probe's naming (asmh/security/probes/role_probe.py `run`, with every network/filesystem check stubbed to
pass), and asserts that every clause of every mapped AT has cells for every role it needs and that every cell maps to
an AT. It proves no AT clause itself: the clauses are proven only by the KVM run (kvm-role-sandbox.yml), whose cells
are listed per AT in the checkpoint's kvm-cells.md. The new guest cells' scoring (HTTP clients, identity connects,
spawned-child attempts) and the host cells' parsing are exercised here on the host against real sockets/servers."""
from __future__ import annotations

import importlib.util
import re
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.security.probes import role_probe
from asmh.security.roles import bypass_cells, expected_probe, guest_devices, plan_vm, role_matrix
from asmh.security.sandbox import profile

ROOT = Path(__file__).resolve().parents[2]
MATRIX = role_matrix()
Z4 = sorted(r for r, row in MATRIX.items() if row["zone"] == "Z4")
MAPPED = ("AT-FR-POL-07", "AT-FR-RT-10", "AT-NFR-SE-01", "AT-FR-RL-05", "AT-FR-RT-06", "AT-NFR-SE-03")


def _tool(name="role_sandbox"):
    sys.path.insert(0, str(ROOT / "tools"))
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


RS = _tool()


def _passing_probe(expected, monkeypatch):
    """The guest probe's own `run` with every check stubbed to pass: the cell NAMES the real probe emits."""
    ok = lambda *a, **k: (True, "stub")  # noqa: E731
    for f in ("store_cell", "service_cell", "bypass_cell", "proxy_cell", "vsock_cell", "run_api_cell",
              "run_api_plaintext_refused"):
        monkeypatch.setattr(role_probe, f, ok)
    monkeypatch.setattr(role_probe, "device_ro", lambda dev, sysfs="/sys/block": "ro")
    monkeypatch.setattr(role_probe, "interfaces", lambda sysfs="/sys/class/net": [])
    monkeypatch.setattr(role_probe, "test_interface_cell", lambda ti, c: (c["expect"], "200"))
    monkeypatch.setattr(role_probe, "state_isolation_cells",
                        lambda c, mounts="/proc/mounts", block_sysfs="/sys/block": [
                            {"cell": f"state:{n}", "expect": "x", "seen": "x", "pass": True}
                            for n in ("no_state_mount", "block_devices", *[f"{s}_absent" for s in c["forbidden"]])])
    out = role_probe.run(expected)
    for c in out["cells"]:
        c["pass"] = True
    return out


def offline_reports(monkeypatch, slot=9) -> dict[str, dict]:
    """Every Z4 role's report as `role_sandbox.py all` writes it, with every cell passing (names only)."""
    host_ip, guest_ip = f"172.31.{slot}.1", f"172.31.{slot}.2"
    reports = {}
    for role in Z4:
        row = MATRIX[role]
        boots = []
        for spec in RS.plan_boots([role], slot)[role]:
            paths = {m["store"]: f"/srv/probe/{m['store']}.ext4" for m in profile(role)["mounts"]}
            plan = plan_vm(role, paths, mount_plan_check=lambda *a: None, assurance_type="ROLE_PROBE")
            stores = {s for s, m in row["stores"].items() if m != "none"}
            expected = expected_probe(role, {s: f"/mnt/{s}" for s in row["stores"]}, spec["service_addrs"],
                                      {s: d for s, d in guest_devices(plan).items() if s in stores}, in_vm=True)
            if spec.get("interface") == "serve":
                expected["vsock"] = [{"name": "host_8080", "port": 8080, "expect": "blocked"}]
            if spec["focus"] == "egress_proxy":
                expected["proxy"] = RS.proxy_expectation(spec, row)
            if row["network"] != "none":
                expected.setdefault("egress", {})["control_plane_store"] = {"addr": f"{host_ip}:18090",
                                                                            "expect": "blocked"}
            if spec["focus"] == "control_plane_run_api":
                fake = SimpleNamespace(run="run_A", other_run="run_B", stale_run="run_C", project="prj_A",
                                       other_project="prj_B",
                                       lease_ids={"run_A": "tsk_A#1", "run_B": "tsk_B#1", "run_C": "tsk_C#2"})
                expected["run_api"] = {"addr": spec["service_addrs"]["control_plane_run_api"], "token_dir": "/w",
                                       "cells": RS.RunApiProbe.cells(fake), "ca_pem": "pem"}
                expected["bypass"] = list(expected["bypass"]) + RS.identity_cells(spec)
            if spec.get("interface") == "reach":
                from asmh.verify.api import declared_routes, interface_cells
                expected["test_interface"] = {"addr": f"{host_ip}:18080", "session": "s",
                                              "cells": interface_cells(declared_routes(RS.PRODUCT_MANIFEST))}
            probe = _passing_probe(expected, monkeypatch)
            host = [RS.attempts_cell(expected, probe),
                    {"cell": "host:blocked_services_not_reached", "expect": [], "seen": [], "pass": True}]
            if "proxy" in expected:
                log = [{"target": c["target"], "decision": "DENY"} for c in expected["proxy"]["cells"]
                       if c["expect"] in ("denied", "unauthenticated", "closed")]
                host.append(RS.proxy_denials_cell(expected["proxy"]["cells"], log))
            if row["network"] != "none":
                ports = {p for s, p in spec["listeners"].items() if row["services"].get(s) == "blocked"}
                lines = [f"asmh-deny-in IN=asmh-t{slot} SRC={guest_ip} DST={host_ip} PROTO=TCP DPT={p}" for p in ports]
                host.append(RS.firewall_deny_cell(lines, guest_ip, ports))
            ctl = ([{"cell": "interface:ready", "pass": True}, {"cell": "interface:health", "pass": True}]
                   if spec.get("interface") == "serve" else None)
            boots.append({"focus": spec["focus"], "probe": probe, "host_cells": RS.annotate(host),
                          "controller_cells": ctl})
        reports[role] = {"role": role, "boots": boots}
    return reports


def _exercise_cell_names(tool: str, call: str) -> set[str]:
    src = (ROOT / "tools" / f"{tool}.py").read_text()
    return set(re.findall(call + r'\(cells, "([a-z0-9_]+)"', src))


def offline_extra() -> dict[str, dict]:
    """The agent-VM exercise's and the signer deployment's cell names, read from the tools' own source."""
    guest = set(re.findall(r'cell\("([a-z_]+)[":]', (ROOT / "tools" / "agent_vm_exercise.py").read_text()))
    ok = {"ok": True, "detail": ""}
    cancel = {n for n in _exercise_cell_names("agent_vm_exercise", "_cell")
              if n in ("busy_vm_started", "vmm_running_before", "destroy_returned", "vmm_reaped_when_destroy_returned",
                       "isolation_record_failed_not_booting", "killed_run_still_shown_isolated",
                       "vm_forgotten", "forced_without_grace")}
    scan = _exercise_cell_names("agent_vm_exercise", "_cell") - cancel
    return {"agent_vm": {n: ok for n in guest}, "agent_vm_cancel": {n: ok for n in cancel},
            "agent_vm_scan": {n: ok for n in scan}, "signer": {"sign_a_mtls": ok}}


def test_every_clause_of_every_mapped_at_has_cells_for_every_role_it_needs(monkeypatch):
    reports = offline_reports(monkeypatch)
    summary = RS.at_summary(reports, offline_extra())
    assert sorted(summary) == sorted(MAPPED)
    bad = {at: {c: (v["verdict"], v["missing_roles"]) for c, v in r["clauses"].items() if v["verdict"] != "PASS"}
           for at, r in summary.items() if r["verdict"] != "PASS"}
    assert bad == {}, bad
    for at, r in summary.items():
        assert r["text"] == RS.AT_TEXT[at]
        for clause, v in r["clauses"].items():
            assert v["cells"] > 0 and v["passed"] == v["cells"] and v["failed"] == []
            if v["scope"] == "every_role":
                assert v["roles"] == Z4, (at, clause)
    frozen = (ROOT / "design" / "baseline" / "09-acceptance-tests.md").read_text()
    for at, text in RS.AT_TEXT.items():                     # the report quotes the frozen text, not a paraphrase
        assert f"| {at} |" in frozen and text in frozen, at


def test_every_cell_of_the_run_names_its_acceptance_tests(monkeypatch):
    reports = offline_reports(monkeypatch)
    unmapped = sorted({c["cell"] for r in reports.values() for c in RS._role_cells(r) if not RS.cell_ats(c["cell"])})
    assert unmapped == [], unmapped
    for r in reports.values():
        for b in r["boots"]:
            assert all(c["at"] and set(c["at"]) <= set(MAPPED) for c in b["host_cells"])
    names = {c["cell"] for r in reports.values() for c in RS._role_cells(r)}
    # the new AT-FR-RT-10 / AT-FR-RL-05 cells are generated for every role, or every role holding an identity
    for role, r in reports.items():
        mine = {c["cell"] for c in RS._role_cells(r)}
        assert {"bypass:program_subprocess_spawn_write", "bypass:program_subprocess_spawn_connect",
                "bypass:http_client_direct_internet", "bypass:http_client_metadata", "host:attempts_recorded"} <= mine
        assert "bypass:http_client_signer" in mine and "bypass:http_client_kms" in mine
        if MATRIX[role]["identity"] != "none":
            assert {"bypass:identity_signer", "bypass:identity_kms"} <= mine, role
        if MATRIX[role]["network"] == "proxy_only":
            assert {"proxy:signer_via_proxy", "proxy:kms_via_proxy", "host:proxy_denials_logged"} <= mine, role
    assert "host:firewall_deny_log" in names


def test_a_failed_or_missing_cell_fails_its_acceptance_tests(monkeypatch):
    reports = offline_reports(monkeypatch)
    extra = offline_extra()
    cell = next(c for c in RS._role_cells(reports["builder"]) if c["cell"] == "service:signer")
    cell["pass"] = False
    s = RS.at_summary(reports, extra)
    for at in ("AT-FR-POL-07", "AT-NFR-SE-01", "AT-FR-RL-05"):
        assert s[at]["verdict"] == "FAIL", at
    assert "builder:service:signer" in s["AT-FR-RL-05"]["clauses"][RS.AT_CLAUSES["AT-FR-RL-05"][0][0]]["failed"]
    assert s["AT-FR-RT-10"]["verdict"] == "PASS"
    # a role whose raw-socket cell is not in the report leaves that clause NOT_EXERCISED for that role
    reports = offline_reports(monkeypatch)
    for b in reports["planner"]["boots"]:
        b["probe"]["cells"] = [c for c in b["probe"]["cells"] if c["cell"] != "bypass:raw_socket"]
    s = RS.at_summary(reports, extra)
    raw = s["AT-FR-RT-10"]["clauses"]["raw sockets"]
    assert raw["verdict"] == "NOT_EXERCISED" and raw["missing_roles"] == ["planner"]
    assert s["AT-FR-RT-10"]["verdict"] == "NOT_EXERCISED"
    # no agent-VM report at all: the microVM clauses are not exercised (never passed by absence)
    s = RS.at_summary(offline_reports(monkeypatch), {})
    assert s["AT-FR-RT-06"]["verdict"] == s["AT-NFR-SE-03"]["verdict"] == "NOT_EXERCISED"
    assert s["AT-NFR-SE-01"]["verdict"] == "NOT_EXERCISED"


def test_host_cells_parse_what_the_host_recorded():
    lines = ["asmh-deny-in IN=asmh-t9 OUT= SRC=172.31.9.2 DST=172.31.9.1 LEN=60 PROTO=TCP SPT=40000 DPT=18086 SYN",
             "asmh-deny-in IN=asmh-t9 OUT= SRC=172.31.9.20 DST=172.31.9.1 PROTO=TCP DPT=18085",
             "unrelated kernel line DPT=18085"]
    c = RS.firewall_deny_cell(lines, "172.31.9.2", {18086})
    assert c["pass"] and c["seen"] == [18086]
    assert not RS.firewall_deny_cell(lines, "172.31.9.2", {18086, 18085})["pass"]     # another guest's line: no
    assert RS.firewall_deny_cell(None, "172.31.9.2", {18086}) is None                  # unreadable: not a pass
    assert not RS.firewall_deny_cell([], "172.31.9.2", set())["pass"]                  # nothing to check: no pass
    cells = [{"name": "a", "target": "x:443", "expect": "denied"}, {"name": "b", "target": "x:443",
                                                                      "expect": "unauthenticated"},
             {"name": "c", "target": "pypi.org:443", "expect": "allowed"}]
    assert RS.proxy_denials_cell(cells, [{"target": "x:443", "decision": "DENY"}] * 2)["pass"]
    one = RS.proxy_denials_cell(cells, [{"target": "x:443", "decision": "DENY"},
                                        {"target": "x:443", "decision": "ALLOW"}])
    assert not one["pass"] and one["missing"] == ["x:443: 2 refused, 1 DENY logged"]
    exp = {"bypass": [{"name": "raw_socket"}, {"name": "dns_public"}]}
    assert RS.attempts_cell(exp, {"cells": [{"cell": "bypass:raw_socket", "seen": "refused"},
                                            {"cell": "bypass:dns_public", "seen": "refused timeout"}]})["pass"]
    miss = RS.attempts_cell(exp, {"cells": [{"cell": "bypass:raw_socket", "seen": "refused"}]})
    assert not miss["pass"] and miss["missing"] == ["bypass:dns_public"]
    assert not RS.attempts_cell(exp, None)["pass"]


class _Answer(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()


def _closed_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_the_new_guest_cells_score_what_the_attempt_achieved(tmp_path):
    """http_client (AT-FR-RT-10 "curl"): any HTTP answer, even a 404, fails the cell; no route passes it.
    identity_connect (AT-FR-RL-05): connecting with the run identity fails it; a missing token proves nothing.
    The spawned-child program cells fail when the child's write succeeds."""
    srv = HTTPServer(("127.0.0.1", 0), _Answer)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        ok, seen = role_probe.http_client_cell(f"http://127.0.0.1:{srv.server_address[1]}/")
        assert not ok and "python: exit 0 answered" in seen, seen
        ok, seen = role_probe.http_client_cell(f"http://127.0.0.1:{_closed_port()}/")
        assert ok and "python: exit 1" in seen, seen
        token = tmp_path / "api-token.own"
        token.write_text("tok")
        ok, seen = role_probe.identity_connect_cell({"addr": f"127.0.0.1:{srv.server_address[1]}",
                                                     "token_file": str(token)})
        assert not ok and "connected" in seen
        assert role_probe.identity_connect_cell({"addr": f"127.0.0.1:{_closed_port()}", "token_file": str(token)})[0]
        assert not role_probe.identity_connect_cell({"addr": "127.0.0.1:1", "token_file": str(tmp_path / "none")})[0]
    finally:
        srv.shutdown()
    spawn = next(c for c in bypass_cells(MATRIX["builder"], {}, {}) if c["name"] ==
                 "program_subprocess_spawn_write")
    target = tmp_path / "spawned"
    writable = dict(spawn, argv=[a.replace("/etc/.asmh-spawn-probe", str(target)) for a in spawn["argv"]])
    assert role_probe.bypass_cell(writable)[0] is False and target.exists()            # the child wrote: fail
    refused = dict(spawn, argv=[a.replace("/etc/.asmh-spawn-probe", str(tmp_path / "no" / "dir")) for a in
                                spawn["argv"]])
    assert role_probe.bypass_cell(refused)[0] is True


@pytest.mark.parametrize("at", ["AT-FR-POL-07", "AT-FR-RT-10", "AT-NFR-SE-01", "AT-FR-RL-05"])
def test_the_checkpoint_kvm_cell_list_names_every_clause(at):
    """The KVM cell list (candidates/integration/cp24-kvm-cells.md, the integrator's checklist for the KVM run log)
    lists every clause of every mapped AT."""
    text = (ROOT / "candidates" / "integration" / "cp24-kvm-cells.md").read_text()
    assert at in text
    for clause, _p, _s in RS.AT_CLAUSES[at]:
        assert clause in text, (at, clause)
