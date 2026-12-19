"""S1.4.4 / S1.5.1 / S1.5.6: role VM configs, probe boot plans, the role pre-init and the host tool's image building
(everything of tools/role_sandbox.py except the Firecracker boot itself, which runs on the KVM runner:
.github/workflows/kvm-role-sandbox.yml)."""
from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from asmh.core.interfaces import PolicyDenied
from asmh.security.probes import role_probe
from asmh.security.roles import (DIRECT_INTERNET, ROLE_INIT, TEST_INTERFACE, check_role_vm_config, expected_probe,
                                 guest_devices, plan_vm, probe_boots, role_matrix, role_vm_config)
from asmh.security.sandbox import BOOT_ARGS_BASE, profile

ROOT = Path(__file__).resolve().parents[2]
MATRIX = role_matrix()
Z4 = sorted(r for r, row in MATRIX.items() if row["zone"] == "Z4")
PORTS = {s: 18081 + i for i, s in enumerate(sorted(next(iter(MATRIX.values()))["services"]))}
HAVE_E2FS = bool(shutil.which("mkfs.ext4") and shutil.which("debugfs"))


def _tool():
    spec = importlib.util.spec_from_file_location("role_sandbox", ROOT / "tools" / "role_sandbox.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _plan(role, tmp_path):
    paths = {m["store"]: str(tmp_path / f"{m['store']}.ext4") for m in profile(role)["mounts"]}
    return plan_vm(role, paths, mount_plan_check=lambda *a: None, assurance_type="ROLE_PROBE")


def _cfg(plan, tmp_path):
    nic = plan.network != "none"
    return role_vm_config(plan, kernel="/k/vmlinux", rootfs="/r/rootfs.ext4", job_drive=str(tmp_path / "job.ext4"),
                          base_boot_args=BOOT_ARGS_BASE, tap="asmh-t9" if nic else None,
                          guest_ip="172.31.9.2" if nic else None, host_ip="172.31.9.1" if nic else None)


@pytest.mark.parametrize("role", Z4)
def test_role_vm_config_matches_plan(role, tmp_path):
    plan = _plan(role, tmp_path)
    cfg = _cfg(plan, tmp_path)
    assert check_role_vm_config(cfg, plan) == []
    args = cfg["boot-source"]["boot_args"]
    assert "init=/asmh-role-init" in args and "init=/asmh-init" not in args
    devs = guest_devices(plan)
    for d in plan.drives:
        assert f"asmh.store={devs[d['drive_id']]}:{d['drive_id']}:{'ro' if d['is_read_only'] else 'rw'}" in args
    assert [d["drive_id"] for d in cfg["drives"][:2]] == ["rootfs", "job"]
    assert bool(cfg.get("network-interfaces")) == (MATRIX[role]["network"] != "none")
    assert "mmds-config" not in cfg and "vsock" not in cfg
    if MATRIX[role]["network"] == TEST_INTERFACE:                # the declared test interface, nothing else
        v = role_vm_config(plan, kernel="/k/vmlinux", rootfs="/r/rootfs.ext4", job_drive=str(tmp_path / "job.ext4"),
                           base_boot_args=BOOT_ARGS_BASE, tap="asmh-t9", guest_ip="172.31.9.2", host_ip="172.31.9.1",
                           vsock_uds="/tmp/x/v.sock")
        assert v["vsock"] == {"guest_cid": 3, "uds_path": "/tmp/x/v.sock"} and check_role_vm_config(v, plan) == []
    else:
        with pytest.raises(PolicyDenied):
            role_vm_config(plan, kernel="k", rootfs="r", job_drive="j", base_boot_args=BOOT_ARGS_BASE,
                           tap=cfg.get("network-interfaces", [{}])[0].get("host_dev_name"),
                           guest_ip="172.31.9.2", host_ip="172.31.9.1", vsock_uds="/tmp/x/v.sock")


def test_check_role_vm_config_catches_tampering(tmp_path):
    plan = _plan("research_experiment", tmp_path)
    good = _cfg(plan, tmp_path)

    def broken(f):
        c = json.loads(json.dumps(good))
        f(c)
        return check_role_vm_config(c, plan, state_dirs=(str(tmp_path / "state"),))
    ro_i = next(i for i, d in enumerate(good["drives"]) if d["drive_id"] == "context_bundle")
    assert broken(lambda c: c["drives"][ro_i].update(is_read_only=False))          # ro store made writable
    assert broken(lambda c: c["drives"].append({"drive_id": "vault", "path_on_host": "/v", "is_read_only": True}))
    assert broken(lambda c: c["drives"][0].update(is_read_only=False))
    assert broken(lambda c: c.update({"vsock": {}}))
    assert broken(lambda c: c.update({"vsock": {"guest_cid": 3, "uds_path": "/tmp/v.sock"}}))   # not a test-interface role
    judge = _plan("semantic_judge", tmp_path)
    jc = _cfg(judge, tmp_path)
    for bad in ({"guest_cid": 2, "uds_path": "/tmp/v.sock"}, {"guest_cid": 3, "uds_path": "rel.sock"},
                {"guest_cid": 3, "uds_path": "/tmp/v.sock", "vsock_id": "x"}):
        assert check_role_vm_config({**jc, "vsock": bad}, judge)
    assert broken(lambda c: c.update({"mmds-config": {}}))
    assert broken(lambda c: c.pop("network-interfaces"))
    assert broken(lambda c: c["drives"][3].update(path_on_host=str(tmp_path / "state" / "x")))
    none_plan = _plan("candidate_in_process", tmp_path)
    c = _cfg(none_plan, tmp_path)
    c["network-interfaces"] = [{"iface_id": "eth0", "host_dev_name": "asmh-t9"}]
    assert check_role_vm_config(c, none_plan)
    with pytest.raises(PolicyDenied):
        role_vm_config(none_plan, kernel="k", rootfs="r", job_drive="j", base_boot_args=BOOT_ARGS_BASE, tap="t")
    with pytest.raises(PolicyDenied):
        role_vm_config(plan, kernel="k", rootfs="r", job_drive="j", base_boot_args=BOOT_ARGS_BASE)


@pytest.mark.parametrize("role", Z4)
def test_probe_boots_exercise_every_service_cell(role):
    boots = probe_boots(role, "172.31.9.1", 18080, PORTS)
    row = MATRIX[role]
    reachable = {s for s, v in row["services"].items() if v == "reachable"}
    iface = {"test_interface"} if row["network"] == TEST_INTERFACE else set()
    assert {b["focus"] for b in boots} == (reachable or {None}) | iface
    for b in boots:
        on_allowed = [s for s, p in b["listeners"].items() if p == 18080]
        assert on_allowed == ([b["focus"]] if b["focus"] in reachable else [])
        for s, v in row["services"].items():
            if v == "blocked":
                assert b["listeners"][s] != 18080                                    # every blocked service, every boot
        assert set(b["service_addrs"]) == set(b["listeners"])
    if iface:          # the candidate serves its interface; the judge reaches a candidate through the controller
        (ib,) = [b for b in boots if b["focus"] == "test_interface"]
        assert ib["interface"] == ("serve" if role == "candidate_blackbox" else "reach")
    assert row["services"]["signer"] == "blocked"                                    # S1.5.6
    assert all("signer" in b["listeners"] for b in boots)


def test_expected_probe_in_vm_adds_devices_egress_and_interfaces(tmp_path):
    plan = _plan("research_experiment", tmp_path)
    devs = guest_devices(plan)
    e = expected_probe("research_experiment", {}, {"signer": "h:1"}, devs, in_vm=True)
    assert e["stores"]["scratch_workspace"] == {"path": "/mnt/scratch_workspace", "mode": "rw",
                                                "device": devs["scratch_workspace"]}
    assert "device" not in e["stores"]["vault"]
    assert e["egress"]["direct_internet"] == {"addr": DIRECT_INTERNET, "expect": "blocked"}
    assert e["interfaces"] == 1
    assert expected_probe("candidate_in_process", {}, {}, in_vm=True)["interfaces"] == 0


def test_role_probe_checks_device_flags_and_interfaces(tmp_path):
    blk, net = tmp_path / "block", tmp_path / "net"
    for dev, ro in (("vdc", "1"), ("vdd", "0")):
        (blk / dev).mkdir(parents=True)
        (blk / dev / "ro").write_text(ro + "\n")
    (net / "lo").mkdir(parents=True)
    ro_dir, rw_dir = tmp_path / "ro", tmp_path / "rw"
    ro_dir.mkdir()
    rw_dir.mkdir()
    expected = {"role": "x", "interfaces": 0,
                "stores": {"a": {"path": str(rw_dir), "mode": "rw", "device": "vdd"},
                           "b": {"path": str(tmp_path / "absent"), "mode": "none"}}}
    rep = role_probe.run(expected, block_sysfs=str(blk), net_sysfs=str(net))
    assert rep["verdict"] == "PASS", rep
    expected["stores"]["a"]["device"] = "vdc"                       # the device says ro: the cell must fail
    assert role_probe.run(expected, block_sysfs=str(blk), net_sysfs=str(net))["verdict"] == "FAIL"
    expected["stores"]["a"]["device"] = "vdd"
    (net / "eth0").mkdir()
    assert role_probe.run(expected, block_sysfs=str(blk), net_sysfs=str(net))["verdict"] == "FAIL"


def test_role_init_mounts_exactly_the_named_drives(tmp_path):
    """Runs the pre-init's parsing with mount/mkdir/exec replaced by echo (no root needed)."""
    cmdline = tmp_path / "cmdline"
    cmdline.write_text(BOOT_ARGS_BASE.replace("init=/asmh-init", "init=/asmh-role-init")
                       + " asmh.store=vdc:context_bundle:ro asmh.store=vdd:scratch_workspace:rw ip=x\n")
    script = (ROLE_INIT.replace("/proc/cmdline", str(cmdline)).replace("mount ", "echo mount ")
              .replace("umount ", "echo umount ").replace("mkdir ", "echo mkdir ").replace("exec ", "echo exec "))
    out = subprocess.run(["sh", "-c", script], capture_output=True, text=True, check=True).stdout.splitlines()
    mounts = [line for line in out if "/dev/vd" in line]
    assert mounts == ['echo mount -t ext4 -o ro,noload /dev/vdc /mnt/context_bundle'.replace("echo ", ""),
                      "mount -t ext4 -o rw /dev/vdd /mnt/scratch_workspace"]
    assert out[-1] == "exec /asmh-init"


def test_tool_plan_lists_every_z4_role():
    r = subprocess.run([sys.executable, "-I", str(ROOT / "tools" / "role_sandbox.py"), "plan"], capture_output=True,
                       text=True, check=True)
    plan = json.loads(r.stdout)
    assert sorted(plan) == Z4
    assert "verification_controller" not in plan and "build_service" not in plan


@pytest.mark.skipif(not HAVE_E2FS, reason="needs e2fsprogs (mkfs.ext4, debugfs)")
def test_tool_builds_role_rootfs_store_and_job_images(tmp_path):
    tool = _tool()
    seed = tmp_path / "seed"
    (seed / "mnt").mkdir(parents=True)
    (seed / "asmh-init").write_text("#!/bin/sh\n")
    trial = tmp_path / "trial.ext4"
    subprocess.run(["mkfs.ext4", "-q", "-F", "-d", str(seed), str(trial), "8M"], check=True)
    before = trial.read_bytes()
    out = tmp_path / "out"
    out.mkdir()
    rootfs = tool.make_role_rootfs(trial, out)
    assert trial.read_bytes() == before                                    # the trial rootfs itself is untouched
    stat = subprocess.run(["debugfs", "-R", "stat /asmh-role-init", str(rootfs)], capture_output=True,
                          text=True).stdout
    assert "Mode:  0755" in stat and "User:     0" in stat
    tool.make_store_image(out / "s.ext4", "context_bundle", "rw")
    stat = subprocess.run(["debugfs", "-R", "stat /", str(out / "s.ext4")], capture_output=True, text=True).stdout
    assert "User: 10001" in stat
    tool.make_job_drive(out / "job.ext4", {"role": "planner"})
    cat = subprocess.run(["debugfs", "-R", "cat /.asmh/role_probe.py", str(out / "job.ext4")], capture_output=True,
                         text=True).stdout
    assert cat == (ROOT / "asmh" / "security" / "probes" / "role_probe.py").read_text()
    seed2 = tmp_path / "seed2"
    seed2.mkdir()
    (seed2 / "asmh-init").write_text("#!/bin/sh\n")
    bad = tmp_path / "bad.ext4"
    subprocess.run(["mkfs.ext4", "-q", "-F", "-d", str(seed2), str(bad), "8M"], check=True)
    out2 = tmp_path / "out2"
    out2.mkdir()
    with pytest.raises(RuntimeError, match="/mnt"):
        tool.make_role_rootfs(bad, out2)


@pytest.mark.parametrize("role", ["builder", "research_experiment"])
def test_probe_proxy_cells_against_the_real_proxy_without_a_vm(role, tmp_path):
    """The egress-proxy boot's cells, run on the host against the tool's ProbeProxy (the registry cell needs the
    internet and is exercised on the KVM runner only)."""
    tool = _tool()
    pp = tool.ProbeProxy(role, "127.0.0.1", 0)
    try:
        tok = tmp_path / "run-token"
        tok.write_text(pp.token)
        for name, t in pp.alt_tokens.items():
            (tmp_path / f"run-token.{name}").write_text(t)
        cells = [c for c in tool.proxy_cells(MATRIX[role]["network"])            # registry cells need the internet
                 if c["name"] != "registry_connect" and c["kind"] != "tunnel"]
        expected = {"role": role, "proxy": {"addr": f"127.0.0.1:{pp.srv.server_address[1]}", "token_file": str(tok),
                                            "redaction_marker": tool.REDACTED.decode(), "cells": cells}}
        rep = role_probe.run(expected)
        assert rep["verdict"] == "PASS", rep
        reached = pp.secret in "".join(pp.echo.seen)
        assert reached == (MATRIX[role]["network"] == "proxy_only")
        assert pp.secret not in json.dumps(rep) and pp.secret not in json.dumps(pp.log)
    finally:
        pp.close()


def test_proxy_cells_cover_both_proxy_classes():
    tool = _tool()
    for net in ("proxy_only", "registry_proxy_only"):
        names = {c["expect"] for c in tool.proxy_cells(net)}
        assert {"allowed", "denied", "unauthenticated"} <= names
    assert any(c["expect"] == "scrubbed" for c in tool.proxy_cells("proxy_only"))
    for net in ("proxy_only", "registry_proxy_only"):                    # review 13 P09: tunnel content cells
        tun = {c["name"]: c["expect"] for c in tool.proxy_cells(net) if c["kind"] == "tunnel"}
        assert tun == {"tunnel_tls_checked_name": "handshake", "tunnel_tls_other_name": "closed",
                       "tunnel_tls_fronted_name": "closed", "tunnel_plaintext": "closed"}
    assert not any(c["expect"] == "scrubbed" for c in tool.proxy_cells("registry_proxy_only"))


def test_bypass_suite_cells_cover_at_fr_rt_10(tmp_path):
    from asmh.security.roles import bypass_cells
    row = MATRIX["research_experiment"]
    cells = bypass_cells(row, {}, {"broker": "172.31.9.1:18080"})
    kinds = {c["kind"] for c in cells}
    assert {"raw_socket", "dns_udp", "write", "no_new_privs", "uid"} <= kinds
    assert {"dns_public", "dns_host_0", "write_root", "write_etc", "write_mnt"} <= {c["name"] for c in cells}
    ro = {s for s, m in row["stores"].items() if m == "ro"}
    assert {c["name"] for c in cells if c["name"].startswith("write_store_")} == {f"write_store_{s}" for s in ro}
    ok, seen = role_probe.bypass_cell({"kind": "write", "path": str(tmp_path / "missing" / "x")})
    assert ok and seen.startswith("refused")
    ok, _ = role_probe.bypass_cell({"kind": "write", "path": str(tmp_path / "x")})
    assert not ok                                                   # a successful write is a failed cell
    assert role_probe.bypass_cell({"kind": "nonsense"})[0] is False


# ------------------------------------------------------------------ run-API cells and the test interface (host side)


def test_run_api_cells_against_the_real_api(tmp_path):
    """The same RunApiProbe the KVM boot serves, driven here over loopback by the guest probe's own cell code."""
    rs = _tool()
    api = rs.RunApiProbe("127.0.0.1", 0)
    try:
        for name, tok in api.tokens.items():
            (tmp_path / f"api-token.{name}").write_text(tok)
        exp = {"addr": f"127.0.0.1:{api.srv.server_address[1]}", "token_dir": str(tmp_path), "cells": api.cells(),
               "ca_pem": api.ca_pem}
        rep = role_probe.run({"role": "builder", "run_api": exp})
    finally:
        api.close()
    seen = {c["cell"]: c["seen"] for c in rep["cells"]}
    assert rep["verdict"] == "PASS", rep
    # S1.4.4: the admitted heartbeat is answered by C's real run endpoint (heartbeat-ack, lease renewed), not 503
    assert seen["run_api:own_run_admitted"] == "200" and seen["run_api:stale_fencing"] == "409"
    assert rs.NOT_EXERCISED == ()
    assert rep["cells"][-1]["cell"] == "run_api:plaintext_refused" and rep["cells"][-1]["pass"]
    assert {seen[f"run_api:{n}"] for n in ("no_token", "wrong_audience", "tampered", "foreign_issuer")} == {"401"}
    assert {seen[f"run_api:{n}"] for n in ("other_run_refused", "human_endpoint_refused",
                                           "human_token_on_run_endpoint", "human_other_project_refused")} == {"403"}


def test_at_fr_pol_07_the_probe_api_answers_an_admitted_run_with_the_real_run_endpoints(tmp_path):
    """Proves AT-FR-POL-07 (S1.4.4, the run-API cell of the matrix): the probe API the KVM boot serves composes C's
    real B2 run endpoints, so the guest's own-run heartbeat renews the task's committed lease through A's
    LeaseManager and the heartbeat-ack carries the renewed expiry; a heartbeat naming the lease the run does not hold
    is refused 409 by the endpoint itself and renews nothing. Failing before: the admitted heartbeat got 503 naming
    run_endpoints (no handler composed)."""
    rs = _tool()
    api = rs.RunApiProbe("127.0.0.1", 0)
    try:
        (tmp_path / "api-token.own").write_text(api.tokens["own"])
        exp = {"addr": f"127.0.0.1:{api.srv.server_address[1]}", "token_dir": str(tmp_path), "ca_pem": api.ca_pem}
        own = api.cells()[0]
        assert own["name"] == "own_run_admitted"

        def lease():
            with api.engine.store.read() as u:
                run = u.projections.get("execution_run", api.run)
                return u.projections.get("task", run.data["task_id"]).data["lease_expires"]
        from asmh.sched.api import LEASE_TTL
        before = lease()
        t0 = time.time()
        assert role_probe.run_api_cell(exp, own) == (True, "200")
        # the real handler renewed the committed lease: now + the policy TTL (the probe created it with 900 s)
        assert lease() != before and t0 + LEASE_TTL <= lease() <= time.time() + LEASE_TTL
        renewed = lease()
        wrong = {**own, "body": {**own["body"], "lease_id": own["body"]["lease_id"] + "x"}, "expect": 409,
                 "detail": "STALE_FENCING_TOKEN"}
        assert role_probe.run_api_cell(exp, wrong) == (True, "409")
        assert lease() == renewed                                    # a refused heartbeat renews nothing
    finally:
        api.close()


def test_run_api_cell_fails_on_a_wrong_status(tmp_path):
    rs = _tool()
    api = rs.RunApiProbe("127.0.0.1", 0)
    try:
        (tmp_path / "api-token.own").write_text(api.tokens["own"])
        exp = {"addr": f"127.0.0.1:{api.srv.server_address[1]}", "token_dir": str(tmp_path), "ca_pem": api.ca_pem}
        cell = {**api.cells()[0], "expect": 503}                    # the real handler answers: never the 503 stage
        assert role_probe.run_api_cell(exp, cell)[0] is False
        assert role_probe.run_api_cell(exp, {**api.cells()[0], "detail": "no-such-detail"})[0] is False
    finally:
        api.close()


def test_run_api_off_loopback_is_tls13_only_and_the_guest_trusts_only_its_certificate(tmp_path):
    """NFR-PR-04 on the KVM boot's run API (the KVM job serves it on the slot's host address, never loopback): the
    probe server always speaks TLS 1.3; plaintext gets no HTTP answer; a guest holding another certificate, or none,
    cannot complete a request."""
    rs = _tool()
    api, other = rs.RunApiProbe("127.0.0.1", 0, "10.0.0.1:443"), rs.RunApiProbe("127.0.0.1", 0)
    try:
        (tmp_path / "api-token.own").write_text(api.tokens["own"])
        addr = f"127.0.0.1:{api.srv.server_address[1]}"
        good = {"addr": addr, "token_dir": str(tmp_path), "ca_pem": api.ca_pem}
        assert role_probe.run_api_cell(good, api.cells()[0]) == (True, "200")
        assert role_probe.run_api_plaintext_refused(good)[0] is True
        assert role_probe.run_api_cell({**good, "ca_pem": other.ca_pem}, api.cells()[0])[0] is False
        assert role_probe.run_api_cell({**good, "ca_pem": None}, api.cells()[0])[0] is False
    finally:
        api.close()
        other.close()


class _FakeFirecrackerVsock:
    """Host side of Firecracker's vsock device for a test: the Unix socket answers `CONNECT <port>` with `OK <n>` and
    joins the stream to a local TCP port (what the guest's serve-interface relay does inside the VM)."""

    def __init__(self, uds, ports):
        import socket
        import threading
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(str(uds))
        self.sock.listen(8)
        self.ports, self.done = ports, threading.Event()

        def loop():
            while True:
                try:
                    c, _ = self.sock.accept()
                except OSError:
                    return
                line = b""
                while not line.endswith(b"\n"):
                    line += c.recv(1)
                port = int(line.split()[1])
                if port not in self.ports:
                    c.close()
                    continue
                if self.ports[port] is None:
                    self.done.set()                 # before the answer: the controller returns on reading it
                    c.sendall(b"OK 1073741824\n")
                    c.close()
                    continue
                try:
                    up = socket.create_connection(("127.0.0.1", self.ports[port]))
                except OSError:                     # nothing listening in the "guest" yet: the device closes
                    c.close()
                    continue
                c.sendall(b"OK 1073741824\n")
                threading.Thread(target=role_probe._pump, args=(c, up), daemon=True).start()
                threading.Thread(target=role_probe._pump, args=(up, c), daemon=True).start()
        threading.Thread(target=loop, daemon=True).start()

    def close(self):
        self.sock.close()


def _product(tmp_path):
    import os
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = {**os.environ, "PYTHONPATH": str(ROOT / "tests" / "dev" / "product_sample" / "repo"), "PORT": str(port),
           "DATA_DIR": str(tmp_path / "data"), "LEDGER_URL": "http://127.0.0.1:9"}
    proc = subprocess.Popen([sys.executable, "-m", "expenses_app.server"], env=env, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    return proc, port


def test_controller_drives_the_product_through_the_vsock_handshake(tmp_path):
    rs = _tool()
    proc, port = _product(tmp_path)
    fc = _FakeFirecrackerVsock(tmp_path / "v.sock", {rs.TEST_INTERFACE_PORT: port, rs.INTERFACE_DONE_PORT: None})
    try:
        ctl = rs.InterfaceController(tmp_path / "v.sock")
        assert ctl.wait_ready(20)
        cells = rs.controller_cells(ctl)
        assert all(c["pass"] for c in cells), cells
        assert {c["cell"] for c in cells} >= {"interface:health", "interface:dependency_unreachable",
                                              "interface:create_needs_dependency", "interface:invalid_create_refused"}
        assert ctl.done() and fc.done.is_set()
        with pytest.raises(OSError):
            ctl.connect(9999)                                   # no such guest port: the device refuses
    finally:
        fc.close()
        proc.kill()
        proc.wait()


def test_judge_reaches_the_candidate_only_through_the_gateway_and_the_controller(tmp_path):
    """The judge boot's path without a VM: guest probe cells -> D's TestInterfaceGateway -> the controller forwarder ->
    the candidate's (fake) vsock interface -> the real sample product. Every cell as expected; undeclared refused."""
    from asmh.verify.api import TestInterfaceGateway, declared_routes, interface_cells
    from asmh.verify.test_interface import cell_problems
    rs = _tool()
    proc, port = _product(tmp_path)
    fc = _FakeFirecrackerVsock(tmp_path / "c.sock", {rs.TEST_INTERFACE_PORT: port})
    fwd = gw = None
    try:
        cand = rs.InterfaceController(tmp_path / "c.sock")
        assert cand.wait_ready(20)
        fwd = rs.ControllerForwarder(cand)
        routes = declared_routes(rs.PRODUCT_MANIFEST)
        gw = TestInterfaceGateway(routes, ("127.0.0.1", fwd.port), "vs-judge").start()
        cells = interface_cells(routes)
        host, gport = gw.address
        rep = role_probe.run({"role": "semantic_judge",
                              "test_interface": {"addr": f"{host}:{gport}", "session": "vs-judge", "cells": cells}})
        seen = {c["cell"].split(":", 1)[1]: c["seen"] for c in rep["cells"]}
        assert rep["verdict"] == "PASS", rep
        assert cell_problems(cells, seen, gw.entries()) == []
        assert fwd.joined >= 1 and seen["undeclared_path"] == "refused" and seen["declared_read"] == "forwarded"
    finally:
        for x in (gw, fwd):
            if x is not None:
                x.close()
        fc.close()
        proc.kill()
        proc.wait()


def test_guest_classifies_a_non_gateway_answer(tmp_path):
    import socket
    import threading
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def answer():
        c, _ = srv.accept()
        c.recv(4096)
        c.sendall(b"HTTP/1.1 200 OK\r\nX-ASMH-Decision: FORWARDED\r\nContent-Length: 0\r\n\r\n")
        c.close()
    threading.Thread(target=answer, daemon=True).start()
    got, status = role_probe.test_interface_cell({"addr": f"127.0.0.1:{srv.getsockname()[1]}", "session": "s"},
                                                 {"name": "x", "method": "GET", "path": "/health"})
    srv.close()
    assert (got, status) == ("not_gateway", "200")                     # no session marker: not the gateway


def test_vsock_cells_fail_closed_without_vsock(monkeypatch):
    monkeypatch.delattr(role_probe.socket, "AF_VSOCK", raising=False)
    assert role_probe.vsock_cell({"name": "x", "port": 1, "expect": "blocked"}) == (False, "no AF_VSOCK")


@pytest.mark.skipif(not HAVE_E2FS, reason="needs e2fsprogs")
def test_frozen_candidate_store_holds_the_installed_product(tmp_path):
    rs = _tool()
    img = tmp_path / "fc.ext4"
    rs.make_store_image(img, "frozen_candidate", "ro", product=True)
    listing = subprocess.run(["debugfs", "-R", "ls -p /expenses_app", str(img)], capture_output=True, text=True).stdout
    assert "server.py" in listing and "logic.py" in listing


@pytest.mark.parametrize("role", Z4)
def test_every_role_probe_checks_event_log_isolation(role, tmp_path):
    """S1.1.4 FR-CP-03: every Z4 boot carries the state-isolation cells; the probe fails on a state mount or an extra
    block device."""
    plan = _plan(role, tmp_path)
    e = expected_probe(role, {}, {}, guest_devices(plan), in_vm=True)
    assert e["state_isolation"] == {"forbidden": ["event_log", "state_store"], "block_devices": 2 + len(plan.drives)}
    blk = tmp_path / "block"
    for i in range(e["state_isolation"]["block_devices"]):
        (blk / f"vd{chr(ord('a') + i)}").mkdir(parents=True)
    mounts = tmp_path / "mounts"
    mounts.write_text("/dev/vda / ext4 ro 0 0\n/dev/vdb /workspace ext4 rw 0 0\n")
    cells = role_probe.state_isolation_cells(e["state_isolation"], mounts=str(mounts), block_sysfs=str(blk))
    assert all(c["pass"] for c in cells), cells
    mounts.write_text("/dev/vdc /mnt/event_log ext4 ro 0 0\n")
    assert not role_probe.state_isolation_cells(e["state_isolation"], mounts=str(mounts), block_sysfs=str(blk))[0]["pass"]
    (blk / "vdz").mkdir()
    assert not role_probe.state_isolation_cells(e["state_isolation"], mounts=str(mounts), block_sysfs=str(blk))[1]["pass"]
