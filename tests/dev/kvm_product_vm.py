"""KVM runner: a product session in a real Firecracker microVM (asmh/verify/product_vm.py), and what it must refuse. No model.

Needs /dev/kvm, $ASMH_BENCH_ARTEFACTS (tools/bench_env.py fetch) and $ASMH_PRODUCT_VM_ROOTFS (asmh/verify/images/product-vm/build.sh).
The report ($ASMH_PRODUCT_VM_REPORT, else $ASMH_KVM_REPORT) holds the engine's identity and the times."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from asmh.verify import product_vm as PV
from asmh.verify.api import PRODUCT_SESSION_IMAGES, verification_executor
from asmh.verify.product_runtime import BROWSER_IMAGE, ProductSandbox, run_lifecycle, sandbox_isolated
from asmh.verify.service import RUNNER_IMAGE, ExecutorUnavailable
from tests.dev.test_product_runtime import SERVICES, manifest, sample
from tests.dev.test_product_vm import PROBE

FACTS: dict = {}


@pytest.fixture(scope="module")
def executor():
    art = Path(os.environ["ASMH_BENCH_ARTEFACTS"])
    return verification_executor(artefacts=art, rootfs=os.environ["ASMH_TRIAL_ROOTFS"], require_microvm=True)


@pytest.fixture(scope="module")
def engine(executor):
    e = PV.engine_for(executor, PRODUCT_SESSION_IMAGES)
    assert isinstance(e, PV.MicrovmEngine)
    FACTS["identity"] = e.identity()
    yield e
    if out := os.environ.get("ASMH_PRODUCT_VM_REPORT") or os.environ.get("ASMH_KVM_REPORT"):
        Path(out).write_text(json.dumps(FACTS, indent=1, sort_keys=True))


def _timed(name, fn):
    t0 = time.monotonic()
    out = fn()
    FACTS.setdefault("seconds", {})[name] = round(time.monotonic() - t0, 2)
    return out


def test_a_session_opens_and_its_engine_is_not_this_machines(engine):
    _timed("first open (makes the image store)", lambda: engine.open([RUNNER_IMAGE])).close()
    on = _timed("open", lambda: engine.open([RUNNER_IMAGE]))
    try:
        info = json.loads(on.docker("info", "--format", "{{json .}}").stdout)
        here = json.loads(subprocess.run(["docker", "info", "--format", "{{json .}}"], capture_output=True).stdout)
        FACTS["guest"] = {k: info.get(k) for k in ("ServerVersion", "KernelVersion", "Driver", "CgroupVersion", "NCPU", "MemTotal",
                                                   "SecurityOptions", "Warnings")}
        print(json.dumps(FACTS["guest"], indent=1), flush=True)
        assert info["KernelVersion"].startswith("6.1.141") and info["ID"] != here["ID"]
        r = _timed("one container", lambda: on.docker(
            "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--memory", "512m", "--memory-swap", "512m", "--cpus", "2", "--pids-limit",
            "64", on.image(RUNNER_IMAGE), "python", "-c", "import os; print(os.uname().release, sorted(os.listdir('/sys/class/net')))"))
        assert r.returncode == 0 and r.stdout.decode().split()[0].startswith("6.1.141") and "['lo']" in r.stdout.decode(), r
        FACTS["container_stderr"] = r.stderr.decode()
    finally:
        on.close()
    assert on._vm.proc.poll() is not None and not on._vm.dir.exists()


def test_the_whole_product_with_its_browser_runs_inside(engine, tmp_path):
    m = manifest()
    box = ProductSandbox(sample(tmp_path), m, SERVICES, browser_image=BROWSER_IMAGE, engine=engine)
    t0 = time.monotonic()
    with box as sb:
        FACTS.setdefault("seconds", {})["product session set up"] = round(time.monotonic() - t0, 2)
        phases = _timed("lifecycle", lambda: run_lifecycle(sb.act, m))
        assert set(phases.values()) == {"PASS"}, (phases, sb.log[-1])
        assert sb.act({"op": "sitemap"})["pages"] is not None
        page = _timed("a page in the browser", lambda: sb.act({"op": "page", "page": "expenses"}))
        assert page["status"] == "PASS" and sb.log[-1]["browser"]["digest"].startswith("sha256:"), sb.log[-1]
        assert sb.act({"op": "restart"})["status"] == "PASS"
        sep = sb.separation()
        assert sandbox_isolated(sep, sb.session) == [] and sep["isolation"] == PV.MICROVM and sep["runs_on"]["identity"] == engine.identity()["identity"]
        for who in (sb._product, sb._browser):
            out = sb._docker("exec", "--user", "10001:10001", who, "python" if who == sb._product else "python3", "-c", PROBE).stdout.decode()
            assert out.split() == ["closed"] * 5, out             # no network, no way to the VM's engine or the host over vsock
        assert subprocess.run(["docker", "ps", "-aq", "--filter", f"label=asmh.product-session={sb.session}"], capture_output=True).stdout == b""


def test_root_in_the_vm_has_no_network_and_no_listener_on_the_host(engine):
    """Worse than any candidate can be: a privileged container, the VM's own network and devices."""
    on = engine.open([RUNNER_IMAGE])
    try:
        r = on.docker("run", "--rm", "--privileged", "--network", "host", "--pid", "host", "--user", "0:0", on.image(RUNNER_IMAGE), "python", "-c",
                      PROBE + "\nimport os\nprint(sorted(os.listdir('/sys/class/net')), sorted(d for d in os.listdir('/dev') if d.startswith('vd')))")
        lines = r.stdout.decode().splitlines()
        FACTS["guest_root"] = lines
        assert lines[0] == "closed" and lines[1] == "closed" and lines[3] == "closed", r             # internet, a host address, the host's vsock
        assert "eth0" not in lines[-1] and "vdd" not in lines[-1], r
    finally:
        on.close()


def test_a_vm_that_dies_is_no_verdict(engine, tmp_path):
    with ProductSandbox(sample(tmp_path), manifest(), SERVICES, engine=engine) as sb:
        assert sb.act({"op": "build"})["status"] == "PASS"
        sb._run_on._vm.proc.kill()
        with pytest.raises(ExecutorUnavailable):
            sb.act({"op": "install"})


@pytest.mark.parametrize("what", ["vmlinux", "firecracker", "rootfs", "image"])
def test_a_changed_artefact_is_refused_before_boot(engine, tmp_path, what):
    art = tmp_path / "art"
    art.mkdir()
    for n in ("vmlinux", "firecracker"):
        shutil.copy2(Path(engine.artefacts) / n, art / n)
    e = PV.MicrovmEngine(art, engine.rootfs, (RUNNER_IMAGE,))
    e.identity()
    if what == "image":
        e._ident["images"][RUNNER_IMAGE] = "sha256:" + "0" * 64
    else:
        p = e._own_rootfs if what == "rootfs" else art / what
        os.chmod(p, 0o700)
        with open(p, "ab") as f:
            f.write(b"\0")
    with pytest.raises(ExecutorUnavailable, match="not the (pinned|recorded)"):
        e.open([RUNNER_IMAGE])
