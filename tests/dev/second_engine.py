"""A container engine of its own for one user (CR-0130, CR-0137): a second Docker daemon of this computer, with its own images, containers and networks, whose socket
only that user can open. STAND-IN for the daemon without root rights that tools/setup_zones.py gives the account: this one runs as root, and that it
answers nobody else is the kernel's word about the rights of its socket, as there."""
from __future__ import annotations

import os
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from asmh.release.targets import RUNNER_IMAGE


@contextmanager
def engine_of(uid: int) -> Iterator[str]:
    """The DOCKER_HOST of the engine; it needs root. All of it is gone afterwards."""
    from asmh.core.api import workdirs
    at = Path(tempfile.mkdtemp(prefix="e2-"))                     # short: Unix sockets
    at.chmod(0o755)
    (at / "run").mkdir()
    log, bridge = open(at / "log", "w"), f"asmh{os.getpid() % 10**7:07d}"
    # its own default bridge, made by the computer's engine: "none" would take that engine's bridge away
    subprocess.run(["docker", "network", "create", "-o", f"com.docker.network.bridge.name={bridge}", "--subnet", "10.214.0.0/24", bridge], capture_output=True, check=True)
    p = subprocess.Popen(["dockerd", "--data-root", at / "root", "--exec-root", at / "exec", "--pidfile", at / "pid", "-H", f"unix://{at}/run/s", "--iptables=false",
                          "--ip6tables=false", f"--bridge={bridge}", "--default-address-pool", "base=10.213.0.0/16,size=24"], stdout=log, stderr=log)
    rule = ["DOCKER-USER", "-s", "10.213.0.0/16", "-d", "10.213.0.0/16", "-j", "ACCEPT"]                 # the computer's engine drops what it did not connect
    subprocess.run(["iptables", "-I", *rule], capture_output=True, check=True)
    env = {**os.environ, "DOCKER_HOST": f"unix://{at}/run/s"}

    def docker(*a: str, **kw):
        return subprocess.run(["docker", *a], env=env, capture_output=True, timeout=300, **kw)
    try:
        until = time.monotonic() + 60
        while docker("info").returncode:
            assert p.poll() is None and time.monotonic() < until, (at / "log").read_text()[-2000:]
            time.sleep(0.2)
        assert docker("load", input=subprocess.run(["docker", "save", RUNNER_IMAGE], capture_output=True, check=True).stdout).returncode == 0
        os.chown(at / "run" / "s", uid, uid)
        os.chmod(at / "run" / "s", 0o600)
        os.chown(at / "run", uid, uid)
        os.chmod(at / "run", 0o700)
        yield env["DOCKER_HOST"]
    finally:
        if left := docker("ps", "-aq", text=True).stdout.split():
            docker("rm", "-f", *left)
        p.terminate()
        p.wait(60)
        log.close()
        subprocess.run(["iptables", "-D", *rule], capture_output=True)
        subprocess.run(["docker", "network", "rm", bridge], capture_output=True)
        workdirs.remove_tree(at)
