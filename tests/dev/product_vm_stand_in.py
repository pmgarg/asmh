"""A stand-in for the Firecracker machine of asmh.verify.product_vm on a host without KVM: the SAME root file system, guest agent,
drives, handshake and host code, but the "machine" is a privileged container and its vsock is a Unix socket in the VM's folder. It
shows that the session works through the agent; it shows nothing about isolation, which only the KVM run does."""
from __future__ import annotations

import os
import subprocess
import uuid
from dataclasses import dataclass
from pathlib import Path

from asmh.verify import microvm as MV
from asmh.verify import product_vm as PV

ROOTFS_IMAGE = "asmh-product-vm-rootfs:dev"      # asmh/verify/images/product-vm/build.sh
_GUEST = r"""
import os, socket, sys, threading
sys.path.insert(0, "/opt/asmh")
import product_agent as A
made = {}
class Port:
    def __init__(self, n): self.n, self.q, self.c = n, [], threading.Condition(); made[n] = self
    def accept(self):
        with self.c:
            while not self.q: self.c.wait()
            return self.q.pop(0), (A.HOST_CID, 1)
A.listener = Port
os.umask(0)        # the VM's folder is its user's alone; this root is another user than theirs, who must still reach the socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.bind("/vm/v.sock"); s.listen(64)
def door():
    while True:
        c, _ = s.accept(); line = b""
        while not line.endswith(b"\n"): line += c.recv(1)
        p = made.get(int(line.split()[1]))
        if p is None: c.close(); continue
        c.sendall(b"OK 1\n")
        with p.c: p.q.append(c); p.c.notify()
threading.Thread(target=door, daemon=True).start()
A.main()
"""
_INIT = r"""
set -e
mount -t tmpfs tmpfs /run
mount -o remount,rw /sys/fs/cgroup 2>/dev/null || true
if [ -f /sys/fs/cgroup/cgroup.controllers ]; then
  mkdir -p /sys/fs/cgroup/init; xargs -rn1 < /sys/fs/cgroup/cgroup.procs > /sys/fs/cgroup/init/cgroup.procs || true
  sed -e 's/ / +/g' -e 's/^/+/' < /sys/fs/cgroup/cgroup.controllers > /sys/fs/cgroup/cgroup.subtree_control || true
fi
if [ "$1" = prepare ]; then
  ln -sf /vm/images.tar /dev/vdb; mount -o loop /vm/store.ext4 /asmh/scratch; mount -o loop /vm/temporary.ext4 /asmh/base
else
  mount -o loop /vm/scratch.ext4 /asmh/scratch; mount -o loop,ro,noload /store/store.ext4 /asmh/base
fi
exec docker-init -- python3 -I -S -c "$GUEST" "$1"
"""


@dataclass
class StandInEngine(PV.MicrovmEngine):
    def _check_host(self) -> None:
        pass

    def _check_pins(self) -> None:
        pass

    def _boot(self, mode, drives, d: Path):
        problems = PV.product_vm_problems(PV.product_vm_config(kernel="/k", rootfs="/r", mode=mode, drives=drives, uds=str(d / "v.sock")),
                                          mode)
        assert problems == []
        name = f"asmh-standin-{uuid.uuid4().hex[:8]}"
        store = [] if mode == "prepare" else ["-v", f"{Path(drives[0][1]).parent}:/store:ro"]
        agent = MV.GUEST_DIR / "product_agent.py"
        with open(d / "console.log", "wb") as con:
            proc = subprocess.Popen(["docker", "run", "--rm", "--init=false", "--privileged", "--cgroupns=private", "--name", name, "--network", "none",
                                     "--tmpfs", "/tmp", "-v", f"{d}:/vm", *store, "-v", f"{agent}:/opt/asmh/product_agent.py:ro",
                                     "-e", f"GUEST={_GUEST}", ROOTFS_IMAGE, "sh", "-c", _INIT, "init", mode],
                                    stdout=con, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        return _StandIn(d, proc, name=name)


@dataclass
class _StandIn(PV._Vm):
    name: str = ""

    def end(self) -> None:
        subprocess.run(["docker", "rm", "-f", self.name], capture_output=True)
        super().end()


def rootfs_built() -> bool:
    return subprocess.run(["docker", "image", "inspect", ROOTFS_IMAGE], capture_output=True).returncode == 0 and os.geteuid() == 0
