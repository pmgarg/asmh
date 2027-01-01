"""PID 1 of an agent-run microVM (review 15 CP15-01; asmh/security/agent_vm.py builds the VM around it).

It runs inside the guest as root only long enough to:
1. mount /proc, /sys, /dev and the run's tmpfs mounts;
2. mount the run's drives (directories at their guest paths, single files bound onto their targets);
3. bring the loopback interface up (the only interface; runtimes use 127.0.0.1 for their own helpers, as under
   Docker's --network none);
4. bridge every listed Unix socket path to its vsock port on the host (CID 2). The guest sees ordinary Unix sockets,
   and the host end is the run's control or model channel. Nothing else leaves the VM: there is no network device.

It then writes the digest of its specification to /status/ready, the proof for the host that this guest started (DEC28-20), and
runs the run's command as the run's uid/gid, with the run's environment and working directory, and its
output goes to /status/output.log. Finally it writes the exit code to /status/exit_code, syncs the rw drives and
reboots, which ends Firecracker. The spec comes from the read-only spec drive (vdb) as /spec/spec.json.
"""
import hashlib
import json
import os
import select
import signal
import socket
import subprocess
import sys
import threading


SIOCGIFFLAGS, SIOCSIFFLAGS, IFF_UP = 0x8913, 0x8914, 0x1


def loopback_up():
    """Bring `lo` up, as Docker's --network none does: runtimes talk to their own helpers on 127.0.0.1 (Pi reaches
    its model socket through a loopback forwarder). There is no other interface; nothing leaves the VM this way."""
    import fcntl
    import struct
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        req = struct.pack("16sH22x", b"lo", 0)
        flags = struct.unpack("16sH22x", fcntl.ioctl(s.fileno(), SIOCGIFFLAGS, req))[1]
        fcntl.ioctl(s.fileno(), SIOCSIFFLAGS, struct.pack("16sH22x", b"lo", flags | IFF_UP))
    finally:
        s.close()


def sh(*argv):
    subprocess.run(list(argv), check=True)


def pump(a, b, answer=False):
    """One direction of a relayed connection. The side that answers may refuse a request before it has read all of it and close: the rest
    is then read and dropped, so that the refusal still arrives, and its end is passed on after its last byte (`answer`: this is the
    direction to the side that asked). When the side that asked is gone, both ends are closed."""
    taken = True
    try:
        while data := a.recv(65536):
            if taken:
                try:
                    b.sendall(data)
                except OSError:
                    taken = False
                    if answer:
                        break
    except OSError:
        pass
    for s, how in ((a, socket.SHUT_RDWR), (b, socket.SHUT_WR if answer and taken else socket.SHUT_RDWR)):
        try:
            s.shutdown(how)
        except OSError:
            pass


def bridge(path, port, uid, gid):
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    os.chown(path, uid, gid)
    os.chmod(path, 0o660)
    srv.listen(64)

    def loop():
        while True:
            c, _ = srv.accept()
            try:
                v = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
                v.connect((2, port))
            except OSError:
                c.close()
                continue
            threading.Thread(target=pump, args=(c, v), daemon=True).start()
            threading.Thread(target=pump, args=(v, c, True), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()


def ended(p):
    """How the run's command ended. One that its own children stopped (``kill -STOP``) would never end: it is over, by that signal."""
    while True:
        _, status = os.waitpid(p.pid, os.WUNTRACED)
        if os.WIFSTOPPED(status):
            os.kill(p.pid, signal.SIGKILL)
            os.waitpid(p.pid, 0)
            return -os.WSTOPSIG(status)
        return os.waitstatus_to_exitcode(status)


class Printed:
    """What a program of the unprivileged user prints: through a pipe that belongs to that user, as in a container, into a file that stays
    root's. The program can so open /dev/stdout and /dev/stderr again (V-P1B-02); the file itself it could not open, and `>` would empty it."""

    def __init__(self, path, uid):
        self.log = open(path, "wb", buffering=0)
        self.r, self.w = os.pipe()
        os.fchown(self.w, uid, uid)
        os.set_blocking(self.r, False)
        self.lock, self.over = threading.Lock(), False
        threading.Thread(target=self._pump, daemon=True).start()

    def settle(self):
        """What was printed until now is in the file. False: every writer has closed its end."""
        with self.lock:
            for _ in range(64):                    # more than a pipe holds; a program that prints without end does not keep this
                if self.over:
                    return False
                try:
                    data = os.read(self.r, 65536)
                except BlockingIOError:
                    return True
                if not data:
                    return False
                try:
                    self.log.write(data)
                except OSError:                    # the drive is full: the rest is dropped, the program is not held up
                    pass
        return True

    def _pump(self):
        while not self.over:
            try:
                select.select([self.r], [], [], 0.2)
            except (OSError, ValueError):
                return
            if not self.settle():
                return

    def started(self):
        """The program has its own copy of the writing end."""
        os.close(self.w)

    def close(self):
        """After the program's end: what it printed is kept, what a process it left behind prints from now on is not."""
        self.settle()
        with self.lock:
            self.over = True
            os.close(self.r)
            self.log.close()


def devices():
    """The names of the open files, which a container has in /dev and the kernel's own device file system lacks. (Shared memory and
    terminals are lacking too: the run gets no place to write that its specification does not name.)"""
    for name, to in (("fd", "/proc/self/fd"), ("stdin", "fd/0"), ("stdout", "fd/1"), ("stderr", "fd/2")):
        if not os.path.lexists("/dev/" + name):
            os.symlink(to, "/dev/" + name)


def say_ready(raw, folder="/status"):
    """DEC28-20: tell the host that this guest has started for this very run, on disk before the run's command starts. The run's own user
    can neither write nor remove it. `sync` and not `fsync`: the host reads the drive without replaying its journal after a kill."""
    os.chown(folder, 0, 0)
    os.chmod(folder, 0o700)
    with open(folder + "/ready", "w") as f:
        f.write(hashlib.sha256(raw).hexdigest())
    os.sync()


def main():
    os.makedirs("/proc", exist_ok=True)
    sh("mount", "-t", "proc", "proc", "/proc")
    sh("mount", "-t", "sysfs", "sys", "/sys")
    subprocess.run(["mount", "-t", "devtmpfs", "dev", "/dev"])
    devices()
    sh("mount", "-t", "ext4", "-o", "ro,noload", "/dev/vdb", "/spec")
    sh("mount", "-t", "ext4", "-o", "rw", "/dev/vdc", "/status")
    with open("/spec/spec.json", "rb") as f:
        raw = f.read()
    spec = json.loads(raw)
    uid, gid = spec["uid"], spec["gid"]
    for path, opts in spec["tmpfs"]:
        sh("mount", "-t", "tmpfs", "-o", opts, "tmpfs", path)
    for m in spec["mounts"]:
        if m["kind"] == "dir":
            opts = "rw" if m["mode"] == "rw" else "ro,noload"
            sh("mount", "-t", "ext4", "-o", opts, "/dev/" + m["dev"], m["guest"])
        else:
            stage = "/asmh-files/" + m["dev"]
            sh("mount", "-t", "ext4", "-o", "ro,noload", "/dev/" + m["dev"], stage)
            sh("mount", "--bind", "-o", "ro", stage + "/" + m["name"], m["guest"])
    for d in spec["socket_dirs"]:
        sh("mount", "-t", "tmpfs", "-o", "mode=0770,size=1m", "tmpfs", d)
        os.chown(d, uid, gid)
    loopback_up()
    for s in spec["sockets"]:
        bridge(s["guest"], s["port"], uid, gid)
    out = Printed("/status/output.log", uid)
    env = dict(spec["env"])
    say_ready(raw)

    def drop():
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)
    try:
        proc = subprocess.Popen(spec["argv"], cwd=spec["workdir"], env=env, stdout=out.w, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, preexec_fn=drop)
        out.started()
        code = ended(proc)
    except OSError as e:
        out.log.write(f"asmh-agent-init: cannot run {spec['argv'][:1]}: {e}\n".encode())
        code = 127
    out.close()
    with open("/status/exit_code", "w") as f:
        f.write(str(code))
    os.sync()
    for m in spec["mounts"]:
        if m["kind"] == "dir" and m["mode"] == "rw":
            subprocess.run(["umount", m["guest"]])
    subprocess.run(["umount", "/status"])
    os.sync()


if __name__ == "__main__":
    try:
        main()
    except BaseException as e:  # noqa: BLE001 - PID 1 must always end the VM; the host sees no exit code
        sys.stderr.write(f"asmh-agent-init failed: {e!r}\n")
    try:
        with open("/proc/sys/kernel/sysrq", "w") as f:
            f.write("1")
        with open("/proc/sysrq-trigger", "w") as f:
            f.write("b")
    except OSError:
        os._exit(1)
