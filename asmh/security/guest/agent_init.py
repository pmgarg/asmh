"""PID 1 of an agent-run microVM (review 15 CP15-01; asmh/security/agent_vm.py builds the VM around it).

It runs inside the guest as root only long enough to:
1. mount /proc, /sys, /dev and the run's tmpfs mounts;
2. mount the run's drives (directories at their guest paths, single files bound onto their targets);
3. bring the loopback interface up (the only interface; runtimes use 127.0.0.1 for their own helpers, as under
   Docker's --network none);
4. bridge every listed Unix socket path to its vsock port on the host (CID 2). The guest sees ordinary Unix sockets,
   and the host end is the run's control or model channel. Nothing else leaves the VM: there is no network device.

It then runs the run's command as the run's uid/gid, with the run's environment and working directory, and its
output goes to /status/output.log. Finally it writes the exit code to /status/exit_code, syncs the rw drives and
reboots, which ends Firecracker. The spec comes from the read-only spec drive (vdb) as /spec/spec.json.
"""
import json
import os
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


def main():
    os.makedirs("/proc", exist_ok=True)
    sh("mount", "-t", "proc", "proc", "/proc")
    sh("mount", "-t", "sysfs", "sys", "/sys")
    subprocess.run(["mount", "-t", "devtmpfs", "dev", "/dev"])
    sh("mount", "-t", "ext4", "-o", "ro,noload", "/dev/vdb", "/spec")
    sh("mount", "-t", "ext4", "-o", "rw", "/dev/vdc", "/status")
    spec = json.load(open("/spec/spec.json"))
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
    out = open("/status/output.log", "wb")
    env = dict(spec["env"])

    def drop():
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)
    try:
        code = ended(subprocess.Popen(spec["argv"], cwd=spec["workdir"], env=env, stdout=out, stderr=subprocess.STDOUT,
                                      stdin=subprocess.DEVNULL, preexec_fn=drop))
    except OSError as e:
        out.write(f"asmh-agent-init: cannot run {spec['argv'][:1]}: {e}\n".encode())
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
