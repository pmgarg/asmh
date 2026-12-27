"""Guest agent of a verification microVM (S1.9.7; NFR-SE-01, LLD C13.5). NOT imported by ASMH: the host writes it into
the verification rootfs (asmh/verify/microvm.py) and the VM's init runs it as root, once, before the VM resets.

Drives (attached by the host in this order, every one listed in /workspace/.asmh/job.json):
  vda  rootfs, read-only (the pinned trial rootfs plus these guest files)
  vdb  job drive, read-write: .asmh/job.json from the host, .asmh/out/ results for the host (read with debugfs after
       the VM has exited; the guest has no other output channel)
  vdc  frozen candidate, read-only (mounted ro,noload), copied to the tmpfs /ws, which stays root-owned and is
       remounted READ-ONLY before any candidate process runs, in every mode (owner decision 8, FR-VR-14)
  vdd  protected tests, read-only (only modes in_process and driver)

Modes (job["mode"]):
  build / own_tests  the candidate's command as uid 10001 (no capabilities, no_new_privs) in the read-only /ws; a
                     build writes only into its output folder /out/build (BUILD_ENV), which the host reads back
  in_process         the trusted runner (/runner/inproc_runner.py) as uid 0 holding ONLY CAP_SETUID/CAP_SETGID; its
                     child drops to 10001 before importing candidate code; the report goes to /out/res (uid 0)
  service            the candidate's service as uid 10001 on 127.0.0.1:<port> (environment: ENV plus the validated
                     startup settings ``env`` of the job, CR-0020); once it accepts connections, the
                     agent serves it on vsock port <vsock_port> (the declared test interface, LLD C19.1
                     test_interface_only) and nothing else; the host ends the VM. CR-0022: with a job ``disk``
                     the service runs in a size-capped tmpfs /mnt/work (empty or a copy of the candidate); the agent
                     lists it (/opt/asmh/disk_list.py, as root) to out/disk_start.json before the start and, when
                     the HOST asks on the privileged vsock port DISK_CONTROL_PORT (bound before the candidate
                     runs; the host relay never forwards it), stops every candidate process (SIGTERM, 5 s, KILL)
                     and lists it again to out/disk_end.json
                     Without a ``disk`` the host asks there for "sync" before it ends the VM, so that out/log is whole
  driver             the controller's black-box driver (protected tests, no candidate code) as uid 10001; "candidate"
                     resolves to 127.0.0.1, where the agent forwards each connection to the host on vsock CID 2
                     <vsock_port> (the host relays it to the candidate VM). It listens only once the host relay answers.

No network interface exists in any mode (pci=off, no virtio-net device).
"""
import fcntl
import json
import os
import select
import socket
import struct
import subprocess
import sys
import threading
import time

JOB = "/workspace/.asmh/job.json"
OUT = "/workspace/.asmh/out"
CAND_UID = 10001
VENV = "/opt/venv/bin"
HOST_CID = 2
ENV = {"PATH": f"{VENV}:/usr/local/bin:/usr/bin:/bin", "PYTHONHASHSEED": "0", "PYTHONDONTWRITEBYTECODE": "1",
       "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1", "TZ": "UTC", "HOME": "/tmp", "LANG": "C.UTF-8"}
DROP = ["setpriv", f"--reuid={CAND_UID}", f"--regid={CAND_UID}", "--clear-groups", "--inh-caps=-all",
        "--bounding-set=-all", "--no-new-privs"]
RUNNER_CAPS = ["setpriv", "--inh-caps=-all", "--bounding-set=-all,+setuid,+setgid", "--no-new-privs"]
DISK_CONTROL_PORT = 1022            # < 1024: only the root agent can bind it (the host's last request: stop and list, CR-0022, or sync)
DISK_LIST = "/opt/asmh/disk_list.py"
WORK = "/mnt/work"                  # the rootfs is read-only: under the agent's /mnt tmpfs
# owner decision 8: the build's separate output folder (on the job drive, read back by the host) and Python's bytecode
# cache under it, so a compileall rebuild of the read-only /ws works
BUILD_ENV = {"ASMH_BUILD_OUT": "/out/build", "PYTHONPYCACHEPREFIX": "/out/build/pycache"}


def run(*a, **kw):
    return subprocess.run(list(a), check=True, **kw)


def loopback_up():
    """`ip link set lo up` by its two ioctls: not every pinned toolchain image holds iproute2."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as k:
        flags, = struct.unpack("16xh", fcntl.ioctl(k, 0x8913, struct.pack("16sh", b"lo", 0))[:18])      # SIOCGIFFLAGS
        fcntl.ioctl(k, 0x8914, struct.pack("16sh14x", b"lo", flags | 1))                                 # SIOCSIFFLAGS, IFF_UP


def write(name, text, mode=0o644):
    p = os.path.join(OUT, name)
    with open(p, "w") as f:
        f.write(text)
    os.chmod(p, mode)


def started():
    """The next thing that runs is the step itself: on the drive now, so that the host sees it even when it has to kill this VM."""
    write("started", "1\n")
    os.sync()


def mounts(job):
    run("mount", "-t", "tmpfs", "-o", "mode=0755,size=1m", "mnt", "/mnt")
    os.makedirs("/mnt/candidate")
    run("mount", "-t", "ext4", "-o", "ro,noload,nosuid,nodev", "/dev/vdc", "/mnt/candidate")
    run("mount", "-t", "tmpfs", "-o", f"mode=0755,size={int(job.get('ws_mib', 1024))}m,nosuid,nodev", "ws", "/ws")
    run("cp", "-a", "/mnt/candidate/.", "/ws/")
    try:
        os.rmdir("/ws/lost+found")         # made by mkfs on the host, not part of the candidate (kept if not empty)
    except OSError:
        pass
    # owner decision 8 (FR-VR-14): the candidate copy belongs to root, readable by all, and is remounted read-only
    # before any candidate process runs (before: chowned to the candidate uid and writable)
    run("chown", "-R", "-h", "0:0", "/ws")
    run("chmod", "-R", "a+rX,go-w", "/ws")
    run("mount", "-o", "remount,ro", "/ws")
    if job.get("protected"):
        os.makedirs("/mnt/protected")
        run("mount", "-t", "ext4", "-o", "ro,noload,nosuid,nodev,noexec", "/dev/vdd", "/mnt/protected")
        run("mount", "--bind", "/mnt/protected", "/protected")
        run("mount", "-o", "remount,bind,ro", "/protected")
    io = os.path.join(OUT, "io")
    os.makedirs(io)
    os.chmod(io, 0o1777)        # sticky: the candidate side cannot rename or replace the runner's report directory
    if job.get("mode") == "build":
        os.makedirs(BUILD_ENV["ASMH_BUILD_OUT"].replace("/out", io, 1))
        os.chown(BUILD_ENV["ASMH_BUILD_OUT"].replace("/out", io, 1), CAND_UID, CAND_UID)
    run("mount", "--bind", io, "/out")
    run("mount", "--bind", "/opt/asmh", "/runner")
    run("mount", "-o", "remount,bind,ro", "/runner")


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


def exit_status(rc):
    """Shell convention: a process ended by signal N reports 128+N. `timeout -s KILL` signals its whole process
    group, itself included, so a timed-out step comes back as -9 from subprocess; the host reads 137 (timed out)."""
    return 128 - rc if rc < 0 else rc


def timed(argv, timeout_s, drop=True, cwd="/ws", extra_env=None, caps=None):
    env = dict(ENV, **(extra_env or {}))
    pre = DROP if drop else (caps or [])
    cmd = [*pre, "timeout", "-s", "KILL", str(int(timeout_s)), *argv]
    started()
    log = Printed(os.path.join(OUT, "log"), CAND_UID)
    os.chmod(os.path.join(OUT, "log"), 0o644)
    try:
        proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=log.w, stderr=subprocess.STDOUT)
        log.started()
        return exit_status(proc.wait())
    finally:
        log.close()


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


def bridge(listener, connect):
    while True:
        c, _ = listener.accept()
        try:
            u = connect()
        except OSError:
            c.close()
            continue
        threading.Thread(target=pump, args=(c, u), daemon=True).start()
        threading.Thread(target=pump, args=(u, c, True), daemon=True).start()


def wait_tcp(port, deadline):
    while time.monotonic() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def service_env(job):
    """The candidate service's environment: the agent's fixed ENV plus the startup settings the host's verification
    controller validated for this test (CR-0020 ``launch_env``). A setting may never replace an ENV variable, and a name
    or value that is not a plain single-line string is refused (ValueError: the agent reports an error, never a result)."""
    extra = job.get("env") or {}
    if not isinstance(extra, dict):
        raise ValueError("launch env must be a mapping")
    env = dict(ENV)
    for k, v in sorted(extra.items()):
        if not isinstance(k, str) or not isinstance(v, str) or not k or not k.replace("_", "").isalnum() \
                or not k[0].isalpha() or any(c in v for c in "\0\r\n"):
            raise ValueError(f"launch setting {k!r} refused (names [A-Za-z][A-Za-z0-9_]*, single-line string values)")
        if k in env:
            raise ValueError(f"launch setting {k} would replace the verifier's own {k}")
        env[k] = v
    return env


def disk_job(job):
    """The job's CR-0022 disk request {start, mib, max_entries, max_hash_bytes} (None: none); ValueError if malformed."""
    d = job.get("disk")
    if d is None:
        return None
    if not isinstance(d, dict) or d.get("start") not in ("empty", "candidate") or not isinstance(d.get("mib"), int) \
            or not 1 <= d["mib"] <= 1024:
        raise ValueError("disk request must be {start: empty|candidate, mib: 1..1024}")
    return d


def list_work(d, name):
    r = subprocess.run(["python3", "-I", DISK_LIST, WORK, str(int(d.get("max_entries", 10000))),
                        str(int(d.get("max_hash_bytes", 32 << 20)))], capture_output=True, env=dict(ENV), timeout=300)
    write(name, r.stdout.decode() if r.returncode == 0 else json.dumps(
        {"error": "listing failed: " + r.stderr.decode(errors="replace")[-300:]}))


def prepare_work(d):
    os.makedirs(WORK, exist_ok=True)
    run("mount", "-t", "tmpfs", "-o", f"mode=0755,size={int(d['mib'])}m,nosuid,nodev", "work", WORK)
    if d["start"] == "candidate":
        run("cp", "-a", "/ws/.", WORK + "/")
    run("chown", "-R", "-h", f"{CAND_UID}:{CAND_UID}", WORK)
    run("chmod", "-R", "u+w", WORK)     # the product's writable working copy (CR-0022); /ws itself stays read-only
    list_work(d, "disk_start.json")


def last_request(proc, d, control, log):
    """Serve the host's single request on the control port, then return: "sync" puts what the service printed on the drive, "stop" (with a
    disk request) also stops the service and lists its working directory. The host ends this VM by killing it, and what is not on the drive
    by then is lost."""
    c, _ = control.accept()
    try:
        c.settimeout(30)
        asked = c.recv(16).strip()
        if asked == b"sync":
            log.settle()
            os.sync()
            c.sendall(b"done\n")
            return
        if asked != b"stop" or d is None:
            return
        try:
            os.killpg(proc.pid, 15)
        except OSError:
            pass
        end = time.monotonic() + 5
        while proc.poll() is None and time.monotonic() < end:
            time.sleep(0.1)
        subprocess.run(["pkill", "-KILL", "-u", str(CAND_UID)], capture_output=True)   # also any detached process
        proc.wait()
        list_work(d, "disk_end.json")
        log.settle()
        os.sync()
        c.sendall(b"done\n")
    finally:
        c.close()


def service(job):
    d = disk_job(job)
    if d is not None:
        prepare_work(d)
    port, vport = int(job["port"]), int(job["vsock_port"])
    env = service_env(job)
    control = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    control.bind((socket.VMADDR_CID_ANY, DISK_CONTROL_PORT))      # bound before the candidate runs: it can never take the port
    control.listen(1)
    log = Printed(os.path.join(OUT, "log"), CAND_UID)
    started()
    proc = subprocess.Popen([*DROP, "timeout", "-s", "KILL", str(int(job["timeout_s"])), *job["argv"]],
                            cwd=WORK if d is not None else "/ws", env=env, stdout=log.w, stderr=subprocess.STDOUT,
                            start_new_session=True)
    log.started()
    threading.Thread(target=last_request, args=(proc, d, control, log), daemon=True).start()
    ready = wait_tcp(port, time.monotonic() + float(job.get("ready_s", 60)))
    write("ready", "1\n" if ready else "0\n")
    if not ready:
        log.settle()
        return 3
    v = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    v.bind((socket.VMADDR_CID_ANY, vport))
    v.listen(16)
    bridge(v, lambda: socket.create_connection(("127.0.0.1", port), timeout=10))
    return 0


def driver(job):
    port, vport = int(job["port"]), int(job["vsock_port"])
    with open("/tmp/hosts", "w") as f:
        f.write("127.0.0.1 localhost candidate\n")
    run("mount", "--bind", "/tmp/hosts", "/etc/hosts")

    def up():
        s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
        s.settimeout(10)
        s.connect((HOST_CID, vport))
        s.settimeout(None)
        return s
    deadline = time.monotonic() + float(job.get("ready_s", 60))
    while True:                     # listen only once the host relay (and through it the candidate) answers
        try:
            up().close()
            break
        except OSError:
            if time.monotonic() > deadline:
                write("ready", "0\n")
                return 3
            time.sleep(0.3)
    write("ready", "1\n")
    lst = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lst.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lst.bind(("127.0.0.1", port))
    lst.listen(64)
    threading.Thread(target=bridge, args=(lst, up), daemon=True).start()
    return timed(job["argv"], job["timeout_s"], cwd="/tmp", extra_env={
        "ASMH_TARGET_HOST": "candidate", "ASMH_TARGET_PORT": str(port), "ASMH_TARGET": f"http://candidate:{port}"})


def main():
    with open(JOB) as f:
        job = json.load(f)
    run("chown", "-R", "-h", "0:0", "/workspace/.asmh")     # host-made files carry the host user's uid
    run("chmod", "-R", "go-w", "/workspace/.asmh")
    os.makedirs(OUT, exist_ok=True)
    os.chown(OUT, 0, 0)
    os.chmod(OUT, 0o755)
    for name in ("exit_code", "agent_error", "started", "ready"):
        write(name, "")                   # a candidate that uses up the drive's inodes cannot keep the agent from its answer
    os.umask(0o022)
    loopback_up()
    mounts(job)
    mode = job["mode"]
    if mode == "build":
        rc = timed(job["argv"], job["timeout_s"], extra_env=BUILD_ENV)
    elif mode == "own_tests":
        rc = timed(job["argv"], job["timeout_s"])
    elif mode == "in_process":
        rc = timed(job["argv"], job["timeout_s"], drop=False, caps=RUNNER_CAPS)
    elif mode == "service":
        rc = service(job)
        if rc == 0:
            write("exit_code", "0\n")
            while True:             # serve until the host ends the VM
                time.sleep(3600)
    elif mode == "driver":
        rc = driver(job)
    else:
        rc = 126
    write("exit_code", f"{rc}\n")
    return rc


if __name__ == "__main__":
    try:
        main()
    except Exception as e:          # the host reads a missing/odd exit code as an infrastructure failure, never a PASS
        try:
            os.makedirs(OUT, exist_ok=True)
            write("agent_error", f"{type(e).__name__}: {e}\n")
        except OSError:
            pass
    finally:
        os.sync()
    sys.exit(0)
