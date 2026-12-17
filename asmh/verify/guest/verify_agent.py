"""Guest agent of a verification microVM (S1.9.7; NFR-SE-01, LLD C13.5). NOT imported by ASMH: the host writes it into
the verification rootfs (asmh/verify/microvm.py) and the VM's init runs it as root, once, before the VM resets.

Drives (attached by the host in this order, every one listed in /workspace/.asmh/job.json):
  vda  rootfs, read-only (the pinned trial rootfs plus these guest files)
  vdb  job drive, read-write: .asmh/job.json from the host, .asmh/out/ results for the host (read with debugfs after
       the VM has exited; the guest has no other output channel)
  vdc  frozen candidate, read-only (mounted ro,noload), copied to the tmpfs /ws
  vdd  protected tests, read-only (only modes in_process and driver)

Modes (job["mode"]):
  build / own_tests  the candidate's command as uid 10001 (no capabilities, no_new_privs) in /ws
  in_process         the trusted runner (/runner/inproc_runner.py) as uid 0 holding ONLY CAP_SETUID/CAP_SETGID; its
                     child drops to 10001 before importing candidate code; the report goes to /out/res (uid 0)
  service            the candidate's service as uid 10001 on 127.0.0.1:<port> (environment: ENV plus the validated
                     startup settings ``env`` of the job, CR-0020); once it accepts connections, the
                     agent serves it on vsock port <vsock_port> (the declared test interface, LLD C19.1
                     test_interface_only) and nothing else; the host ends the VM
  driver             the controller's black-box driver (protected tests, no candidate code) as uid 10001; "candidate"
                     resolves to 127.0.0.1, where the agent forwards each connection to the host on vsock CID 2
                     <vsock_port> (the host relays it to the candidate VM). It listens only once the host relay answers.

No network interface exists in any mode (pci=off, no virtio-net device).
"""
import json
import os
import socket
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


def run(*a, **kw):
    return subprocess.run(list(a), check=True, **kw)


def write(name, text, mode=0o644):
    p = os.path.join(OUT, name)
    with open(p, "w") as f:
        f.write(text)
    os.chmod(p, mode)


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
    run("chown", "-R", "-h", f"{CAND_UID}:{CAND_UID}", "/ws")
    os.chmod("/ws", 0o777)
    if job.get("protected"):
        os.makedirs("/mnt/protected")
        run("mount", "-t", "ext4", "-o", "ro,noload,nosuid,nodev,noexec", "/dev/vdd", "/mnt/protected")
        run("mount", "--bind", "/mnt/protected", "/protected")
        run("mount", "-o", "remount,bind,ro", "/protected")
    io = os.path.join(OUT, "io")
    os.makedirs(io)
    os.chmod(io, 0o1777)        # sticky: the candidate side cannot rename or replace the runner's report directory
    run("mount", "--bind", io, "/out")
    run("mount", "--bind", "/opt/asmh", "/runner")
    run("mount", "-o", "remount,bind,ro", "/runner")


def exit_status(rc):
    """Shell convention: a process ended by signal N reports 128+N. `timeout -s KILL` signals its whole process
    group, itself included, so a timed-out step comes back as -9 from subprocess; the host reads 137 (timed out)."""
    return 128 - rc if rc < 0 else rc


def timed(argv, timeout_s, drop=True, cwd="/ws", extra_env=None, caps=None):
    env = dict(ENV, **(extra_env or {}))
    pre = DROP if drop else (caps or [])
    cmd = [*pre, "timeout", "-s", "KILL", str(int(timeout_s)), *argv]
    with open(os.path.join(OUT, "log"), "wb") as log:
        os.chmod(os.path.join(OUT, "log"), 0o644)
        r = subprocess.run(cmd, cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT)
    return exit_status(r.returncode)


def pump(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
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
        threading.Thread(target=pump, args=(u, c), daemon=True).start()


def wait_tcp(port, deadline):
    while time.time() < deadline:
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


def service(job):
    run("mount", "-o", "remount,ro", "/ws")           # the candidate under black-box test holds its code read-only
    port, vport = int(job["port"]), int(job["vsock_port"])
    env = service_env(job)
    log = open(os.path.join(OUT, "log"), "wb")
    subprocess.Popen([*DROP, "timeout", "-s", "KILL", str(int(job["timeout_s"])), *job["argv"]], cwd="/ws", env=env,
                     stdout=log, stderr=subprocess.STDOUT)
    ready = wait_tcp(port, time.time() + float(job.get("ready_s", 60)))
    write("ready", "1\n" if ready else "0\n")
    if not ready:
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
    deadline = time.time() + float(job.get("ready_s", 60))
    while True:                     # listen only once the host relay (and through it the candidate) answers
        try:
            up().close()
            break
        except OSError:
            if time.time() > deadline:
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
    os.umask(0o022)
    run("ip", "link", "set", "lo", "up")
    mounts(job)
    mode = job["mode"]
    if mode in ("build", "own_tests"):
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
