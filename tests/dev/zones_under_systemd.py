"""Installs the signer, the broker and the verification controller with tools/setup_zones.py on a machine with a real systemd, starts each under its real
unit, and takes everything away again. Root runs it: tests/dev/test_setup_zones_systemd.py, on a machine that has none of it yet.

  zones_under_systemd.py REPOSITORY REPORT      REPOSITORY: a repository of root's to be; REPORT: the JSON file that gets what was seen

Not here: the controller's Docker and its images (their unit is of the controller's user manager and has no restrictions), microVMs, a restart of the machine."""
from __future__ import annotations

import json
import os
import pwd
import shutil
import subprocess
import sys
import time
from pathlib import Path

RUNNER, RUNNER_UNIT = "asmh-test-runner", "actions.runner.asmh-test.service"
VOLUMES = [Path("/srv/asmh/custody"), Path("/srv/asmh/data")]
BINFMT = Path("/run/asmh-test-binfmt")
WINDOWS = Path("/usr/local/lib/asmh-test-windows-program")
KEEP = [Path("/opt/asmh-zones"), Path("/etc/asmh"), Path("/srv/asmh"), Path("/usr/local/sbin/asmh-no-windows")]


def run(*argv, check=True, **kw):
    return subprocess.run([str(a) for a in argv], check=check, capture_output=True, text=True, **kw)


def active(name: str) -> str:
    return run("systemctl", "is-active", name, check=False).stdout.strip()


def waits(test, seconds=60.0) -> bool:
    end = time.monotonic() + seconds
    while not test():
        if time.monotonic() > end:
            return False
        time.sleep(0.5)
    return True


def windows_program() -> str:
    """What the kernel says when a file in Windows' format is started."""
    try:
        return f"STARTED {subprocess.run([str(WINDOWS)], capture_output=True, timeout=20).returncode}"
    except OSError as e:
        return f"REFUSED {e.strerror}"


def register_windows() -> None:
    (BINFMT / "register").write_text(":WSLInterop-asmh-test:M::MZ::/usr/bin/true:")


def attempts(service: str, user: str, custody: Path) -> dict[str, str]:
    """What the service's user may write, tried inside the service's own mount namespace."""
    pid = run("systemctl", "show", "-p", "MainPID", "--value", service).stdout.strip()
    tries = {"write its key": f"echo x >> {custody}/seal.key", "delete its key": f"rm -f {custody}/seal.key", "replace its key": f"echo x > {custody}/n && mv -f {custody}/n {custody}/seal.key",
             "write in its custody folder": f"echo x > {custody}/asmh-test && rm {custody}/asmh-test", "write beside it": f"echo x > {custody.parent}/asmh-test",
             "write in the signer's folder": f"echo x > {custody.parent}/asmh-signer/asmh-test", "write in /etc": "echo x > /etc/asmh/asmh-test", "write in /opt": "echo x > /opt/asmh-zones/asmh-test"}
    return {name: "done" if (r := run("nsenter", "-t", pid, "-m", "--", "setpriv", "--reuid", user, "--regid", user, "--clear-groups", "sh", "-c", line, check=False)).returncode == 0
            else f"refused: {r.stderr.strip()[-100:]}" for name, line in tries.items()}


def main(repository: str, report: str) -> int:
    from_before = [str(p) for p in KEEP if p.exists()]
    if from_before or os.geteuid() != 0 or not os.path.isdir("/run/systemd/system"):
        print(f"REFUSED: root runs this on a machine with systemd and without an installation; found {from_before}", file=sys.stderr)
        return 3
    seen, began = {}, f"@{int(time.time())}"
    base = Path("/opt/asmh-zones")
    door_open, opt = None, base.parent.stat().st_mode & 0o7777
    try:
        base.parent.chmod(0o755)                                             # GitHub's machines leave /opt open to everybody, which install refuses
        base.mkdir()
        shutil.copytree(repository, base / "src", symlinks=True)
        run("chown", "-R", "root:root", base)
        run("chmod", "-R", "go-w", base)
        if (tools := os.environ.get("ASMH_TEST_TOOLS")) and os.path.isdir(tools):
            shutil.copytree(tools, base / "bin")
        sys.path.insert(0, str(base / "src/tools"))
        sys.dont_write_bytecode = True
        import setup_zones as S
        S.FREE_GB, S.ENGINE_PROGRAMS = 0, ()
        S.start_engine = S.build_images = lambda _doc, _do: None
        services = [f"{u}.service" for u in S.SERVICES.values()]
        run("useradd", "--create-home", "--shell", "/bin/bash", RUNNER)
        home = Path(pwd.getpwnam(RUNNER).pw_dir)
        (home / "actions-runner").mkdir()
        (home / "actions-runner/.service").write_text(RUNNER_UNIT + "\n")
        (S.UNITS / RUNNER_UNIT).write_text(f"[Service]\nUser={RUNNER}\nExecStart=/usr/bin/sleep infinity\n")
        for v in VOLUMES:
            v.mkdir(parents=True)
            run("mount", "-t", "tmpfs", "-o", "size=512m", "tmpfs", v)
        BINFMT.mkdir()
        run("mount", "-t", "binfmt_misc", "none", BINFMT)
        door_open = (BINFMT / "status").read_text().strip()
        (BINFMT / "status").write_text("1")
        WINDOWS.write_bytes(b"MZ" + bytes(62))
        WINDOWS.chmod(0o755)
        register_windows()
        seen["windows program before"] = windows_program()

        seen["install"] = S.main(["install", "--runner", RUNNER, "--total-usd", "1", "--max-run-usd", "1", "--containers-only"])
        S.store_key(Path(json.loads((S.ETC / "zones.json").read_text())["broker"]["key_file"]), "synthetic-key-of-a-test-0000", pwd.getpwnam("asmh-broker"))
        seen["windows program after"] = windows_program()
        register_windows()                                                   # as WSL does it again
        seen["windows program registered again"] = windows_program()
        seen["start"] = S.main(["start"])
        time.sleep(12)                                                       # longer than two restarts of a service that ends at its start
        seen["services"] = {s: [active(s), run("systemctl", "show", "-p", "NRestarts", "--value", s).stdout.strip()] for s in services}
        seen["log"] = run("journalctl", "--no-pager", "-o", "cat", "--since", began, *(x for s in services for x in ("-u", s)), check=False).stdout[-6000:]
        doc = json.loads((S.ETC / "zones.json").read_text())
        custody = Path(doc["controller"]["seal_key_file"]).parent
        seen["custody"] = sorted(p.name for p in custody.iterdir())
        if seen["services"][services[2]][0] == "active":
            seen["attempts"] = attempts(services[2], S.CONTROLLER, custody)
        user = pwd.getpwnam(RUNNER)
        managers = [f"user@{user.pw_uid}.service", RUNNER_UNIT]
        for m in managers:
            run("systemctl", "start", m)
        seen["way"] = S.way_problems(user)
        run("systemctl", "stop", managers[0])

        # the closing fails, as at a start of the machine: nothing that relies on it may run, now or on demand
        (S.UNITS / f"{S.DOOR}.d").mkdir()
        fails = S.UNITS / f"{S.DOOR}.d/99-fails-on-purpose.conf"
        fails.write_text("[Service]\nExecStart=\nExecStart=/bin/false\n")
        run("systemctl", "daemon-reload")
        run("systemctl", "stop", S.DOOR)
        waits(lambda: all(active(s) != "active" for s in [*services, *managers]))
        seen["left running without it"] = [s for s in [*services, *managers] if active(s) == "active"]
        seen["started without it"] = [s for s in [*services, *managers] if run("systemctl", "start", s, check=False).returncode == 0 or active(s) == "active"]
        seen["way without it"] = S.way_problems(user)
        fails.unlink()
        run("systemctl", "daemon-reload")
        run("systemctl", "reset-failed")
        seen["start again"] = S.main(["start"])
        time.sleep(6)
        seen["services again"] = {s: active(s) for s in services}
        Path(report).write_text(json.dumps(seen, indent=1))
        return 0
    finally:
        base.parent.chmod(opt)
        names = ["asmh-signer", "asmh-broker", "asmh-verification-controller"]
        for s in [*names, RUNNER_UNIT, "asmh-no-windows.service"]:
            run("systemctl", "disable", "--now", s, check=False)
        for user in [*names, RUNNER]:
            run("loginctl", "disable-linger", user, check=False)
            if (uid := run("id", "-u", user, check=False).stdout.strip()):
                run("systemctl", "stop", f"user@{uid}.service", check=False)
            run("userdel", *(["--remove"] if user == RUNNER else []), user, check=False)
        units = Path("/etc/systemd/system")
        for p in [*(units / f"{n}.service" for n in names), units / RUNNER_UNIT, units / "asmh-no-windows.service", units / f"{RUNNER_UNIT}.d", units / "asmh-no-windows.service.d",
                  units / "user@.service.d/20-no-windows.conf", Path("/etc/systemd/user/asmh-verification-docker.service"), WINDOWS]:
            shutil.rmtree(p) if p.is_dir() else p.unlink(missing_ok=True)
        run("systemctl", "daemon-reload", check=False)
        run("systemctl", "reset-failed", check=False)
        if os.path.ismount(BINFMT):
            for f in BINFMT.glob("WSLInterop-asmh-test"):
                f.write_text("-1")
            if door_open is not None:
                (BINFMT / "status").write_text("1" if door_open == "enabled" else "0")
            run("umount", BINFMT, check=False)
        for v in VOLUMES:
            run("umount", v, check=False)
        for p in [*KEEP, BINFMT]:
            if p.exists() and not any(os.path.ismount(v) for v in VOLUMES if p in (v, *v.parents)):
                shutil.rmtree(p) if p.is_dir() else p.unlink()


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
