#!/usr/bin/env python3
"""The recovery copy of the keys and the sealed backup go to the owner's Mac over SSH, come back for the try-out, and the way is closed
again (CR-0087 clauses 3, 6 and 11; tools/restore.md, "The Mac keeps them").

  recovery_transfer.py paid --show ADDRESS [--port 8022] [--later]
      on the paid computer, as root, started by tools/recovery_transfer.ps1: makes the copy of the keys (not with --later: the Mac has it)
      and the backup, lets the Mac fetch them, tries out what comes back from the Mac and takes the signed statement.
  recovery_transfer.py mac ADDRESS:PORT [--credential-file PATH] [--ref TEXT]
      on the Mac: fetches, compares, sends back, signs. The Mac opens the only connection; the paid computer opens none to it.

What is standard: OpenSSH on both sides, its sftp, its host key check. For one transfer the paid computer makes a host key, an account without
a shell that sees one folder in memory, and a password. The owner compares the fingerprint of the host key on both screens, then types the password.
Everything it made is gone when it ends, also when it is broken off; one that was killed is cleaned up by the next start.

Trust anchors: the owner's eyes for the fingerprint; the seals and digests of the two files for what they are. ABSENT, ALTERED: a file that does not
come back with the digest that left stops it before the try-out. OLDER COPY: the backup's name and digest stand in the statement that is signed.
ALTERNATE PATH: the account sees `box` and nothing above it."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pwd
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
TOP, ACCOUNT, PORT = Path("/run/asmh-transfer"), "asmh-transfer", 8022
COPY, SUMS, READY, STATEMENT, SIGNED = "asmh-recovery.json", "SHA256SUMS", "READY", "key-recovery.json", "key-recovery.signed.json"
BACKUP = re.compile(r"asmh-away-backup-\d{8}T\d{6}Z\.bin")
LETTERS = "abcdefghjkmnpqrstuvwxyz23456789"
WAIT_S = 45 * 60.0


class Stop(Exception):
    """Said to the owner; nothing goes on."""


def digest(path: Path) -> str:
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest() if hasattr(hashlib, "file_digest") else _digest(f)


def _digest(f: Any) -> str:                                               # macOS brings a Python from before 3.11
    h = hashlib.sha256()
    for piece in iter(lambda: f.read(1 << 20), b""):
        h.update(piece)
    return h.hexdigest()


def _run(*args: Any, **kw: Any) -> "subprocess.CompletedProcess[str]":
    return subprocess.run([str(a) for a in args], **{"check": True, "text": True, **kw})


# ------------------------------------------------------------------------------------------------ the paid computer
def _processes(uid: int, port: int) -> list[int]:
    """Those of the account, and the sshd of this transfer with its children, by the command line that only it has."""
    out = []
    for p in Path("/proc").iterdir():
        if p.name.isdigit() and int(p.name) != os.getpid():
            try:
                said = (p / "cmdline").read_bytes()
                if p.stat().st_uid == uid or os.fsencode(TOP / "sshd_config") in said or b"sshd: " + ACCOUNT.encode() in said:
                    out.append(int(p.name))
            except OSError:                                               # it ended meanwhile
                continue
    return out


def _known(name: str) -> pwd.struct_passwd | None:
    try:
        return pwd.getpwnam(name)
    except KeyError:
        return None


def close(port: int) -> list[str]:
    """Take away all that `opened` made, also of a transfer that was killed; what is left, by name."""
    who = _known(ACCOUNT)
    for _ in range(50):
        left = _processes(who.pw_uid if who else -1, port)
        for pid in left:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if not left:
            break
        time.sleep(0.1)
    helper, folder = (TOP / "made-sshd-user").exists(), (TOP / "made-run-sshd").exists()
    while os.path.ismount(TOP) and _run("umount", TOP, check=False).returncode == 0:
        pass
    if TOP.is_dir() and not os.path.ismount(TOP):
        TOP.rmdir()
    if folder:
        Path("/run/sshd").rmdir()
    for name in (ACCOUNT, *(["sshd"] if helper else ())):
        if _known(name):
            _run("userdel", name, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    with socket.socket() as s:
        listening = s.connect_ex((_address(), port)) == 0
    return [what for what, there in ((f"the account {ACCOUNT}", _known(ACCOUNT)), (f"the folder {TOP}", TOP.exists()), (f"port {port}", listening)) if there]


def _address() -> str:
    """This Linux's address in the network that Windows reaches. Nothing is sent."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))
            return str(s.getsockname()[0])
        except OSError:
            return "127.0.0.1"


def _sshd() -> tuple[Path, dict[str, str]]:
    """OpenSSH's server: the installed one, else Ubuntu's package, checked by apt and unpacked in memory. Nothing is installed."""
    if Path("/usr/sbin/sshd").exists():
        return Path("/usr/sbin/sshd"), {}
    at = TOP / "openssh"
    at.mkdir(mode=0o700)
    _run("apt-get", "-q", "-o", "APT::Sandbox::User=root", "download", "openssh-server", "libwrap0", cwd=at, stdout=subprocess.DEVNULL)
    for deb in at.glob("*.deb"):
        _run("dpkg-deb", "-x", deb, at)
    env = {"LD_LIBRARY_PATH": ":".join(sorted({str(p.parent) for p in at.rglob("*.so*")}))}
    missing = [x.split()[0] for x in _run("ldd", at / "usr/sbin/sshd", env={**os.environ, **env}, stdout=subprocess.PIPE).stdout.splitlines() if "not found" in x]
    if missing:
        raise Stop(f"OpenSSH's server lacks {', '.join(missing)} here")
    return at / "usr/sbin/sshd", env


def _folder(path: Path, uid: int, gid: int, mode: int) -> Path:
    path.mkdir()
    os.chown(path, uid, gid)
    path.chmod(mode)
    return path


def opened(runner: pwd.struct_passwd) -> dict[str, Path]:
    """The folder in memory: `work` is the runner's (its tools run as that user), `box` is all that the Mac sees: `out` to read, `in` to write."""
    TOP.mkdir(mode=0o755)
    if _run("mount", "-t", "tmpfs", "-o", "size=4g,mode=755,nosuid,nodev,noswap", "tmpfs", TOP, check=False).returncode:
        TOP.rmdir()
        raise Stop("this kernel gives no memory that stays out of the swap file (Linux 6.4 or newer: wsl --update in Windows): nothing was made")
    if _known("sshd") is None:                                            # OpenSSH needs this name for a part of itself without rights
        (TOP / "made-sshd-user").touch(mode=0o600)
        _run("useradd", "--system", "--no-create-home", "--home-dir", "/run/sshd", "--shell", "/usr/sbin/nologin", "sshd")
    _run("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/", "--shell", "/usr/sbin/nologin", ACCOUNT)
    who = pwd.getpwnam(ACCOUNT)
    box = _folder(TOP / "box", 0, 0, 0o755)
    return {"work": _folder(TOP / "work", runner.pw_uid, runner.pw_gid, 0o700), "out": _folder(box / "out", 0, who.pw_gid, 0o750),
            "in": _folder(box / "in", who.pw_uid, who.pw_gid, 0o700)}


def serve(port: int, address: str) -> tuple[str, str]:
    """Start OpenSSH's server for the account; the fingerprint of its key and the password."""
    sshd, env = _sshd()
    key, conf = TOP / "host_key", TOP / "sshd_config"
    _run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", ACCOUNT, "-f", key)
    word = "-".join("".join(secrets.choice(LETTERS) for _ in range(4)) for _ in range(5))
    _run("chpasswd", input=f"{ACCOUNT}:{word}\n")
    if not Path("/run/sshd").exists():
        (TOP / "made-run-sshd").touch(mode=0o600)
        Path("/run/sshd").mkdir(mode=0o755)
    conf.write_text("\n".join((
        f"ListenAddress {address}", f"Port {port}", f"HostKey {key}", "PidFile none", f"AllowUsers {ACCOUNT}", "PermitRootLogin no",
        "AuthenticationMethods password", "PasswordAuthentication yes", "PubkeyAuthentication no", "KbdInteractiveAuthentication no", "UsePAM no",
        "MaxAuthTries 3", "MaxStartups 2", "LoginGraceTime 120", "DisableForwarding yes", "PermitTTY no", "PermitUserRC no", "PermitUserEnvironment no",
        f"ChrootDirectory {TOP / 'box'}", "ForceCommand internal-sftp", "Subsystem sftp internal-sftp", "LogLevel VERBOSE", "")))
    p = subprocess.Popen([str(sshd), "-D", "-f", str(conf), "-E", str(TOP / "sshd.log")], env={**os.environ, **env}, stdin=subprocess.DEVNULL)
    for _ in range(100):
        with socket.socket() as s:
            if s.connect_ex((address, port)) == 0:
                break
        if p.poll() is not None:
            raise Stop("OpenSSH's server does not start: " + (TOP / "sshd.log").read_text(errors="replace")[-600:])
        time.sleep(0.1)
    return _run("ssh-keygen", "-l", "-E", "sha256", "-f", f"{key}.pub", stdout=subprocess.PIPE).stdout.split()[1], word


def _take(at: Path, name: str, to: Path, who: pwd.struct_passwd) -> Path:
    """A file that the Mac wrote, as a new file of `who`. It is copied, so the account cannot change it afterwards."""
    with os.fdopen(os.open(at / name, os.O_RDONLY | os.O_NOFOLLOW), "rb") as src, open(to / name, "xb") as dst:
        if not stat.S_ISREG(os.fstat(src.fileno()).st_mode):
            raise Stop(f"{name} from the Mac is no file")
        os.fchmod(dst.fileno(), 0o600)
        os.fchown(dst.fileno(), who.pw_uid, who.pw_gid)
        shutil.copyfileobj(src, dst, 1 << 20)
    return to / name


def _give(name: str, src: Path, out: Path) -> None:
    """For the Mac to read, whole or not at all. What the runner's user left is copied, never followed."""
    tmp = out / f".{name}"
    with os.fdopen(os.open(src, os.O_RDONLY | os.O_NOFOLLOW), "rb") as f, open(tmp, "xb") as dst:
        shutil.copyfileobj(f, dst, 1 << 20)
        os.fchown(dst.fileno(), 0, os.stat(out).st_gid)
        os.fchmod(dst.fileno(), 0o640)
    os.replace(tmp, out / name)


def _wait(path: Path, what: str, wait_s: float) -> None:
    print(f"... waiting for the Mac: {what} (Ctrl-C breaks off and closes everything)", flush=True)
    end = time.monotonic() + wait_s
    while not path.exists():
        if time.monotonic() > end:
            raise Stop(f"the Mac did not come within {int(wait_s / 60)} minutes: {what}")
        time.sleep(0.5)


def paid(a: argparse.Namespace, *, job: Callable[..., None] | None = None) -> None:
    from asmh.security import api as S
    if os.geteuid() != 0:
        raise Stop("start it as tools/restore.md says: tools/recovery_transfer.ps1 in Windows")
    S.refuse_foreign_code_as_root()
    S.refuse_watched_terminal()
    runner = pwd.getpwuid(S.deployment()["runner_uid"])
    config = Path(a.config or f"{runner.pw_dir}/.config/asmh/data-protection.json")
    if job is None:
        def job(*args: Any) -> None:
            if subprocess.run([sys.executable, "-I", "-B", str(ROOT / "tools" / "data_protection_job.py"), *map(str, args), "--config", str(config)], cwd="/").returncode:
                raise Stop(f"{args[0]} did not succeed (see above)")
    close(a.port)                                                         # what a killed transfer left
    try:
        at = opened(runner)
        if not a.later:
            print("\n== The copy of the keys. Think of a new passphrase of at least 16 characters and put it into your password manager, by hand on the Mac.", flush=True)
            job("recovery-copy", "--to", at["work"] / COPY)
        print("\n== The backup", flush=True)
        job("away-backup", "--to", at["work"])
        (backup,) = (p.name for p in at["work"].iterdir() if BACKUP.fullmatch(p.name))
        names = [backup] if a.later else [COPY, backup]
        for n in names:
            _give(n, at["work"] / n, at["out"])
            (at["work"] / n).unlink()
        sums = {n: digest(at["out"] / n) for n in names}
        (TOP / SUMS).write_text("".join(f"{d}  {n}\n" for n, d in sums.items()))
        _give(SUMS, TOP / SUMS, at["out"])
        fingerprint, word = serve(a.port, a.listen or _address())
        print(f"\n== On the Mac, in Terminal:\n\n   cd ~/asmh-sign && python3 tools/recovery_transfer.py mac {a.show}:{a.port}\n\n"
              f"   It shows a fingerprint. Answer yes only when it is this one:\n   {fingerprint}\n   Then type this password there (it counts for this transfer only):\n   {word}\n", flush=True)
        for n, d in sums.items():
            print(f"   {d}  {n}")
        _wait(at["in"] / READY, "it fetches the files and sends them back", a.wait_s)
        for n in (COPY, backup):
            back = _take(at["in"], n, at["work"], runner)
            if n in sums and digest(back) != sums[n]:
                raise Stop(f"{n} came back from the Mac with another digest: nothing was tried")
        print("== Both files are back from the Mac, with the digests that left. The try-out, with these two only:", flush=True)
        job("recovery-demo", "--copy", at["work"] / COPY, "--away", at["work"] / backup)
        _give(STATEMENT, config.with_name(STATEMENT), at["out"])
        _wait(at["in"] / SIGNED, "you sign there", a.wait_s)
        signed = _take(at["in"], SIGNED, TOP, runner)
        json.loads(signed.read_text())
        beside = config.with_name(SIGNED)
        with open(signed, "rb") as f:                                     # as the runner's user: the folder is theirs
            _run("setpriv", f"--reuid={runner.pw_uid}", f"--regid={runner.pw_gid}", "--clear-groups", "sh", "-c", 'umask 077; cat > "$1.new" && mv -f "$1.new" "$1"',
                 "sh", beside, stdin=f, cwd="/")
        print(f"== The signed statement is here: {beside}", flush=True)
        end = time.monotonic() + 20                                       # the Mac says goodbye itself
        while any(b"sshd: " + ACCOUNT.encode() in Path(f"/proc/{p}/cmdline").read_bytes() for p in _alive(a.port)) and time.monotonic() < end:
            time.sleep(0.5)
    finally:
        left = close(a.port)
        print(f"== NOT CLOSED: {', '.join(left)}. Run it again, or restart WSL (wsl --shutdown)." if left else
              "== CLOSED on this side: no server, no account, no folder.", flush=True)
    if left:
        raise Stop("the way is not closed")


def _alive(port: int) -> list[int]:
    who = _known(ACCOUNT)
    return [p for p in _processes(who.pw_uid if who else -1, port) if Path(f"/proc/{p}/cmdline").exists()]


# ------------------------------------------------------------------------------------------------ the Mac
class Way:
    """One SSH connection, opened by the owner once; every later step goes through it. No settings, keys or known hosts of the Mac's user are used."""

    def __init__(self, address: str, port: int, tmp: Path):
        self.to, self.tmp = f"{ACCOUNT}@{address}", tmp
        self.plain = ["-F", "/dev/null", "-o", f"ControlPath={tmp}/way"]
        _run("ssh", *self.plain, "-M", "-N", "-f", "-p", port, "-o", f"UserKnownHostsFile={tmp}/host", "-o", "GlobalKnownHostsFile=/dev/null",
             "-o", "StrictHostKeyChecking=ask", "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "PubkeyAuthentication=no",
             "-o", "PreferredAuthentications=password", "-o", "NumberOfPasswordPrompts=3", "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no",
             "-o", "ServerAliveInterval=30", self.to, stderr=None)

    def do(self, *lines: str, check: bool = True) -> bool:
        p = _run("sftp", "-q", *self.plain, "-b", "-", self.to, input="\n".join(lines) + "\n", stdout=subprocess.DEVNULL,
                 stderr=None if check else subprocess.DEVNULL, check=False)
        if check and p.returncode:
            raise Stop("the transfer broke off (see above)")
        return p.returncode == 0

    def close(self) -> None:
        _run("ssh", *self.plain, "-O", "exit", self.to, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def _yes(question: str) -> bool:
    while True:
        said = input(f"{question} (yes/no) ").strip().lower()
        if said in ("yes", "no"):
            return said == "yes"


def mac(a: argparse.Namespace) -> None:
    os.umask(0o077)
    if "FileVault is On" not in _run("fdesetup", "status", stdout=subprocess.PIPE, check=False).stdout:
        raise Stop("FileVault is not on (System Settings, Privacy & Security): nothing was fetched")
    folder = Path.home() / "asmh-recovery"
    folder.mkdir(mode=0o700, exist_ok=True)
    folder.chmod(0o700)
    _run("tmutil", "addexclusion", folder, stdout=subprocess.DEVNULL, check=False)
    host, _, port = a.address.rpartition(":")
    if not host or not port.isdigit():
        raise Stop("give the address that the paid computer shows, with its port")
    before = {p.name for p in folder.iterdir() if BACKUP.fullmatch(p.name)}
    with tempfile.TemporaryDirectory(prefix="asmh-", dir="/tmp") as t:    # a short path: a socket's name has room for 104 letters on a Mac
        new = Path(t) / "new"
        new.mkdir()
        way = Way(host, int(port), Path(t))
        try:
            way.do(f"get out/{SUMS} {new}/{SUMS}")
            sums = {n: d for d, n in (line.split("  ", 1) for line in (new / SUMS).read_text().splitlines())}
            if not all(n == COPY or BACKUP.fullmatch(n) for n in sums) or len([n for n in sums if n != COPY]) != 1:
                raise Stop("the paid computer offers other files than the copy of the keys and one backup")
            part = folder / ".new"
            shutil.rmtree(part, ignore_errors=True)
            part.mkdir(mode=0o700)
            way.do(*(f"get out/{n} \"{part}/{n}\"" for n in sums))
            for n, d in sums.items():
                if digest(part / n) != d:
                    raise Stop(f"{n} did not arrive as it left")
            if COPY in sums and (folder / COPY).exists():
                old = folder / f"older-{digest(folder / COPY)[:8]}-{COPY}"
                os.rename(folder / COPY, old)
            for n in sums:
                os.replace(part / n, folder / n)
            part.rmdir()
            print("== On this Mac, compared with what left the paid computer:")
            for n, d in sums.items():
                print(f"   {d}  {folder / n}")
            (backup,) = (n for n in sums if n != COPY)
            if not (folder / COPY).exists():
                raise Stop(f"there is no {COPY} here: start on the paid computer without -Later")
            (new / READY).touch()
            way.do(*(f"put \"{folder}/{n}\" in/{n}" for n in (COPY, backup)), f"put {new}/{READY} in/{READY}")
            print("== Sent back. The paid computer tries them out: type the passphrase of the copy THERE.", flush=True)
            end = time.monotonic() + a.wait_s
            while not way.do(f"get out/{STATEMENT} {new}/{STATEMENT}", check=False):
                if time.monotonic() > end or _run("ssh", *way.plain, "-O", "check", way.to, stderr=subprocess.DEVNULL, check=False).returncode:
                    raise Stop("no statement came: the try-out did not succeed there, or the connection ended")
                time.sleep(1)
            said = json.loads((new / STATEMENT).read_text())
            mine = {"copy": "sha256:" + digest(folder / COPY), "backup": "sha256:" + digest(folder / backup)}
            if {"copy": _full(said["copy"]), "backup": _full(said["away"]["sha256"])} != mine:
                raise Stop("the statement is about other files than the ones on this Mac: do not sign")
            os.replace(new / STATEMENT, folder / STATEMENT)
            older = sorted([folder / n for n in before - {backup}] + list(folder.glob(f"older-*-{COPY}")))
            if older:
                print("== Older ones on this Mac, which nothing needs any more:", *older, sep="\n   ")
                if _yes("Delete them now?"):
                    for p in older:
                        p.unlink()
                    older = []
            gone = not older and _yes("Is every older backup of this kind, and every copy of it, destroyed, wherever it was (drive, computer, cloud, Time Machine)?")
            (folder / SIGNED).unlink(missing_ok=True)
            where = "my Mac, folder asmh-recovery, FileVault on, not shared or synced"
            if subprocess.run([sys.executable, str(ROOT / "tools" / "reviewer_cli.py"), "owner-operation", "--capability", "KEY_RECOVERY", "--operation", "attest",
                               "--project", said["operations_project"], "--status", str(folder / STATEMENT), "--target", f"kept={where}", "--target", f"backup_kept={where}",
                               "--target", "custody_passphrase=own", "--target", f"older_backups={'destroyed' if gone else 'kept'}", "--ref", a.ref,
                               "--credential-file", str(Path(a.credential_file).expanduser()), "--out", str(folder / SIGNED)]).returncode:
                raise Stop("it was not signed")
            way.do(f"put \"{folder}/{SIGNED}\" in/.signed", f"rename in/.signed in/{SIGNED}")
        finally:
            way.close()
    print("== DONE. The connection is closed. Keep the passphrase in the password manager, never in this folder.")


def _full(value: str) -> str:
    return value if value.startswith("sha256:") else f"sha256:{value}"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("paid")
    p.add_argument("--show", required=True)
    p.add_argument("--port", type=int, default=PORT)
    p.add_argument("--listen")
    p.add_argument("--config")
    p.add_argument("--later", action="store_true")
    m = sub.add_parser("mac")
    m.add_argument("address")
    m.add_argument("--credential-file", default="~/.asmh-owner/owner-approver.cred")
    m.add_argument("--ref", default="recovery copy and backup on my Mac")
    for s in (p, m):
        s.add_argument("--wait-s", type=float, default=WAIT_S)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "paid":
            sys.path.insert(0, str(ROOT))
        {"paid": paid, "mac": mac}[a.cmd](a)
    except KeyboardInterrupt:
        print("STOP: broken off", file=sys.stderr)
        return 1
    except (Stop, OSError, ValueError, subprocess.CalledProcessError) as e:
        print(f"STOP: {e}", file=sys.stderr)
        return 1
    except Exception as e:  # noqa: BLE001 - the harness's own refusals, whose module the Mac does not load
        print(f"REFUSED: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
