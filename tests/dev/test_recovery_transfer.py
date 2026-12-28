"""tools/recovery_transfer.py (CR-0087 clauses 3, 6 and 11): both sides with the real OpenSSH, one Linux in the place of both computers. The two sealed
files and the signature are synthetic here; what makes and tries the real ones is tested in test_choice_a_key_service.py and test_service_backup.py."""
from __future__ import annotations

import json
import os
import pty
import re
import select
import subprocess
import sys
import time
from pathlib import Path

import pytest

from tests.dev.test_at_production_root import ROOT

pytestmark = pytest.mark.needs_root
BACKUP, PORT = "asmh-away-backup-20261228T060000Z.bin", 18022
TOP = Path("/run/asmh-transfer")

PAID = '''
import os, pwd, sys
from pathlib import Path
sys.path.insert(0, {root!r})
from tools import recovery_transfer as T
from asmh.security import api as S
S.refuse_foreign_code_as_root = S.refuse_watched_terminal = lambda: None        # this checkout and this test's terminal are not the matter
S.deployment = lambda: {{"runner_uid": pwd.getpwnam("nobody").pw_uid}}
config = Path({config!r})
def job(name, *a):
    a = [Path(x) if str(x).startswith("/") else x for x in a]
    if name == "recovery-copy":
        a[1].write_bytes(b"synthetic copy of the keys")
    elif name == "away-backup":
        (a[1] / {backup!r}).write_bytes(os.urandom(3 << 20))
    else:
        assert name == "recovery-demo" and {{x.name for x in (a[1], a[3])}} == {{T.COPY, {backup!r}}}
        doc = {{"operations_project": "prj_01ARZ3NDEKTSV4RRFFQ69G5FAV", "copy": "sha256:" + T.digest(a[1]), "away": {{"sha256": "sha256:" + T.digest(a[3])}}}}
        config.with_name(T.STATEMENT).write_text(__import__("json").dumps(doc))
{change}
a = T.argparse.Namespace(show="127.0.0.1", listen="127.0.0.1", port={port}, config=str(config), later={later}, wait_s={wait})
try:
    T.paid(a, job=job)
except T.Stop as e:
    sys.exit(f"STOP: {{e}}")
'''


class Terminal:
    """A program on a terminal of its own, as the owner has it."""

    def __init__(self, args, env=None):
        self.said, (self.fd, inner) = "", pty.openpty()
        self.p = subprocess.Popen(args, stdin=inner, stdout=inner, stderr=inner, env=env, start_new_session=True, close_fds=True,
                                  preexec_fn=lambda: __import__("fcntl").ioctl(0, __import__("termios").TIOCSCTTY, 0))
        os.close(inner)

    def until(self, pattern, wait_s=40.0):
        end, at = time.monotonic() + wait_s, len(self.said) if pattern is None else 0
        while pattern is None or not re.search(pattern, self.said):
            if select.select([self.fd], [], [], 0.2)[0]:
                try:
                    self.said += os.read(self.fd, 65536).decode(errors="replace").replace("\r\n", "\n")
                    continue
                except OSError:
                    break
            if time.monotonic() > end:
                raise AssertionError(f"no {pattern!r} in:\n{self.said[at:]}")
        return re.search(pattern, self.said) if pattern else self.p.wait(10)

    def type(self, text):
        os.write(self.fd, f"{text}\n".encode())


@pytest.fixture
def two(tmp_path):
    """(start the paid side, start the Mac's side, the Mac's folder, the paid computer's folder of the data-protection file)"""
    home, bin_, etc, repo = (tmp_path / n for n in ("home", "bin", "etc", "repo"))
    for d in (home, bin_, etc, repo / "tools"):
        d.mkdir(parents=True)
    for n in ("etc",):
        os.chown(tmp_path / n, 65534, 65534)
    for d in (tmp_path, *tmp_path.parents):                                # the runner's user writes the signed statement
        if d.is_relative_to("/tmp") and d != Path("/tmp"):
            d.chmod(0o755)
    for name, says in (("fdesetup", "echo FileVault is On."), ("tmutil", "true")):
        (bin_ / name).write_text(f"#!/bin/sh\n{says}\n")
        (bin_ / name).chmod(0o755)
    (repo / "tools" / "recovery_transfer.py").write_bytes((ROOT / "tools" / "recovery_transfer.py").read_bytes())
    (repo / "tools" / "reviewer_cli.py").write_text("import json, sys\na = sys.argv\nopen(a[a.index('--out') + 1], 'w').write(json.dumps(a[1:]))\n")
    begun = []

    def start(args, env=None):
        begun.append(Terminal(args, env))
        return begun[-1]

    def paid(change="", later=False, wait=40):
        return start([sys.executable, "-c", PAID.format(root=str(ROOT), config=str(etc / "data-protection.json"), backup=BACKUP, port=PORT, later=later, wait=wait, change=change)])

    def mac(password, fingerprint=None):
        t = start([sys.executable, str(repo / "tools" / "recovery_transfer.py"), "mac", f"127.0.0.1:{PORT}", "--wait-s", "40"],
                  {"PATH": f"{bin_}:{os.environ['PATH']}", "HOME": str(home), "TERM": "dumb"})
        shown = t.until(r"fingerprint is (SHA256:\S+?)\.?\n").group(1)
        if fingerprint is not None:
            assert shown == fingerprint
        t.type("yes")
        t.until(r"password:")
        t.type(password)
        return t
    try:
        yield paid, mac, home / "asmh-recovery", etc
    finally:
        for t in begun:
            if t.p.poll() is None:
                t.p.terminate()
                t.p.wait(20)
        from tools import recovery_transfer as T
        assert T.close(PORT) == []


def _offer(t):
    m = t.until(r"(SHA256:\S+)\n[^\n]*password[^\n]*\n\s+(\S+)\n")
    return m.group(1), m.group(2)


def _nothing_left(t):
    assert "== CLOSED on this side" in t.said, t.said
    assert not TOP.exists() and "asmh-transfer" not in Path("/etc/passwd").read_text() + Path("/etc/shadow").read_text()
    assert "asmh-transfer" not in Path("/proc/mounts").read_text()


def test_the_files_go_to_the_mac_come_back_and_the_way_is_closed(two):
    paid, mac, folder, etc = two
    p = paid()
    fingerprint, password = _offer(p)
    assert (TOP / "box" / "out").stat().st_mode & 0o777 == 0o750 and "tmpfs" in subprocess.run(["findmnt", "-no", "FSTYPE,OPTIONS", TOP], capture_output=True, text=True).stdout
    m = mac(password, fingerprint)
    m.until("Is every older backup")
    m.type("yes")
    assert m.until(None) == 0 and "DONE. The connection is closed" in m.said, m.said
    assert p.until(None) == 0, p.said
    signed = json.loads((etc / "key-recovery.signed.json").read_text())
    assert "older_backups=destroyed" in signed and "prj_01ARZ3NDEKTSV4RRFFQ69G5FAV" in signed
    assert (etc / "key-recovery.signed.json").stat().st_uid == 65534 and {x.name for x in folder.iterdir()} >= {"asmh-recovery.json", BACKUP}
    assert all(x.stat().st_mode & 0o077 == 0 for x in (folder, *folder.iterdir()))
    _nothing_left(p)


def test_only_the_password_of_this_transfer_opens_one_folder_and_no_shell(two, tmp_path):
    paid, mac, _folder, _etc = two
    p = paid()
    fingerprint, password = _offer(p)
    m = mac("wrong-password", fingerprint)
    m.until(r"(?s)password:.*password:")
    assert "On this Mac" not in m.said
    m.p.terminate()
    ask = tmp_path / "askpass"                                                   # not below /run: on some computers no program runs from there
    ask.write_text(f"#!/bin/sh\necho '{password}'\n")
    ask.chmod(0o700)
    try:
        env = {**os.environ, "SSH_ASKPASS": str(ask), "SSH_ASKPASS_REQUIRE": "force"}
        way = ["-F", "/dev/null", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "PreferredAuthentications=password"]

        def ssh(*args):
            return subprocess.run(["ssh", *way, "-p", str(PORT), *args], capture_output=True, text=True, env=env, timeout=20)
        assert "sftp" in (r := ssh("asmh-transfer@127.0.0.1", "id")).stdout + r.stderr and "uid=" not in r.stdout
        assert ssh("root@127.0.0.1", "id").returncode == 255
        r = subprocess.run(["sftp", "-o", "BatchMode=no", *way, "-o", f"Port={PORT}", "-b", "-", "asmh-transfer@127.0.0.1"], capture_output=True, text=True, env=env, timeout=20,
                           input="ls -1 /\n-get /etc/passwd /dev/null\n-put /etc/hostname out/x\n-rm out/SHA256SUMS\n")
        assert set(r.stdout.split("\n")) >= {"/in", "/out"} and "not found" in r.stderr and r.stderr.count("ermission denied") == 2, r.stdout + r.stderr
    finally:
        ask.unlink()
    p.p.send_signal(2)
    p.until("CLOSED on this side")
    p.until(None)
    _nothing_left(p)


def test_another_file_from_the_mac_is_not_tried(two):
    paid, mac, folder, _etc = two
    p = paid(change="T._take, true = (lambda at, n, to, who: ((at / n).write_bytes(b'other') if n == T.COPY else None, true(at, n, to, who))[1]), T._take")
    m = mac(_offer(p)[1])
    assert p.until(None) == 1 and "came back from the Mac with another digest: nothing was tried" in p.said
    _nothing_left(p)
    assert m.until(None) == 1 and "no statement came" in m.said


def test_a_statement_about_other_files_is_not_signed(two):
    paid, mac, folder, etc = two
    p = paid(change="_job, old = job, job\ndef job(*a):\n    _job(*a)\n    s = config.with_name(T.STATEMENT)\n    if s.exists(): s.write_text(s.read_text().replace('sha256:', 'sha256:0'))\n")
    m = mac(_offer(p)[1])
    assert m.until(None) == 1 and "about other files" in m.said
    assert not (folder / "key-recovery.signed.json").exists() and not (etc / "key-recovery.signed.json").exists()


def test_what_a_killed_transfer_left_is_taken_away_by_the_next(two):
    paid, _mac, _folder, _etc = two
    p = paid()
    _offer(p)
    p.p.kill()
    p.p.wait()
    assert TOP.is_dir()
    q = paid(wait=1)
    assert q.until(None) == 1 and "did not come within" in q.said
    _nothing_left(q)


def test_the_next_backup_uses_the_copy_that_the_mac_has(two):
    paid, mac, folder, _etc = two
    folder.mkdir()
    (folder / "asmh-recovery.json").write_bytes(b"the copy from last week")
    older = folder / "asmh-away-backup-20261221T060000Z.bin"
    older.write_bytes(b"x")
    p = paid(later=True)
    m = mac(_offer(p)[1])
    m.until("Delete them now")
    m.type("yes")
    m.until("Is every older backup")
    m.type("no")
    assert m.until(None) == 0 and p.until(None) == 0, m.said + p.said
    assert not older.exists() and (folder / "asmh-recovery.json").read_bytes() == b"the copy from last week"
    assert "older_backups=kept" in (folder / "key-recovery.signed.json").read_text()


def test_without_filevault_nothing_is_fetched(tmp_path):
    (tmp_path / "fdesetup").write_text("#!/bin/sh\necho FileVault is Off.\n")
    (tmp_path / "fdesetup").chmod(0o755)
    r = subprocess.run([sys.executable, str(ROOT / "tools" / "recovery_transfer.py"), "mac", "127.0.0.1:1"], capture_output=True, text=True,
                       env={"PATH": f"{tmp_path}:{os.environ['PATH']}", "HOME": str(tmp_path)})
    assert r.returncode == 1 and "FileVault is not on" in r.stderr and not (tmp_path / "asmh-recovery").exists()
