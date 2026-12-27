"""V-P1B-02 (NFR-SE-01, FR-VR-14): in the microVMs a program finds the /dev entries that a container has and can open what it prints to again.
Run with the guest programs' own lines and code in a mount namespace whose /dev is as bare as the kernel's; the KVM self test has a cell."""
import importlib.util
import json
import os
import re
import socket
import subprocess
import sys
import textwrap
import threading
from pathlib import Path

import pytest

from tests.dev.as_root import needs_root

ROOT = Path(__file__).resolve().parents[2]
GUEST = {"verify": ROOT / "asmh/verify/guest/verify_agent.py", "agent": ROOT / "asmh/security/guest/agent_init.py"}
SCRIPT = ("set -e; echo first; echo second > /dev/stderr; echo third > /dev/stdout; echo fourth >&2; "
          "bash -c 'cat <(echo fifth)'; echo sixth | cat /dev/stdin; echo seventh >> /dev/fd/1")
SAID = "first\nsecond\nthird\nfourth\nfifth\nsixth\nseventh\n"


def _load(which):
    spec = importlib.util.spec_from_file_location(f"guest_{which}", GUEST[which])
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _bare_dev(prepare, code, tmp_path):
    """Python `code` as root where /dev holds what the kernel makes without udev and Python needs to start (null, zero, urandom), after the shell lines `prepare`."""
    (tmp_path / "run.py").write_text(textwrap.dedent(code))
    lines = f"""set -e
        mount --make-rprivate / 2>/dev/null || true
        d={tmp_path}/dev; mkdir $d; mount -t tmpfs -o mode=0755 dev $d; touch $d/null $d/zero $d/urandom
        mount --bind /dev/null $d/null; mount --bind /dev/zero $d/zero; mount --bind /dev/urandom $d/urandom; mount --rbind $d /dev
        {prepare}
        exec {sys.executable} -B {tmp_path}/run.py"""
    return subprocess.run(["unshare", "-m", "bash", "-c", lines], capture_output=True, text=True, timeout=90)


def _init_lines(name):
    text = (ROOT / "asmh/verify/guest" / name).read_text()
    return text[text.index("mount -t devtmpfs"):text.index("mount -t tmpfs -o mode=1777,size=512m" if name == "verify_init.sh" else "mkdir -p /dev/pts")].partition("\n")[2]


LOAD = """
    import importlib.util, json, os, subprocess, sys, tempfile
    spec = importlib.util.spec_from_file_location("g", {path!r}); g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
"""


@needs_root
def test_a_script_of_the_candidate_prints_to_dev_stderr_in_the_verification_vm(tmp_path):
    code = LOAD.format(path=str(GUEST["verify"])) + f"""
    g.OUT = {str(tmp_path)!r}
    rc = g.timed(["bash", "-c", {SCRIPT!r}], 30, cwd="/")
    locks = g.timed.__globals__["subprocess"].run([*g.DROP, "/usr/bin/python3", "-c", "import multiprocessing as m; m.Lock(); print('ok')"], capture_output=True, text=True)
    st = os.stat(g.OUT + "/log")
    print(json.dumps([rc, open(g.OUT + "/log").read(), st.st_uid, oct(st.st_mode & 0o777), locks.stdout.strip() or locks.stderr[-300:]]))
    """
    r = _bare_dev(_init_lines("verify_init.sh"), code, tmp_path)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout) == [0, SAID, 0, "0o644", "ok"]


@needs_root
def test_the_agents_own_commands_find_them_too(tmp_path):
    code = LOAD.format(path=str(GUEST["agent"])) + f"""
    g.devices(); g.devices()
    out = g.Printed({str(tmp_path / 'log')!r}, 10001)
    p = subprocess.Popen(["bash", "-c", {SCRIPT!r}], stdout=out.w, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, preexec_fn=lambda: (os.setgroups([]), os.setgid(10001), os.setuid(10001)))
    out.started()
    rc = g.ended(p)
    out.close()
    print(json.dumps([rc, open({str(tmp_path / 'log')!r}).read()]))
    """
    r = _bare_dev("", code, tmp_path)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout) == [0, SAID]


def test_the_product_vm_has_the_same_links():
    links = [re.findall(r"ln -s \S+ /dev/\w+", _init_lines(n)) for n in ("verify_init.sh", "product_init.sh")]
    assert links[0] == links[1] and len(links[0]) == 4


@pytest.fixture(params=GUEST)
def printed(request, tmp_path, monkeypatch):
    m = _load(request.param)
    monkeypatch.setattr(m.os, "fchown", lambda *_a: None)
    return m, m.Printed(tmp_path / "log", 10001), tmp_path / "log"


def test_a_program_that_ends_is_kept_whole_and_one_it_left_behind_does_not_hold_the_step(printed):
    m, out, path = printed
    code = "import subprocess, sys; subprocess.Popen(['sleep', '61.375'], stdout=1); sys.stdout.write('x' * 3_000_000 + 'end')"
    p = subprocess.Popen([sys.executable, "-c", code], stdout=out.w)
    out.started()
    assert p.wait(30) == 0
    out.close()
    text = path.read_text()
    subprocess.run(["pkill", "-f", "^sleep 61.375$"])
    assert len(text) == 3_000_003 and text.endswith("end")


def test_a_full_drive_does_not_hold_the_program(printed):
    m, out, path = printed

    class Full:
        def write(self, _data):
            raise OSError(28, "No space left on device")

        def close(self):
            pass
    out.log.close()
    out.log = Full()
    p = subprocess.Popen([sys.executable, "-c", "print('x' * 1_000_000)"], stdout=out.w)
    out.started()
    assert p.wait(30) == 0
    out.close()


@pytest.mark.parametrize("which", GUEST)
def test_what_was_printed_is_kept_at_the_end_however_late_the_copy_runs(which, tmp_path, monkeypatch):
    m = _load(which)
    monkeypatch.setattr(m.os, "fchown", lambda *_a: None)
    monkeypatch.setattr(m.Printed, "_pump", lambda self: None)
    out = m.Printed(tmp_path / "log", 10001)
    os.write(out.w, b"last words\n")
    out.started()
    out.close()
    assert (tmp_path / "log").read_text() == "last words\n"


def test_what_the_service_printed_is_in_the_log_before_the_host_is_answered(tmp_path, monkeypatch):    # the agent's VM serves nothing
    m, path = _load("verify"), tmp_path / "log"
    monkeypatch.setattr(m.os, "fchown", lambda *_a: None)
    monkeypatch.setattr(m.Printed, "_pump", lambda self: None)
    out, seen = m.Printed(path, 10001), []
    monkeypatch.setattr(m.os, "sync", lambda: seen.append(path.read_text()))
    os.write(out.w, b"served\n")
    host, guest = socket.socketpair()
    listener = type("L", (), {"accept": lambda self: (guest, None)})()
    host.sendall(b"sync\n")
    t = threading.Thread(target=m.last_request, args=(None, None, listener, out))
    t.start()
    assert host.recv(16) == b"done\n" and seen == ["served\n"]
    t.join(5)
