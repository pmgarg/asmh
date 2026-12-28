"""CR-0087 clause 3: a passphrase is asked for only in a terminal that no program of the runner's user can read: not in that user's own, not below a
program of that user, and not after their `sudo`."""
from __future__ import annotations

import os
import pty
import pwd
import select
import subprocess
import sys

import pytest

from tests.dev.test_at_production_root import ROOT

pytestmark = pytest.mark.needs_root
NOBODY = pwd.getpwnam("nobody").pw_uid
PYTHON = f"import sys; sys.path.insert(0, {str(ROOT)!r}); from asmh.security.api import refuse_watched_terminal as r; r(); print('ASKS NOW')"
JOB = """import sys; sys.path[:0] = [{root!r}, {root!r} + '/tools']
import data_protection_job as J, getpass
class There:
    exists = staticmethod(lambda: {zones})
J.DEPLOYMENT, J.CD.statement_file = There, lambda _p: sys.exit('GOES ON')
sys.exit(J.main({argv!r}))"""

BETWEEN = """import os, subprocess, sys
r, w = os.pipe()
os.set_inheritable(r, True)
p = subprocess.Popen(['sh', '-c', f'read x <&{r}; exec "$@"', 'sh', *sys.argv[2:]], close_fds=False)
os.setuid(int(sys.argv[1]))
os.write(w, b'x\\n')
sys.exit(p.wait())"""
# what `wsl -u root` gives: a tree of processes that begins with root's own. A test runner that was itself started with sudo stands below its user
ROOTS_OWN = ["unshare", "--pid", "--fork", "--mount-proc", "sh", "-c", '"$@"; exit $?', "sh"]


def _on_a_terminal(argv, owner=0, under=None, env=()):
    """`under`: the user of a program between this one and the command; it can start root's command only through a helper such as sudo, which is
    this: a parent that gave up root after it had started the command."""
    fd, inner = pty.openpty()
    os.fchown(inner, owner, -1)
    if under is not None:
        argv = [sys.executable, "-c", BETWEEN, str(under), *argv]
    p = subprocess.Popen([*ROOTS_OWN, *argv], stdin=inner, stdout=inner, stderr=inner, env={"PATH": os.environ["PATH"], **dict(env)}, start_new_session=True)
    os.close(inner)
    said = b""
    while select.select([fd], [], [], 60)[0]:
        try:
            said += os.read(fd, 65536)
        except OSError:
            break
    os.close(fd)
    return p.wait(10), said.decode()


WATCHED = [({"owner": NOBODY}, "this terminal belongs to user"), ({"env": {"SUDO_UID": str(NOBODY)}}, "started with sudo by another user"), ({"under": NOBODY}, "of another user")]


def test_roots_own_terminal_is_no_watched_one():
    assert _on_a_terminal([sys.executable, "-c", PYTHON]) == (0, "ASKS NOW\r\n")
    assert _on_a_terminal([sys.executable, "-c", PYTHON], env={"SUDO_UID": "0"})[0] == 0                  # root's own sudo


@pytest.mark.parametrize("how, why", WATCHED)
def test_a_terminal_of_the_runners_user_is_refused(how, why):
    code, said = _on_a_terminal([sys.executable, "-c", PYTHON], **how)
    assert code == 1 and why in said and "ASKS NOW" not in said, said


@pytest.mark.parametrize("cmd", [["recovery-copy", "--to", "/x"], ["recovery-demo", "--copy", "/x", "--away", "/x"], ["recover-keys", "--copy", "/x"],
                                 ["unpack-away", "--copy", "/x", "--away", "/x", "--to", "/x"], ["restore-services", "--copy", "/x", "--away", "/x"]])
def test_every_command_that_asks_for_the_passphrase_looks_first(cmd):
    def job(zones, **how):
        return _on_a_terminal([sys.executable, "-c", JOB.format(root=str(ROOT), zones=zones, argv=cmd)], **how)
    code, said = job(True, env={"SUDO_UID": str(NOBODY)})
    assert code == 1 and "no passphrase is asked for here" in said and "GOES ON" not in said
    assert "GOES ON" in job(True)[1] and "GOES ON" in job(False, env={"SUDO_UID": str(NOBODY)})[1]          # without the services the keys are that user's anyway


@pytest.mark.parametrize("how, why", WATCHED)
def test_the_volumes_are_opened_only_in_roots_own_terminal(tmp_path, how, why):
    script = tmp_path / "copy" / "tools" / "s.sh"                                            # the tool with its answer to "is this copy root's alone?" fixed: that is not the matter
    script.parent.mkdir(parents=True)
    text = (ROOT / "tools" / "setup_data_protection.sh").read_text()
    assert text.count("foreign_path() {") == 1
    script.write_text(text.replace("foreign_path() {", "foreign_path() { return 0; ").replace("need_user() {", "need_user() { echo GOES ON; exit 7; "))
    for cmd in ("setup", "open"):
        argv = ["bash", str(script), cmd, "--user", "nobody", "--config", str(tmp_path / "c.json"), "--base", str(tmp_path / "b")]
        code, said = _on_a_terminal(argv, **how)
        assert code == 2 and why in said and "GOES ON" not in said, said
        assert _on_a_terminal(argv)[0] == 7
