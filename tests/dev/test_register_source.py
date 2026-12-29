"""CR-0170 point 6 (proposed): asmh/security/register_source.py as root's unit runs it, against a real git repository. (AT-FR-VR-18, AT-FR-VR-20)

Not shown here: systemd's socket and the units' users (tests/dev/test_setup_zones.py reads their text), and GitHub itself."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
from types import SimpleNamespace

import pytest

from asmh.core.api import Unavailable
from asmh.security import register_source as R

REF = "refs/heads/governance/phase1-controls"
PEOPLE = [{"identity": "quinn", "key_id": "k1", "role": "LABELLER", "status": "ACTIVE"}, {"identity": "erin", "key_id": "k2", "role": "EXPERT", "status": "ACTIVE"}]


@pytest.fixture
def branch(tmp_path):
    """A repository whose governance branch holds the register; `serve()`: a socket that starts the program for each connection, as systemd does (Accept=yes)."""
    repo = tmp_path / "repo"
    env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", **{f"GIT_{w}_{k}": v for w in ("AUTHOR", "COMMITTER") for k, v in (("NAME", "t"), ("EMAIL", "t@example.test"))}}
    git = lambda *a: subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, text=True, env=env).stdout.strip()  # noqa: E731
    repo.mkdir()
    git("init", "-q", "-b", REF.removeprefix("refs/heads/"))

    def put(entries, text=None):
        (repo / R.FILE).parent.mkdir(parents=True, exist_ok=True)
        (repo / R.FILE).write_text(json.dumps({"entries": entries}) if text is None else text)
        git("add", "-A")
        git("commit", "-q", "--allow-empty", "-m", "x")
        return git("rev-parse", "HEAD")
    b = SimpleNamespace(repo=repo, url=f"file://{repo}", git=git, put=put, head=put(PEOPLE), path=str(tmp_path / "r.sock"), runs=0)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(b.path)
    s.listen()

    def serve():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            with c:
                b.runs += 1
                subprocess.run([sys.executable, "-B", "-m", "asmh.security.register_source", "--url", b.url, "--ref", REF], stdin=c, stdout=c, stderr=subprocess.DEVNULL, timeout=60)
    t = threading.Thread(target=serve, daemon=True)
    t.start()
    b.now = R.RegisterNow(lambda: b.path, lambda: 1000.0)
    yield b
    s.shutdown(socket.SHUT_RDWR)
    s.close()
    t.join(10)


def test_at_fr_vr_18_the_register_is_read_at_the_head_of_the_branch_for_each_use(branch):
    """AT-FR-VR-18: a role that is taken away and a key that is revoked count at the next use; other roles are left out."""
    assert branch.now.entries() == PEOPLE == branch.now.entries() and branch.runs == 2
    branch.put([PEOPLE[1], {**PEOPLE[0], "role": "SUITE_AUTHOR"}])
    assert branch.now.entries() == PEOPLE[1:]
    branch.put([PEOPLE[0], {**PEOPLE[1], "status": "REVOKED"}])
    assert [e["status"] for e in branch.now.entries()] == ["ACTIVE", "REVOKED"]
    branch.git("branch", "-q", "other")
    branch.git("reset", "-q", "--hard", branch.head)                                  # the branch itself is what counts, an older commit too
    assert branch.now.entries() == PEOPLE


def test_at_fr_vr_18_the_register_itself_is_sent_only_when_the_head_is_another(branch):
    """AT-FR-VR-18: "the same as you know" is said of the head of the branch alone."""
    new = R.look(branch.url, REF, "")
    assert new["commit"] == branch.head and json.loads(new["register"])["entries"] == PEOPLE
    assert R.look(branch.url, REF, branch.head) == {"commit": branch.head, "register": None}
    assert R.look(branch.url, REF, "0" * 40) == new


@pytest.mark.parametrize("end, says", [
    (lambda b: b.repo.rename(b.repo.parent / "gone"), "git"), (lambda b: b.git("branch", "-m", "elsewhere"), "names no single commit"),
    (lambda b: b.git("branch", "-m", f"x/{REF}"), "names no single commit"),                         # git also names a branch whose name only ends like it
    (lambda b: b.put(None, "not a register"), "JSONDecodeError"), (lambda b: b.put([]), "names nobody"),
    (lambda b: (b.git("rm", "-q", R.FILE), b.git("commit", "-q", "-m", "x")), "git"),
])
def test_at_fr_vr_20_no_answer_and_no_register_are_an_outage_and_the_copy_does_not_help(branch, end, says):
    """AT-FR-VR-20: whoever asks is refused, though the register was read a moment ago."""
    assert branch.now.entries() == PEOPLE
    end(branch)
    with pytest.raises(Unavailable, match=f"cannot establish which keys and roles.*{says}"):
        branch.now.entries()


@pytest.mark.parametrize("line", ["", "\n", "[]\n", "{}\n", "null\n"])
def test_a_caller_that_says_nothing_sensible_is_answered_with_a_refusal(line):
    assert "refused" in json.loads(R.answer(line, lambda known: pytest.fail("looked")))


def test_what_is_no_commit_never_reaches_git():
    """The controller's word goes into no command: anything but a commit counts as none."""
    seen = []
    for known in ("--upload-pack=x", "a" * 39, 5, None, "A" * 40):
        R.answer(json.dumps({"known": known}) + "\n", lambda k: seen.append(k) or {"commit": "a" * 40, "register": "{}"})
    assert seen == [""] * 5
