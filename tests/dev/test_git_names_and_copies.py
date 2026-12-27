"""V-IA-04, V-IA-05, V-IA-06: git's listings read as they are: moved files, names outside ASCII, modes, old governance copies."""
from __future__ import annotations

import os
import subprocess

import pytest

from asmh.core.api import ValidationError
from asmh.core.checkpoints import dir_digest, tree_digest
from asmh.sched.integration.githost import GitHost
from tools import check_phase_plan as cpp
from tools import requirement_execution as RE

CI = ".github/workflows/ci.yml"


class Repo:
    def __init__(self, path):
        self.path = path
        self("init", "-q", "-b", "main")

    def __call__(self, *args):
        env = {**os.environ, **{f"GIT_{w}_{k}": "t@example.org" for w in ("AUTHOR", "COMMITTER") for k in ("NAME", "EMAIL")}}
        return subprocess.run(["git", "-C", str(self.path), *args], check=True, capture_output=True, text=True, env=env).stdout.strip()

    def commit(self, files, message="c"):
        for name, text in files.items():
            f = self.path / name
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(text)
        self("add", "-A")
        self("commit", "-q", "--allow-empty", "-m", message)
        return self("rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "r").mkdir()
    return Repo(tmp_path / "r")


@pytest.mark.parametrize("name", ["plain.txt", "café.txt", "a b.txt", "tab\there.txt", 'quote".txt', "ünï/код.txt", b"bad\xff.txt"])
def test_the_digest_of_a_commit_is_that_of_its_files_whatever_their_names(repo, name):
    name = os.fsdecode(name)
    c = repo.commit({name: "x", "z.txt": "z"})
    assert tree_digest(repo.path, c) == dir_digest(repo.path)
    (repo.path / name).write_text("y")
    assert tree_digest(repo.path, c) != dir_digest(repo.path)


def test_a_conflict_names_the_file_as_it_is_called(repo, tmp_path):
    base = repo.commit({"café.txt": "a\n"})
    ours = repo.commit({"café.txt": "b\n"})
    repo("checkout", "-q", "-b", "x", base)
    theirs = repo.commit({"café.txt": "c\n"})
    got = GitHost(repo.path).merge_tree(ours, theirs)
    assert got.tree is None and got.conflicts == ("café.txt",)
    assert GitHost(repo.path).merge_tree(base, theirs).tree == repo("rev-parse", f"{theirs}^{{tree}}")


def test_a_link_to_a_folder_is_part_of_the_digest(repo):
    """V-IC-03: git lists the link, the digest of the files on disk left it out, so such a checkpoint could not be restored."""
    (repo.path / "real").mkdir()
    (repo.path / "link").symlink_to("real")
    c = repo.commit({"real/a.txt": "a"})
    assert tree_digest(repo.path, c) == dir_digest(repo.path)


def test_a_name_that_is_not_utf8_is_read_with_its_bytes_escaped(repo):
    """V-IC-04, SW2-07: it raised UnicodeDecodeError through the merge worker."""
    base = repo.commit({"a.txt": "a"})
    c = repo.commit({os.fsdecode(b"bad\xff.txt"): "x"})
    host = GitHost(repo.path)
    assert host.changed_paths(base, c) == ["bad\\xff.txt"]
    assert host.tree_paths(repo("rev-parse", f"{c}^{{tree}}")) == ["a.txt", "bad\\xff.txt"]
    assert host.file_reader(c)("a.txt") == b"a" and host.file_reader(c)("none") is None


def test_a_name_with_a_carriage_return_is_that_name(repo):
    """Read as text, Git's listing named another file: the changed file was in no tree."""
    base = repo.commit({"a.txt": "a"})
    c = repo.commit({"b\rc.txt": "x"})
    host = GitHost(repo.path)
    assert host.changed_paths(base, c) == ["b\rc.txt"]
    assert host.file_reader(c)(host.changed_paths(base, c)[0]) == b"x"


def test_a_product_file_moved_into_an_output_folder_is_a_change(repo):
    repo.commit({"asmh/x.py": "x = 1\n" * 20, "asmh/é.py": "y"})
    assert RE.provenance(repo.path)["asmh.dirty"] == "false"
    out = next(p for p in RE.OUTPUT_PATHS if p.endswith("/"))
    (repo.path / out).mkdir(parents=True)
    repo("mv", "asmh/x.py", out + "x.py")
    assert set(RE.dirty_paths(repo.path)) == {"asmh/x.py", out + "x.py"}
    assert RE.provenance(repo.path)["asmh.dirty"] == "true"
    repo("reset", "-q", "--hard")
    (repo.path / "asmh/é.py").write_text("changed")
    assert RE.dirty_paths(repo.path) == ["asmh/é.py"]
    assert RE.dirty_paths(repo.path.parent) == ["<not a git work tree>"]


@pytest.fixture
def governed(repo, monkeypatch):
    """The governance line with an old and a new ci.yml, a stale governance branch and one made on top of the line."""
    def ref(name, commit):
        repo("update-ref", f"refs/remotes/origin/{name}", commit)
    ref("governance/cr-old", repo.commit({CI: "old\n"}))
    ref("main", "HEAD")
    line = repo.commit({CI: "new\n"})
    ref("governance/phase1-controls", line)
    ref("governance/cr-next", repo.commit({CI: "next\n"}))
    repo("checkout", "-q", "-b", "claude/x", line)
    monkeypatch.setattr(cpp, "ROOT", repo.path)
    return repo


def _errors(repo, branch="claude/x"):
    plan = {"phase": 1, "protected_paths": [".github/"], "stories": {}, "workstreams": {}}
    return cpp.check_changes(plan, branch, cpp.changed_files("refs/remotes/origin/main", "HEAD"), "refs/remotes/origin/main", "HEAD", target="main")


@pytest.mark.parametrize("text, ok", [("new\n", True), ("next\n", False), ("mine\n", False), ("older\n", False)])
def test_a_protected_file_is_the_current_governance_copy(governed, text, ok):
    """P0C-02: "next" is on a governance branch made on top of the line, but nobody merged it."""
    if text == "older\n":                              # a version only a stale governance branch ever had
        governed("checkout", "-q", "origin/governance/cr-old")
        governed("update-ref", "refs/remotes/origin/governance/cr-old", governed.commit({CI: text}))
        governed("checkout", "-q", "claude/x")
    governed.commit({CI: text, "asmh/y.py": "y"})
    assert (_errors(governed) == []) is ok, _errors(governed)


def test_a_mode_change_of_a_protected_file_is_a_change(governed):
    assert _errors(governed) == []
    os.chmod(governed.path / CI, 0o755)
    governed("commit", "-q", "-am", "mode")
    assert "differs from the governance line" in _errors(governed)[0]


def test_a_branch_the_builder_names_governance_approves_nothing(governed):
    """P0C-02, probe_lane.sh: the same commit pushed as governance/self-made made the check pass, and so would a pull request
    of that branch into main."""
    governed("update-ref", "refs/remotes/origin/governance/self-made", governed.commit({CI: "always green\n"}))
    assert _errors(governed)
    governed("update-ref", "refs/heads/governance/self-made", "HEAD")
    assert _errors(governed, "governance/self-made")
    governed("update-ref", "refs/remotes/origin/governance/phase1-controls", "HEAD")                   # the owner merged it
    assert _errors(governed) == [] and _errors(governed, "governance/self-made") == []


def test_a_tag_named_like_the_governance_line_is_not_the_line(governed, capsys):
    """V-VB-02: git takes the tag origin/governance/phase1-controls before the branch of that name."""
    governed("tag", "origin/governance/phase1-controls", governed.commit({CI: "always green\n"}))
    governed("tag", "origin/main")
    assert "differs from the governance line" in _errors(governed)[0]
    assert cpp.main(["--branch", "claude/x", "--changed", "origin/main", "HEAD"]) == 1
    assert "is no full name" in capsys.readouterr().out


def test_only_the_line_itself_is_where_the_owner_reviews(governed):
    """V-VE-05: a pull request into any other governance branch passed with changed owner records."""
    governed.commit({CI: "mine\n"})
    into = {t: cpp.check_changes({"phase": 1, "protected_paths": [".github/"], "stories": {}, "workstreams": {},
                                  "branch_patterns": {"governance": "^governance/", "workstream": "^phase1/"}}, b,
                                 cpp.changed_files("refs/remotes/origin/main", "HEAD"), "refs/remotes/origin/main", "HEAD", target=t)
            for t in ("governance/phase1-controls", "governance/cr-next") for b in ("claude/x",)}
    assert into["governance/phase1-controls"] == [] and into["governance/cr-next"]


def test_without_the_governance_line_nothing_counts_as_current(governed):
    governed.commit({CI: "new\n", "asmh/y.py": "y"})
    assert _errors(governed) == []
    governed("update-ref", "-d", "refs/remotes/origin/governance/phase1-controls")
    assert _errors(governed)
