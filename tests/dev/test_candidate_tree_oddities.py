"""What a candidate may hold without ending the verification with a crash: a symbolic link that leaves the repository, and
Python source the parser or the writer cannot follow. Shared with phase 2 (its 92b8938f, dd3adb55)."""
from __future__ import annotations

import subprocess

import pytest

from asmh.core.api import ValidationError, extract_tree, tree_archive
from asmh.sched.integration.githost import GitHost
from asmh.verify.mutation import generate_mutants
from asmh.verify.service import declared_tests, expected_test_ids, freeze

DEEP = "x = " + "(" * 3000 + "1" + ")" * 3000 + "\n"
LONG = "def f():\n    return " + " + ".join(["1"] * 4000) + "\n"        # parses, but is nested too deep to write back


@pytest.fixture
def repo(tmp_path):
    d = tmp_path / "r"
    d.mkdir()

    def git(*a):
        return subprocess.run(["git", "-C", str(d), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *a], check=True,
                              capture_output=True, text=True).stdout.strip()

    def commit(**links):
        for name, to in links.items():
            (d / "src" / name).symlink_to(to)
        git("add", "-A")
        git("commit", "-qm", "c", "--allow-empty")
        return git("rev-parse", "HEAD")
    git("init", "-q", "-b", "main")
    (d / "src").mkdir()
    (d / "src/a.py").write_text("A = 1\n")
    return d, commit


def test_a_link_inside_the_repository_is_kept(repo, tmp_path):
    d, commit = repo
    c = commit(same="a.py", up="../src/a.py")
    fc = freeze(d, c, tmp_path / "out")
    assert (fc.root / "src/up").read_text() == "A = 1\n"


@pytest.mark.parametrize("to", ["/etc/passwd", "../../etc", "../../out/src/a.py"])      # the last comes back by the target's name
def test_a_link_that_leaves_the_repository_is_the_candidate_s_fault_and_says_so(repo, tmp_path, to):
    d, commit = repo
    c = commit(away=to)
    with pytest.raises(ValidationError, match="keep every link inside the repository"):
        freeze(d, c, tmp_path / "out")
    host = GitHost(d)
    with pytest.raises(ValidationError, match="keep every link inside the repository"):
        host.export_tree(host.tree_of(c), tmp_path / "out2")
    data, _tree, _paths = tree_archive(d, c)
    extract_tree(data, tmp_path / "out3", outside=False)                 # a reader that names what it did not get
    assert [p.name for p in (tmp_path / "out3/src").iterdir()] == ["a.py"]


@pytest.mark.parametrize("source", ["A = 1\0\n", DEEP, "def f(:\n"])
def test_source_no_parser_follows_declares_no_test(source):
    assert declared_tests(source) == 0 and expected_test_ids("t", source) is None


def test_mutation_leaves_out_a_file_it_cannot_read_or_write_back_and_mutates_the_others():
    ms = generate_mutants({"a.py": "def f(x):\n    return x + 1\n", "nul.py": "A = 1\0\n", "deep.py": DEEP, "long.py": LONG})
    assert ms and {m.path for m in ms} == {"a.py"}
