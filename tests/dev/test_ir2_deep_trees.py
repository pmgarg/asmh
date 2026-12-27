"""Internal review V-YC-03 (FR-EV-03, FR-VR-04, LLD C17.3): thousands of folders inside each other, or a folder named like a module, are
what a candidate left. They are judged or refused as its own, removed afterwards, and never a fault of the host."""
import os
import subprocess
import tempfile

import pytest

from asmh.core.api import TreeRefused, tree_archive, workdirs
from asmh.evals import validity as V
from asmh.evals.interface import public_interface
from asmh.verify.microvm import collect_build
from tests.dev.test_grader_isolation import ROOT, needs_grader
from tests.dev.test_ir2_p0a_lost_runs import _drive, be, needs_ext4
from tests.dev.test_ir2_p0ev01_forged_results import _case, _names

DEEP = 3000


def _nest(at, n=DEEP):
    """n folders inside each other below ``at``, a file and a link out of the tree in the last one."""
    fd = os.open(at, os.O_RDONLY)
    for _ in range(n):
        os.mkdir("d", dir_fd=fd)
        fd, old = os.open("d", os.O_RDONLY, dir_fd=fd), fd
        os.close(old)
    os.close(os.open("last", os.O_CREAT | os.O_WRONLY, dir_fd=fd))
    os.symlink("/", "out", dir_fd=fd)
    os.close(fd)


def test_a_folder_of_any_depth_is_removed_and_nothing_outside_it(tmp_path):
    (tmp_path / "keep").mkdir()
    (tmp_path / "keep/f").write_text("x")
    at = tmp_path / "deep"
    at.mkdir()
    for side in ("a", "b"):
        (at / side).mkdir()
        _nest(at / side)
    (at / "a/link").symlink_to(tmp_path / "keep")
    assert workdirs.remove_tree(at) is True and not at.exists()
    assert (tmp_path / "keep/f").read_text() == "x"
    assert workdirs.remove_tree(at) is True                                                     # already gone
    (at / "a" / "b" / "c").mkdir(parents=True)
    for x in ("a/b/c", "a/b", "a"):
        (at / x).chmod(0o500)                                                                   # closed against their own owner
    assert workdirs.remove_tree(at) is True and not at.exists()
    (tmp_path / "l").symlink_to(tmp_path / "keep")
    assert workdirs.remove_tree(tmp_path / "l") is False and (tmp_path / "keep/f").exists()     # a link is not followed


def test_what_cannot_be_removed_is_said_and_the_rest_goes(tmp_path, monkeypatch):
    at = tmp_path / "deep"
    at.mkdir()
    _nest(at)
    (at / "stays").write_text("")
    real = os.unlink

    def unlink(p, **k):
        if os.fspath(p).endswith("stays"):
            raise PermissionError(p)
        real(p, **k)
    monkeypatch.setattr(os, "unlink", unlink)
    assert workdirs.remove_tree(at) is False and os.listdir(at) == ["stays"]


@pytest.mark.skipif(os.getuid() != 0, reason="starts the check as another user")
def test_a_folder_its_owner_closed_is_removed_by_him(tmp_path):
    at = tmp_path / "of65534"
    (at / "x/shut/in").mkdir(parents=True)
    (at / "x/shut").chmod(0o500)
    (at / "x/none").mkdir(mode=0)
    (at / "x").chmod(0o500)
    for p in (at, *at.rglob("*")):
        os.chown(p, 65534, 65534)
    pid = os.fork()
    if not pid:
        try:
            os.chdir(at)
            os.setgid(65534)
            os.setuid(65534)
            os._exit(0 if workdirs.remove_tree("x") else 1)
        finally:
            os._exit(2)
    assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 0 and not (at / "x").exists()


def test_a_working_directory_is_released_however_deep_it_became():
    with workdirs.held("deep-test") as d:
        _nest(d)
    assert not os.path.lexists(d)


@pytest.mark.parametrize("name", ["adapters/container/adapter.py", "core/workdirs.py", "evals/validity.py", "security/agent_vm.py",
                                  "sched/integration/controller.py", "verify/microvm.py", "verify/product_loop.py", "verify/product_vm.py",
                                  "verify/service.py", "verify/test_analysis.py"])
def test_what_a_program_we_do_not_trust_wrote_into_is_removed_by_the_one_function_for_it(name):
    """These modules run a candidate on a folder and remove it: an rmtree that ignores errors still ends in a RecursionError."""
    text = (ROOT / "asmh" / name).read_text()
    assert "workdirs" in text or "def remove_tree" in text
    assert "ignore_errors=True" not in text, "use workdirs.remove_tree"


@needs_ext4
def test_a_drive_with_folders_past_every_limit_holds_no_answer_and_no_build_of_the_host(tmp_path):
    seed = tmp_path / "seed"
    (seed / "task/ok").mkdir(parents=True)
    _nest(seed / "task/ok", 150)
    drive = _drive(tmp_path / "ok.ext4", seed)
    assert be.take_tree(drive, "/task", tmp_path / "ok") is True and (tmp_path / "ok/ok" / "/".join(["d"] * 150) / "last").is_file()
    _nest(seed / "task", 700)                                                                   # mkfs itself copies no deeper one
    drive = _drive(tmp_path / "deep.ext4", seed)
    assert be.take_tree(drive, "/task", tmp_path / "none") is False
    long = tmp_path / "long/task"
    long.joinpath(*["n" * 250] * 13).mkdir(parents=True)
    assert be.take_tree(_drive(tmp_path / "long.ext4", tmp_path / "long"), "/task", tmp_path / "none2") is False
    out = tmp_path / "build/.asmh/out/io/build"
    out.mkdir(parents=True)
    _nest(out, 700)
    job = _drive(tmp_path / "job.ext4", tmp_path / "build")
    assert "folders inside each other" in collect_build(job, tmp_path / "out", tmp_path / "scratch")


@pytest.mark.parametrize("depth, ok", [(150, True), (250, False), (1500, False), (2500, False)])
def test_a_commit_of_too_many_folders_is_refused_as_its_authors(tmp_path, depth, ok):
    def git(*a, i=None):
        return subprocess.run(["git", "-C", str(tmp_path), "-c", "user.name=a", "-c", "user.email=a@example.org", *a], input=i,
                              capture_output=True, text=True, check=True).stdout.strip()
    git("init", "-q")
    t = git("mktree", i=f"100644 blob {git('hash-object', '-w', '--stdin', i='x')}\tf\n")
    for _ in range(depth):
        t = git("mktree", i=f"040000 tree {t}\ta\n")
    c = git("commit-tree", t, "-m", "deep")
    if ok:
        assert tree_archive(tmp_path, c)[2] == ["a/" * depth + "f"]
    else:
        with pytest.raises(TreeRefused, match="keep them flatter"):
            tree_archive(tmp_path, c)


NESTS = """
import os
def f(): return 1
at = os.open("/ws", os.O_RDONLY)
try:
    for _ in range(3000):
        os.mkdir("d", dir_fd=at)
        at = os.open("d", os.O_RDONLY, dir_fd=at)
except OSError:
    pass
"""


@needs_grader
def test_a_product_that_nests_folders_is_judged_and_leaves_nothing(tmp_path, monkeypatch):
    root = tmp_path / "t"
    root.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(root))
    task, ws = _case(tmp_path, "import m\ndef test_ok():\n    assert m.f() == 1\ndef test_bad():\n    assert m.f() == 2\n", NESTS)
    got = _names(V.run_hidden_tests(ws, task, [1]))
    assert got["test_bad"] == "failed" and "infrastructure" not in got.values(), got
    assert not [n for n in os.listdir(root) if n.startswith("asmh-")]


@needs_grader
def test_a_folder_named_like_a_module_is_no_module_and_no_fault(tmp_path):
    task, ws = _case(tmp_path, "import m\ndef test_ok():\n    assert m.f() == 1\ndef test_bad():\n    assert m.f() == 2\n",
                     "def f(): return 1\n")
    (ws / "docs/x.py").mkdir(parents=True)
    (ws / "__init__.py").mkdir()
    assert _names(V.run_hidden_tests(ws, task, [1])) == {"test_ok": "passed", "test_bad": "failed"}
    assert V.run_build_check(ws, task)


def test_the_public_interface_of_a_product_with_such_a_folder_is_read(tmp_path):
    (tmp_path / "pkg/x.py").mkdir(parents=True)
    (tmp_path / "m.py").write_text("def f(): return 1\n")
    assert "m:f" in public_interface(tmp_path)
