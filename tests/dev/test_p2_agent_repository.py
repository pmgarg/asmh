"""P0A-04: the controller reads, stores and restores the work trees of agent runs without the settings of the agent's own repository.

What the code trusts: the objects and references of a run's ``.git`` (checked by their ids), and nothing else in it. The agent writes the
whole tree: its configuration, hooks, attributes and exclusions, links, nested repositories, odd files. Each function that opens such a
tree on the controller's host is called here on one that tries to run a command there."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from asmh.adapters.container.adapter import ContainerAdapter
from asmh.adapters.experiments import ExperimentWorkspaces
from asmh.adapters.sdk import LaunchRefused
from asmh.core import checkpoints as CP
from asmh.core.api import Conflict, TreeRefused, ValidationError, agent_repository
from asmh.evals.arm_runner import GitCandidateStore
from asmh.sched.integration.githost import GitHost
from asmh.verify.monitor import run_context
from asmh.verify.service import freeze

HOOKS = ("reference-transaction", "post-index-change", "post-checkout", "pre-commit", "post-commit", "pre-push", "update", "pre-auto-gc")


def git(where, *a):
    return subprocess.run(["git", "-c", "user.name=agent", "-c", "user.email=a@x.invalid", "-c", "core.hooksPath=/dev/null", "-c",
                           "core.fsmonitor=false", "-C", str(where), *a], check=True, capture_output=True, text=True).stdout.strip()


def poison(tree: Path, ran: Path) -> None:
    """Every setting known to us that makes an ordinary git command run a program."""
    git_dir = tree / ".git"
    say = lambda what: f"touch {ran}/{what}; cat"                                                                 # noqa: E731
    with (git_dir / "config").open("a") as f:
        f.write(f"""[core]
\tfsmonitor = "touch {ran}/fsmonitor; false"
\tpager = "{say('pager')}"
\teditor = "{say('editor')}"
\tsshCommand = "{say('ssh')}"
\thooksPath = {git_dir}/hooks
\trepositoryformatversion = 1
[filter "x"]
\tclean = "{say('clean')}"
\tsmudge = "{say('smudge')}"
\trequired = true
[diff "x"]
\ttextconv = "{say('textconv')}"
\tcommand = "{say('diff')}"
[diff]
\texternal = "{say('external')}"
[log]
\tshowSignature = true
[gpg]
\tprogram = "{ran}/../gpg"
[commit]
\tgpgSign = true
[uploadpack]
\tpackObjectsHook = "{say('pack')}"
[protocol "ext"]
\tallow = always
[remote "origin"]
\turl = ext::sh -c touch% {ran}/remote
\tpromisor = true
\tuploadpack = "{say('uploadpack')}"
[extensions]
\tpartialClone = origin
[include]
\tpath = {ran}/../more
""")
    (ran.parent / "more").write_text(f'[core]\n\tfsmonitor = "touch {ran}/included; false"\n')
    (ran.parent / "gpg").write_text(f"#!/bin/sh\ntouch {ran}/gpg\n")
    (ran.parent / "gpg").chmod(0o755)
    (git_dir / "hooks").mkdir(exist_ok=True)
    for h in HOOKS:
        (git_dir / "hooks" / h).write_text(f"#!/bin/sh\ntouch {ran}/hook-{h}\n")
        (git_dir / "hooks" / h).chmod(0o755)


@pytest.fixture
def run(tmp_path):
    """(work tree, commit, folder where a command that ran leaves a file)"""
    ran = tmp_path / "ran"
    ran.mkdir()
    tree = tmp_path / "tree"
    tree.mkdir()
    git(tree, "init", "-q", "-b", "main")
    (tree / "a.py").write_text("x = 1\n")
    (tree / ".gitattributes").write_text("* filter=x diff=x\n")
    (tree / ".gitignore").write_text("built/\n")
    git(tree, "add", "-A")
    git(tree, "commit", "-qm", "product")
    commit = git(tree, "rev-parse", "HEAD")
    poison(tree, ran)
    return tree, commit, ran


def nothing_ran(ran: Path) -> bool:
    return not list(ran.iterdir())


def test_the_poisoned_repository_does_run_commands_for_plain_git(run):
    tree, _commit, ran = run                                     # the probe itself: without the fix the tests below would find these
    (tree / "a.py").write_text("x = 2\n")
    subprocess.run(["git", "-C", str(tree), "add", "-A"], capture_output=True)
    subprocess.run(["git", "-C", str(tree), "update-ref", "refs/x/y", "HEAD"], capture_output=True)
    assert {"fsmonitor", "clean", "hook-reference-transaction"} <= {p.name for p in ran.iterdir()} or {"included"} & {p.name for p in ran.iterdir()}


# ------------------------------------------------------------------------------------------------ the evaluator's candidate store
def files_of(store: Path, commit: str) -> dict[str, bytes]:
    names = subprocess.run(["git", "--git-dir", str(store), "ls-tree", "-r", "-z", "--name-only", commit], capture_output=True, check=True)
    return {n.decode(): subprocess.run(["git", "--git-dir", str(store), "cat-file", "blob", f"{commit}:{n.decode()}"], capture_output=True,
                                       check=True).stdout for n in names.stdout.split(b"\0") if n}


def test_a_candidate_is_stored_whole_and_without_running_anything_of_it(run, tmp_path):
    tree, _commit, ran = run
    (tree / "a.py").write_bytes(b"x = 2\r\n")
    (tree / ".gitattributes").write_text("* text eol=lf filter=x\na.py export-ignore\nid.txt ident\n")
    (tree / "id.txt").write_text("$Id: mine $\n")
    (tree / ".gitignore").write_text("a.py\nkept/\n")
    (tree / ".git" / "info" / "exclude").write_text("id.txt\n")
    (tree / "kept").mkdir()
    (tree / "kept" / "b.py").write_text("y = 1\n")
    (tree / "part").mkdir()
    git(tree / "part", "init", "-q")                             # a scaffolder's repository in a folder: its files are product files
    (tree / "part" / "c.py").write_text("z = 1\n")
    poison(tree / "part", ran)
    (tree / "link").symlink_to("a.py")
    (tree / ".gitmodules").symlink_to("a.py")
    os.mkfifo(tree / "pipe")
    (tree / "git~1").write_text("odd\n")
    store = GitCandidateStore(tmp_path / "store.git")
    commit = store.publish("t1", tree)
    got = files_of(store.root, commit)
    assert set(got) == {"a.py", ".gitattributes", ".gitignore", "id.txt", "kept/b.py", "part/c.py", "link", "git~1"}
    assert got["a.py"] == b"x = 2\r\n" and got["id.txt"] == b"$Id: mine $\n" and got["link"] == b"a.py"
    assert git(store.root, "rev-parse", "refs/candidates/t1") == commit
    assert nothing_ran(ran)


def test_a_candidate_whose_repository_is_gone_is_still_the_product(tmp_path):
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "a.py").write_text("x = 1\n")
    store = GitCandidateStore(tmp_path / "store.git")
    assert files_of(store.root, store.publish("t1", tree)) == {"a.py": b"x = 1\n"}


def test_a_broken_store_is_a_failure_of_the_harness_and_no_empty_product(run, tmp_path):
    tree, _commit, _ran = run
    store = GitCandidateStore(tmp_path / "store.git")
    (store.root / "HEAD").unlink()
    with pytest.raises((OSError, subprocess.CalledProcessError)):
        store.publish("t1", tree)


# ------------------------------------------------------------------------------------------------ what the controller does with a run's tree
def test_a_checkpoint_is_taken_and_restored(run, tmp_path):
    tree, commit, ran = run
    (tree / "a.py").write_text("x = 2\n")
    (tree / "new.py").write_text("n = 1\n")
    (tree / "built").mkdir()
    (tree / "built" / "o").write_text("o")
    snap = CP.snapshot(tree, "refs/asmh/checkpoints/run_1/1", None, "one")
    assert CP._head(tree) == commit and CP.tree_digest(tree, snap) != CP.tree_digest(tree, commit)
    assert git(tree, "ls-tree", "-r", "--name-only", snap).split() == [".gitattributes", ".gitignore", "a.py", "new.py"]
    (tree / "a.py").write_text("x = 3\n")
    (tree / "late.py").write_text("")
    ContainerAdapter._restore_checkpoint(tree, snap)
    assert (tree / "a.py").read_text() == "x = 2\n" and (tree / "new.py").exists() and not (tree / "late.py").exists()
    assert (tree / "built" / "o").exists() and git(tree, "rev-parse", "HEAD") == commit
    into = tmp_path / "into"
    CP.Checkpoints(None).restore({"workspace": str(tree), "workspace_commit": snap, "workspace_snapshot_digest": CP.tree_digest(tree, snap)}, into)
    assert (into / "a.py").read_text() == "x = 2\n"
    assert nothing_ran(ran)


@pytest.mark.parametrize("committed", [False, True])
def test_a_nested_repository_runs_nothing_either(run, committed):
    """V-VA-01: for a nested repository the last commit names, `git add` ran `git status` inside it, under its own settings."""
    tree, _commit, ran = run
    part = tree / "part"
    part.mkdir()
    git(part, "init", "-q")
    (part / ".gitattributes").write_text("* filter=x\n")
    (part / "c.py").write_text("z = 1\n")
    git(part, "add", "-A")
    git(part, "commit", "-qm", "nested")
    if committed:                                                # by the agent: its last commit names the nested one
        git(tree, "add", "part")
        git(tree, "commit", "--no-gpg-sign", "-qm", "with part")
        assert git(tree, "ls-tree", "HEAD", "part").startswith("160000 ")
        for f in ran.iterdir():                                  # what the agent's own git ran in its sandbox
            f.unlink()
    poison(part, ran)
    snap = CP.snapshot(tree, "refs/asmh/checkpoints/run_1/1", None, "one")
    (part / "c.py").write_text("z = 2\n")
    CP.snapshot(tree, "refs/asmh/checkpoints/run_1/2", snap, "two")
    try:
        ContainerAdapter._restore_checkpoint(tree, snap)
    except LaunchRefused:
        pass                                                     # the snapshot does not hold the nested files
    assert nothing_ran(ran)


def test_a_checkpoint_records_what_became_of_a_submodule(tmp_path):
    """A submodule that was never fetched stays; one that is at another commit, that is gone or that became plain files is recorded so."""
    tree = tmp_path / "t"
    tree.mkdir()
    git(tree, "init", "-q")
    for name in ("unfetched", "moved", "gone", "plain"):
        at = tree / name
        at.mkdir()
        git(at, "init", "-q")
        (at / "f").write_text(name)
        git(at, "add", "-A")
        git(at, "commit", "-qm", "one")
    git(tree, "add", "-A")
    git(tree, "commit", "-qm", "all")
    first = git(tree, "ls-tree", "HEAD")
    shutil.rmtree(tree / "unfetched")
    (tree / "unfetched").mkdir()
    (tree / "moved" / "f").write_text("two")
    git(tree / "moved", "commit", "-qam", "two")
    shutil.rmtree(tree / "gone")
    shutil.rmtree(tree / "plain" / ".git")
    snap = CP.snapshot(tree, "refs/asmh/checkpoints/run_1/1", None, "one")
    rows = {r.split("\t")[1]: r.split()[0:3] for r in git(tree, "ls-tree", "-r", snap).splitlines()}
    assert set(rows) == {"unfetched", "moved", "plain/f"}
    assert rows["unfetched"][2] in first and rows["moved"] == ["160000", "commit", git(tree / "moved", "rev-parse", "HEAD")]


def test_a_candidate_is_fetched_frozen_and_read(run, tmp_path):
    tree, commit, ran = run
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(tmp_path / "host.git")], check=True)
    host = GitHost(tmp_path / "host.git")
    assert host.fetch_commit(tree, commit, "task/one") == {"branch": "task/one", "commit": commit, "created": True}
    with pytest.raises(ValidationError):
        host.fetch_commit(tree, "1" * 40, "task/two")            # a missing object is asked of nobody else
    fc = freeze(tree, commit, tmp_path / "frozen")
    assert fc.commit == commit and (fc.root / "a.py").read_text() == "x = 1\n"
    assert freeze(host.repo, commit, tmp_path / "from-host").digest == fc.digest
    with pytest.raises(ValidationError):
        freeze(tree, "1" * 40, tmp_path / "none")
    ctx = run_context(tree, intake_commit=commit)
    assert commit in ctx.own_refs and "a.py" in ctx.own_paths and ctx.harness_paths is not None
    assert ExperimentWorkspaces._clone(tree, commit, tmp_path / "clone") is None and (tmp_path / "clone" / "a.py").exists()
    assert nothing_ran(ran)


@pytest.mark.parametrize("spoil", ["link", "file", "objects", "refs", "object folder", "index", "borrowed", "head"])
def test_a_repository_that_reaches_out_of_the_tree_is_refused(run, tmp_path, spoil):
    tree, commit, _ran = run
    g, out = tree / ".git", tmp_path / "outside"
    if spoil in ("link", "file"):
        g.rename(out)
        g.symlink_to(out) if spoil == "link" else g.write_text(f"gitdir: {out}\n")
    elif spoil == "objects":
        (g / "objects").rename(out)
        (g / "objects").symlink_to(out)
    elif spoil == "refs":
        out.mkdir()
        (g / "refs" / "asmh").symlink_to(out)
    elif spoil == "object folder":
        out.mkdir()
        (g / "objects" / "00").symlink_to(out)
    elif spoil == "index":
        (g / "index").rename(out)
        (g / "index").symlink_to(out)
    elif spoil == "borrowed":
        (g / "objects" / "info").mkdir(exist_ok=True)
        (g / "objects" / "info" / "alternates").write_text(f"{out}\n")
    else:
        (g / "HEAD").write_text("ref: ../../x\n--upload-pack=x\n")
    with pytest.raises(TreeRefused):
        with agent_repository(tree):
            pass
    with pytest.raises(Conflict):
        CP.snapshot(tree, "refs/asmh/checkpoints/run_1/1", None, "one")
    with pytest.raises(LaunchRefused):
        ContainerAdapter._restore_checkpoint(tree, commit)
    ctx = run_context(tree, intake_commit=commit)
    assert ctx.harness_paths is None and ctx.own_refs == ()      # unknown: the stricter reading
    assert not out.is_dir() or spoil in ("link", "file", "objects") or not list(out.iterdir())
