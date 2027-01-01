"""A run that failed, was refused or was suspended in a microVM is started again from the plane's checkpoint (KVM trial 53127998446).

The agent of a microVM works on a drive made from the run's work tree at its start. Meanwhile the plane writes the run's checkpoints into
the tree on the host (FR-CP-04). When the VM ended, the drive's tree replaced the host's, its ``.git`` too, and the checkpoints were gone:
every RESTART was refused. And the run after a RESTART that had never started looked for that run's own checkpoint, which there is none.
The copy back here is the real one of ``asmh.security.agent_vm`` on a real ext4 image; the same path in a real VM: kvm_eval_trial.py."""
from __future__ import annotations

import shutil
import subprocess
import threading
import time
from types import SimpleNamespace

import pytest

from asmh.adapters.container.adapter import ContainerAdapter
from asmh.adapters.runflow import RequestBuilder
from asmh.adapters.sdk import LaunchRefused
from asmh.core import checkpoints as C
from asmh.core.api import Conflict, new_id, thaw
from asmh.security import agent_vm as av
from tests.dev.k1_support import BUNDLE_DIGEST
from tests.dev.test_runflow import SVC, plat, started  # noqa: F401 (fixture)

CP, OTHER = C.shadow_ref("run_1", 1), new_id("tsk")
restore = ContainerAdapter._restore_checkpoint


def git(ws, *args, check=True):
    return subprocess.run(["git", "-C", str(ws), "-c", "user.name=t", "-c", "user.email=t@x.invalid", *args], check=check,
                          capture_output=True, text=True).stdout.strip()


@pytest.fixture
def vm(tmp_path):
    """``host``: the run's work tree. ``guest``: what the VM works on, a copy made at its start. ``boot()``: the next
    VM starts on the tree as it is now; ``end()``: the VM ends."""
    host, guest = tmp_path / "host", tmp_path / "guest"
    host.mkdir()
    git(host, "init", "-q", "-b", "main")
    (host / "a.py").write_text("before\n")
    git(host, "add", "-A")
    git(host, "commit", "-qm", "seed")
    n = iter(range(9))

    def boot():
        shutil.rmtree(guest, ignore_errors=True)                 # not over the old copy: git's objects are read-only files
        shutil.copytree(host, guest, symlinks=True)
    boot()

    def end():
        d = tmp_path / f"vm{next(n)}"
        d.mkdir()
        av.make_drive(d / "ws.ext4", guest)
        av._copy_back(d / "ws.ext4", host, d / "out")
    return SimpleNamespace(host=host, guest=guest, boot=boot, end=end)


def work(vm):
    (vm.guest / "a.py").write_text("half done\n")
    (vm.guest / "left.py").write_text("left over\n")
    git(vm.guest, "add", "a.py")
    git(vm.guest, "commit", "-qm", "the run's commit")
    return git(vm.guest, "rev-parse", "HEAD")


def test_a_checkpoint_written_while_the_vm_ran_is_there_after_it_ended_and_is_restored(vm):
    cp = C.snapshot(vm.host, CP, None, "first")
    cp2 = C.snapshot(vm.host, C.shadow_ref("run_1", 2), cp, "second")
    head = work(vm)
    vm.end()
    assert git(vm.host, "rev-parse", "HEAD") == head and (vm.host / "left.py").exists()      # the run's own work came over
    for commit in (cp, cp2):
        restore(vm.host, commit)
        assert (vm.host / "a.py").read_text() == "before\n" and not (vm.host / "left.py").exists()
    assert git(vm.host, "rev-parse", "HEAD") == head and git(vm.host, "fsck", "--connectivity-only") == ""
    vm.boot()                                                                                # the next VM
    vm.end()
    restore(vm.host, cp)


def test_a_start_tree_and_a_last_good_tag_written_late_are_kept_too(vm):
    """The outbox can write refs/asmh/start/<task> after the drive was made; a later repair of a regression restarts from it."""
    start = C.snapshot(vm.host, "refs/asmh/start/tsk_1", None, "start")
    good = C.snapshot(vm.host, C.last_good_ref("tsk_0"), None, "good")
    work(vm)
    vm.end()
    assert git(vm.host, "rev-parse", "refs/asmh/start/tsk_1", C.last_good_ref("tsk_0")).split() == [start, good]
    restore(vm.host, start)


@pytest.mark.parametrize("how", ["moved", "packed", "symbolic", "in the way", "a file", "extra", "broken", "deleted"])
def test_what_the_run_wrote_under_the_planes_names_never_wins(vm, how):
    old = C.snapshot(vm.host, C.last_good_ref("tsk_0"), None, "good")
    vm.boot()
    cp = C.snapshot(vm.host, CP, None, "first")
    mine = work(vm)
    refs = vm.guest / ".git" / "refs" / "asmh"
    if how in ("moved", "packed"):
        git(vm.guest, "update-ref", CP, mine)
        git(vm.guest, "update-ref", C.last_good_ref("tsk_0"), mine)
        if how == "packed":
            git(vm.guest, "pack-refs", "--all")
    elif how == "symbolic":
        git(vm.guest, "symbolic-ref", CP, "refs/heads/main")
    elif how == "in the way":
        git(vm.guest, "update-ref", "refs/asmh/checkpoints", mine)
    elif how == "a file":
        subprocess.run(["rm", "-r", str(refs)], check=True)
        refs.write_text(mine + "\n")
    elif how == "extra":
        git(vm.guest, "update-ref", C.shadow_ref("run_1", 7), mine)
    elif how == "broken":
        (refs / "checkpoints" / "run_1").mkdir(parents=True)
        (refs / "checkpoints" / "run_1" / "1").write_text("f" * 40 + "\n")
    else:
        git(vm.guest, "update-ref", "-d", C.last_good_ref("tsk_0"))
    vm.end()
    rows = git(vm.host, "for-each-ref", "--format=%(refname) %(objectname) %(symref)", "refs/asmh").splitlines()
    assert sorted(r.strip() for r in rows) == sorted([f"{CP} {cp}", f"{C.last_good_ref('tsk_0')} {old}"])
    assert git(vm.host, "rev-parse", "refs/heads/main") == mine                             # and its own branch stays where it was
    restore(vm.host, cp)


def test_a_run_that_left_no_usable_repository_keeps_its_files_and_is_refused_a_restart(vm, capsys):
    cp = C.snapshot(vm.host, CP, None, "first")
    subprocess.run(["rm", "-r", str(vm.guest / ".git" / "refs")], check=True)
    (vm.guest / "a.py").write_text("half done\n")
    vm.end()
    assert (vm.host / "a.py").read_text() == "half done\n" and "were not kept" in capsys.readouterr().err
    with pytest.raises(LaunchRefused):
        restore(vm.host, cp)


def test_a_copy_back_that_fails_leaves_the_checkpoints_and_the_old_tree(vm, monkeypatch):
    cp = C.snapshot(vm.host, CP, None, "first")
    work(vm)

    def full(*_a, **_k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(av.shutil, "move", full)
    with pytest.raises(OSError):
        vm.end()
    assert (vm.host / "a.py").read_text() == "before\n" and sorted(p.name for p in vm.host.iterdir()) == [".git", "a.py"]
    restore(vm.host, cp)


def test_no_checkpoint_is_written_into_a_repository_that_is_being_replaced(vm, monkeypatch):
    """The maintenance thread's checkpoint waits for the swap of the folder and lands in the new one."""
    work(vm)
    swapping, done, got = threading.Event(), [], []
    keep = av.keep_checkpoints

    def slow(old, new):
        keep(old, new)
        swapping.set()
        time.sleep(1.0)
        done.append("swap")
    monkeypatch.setattr(av, "keep_checkpoints", slow)

    def checkpoint():
        swapping.wait(30)
        got.append(C.snapshot(vm.host, CP, None, "first"))
        done.append("checkpoint")
    th = threading.Thread(target=checkpoint)
    th.start()
    vm.end()
    th.join(60)
    assert done == ["swap", "checkpoint"] and git(vm.host, "rev-parse", CP) == got[0]
    restore(vm.host, got[0])


@pytest.mark.parametrize("moment", ["the first file", "the last file", "before the swap"])
def test_a_checkpoint_while_the_new_tree_is_on_its_way_holds_only_the_runs_tree(vm, monkeypatch, moment):
    """E07-IR04 (independent review, 1 January 2027): the new tree was brought into the work tree before the lock was taken. A checkpoint of
    that moment held the folder .asmh-incoming-*, and restoring the checkpoint brought it back."""
    work(vm)
    (vm.guest / "b.py").write_text("more\n")
    got, moves, move, lock = [], [], shutil.move, av.tree_lock

    def checkpoint():
        got.append(C.snapshot(vm.host, C.shadow_ref("run_1", len(got) + 1), None, "on its way"))

    def moving(src, dst, **kw):
        if "copy_function" not in kw:                                # the swap itself, under the lock
            return move(src, dst, **kw)
        moves.append(move(src, dst, **kw))
        if moment == "the first file" and len(moves) == 1 or moment == "the last file" and len(moves) == 4:
            checkpoint()
        return moves[-1]

    def taking(tree):
        if moment == "before the swap" and not got:
            checkpoint()
        return lock(tree)
    monkeypatch.setattr(av.shutil, "move", moving)
    monkeypatch.setattr(av, "tree_lock", taking)
    vm.end()
    assert len(got) == 1 and len(moves) == 4 and (vm.host / "b.py").is_file()
    assert git(vm.host, "ls-tree", "-r", "--name-only", got[0]) == "a.py"
    restore(vm.host, got[0])
    assert sorted(p.name for p in vm.host.iterdir()) == [".git", "a.py"] and (vm.host / "a.py").read_text() == "before\n"
    assert not list(vm.host.parent.glob(".asmh-incoming-*"))


def test_a_folder_that_cannot_be_emptied_never_gets_the_new_tree_as_a_folder_of_its_own(vm, monkeypatch):
    """The run fails, and a checkpoint after that still holds nothing of the transfer; the error says where the run's work is."""
    (vm.guest / "src").mkdir()
    (vm.guest / "src" / "n.py").write_text("new\n")
    (vm.host / "old").mkdir()
    (vm.host / "old" / "o.py").write_text("old\n")
    remove = av.workdirs.remove_tree
    monkeypatch.setattr(av.workdirs, "remove_tree", lambda p: remove(p) if ".git" in str(p) or "old" not in str(p) else False)
    with pytest.raises(OSError, match=r"could not be removed; its new content is in .*/\.asmh-incoming-"):
        vm.end()
    assert not [p for p in vm.host.iterdir() if p.name.startswith(".asmh-incoming")]
    assert [(p / "src" / "n.py").read_text() for p in vm.host.parent.glob(".asmh-incoming-*")] == ["new\n"]


# ------------------------------------------------------------------------------------------- the run that holds the checkpoint
def _put(p, base, run, **data):
    data = {**base, **data}
    p.eng.put_record("noted_run", run, {"n": 1}, project_id=p.prj, actor=SVC, idempotency_key=f"run-{run}",
                     then=lambda ctx: ctx.put_entity("execution_run", run, "FAILED", {k: v for k, v in data.items() if v is not None}, 0))


def _runs(p, *rows):
    """Failed execution runs (name, mode, restart_of, checkpoint_seq, other task), as a real run of the plane looks; the ids by name."""
    _, run, _ = started(p)
    base = thaw(p.proj("execution_run", run).data)
    ids = {name: new_id("run") for name, *_ in rows}
    for name, mode, of, seq, other in rows:
        _put(p, base, ids[name], mode=mode, checkpoint_seq=seq, restart_of=ids.get(of),
             **({"task_id": OTHER, "task_ref": {"id": OTHER, "version": 1}} if other else {}))
    p.task = base["task_id"]
    return ids


def _checkpoint(p, run, seq, **extra):
    p.eng.put_record("checkpoint", new_id("art"), {"scope": "RUN", "key": run, "run_id": run, "seq": seq,
                                                   "context_bundle_digest": BUNDLE_DIGEST, **extra},
                     project_id=p.prj, actor=SVC, idempotency_key=f"cp-{run}-{seq}")


def _found(p, of, seq):
    return RequestBuilder._restart_checkpoint(SimpleNamespace(_store=p.store),
                                              {"mode": "RESTART", "restart_of": of, "checkpoint_seq": seq, "task_id": p.task})


def test_after_restarts_that_never_started_the_checkpoint_of_the_first_run_is_taken(plat):  # noqa: F811
    """Two refused restarts in a row; then one that did write its own first checkpoint."""
    r = _runs(plat, ("first", "START", None, 2, False), ("second", "RESTART", "first", 2, False), ("third", "RESTART", "second", 2, False))
    _checkpoint(plat, r["first"], 1, workspace_commit="a" * 40)
    _checkpoint(plat, r["first"], 2, workspace_commit="b" * 40)
    want = {"seq": 2, "workspace_commit": "b" * 40, "context_bundle_digest": BUNDLE_DIGEST}
    assert [_found(plat, r[n], 2) for n in r] == [want] * 3
    _checkpoint(plat, r["third"], 1, workspace_commit="c" * 40)
    assert _found(plat, r["third"], 1)["workspace_commit"] == "c" * 40


def test_a_read_only_runs_checkpoint_behind_a_refused_restart_is_a_plain_start(plat):  # noqa: F811
    r = _runs(plat, ("first", "START", None, 1, False), ("second", "RESTART", "first", 1, False))
    _checkpoint(plat, r["first"], 1, bundle_only=True, workspace_commit=None)
    assert _found(plat, r["second"], 1) is None


def test_a_missing_checkpoint_is_refused_and_no_other_runs_is_taken(plat):  # noqa: F811
    r = _runs(plat, ("first", "START", None, 2, False), ("own", "RESTART", "first", 2, False), ("other task", "RESTART", "first", 2, True),
              ("other number", "RESTART", "first", 1, False), ("resumed", "RESUME", "first", 2, False), ("none", "START", None, 2, False))
    _checkpoint(plat, r["first"], 2, workspace_commit="b" * 40)
    _checkpoint(plat, r["own"], 1, workspace_commit="c" * 40)                # it wrote one, and number 2 is missing
    for name in ("own", "other task", "other number", "resumed", "none"):
        with pytest.raises(Conflict, match="no RUN checkpoint 2 recorded"):
            _found(plat, r[name], 2)
    with pytest.raises(Conflict, match="no RUN checkpoint 2 recorded"):
        _found(plat, new_id("run"), 2)


def test_runs_that_name_each_other_end_in_a_refusal(plat):  # noqa: F811
    _, run, _ = started(plat)
    base, a, b = thaw(plat.proj("execution_run", run).data), new_id("run"), new_id("run")
    plat.task = base["task_id"]
    _put(plat, base, a, mode="RESTART", checkpoint_seq=1, restart_of=b)
    _put(plat, base, b, mode="RESTART", checkpoint_seq=1, restart_of=a)
    with pytest.raises(Conflict, match="no RUN checkpoint 1 recorded"):
        _found(plat, a, 1)
