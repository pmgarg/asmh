"""Internal review VM-06 and SW4-01: what an agent or a build left on its drive comes back completely or the run fails with the host's
folder untouched; and a check over a sequence of answers never passes on answers it did not get."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from asmh.core.api import ValidationError
from asmh.security import agent_vm as AV
from asmh.security import drive_tree as DT
from asmh.verify import microvm as MV
from asmh.verify import oracles as OR
from asmh.verify.service import ExecutorUnavailable
from tests.dev.test_ir2_p0a_lost_runs import _drive

needs_ext4 = pytest.mark.skipif(not (shutil.which("debugfs") and shutil.which("mkfs.ext4")), reason="e2fsprogs is not installed")
NAMES = ['say "hi".txt', "two words.txt", "line\nbreak", "-R", "<12>", "tab\there", "été", "back\\slash", "#1", "debugfs: ls -p <2>", "\ndebugfs: ls -p <2>"]


def fill(d: Path) -> None:
    d.mkdir(parents=True, exist_ok=True)
    for n, name in enumerate(NAMES):
        (d / name).write_bytes(b"x" * n)
    (d / 'dir "q"' / "deep").mkdir(parents=True)
    (d / 'dir "q"' / "deep" / "f.bin").write_bytes(os.urandom(70_000))
    (d / 'dir "q"' / "empty").mkdir()
    (d / "link").symlink_to("two words.txt")
    (d / "broken").symlink_to("/nowhere")
    (d / "run.sh").write_text("#!/bin/sh\n")
    (d / "run.sh").chmod(0o755)
    (d / "closed").mkdir()
    (d / "closed" / "in").write_text("1")
    (d / "closed").chmod(0o555)


def opened(d: Path) -> dict:
    """What a copy out of a drive is: everything as it was, and open to its owner."""
    return {n: (oct(int(m, 8) | (0o700 if (d / n).is_dir() and not (d / n).is_symlink() else 0o400)), c) for n, (m, c) in tree(d).items()}


def tree(d: Path) -> dict:
    return {str(p.relative_to(d)): (oct(p.lstat().st_mode), os.readlink(p) if p.is_symlink() else p.read_bytes() if p.is_file() else None)
            for p in d.rglob("*")}


@pytest.fixture
def drive(tmp_path):
    seed, host = tmp_path / "seed", tmp_path / "host"
    fill(seed)
    host.mkdir()
    (host / "old.txt").write_text("before the run")
    AV.make_drive(tmp_path / "i.ext4", seed, spare_mib=16)
    return tmp_path / "i.ext4", seed, host, tmp_path / "out"


@needs_ext4
def test_every_name_comes_back_as_it_was(drive):
    image, seed, host, out = drive
    AV._copy_back(image, host, out)
    assert tree(host) == opened(seed) and not out.exists()              # names, contents, modes and links; nothing old, nothing extra


@needs_ext4
def test_a_folder_that_a_run_closed_is_replaced_by_the_next_run(drive):
    """Not only for root: the controller is an ordinary user on the runner (CI is one too), and a closed folder is not emptied or
    moved without its owner's write bit. Before, the second run stopped half way through the workspace."""
    image, seed, host, out = drive
    (host / "closed" / "a" / "b").mkdir(parents=True)
    (host / "closed" / "a" / "b" / "f").write_text("1")
    for d in ("closed/a/b", "closed/a", "closed"):
        (host / d).chmod(0o555)
    (seed / "none.py").write_text("x = 1\n")
    (seed / "none.py").chmod(0)
    (seed / "closed" / "in").chmod(0)
    _drive(image, seed)
    AV._copy_back(image, host, out)
    AV.make_drive(image, host, spare_mib=16)                            # the next run gets it as its workspace
    AV._copy_back(image, host, out)
    assert (host / "none.py").read_text() == "x = 1\n" and (host / "closed" / "in").read_text() == "1" and not out.exists()


@needs_ext4
def test_a_drive_that_cannot_be_read_leaves_the_host_folder_as_it_was(drive):
    image, _seed, host, out = drive
    before = tree(host)
    with open(image, "r+b") as f:
        f.write(b"\0" * 200_000)
    with pytest.raises(ValidationError, match="could not be read completely"):
        AV._copy_back(image, host, out)
    assert tree(host) == before


@needs_ext4
@pytest.mark.parametrize("spoil", ["short", "missing", "extra", "says"])
def test_a_copy_that_differs_from_the_drive_replaces_nothing(drive, monkeypatch, spoil):
    image, _seed, host, out = drive
    before, real = tree(host), subprocess.run

    def run(cmd, **kw):
        r = real(cmd, **kw)
        if b"rdump" in (kw.get("input") or b""):
            f = out / 'dir "q"' / "deep" / "f.bin"
            {"short": lambda: os.truncate(f, 10), "missing": f.unlink, "extra": lambda: (out / "more").write_text("x"),
             "says": lambda: setattr(r, "stderr", r.stderr + b"rdump: Input/output error while reading ext2 file\n")}[spoil]()
        return r
    monkeypatch.setattr(DT.subprocess, "run", run)
    with pytest.raises(ValidationError):
        AV._copy_back(image, host, out)
    assert tree(host) == before


@needs_ext4
def test_the_hosts_disk_filling_up_leaves_the_host_folder_as_it_was(drive, monkeypatch):
    image, _seed, host, out = drive
    before, n, move = tree(host), [], shutil.move

    def full(src, dst, **how):
        n.append(src)
        if len(n) == 3:
            raise OSError(28, "No space left on device")
        return move(src, dst, **how)
    monkeypatch.setattr(AV.shutil, "move", full)
    with pytest.raises(OSError, match="No space"):
        AV._copy_back(image, host, out)
    assert tree(host) == before


@needs_ext4
def test_a_build_is_collected_completely_or_not_a_finished_build(tmp_path):
    job = tmp_path / "job"
    fill(job / ".asmh/out/io/build")
    (job / ".asmh/out/io/build/build").mkdir()                          # a folder of the same name inside is only a folder
    AV.make_drive(tmp_path / "job.ext4", job, spare_mib=16)
    MV.collect_build(tmp_path / "job.ext4", tmp_path / "o", tmp_path / "s")
    assert tree(tmp_path / "o") == opened(job / ".asmh/out/io/build")
    (job / ".asmh/out/io/build").chmod(0o555)                           # the build closed its own output folder
    AV.make_drive(tmp_path / "shut.ext4", job, spare_mib=16)
    MV.collect_build(tmp_path / "shut.ext4", tmp_path / "o1", tmp_path / "s1")
    assert tree(tmp_path / "o1") == tree(tmp_path / "o")
    (tmp_path / "none").mkdir()
    AV.make_drive(tmp_path / "none.ext4", tmp_path / "none", spare_mib=16)
    MV.collect_build(tmp_path / "none.ext4", tmp_path / "o2", tmp_path / "s2")
    assert tree(tmp_path / "o2") == {}
    (tmp_path / "s3").mkdir()                                           # the copy cannot be made
    with pytest.raises(ExecutorUnavailable, match="could not be collected"):
        MV.collect_build(tmp_path / "job.ext4", tmp_path / "o3", tmp_path / "s3")
    MV.collect_build(tmp_path / "job.ext4", tmp_path / "o3", tmp_path / "s3", finished=False)


# ---------------------------------------------------------------------------------------------- SW4-01
ORDER = {"type": "STATE_MACHINE", "field": "state", "initial": "open", "transitions": [["open", "paid"]]}
TALK = {"type": "PROTOCOL", "field": "message", "initial": "hello", "transitions": [["hello", "ack"]], "required": ["hello"]}


def verdict(oracle, *answers, op="api"):
    acts = [{"op": a.pop("op", op)} for a in answers]
    it = iter(answers)
    check = {"id": "c", "channel": "API", "criteria": ["c1"], "actions": acts, "oracle": oracle}
    r = OR.run_checks(lambda a: dict(next(it)), {"checks": [check]})[0]
    return r["verdict"]


def ok(**kw):
    return {"status": "PASS", "code": 200, **kw}


BAD = [{"status": "FAIL", "code": 500}, {"status": "DOWN", "crash": True}, {"status": "TIMEOUT"}, {"status": "FAIL", "code": 503, "state": "paid",
       "message": "ack"}, {"status": "PASS", "response": {"code": 502}, "state": "paid", "message": "ack"}]


@pytest.mark.parametrize("bad", BAD)
def test_a_sequence_with_an_unanswered_action_fails(bad):
    b = lambda: dict(bad)  # noqa: E731
    assert verdict(ORDER, ok(state="open"), b(), b()) == "FAIL"
    assert verdict(ORDER, ok(state="open"), b(), ok(state="paid")) == "FAIL"
    assert verdict({**ORDER, "observations": [0]}, ok(state="open"), b()) == "FAIL"           # leaving it out does not help
    assert verdict(TALK, ok(message="hello"), b()) == "FAIL"
    assert verdict({"type": "PROPERTY", "property": "equal", "observations": [0, 1], "field": "code"}, b(), b()) == "FAIL"
    assert verdict({"type": "TEMPORAL", "after": "a", "event": "b", "max_ms": 9}, ok(event="a", t_ms=1), b(), ok(event="b", t_ms=2)) == "FAIL"


def test_an_answer_without_the_field_is_never_skipped_silently():
    assert verdict(ORDER, ok(state="open"), {"status": "FAIL", "code": 404}, ok(state="open")) == "UNVERIFIABLE"
    assert verdict(ORDER, ok(state="open"), ok()) == "UNVERIFIABLE" and verdict(TALK, ok(message="hello"), ok(message=None)) == "UNVERIFIABLE"
    for listed in ([], [0, 9], [2, 0], ["0"], "0", [True]):
        assert verdict({**ORDER, "observations": listed}, ok(state="open"), ok(), ok(state="paid")) == "UNVERIFIABLE"


def test_correct_products_still_pass():
    assert verdict(ORDER, ok(state="open"), ok(state="paid"), ok(state="paid")) == "PASS"
    assert verdict(ORDER, ok(state="open"), {"op": "restart", "status": "PASS"}, ok(state="open")) == "PASS"
    # the author says which answers show the state: a refused second payment has none
    assert verdict({**ORDER, "observations": [0, 1, 3]}, ok(state="open"), ok(state="paid"), {"status": "FAIL", "code": 409}, ok(state="paid")) == "PASS"
    assert verdict({**ORDER, "observations": [0, 2]}, ok(state="open"), ok(), ok(state="shipped")) == "FAIL"
    assert verdict(TALK, ok(message="hello"), ok(message="ack")) == "PASS"
    assert verdict({"type": "PROPERTY", "property": "equal", "observations": [0, 1], "field": "code"}, ok(), ok()) == "PASS"
    # a breaker that must open: the code itself is the state, and 503 is one of the machine's states
    assert verdict({"type": "STATE_MACHINE", "field": "code", "initial": 200, "transitions": [[200, 503]], "final": 503}, ok(),
                   {"status": "FAIL", "code": 503}) == "PASS"
    assert verdict({"type": "EXPECTED_OUTPUT", "field": "code", "expected": 404}, {"status": "FAIL", "code": 404}) == "PASS"


def test_a_journeys_check_step_uses_the_same_rule():
    import inspect

    from asmh.verify import journeys
    assert "OR.decide(" in inspect.getsource(journeys) and "OR.evaluate(" not in inspect.getsource(journeys)
