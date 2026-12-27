"""Internal review P0A-10: a line that a crash or a full disk cut off does not make a register unreadable without a word, and its repair
drops that line and nothing else."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied
from asmh.core.line_log import TornLine, repair
from asmh.evals.sealed import AccessLog
from asmh.evals.trials import TrialRegister

ROOT = Path(__file__).resolve().parents[2]
MINUTES = {"approval_review": 0, "fallback_qa": 0}


def _register(tmp_path):
    p = tmp_path / "trials.jsonl"
    r = TrialRegister("b", p)
    for n in range(3):
        r.start(f"t{n}", arm="F", task="x", index=n)
        r.finish(f"t{n}", outcome="DONE", score=1.0, human_minutes=MINUTES)
    return p, r


def _repair(path):
    return subprocess.run([sys.executable, str(ROOT / "tools/repair_line_log.py"), str(path)], capture_output=True, text=True, cwd="/")


@pytest.mark.parametrize("left", [1, 60, -1])
def test_a_register_with_a_cut_off_last_line_says_so_and_goes_on_after_the_repair(tmp_path, left):
    """`left` bytes of the last line are on the disk; -1: all of it but its line end."""
    p, r = _register(tmp_path)
    whole = p.read_bytes()
    keep = whole[:-1].rfind(b"\n") + 1
    p.write_bytes(whole[:keep] + whole[keep:][:left])
    with pytest.raises(TornLine, match="repair_line_log.py"):
        TrialRegister.load("b", p)
    with pytest.raises(TornLine):                                   # and nothing is written behind it
        r.start("t9", arm="F", task="x", index=9)
    out = _repair(p)
    assert out.returncode == 0 and "dropped" in out.stdout and p.read_bytes() == whole[:keep]
    assert (tmp_path / "trials.jsonl.torn").read_bytes() == whole[keep:][:left] + b"\n"
    again = TrialRegister.load("b", p)
    assert again.open_trials() == ["t2"]                            # its finish was never acknowledged: it is written again
    again.finish("t2", outcome="DONE", score=1.0, human_minutes=MINUTES)
    assert p.read_bytes() == whole and TrialRegister.load("b", p).scores() == {"F": {"x": [1.0, 1.0, 1.0]}}


def test_a_whole_register_is_not_touched_and_an_altered_one_not_healed(tmp_path):
    p, _ = _register(tmp_path)
    whole = p.read_bytes()
    assert "nothing changed" in _repair(p).stdout and p.read_bytes() == whole and not (tmp_path / "trials.jsonl.torn").exists()
    lines = whole.splitlines(keepends=True)
    for bad in (lines[:2] + lines[3:], lines[:2] + [lines[2][:30] + b"\n"] + lines[3:], [*lines[:-1], b"7\n"]):
        p.write_bytes(b"".join(bad))
        assert repair(p) == b"" and p.read_bytes() == b"".join(bad)
        with pytest.raises(PolicyDenied, match="altered"):
            TrialRegister.load("b", p)


def test_a_write_that_fails_leaves_the_register_as_it_was(tmp_path, monkeypatch):
    p, r = _register(tmp_path)
    whole = p.read_bytes()
    with monkeypatch.context() as m:
        m.setattr(os, "fsync", lambda fd: (_ for _ in ()).throw(OSError(28, "No space left on device")))
        with pytest.raises(OSError):
            r.start("t3", arm="F", task="x", index=3)
    assert p.read_bytes() == whole
    r.start("t3", arm="F", task="x", index=3)
    assert TrialRegister.load("b", p).open_trials() == ["t3"]


def test_the_access_log_of_the_sealed_store_too(tmp_path):
    log = AccessLog(tmp_path / "access.jsonl")
    log.append("a", "read", "x", True)
    log.append("a", "read", "y", False, "no")
    raw = log.path.read_bytes()
    log.path.write_bytes(raw + b'{"seq": 3, "ts"')
    for use in (log.entries, lambda: log.append("a", "read", "z", True)):
        with pytest.raises(TornLine):
            use()
    assert repair(log.path) == b'{"seq": 3, "ts"' and log.path.read_bytes() == raw
    assert log.append("a", "read", "z", True)["seq"] == 3 and log.verify() == []


def test_a_sealed_project_log_goes_on_behind_a_line_that_was_cut_off(tmp_path):
    from asmh.security.project_crypto import SealedLog

    class Plain:                                                    # what is sealed is not the matter here
        def day_scope(self, tag): return tag
        def scope_of(self, blob): return ""
        def expired(self, project, scope): return False
        def seal(self, project, aad, blob, *, scope): return json.dumps([aad["line"], blob.decode()]).encode()

        def open(self, project, aad, blob):
            line, text = json.loads(blob)
            assert line == aad["line"]
            return text.encode()
    log = SealedLog(tmp_path, Plain())
    assert [log.append("p", {"n": n}) for n in range(3)] == [0, 1, 2]
    with open(log.path("p"), "ab") as f:
        f.write(b"WzMsICJ7")
    assert [r["n"] for r in log.read("p")] == [0, 1, 2]
    assert log.append("p", {"n": 3}) == 3 and [r["n"] for r in log.read("p")] == [0, 1, 2, 3]
